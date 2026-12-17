// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! board 17698: a daemon given its memory (`[memory].bytes`) holds its caches within it, and its
//! work within the bounds its budget scales to it (`cladefsd::governor::FixedBudget`), while its
//! cells write with the bucket refusing their uploads, and as it starts again after a kill: its boot
//! scan finds the cells, opens them, replays their logs and uploads what they hold while their VMs
//! open them again. The RewindVM's full_chaos suite saw a guest's kernel kill such a daemon at 183
//! MiB of anonymous memory against 64 MiB, seconds after a crash, its page cache and its uploads
//! going by defaults of their own (256 MiB, 512 MiB) that no budget of its scaled; one daemon serves
//! every tenant of its host, so that a restart past its memory is a crash loop of every tenant's.
//!
//! The daemon's own word of what each holder holds (its stats file's `sustained:` and `uploads:`
//! lines) is held to its bounds; the kernel's of what the process holds (`RssAnon` and
//! `RssShmem`) is said beside.

#![cfg(target_os = "linux")]

use cladefs::cladefsd::governor::FixedBudget;
use cladefs::{CellClient, CellId, ExtentId, VolatileSlice, VolatileSliceMut};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MIB: u64 = 1 << 20;

/// The daemon's caches' memory, as the RewindVM's hosts give theirs.
const MEMORY: u64 = 64 * MIB;

/// The cells written before the kill, each this much in extents of [`EXTENT`], committed every
/// [`COMMIT`]: more than the daemon's caches and uploads may hold together.
const CELLS: usize = 4;
const PER_CELL: usize = 40 << 20;
const EXTENT: usize = 1 << 20;
const COMMIT: usize = 8 << 20;

/// Bytes nothing compresses.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// What the test's daemons are started with: their config, sockets, stats file and bucket faults.
struct Setup {
    config: PathBuf,
    vms: PathBuf,
    control: PathBuf,
    stats: PathBuf,
    faults: PathBuf,
    _dir: tempfile::TempDir,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (bucket, disk) = (dir.path().join("bucket"), dir.path().join("disk0"));
        std::fs::create_dir_all(&bucket).unwrap();
        std::fs::create_dir_all(&disk).unwrap();
        let faults = dir.path().join("faults");
        std::fs::write(&faults, "").unwrap();
        let (vms, control) = (dir.path().join("vms.sock"), dir.path().join("control.sock"));
        let stats = dir.path().join("stats");
        let mut cfg = cladefs::config::Config::default();
        cfg.daemon.vm_socket = Some(vms.clone());
        cfg.daemon.control_socket = Some(control.clone());
        cfg.daemon.token = Some(1);
        cfg.bucket.url = Some(format!("file://{}", bucket.display()));
        cfg.memory.bytes = Some(cladefs::config::ByteSize(MEMORY));
        cfg.disk.cache_cap = Some(cladefs::config::ByteSize(8 * MIB));
        cfg.disk.headroom =
            Some(cladefs::config::HeadroomSpec(cladefs::config::DiskHeadroom::Bytes(0)));
        cfg.telemetry.stats_file = Some(stats.clone());
        cfg.disks.push(cladefs::config::DiskEntryConfig {
            id: Some("disk0".to_owned()),
            path: disk,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs::config::PlacementSpec::ReadWrite,
            // It outlives the daemon's kill, its cells' write-ahead logs with it, which the boot
            // scan finds again.
            durable: true,
        });
        let config = dir.path().join("cladefs.toml");
        std::fs::write(&config, cfg.to_toml_string().unwrap()).unwrap();
        Self { config, vms, control, stats, faults, _dir: dir }
    }

    /// The bucket's faults from now on, `bucket_cell::faults`' words.
    fn fault(&self, faults: &str) {
        std::fs::write(&self.faults, faults).unwrap();
        // Read again within its period, as requests come.
        std::thread::sleep(bucket_cell::faults::READ_EVERY * 3);
    }

    /// A daemon started, serving its control API, and watched from its start.
    fn start(&self) -> (Daemon, Watch) {
        let _ = std::fs::remove_file(&self.control);
        let _ = std::fs::remove_file(&self.stats);
        let child = Command::new(env!("CARGO_BIN_EXE_cladefsd"))
            .args(["--config", self.config.to_str().unwrap()])
            .env("CLADEFS_BUCKET_FAULTS", &self.faults)
            .spawn()
            .unwrap();
        let watch = Watch::start(child.id(), self.stats.clone());
        let deadline = Instant::now() + Duration::from_secs(60);
        while std::os::unix::net::UnixStream::connect(&self.control).is_err() {
            assert!(Instant::now() < deadline, "cladefsd never served {}", self.control.display());
            std::thread::sleep(Duration::from_millis(20));
        }
        (Daemon { child }, watch)
    }
}

struct Daemon {
    child: std::process::Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // SIGKILL: as a crashed host's daemon ends, nothing of it drained.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The most a watched daemon held, by the kernel's word and by its own.
#[derive(Debug, Default)]
struct Peaks {
    /// Its anonymous and shared memory together (`RssAnon` + `RssShmem`).
    resident: u64,
    /// Its holders', each the most it held, by their names in its `memory:` line.
    holders: HashMap<String, u64>,
    /// Highest total sustained across three completed governor passes and its holder breakdown.
    caches: u64,
    caches_line: String,
    /// What its uploads held at most, as their own high-water mark says (`uploads: max-held=`).
    uploads: u64,
}

/// The holders of the `memory:` line that are caches the governor holds within its allowance.
const CACHES: [&str; 9] = [
    "slabs",
    "pages",
    "held-parts",
    "framing-kept",
    "recent",
    "tails",
    "decoded-kept",
    "versions",
    "cas",
];

impl Peaks {
    fn finish(&mut self, mut read: impl FnMut() -> String) {
        // Stats are atomically replaced by a single writer. The first change
        // may have been sampled before stop, the second must be newer. Even
        // idle daemons publish process stats as their CPU time advances.
        let mut previous = read();
        for _ in 0..2 {
            loop {
                let next = read();
                if !next.is_empty() && next != previous {
                    previous = next;
                    break;
                }
            }
        }
        self.observe(&previous);
    }

    fn observe(&mut self, lines: &str) {
        if let Some(held) = field(lines, "uploads:", "max-held") {
            self.uploads = self.uploads.max(held);
        }
        // The stats file can outlive several governor passes. Only the governor knows
        // which peaks survived trimming. Keep instantaneous maxima for diagnostics.
        for line in lines.lines() {
            if let Some(held) = line.strip_prefix("memory: ") {
                for (name, bytes) in holders(held) {
                    let peak = self.holders.entry(name.to_owned()).or_default();
                    *peak = (*peak).max(bytes);
                }
            } else if let Some(held) = line.strip_prefix("sustained: ") {
                let held_bytes = holders(held);
                self.caches = CACHES.iter().map(|name| held_bytes[name]).sum();
                self.caches_line = held.to_owned();
            }
        }
    }
}

fn holders(line: &str) -> HashMap<&str, u64> {
    line.split_whitespace()
        .map(|field| field.split_once('=').unwrap())
        .map(|(name, bytes)| (name, bytes.parse().unwrap()))
        .collect()
}

#[test]
fn rereading_one_spike_does_not_make_it_sustained() {
    let budget = FixedBudget::of(MEMORY, None);
    let mut peaks = Peaks::default();
    let spike = "slabs=58720256 pages=0 pages-dirty=0 held-parts=0 framing-in-use=0 \
                 framing-kept=0 recent=22106112 tails=0 decoded-kept=0 versions=0 cas=0";
    let trimmed = spike.replace("recent=22106112", "recent=0");
    let lines = format!("memory: {spike}\nsustained: {trimmed}");
    for _ in 0..6 {
        peaks.observe(&lines);
    }
    assert!(past("writing", &peaks, &budget).is_empty());
    // At shutdown a poll already underway can still publish a safe reading.
    let pending = format!("{lines}\nuploads: max-held=1");
    let last = format!("memory: {trimmed}\nsustained: {spike}");
    let mut reads = [&lines, &lines, &pending, &pending, &last].into_iter();
    peaks.finish(|| reads.next().unwrap().clone());
    assert_eq!(peaks.caches_line, spike);
    assert_eq!(past("writing", &peaks, &budget).len(), 1);
}

/// Watches `pid` until stopped: what the kernel says it holds, every few milliseconds, and its
/// stats file's `memory:` line, as often as it rewrites it.
struct Watch {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Peaks>>,
}

impl Watch {
    fn start(pid: u32, stats: PathBuf) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut peaks = Peaks::default();
            let mut read = Instant::now();
            while !stopping.load(Ordering::Relaxed) {
                let status = std::fs::read_to_string(format!("/proc/{pid}/status"));
                let Ok(status) = status else { break };
                let resident = kib(&status, "RssAnon:") + kib(&status, "RssShmem:");
                peaks.resident = peaks.resident.max(resident);
                if read.elapsed() >= Duration::from_millis(50) {
                    read = Instant::now();
                    let lines = std::fs::read_to_string(&stats).unwrap_or_default();
                    peaks.observe(&lines);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            peaks.finish(|| {
                assert!(
                    Instant::now() < deadline,
                    "no fresh governor stats in {}",
                    stats.display()
                );
                std::thread::sleep(Duration::from_millis(50));
                match std::fs::read_to_string(&stats) {
                    Ok(lines) => lines,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(err) => panic!("reading {}: {err}", stats.display()),
                }
            });
            peaks
        });
        Self { stop, thread: Some(thread) }
    }

    fn stop(mut self) -> Peaks {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

/// The number `name=` says in the line of `lines` that starts with `kind`, if one does.
fn field(lines: &str, kind: &str, name: &str) -> Option<u64> {
    let line = lines.lines().find(|line| line.starts_with(kind))?;
    let value = line.split_whitespace().find_map(|f| f.strip_prefix(name)?.strip_prefix('='))?;
    value.parse().ok()
}

/// The commits the daemon whose stats are `lines` made local so far (`local_lag_count`).
fn local_commits(lines: &str) -> u64 {
    field(lines, "daemon:", "local_lag_count").unwrap_or(0)
}

/// The bytes `/proc/PID/status` says of `field`, in KiB there.
fn kib(status: &str, field: &str) -> u64 {
    let value = status.lines().find_map(|line| line.strip_prefix(field));
    value.and_then(|v| v.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()).unwrap_or(0) << 10
}

/// What an upload's grant takes past the upload memory, at most, of this test's uploads: a
/// coalesced upload's two parts beyond its data, and its footer and tail (`bucket_cell::writer`).
const UPLOAD_OVERHEAD: u64 = 3 * MIB;

/// What of `peaks`, of `phase`, is past `budget`: the caches past their memory, but for the pages
/// dirty past it, which write-back alone lets go of; and the uploads past theirs. Said, each
/// phase's, before the test fails on any.
fn past(phase: &str, peaks: &Peaks, budget: &FixedBudget) -> Vec<String> {
    let mib = |bytes: u64| bytes >> 20;
    eprintln!(
        "{phase}: resident {} MiB; caches {} MiB of {} + {} dirty; uploads {} MiB of {}; {:?}",
        mib(peaks.resident),
        mib(peaks.caches),
        mib(budget.caches),
        mib(budget.dirty),
        mib(peaks.uploads),
        mib(budget.uploads),
        peaks.holders,
    );
    let mut past = Vec::new();
    if peaks.caches_line.is_empty() {
        past.push(format!("{phase}: missing sustained cache stats"));
    }
    if peaks.caches > budget.caches + budget.dirty {
        past.push(format!(
            "{phase}: the caches held {} MiB, past their {} MiB and {} MiB dirty: {}",
            mib(peaks.caches),
            mib(budget.caches),
            mib(budget.dirty),
            peaks.caches_line,
        ));
    }
    if peaks.uploads > budget.uploads + UPLOAD_OVERHEAD {
        past.push(format!(
            "{phase}: the uploads held {} MiB, past their {} MiB",
            mib(peaks.uploads),
            mib(budget.uploads),
        ));
    }
    past
}

#[test]
fn a_daemon_given_its_memory_keeps_to_it_writing_and_starting_again() {
    let budget = FixedBudget::of(MEMORY, None);
    let setup = Setup::new();

    // Cells made while the bucket answers, then written while it refuses every write: their
    // segments wait to upload, the uploads holding what they may meanwhile.
    let (daemon, watch) = setup.start();
    let clients: Vec<CellClient> =
        (0..CELLS).map(|_| CellClient::connect_new(&setup.vms, 1, 1 << 30).unwrap()).collect();
    let cells: Vec<CellId> =
        clients.iter().map(|client| CellId { tenant: 1, id: client.cell() }).collect();
    setup.fault("failing=no-space");
    std::thread::scope(|scope| {
        for (n, client) in clients.iter().enumerate() {
            scope.spawn(move || {
                for (i, at) in (0..PER_CELL).step_by(EXTENT).enumerate() {
                    let data = noise((n * PER_CELL + at) as u64, EXTENT);
                    let extent = ExtentId { cell: client.cell(), sequence: 1 + i as u64 };
                    client.write(extent, 0, &[VolatileSlice::from(&data[..])]).unwrap();
                    if (at + EXTENT) % COMMIT == 0 {
                        client.commit_ordered(Some(&(at + EXTENT).to_le_bytes())).unwrap();
                    }
                }
            });
        }
    });
    // Each cell's extents read back, into the extent cache, which shares the caches' memory with
    // the pages its writes left: the governor's to hold together.
    std::thread::scope(|scope| {
        for (n, client) in clients.iter().enumerate() {
            scope.spawn(move || {
                let mut data = vec![0; EXTENT];
                for (i, at) in (0..PER_CELL).step_by(EXTENT).enumerate() {
                    let extent = ExtentId { cell: client.cell(), sequence: 1 + i as u64 };
                    client.read(extent, 0, &mut [VolatileSliceMut::from(&mut data[..])]).unwrap();
                    assert!(data == noise((n * PER_CELL + at) as u64, EXTENT), "{extent:?} read");
                }
            });
        }
    });
    // Its ordered commits made local, as the daemon says, before it is killed: as many as were
    // made at least, and no more made for a second (the cells' makings' commits among them).
    let commits = (CELLS * PER_CELL / COMMIT) as u64;
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut local, mut since) = (0, Instant::now());
    while local < commits || since.elapsed() < Duration::from_secs(1) {
        assert!(Instant::now() < deadline, "the cells' {commits} commits never made local");
        std::thread::sleep(Duration::from_millis(100));
        let now = local_commits(&std::fs::read_to_string(&setup.stats).unwrap_or_default());
        if now != local {
            (local, since) = (now, Instant::now());
        }
    }
    drop(clients);
    let writing = watch.stop();
    drop(daemon);
    let mut over = past("writing", &writing, &budget);

    // Started again with the bucket answering, slowly, as the RewindVM's does: the boot scan's
    // cells opened, their logs replayed and their segments uploaded, while their VMs open them
    // again, all at once.
    setup.fault("latency-ms=100");
    let (daemon, watch) = setup.start();
    let reopened: Vec<CellClient> = std::thread::scope(|scope| {
        let opening: Vec<_> = cells
            .iter()
            .map(|cell| scope.spawn(|| CellClient::connect_cell(&setup.vms, *cell).unwrap()))
            .collect();
        opening.into_iter().map(|opening| opening.join().unwrap()).collect()
    });
    for client in &reopened {
        assert_eq!(client.root().unwrap(), PER_CELL.to_le_bytes(), "the last commit recovered");
    }
    // Until every cell's commits uploaded, the recovered ones among them: an uploaded commit of each.
    std::thread::scope(|scope| {
        for client in &reopened {
            scope.spawn(move || client.commit(None).unwrap());
        }
    });
    drop(reopened);
    let restarting = watch.stop();
    drop(daemon);
    over.extend(past("starting again", &restarting, &budget));
    assert!(over.is_empty(), "past the daemon's budget:\n{}", over.join("\n"));
}
