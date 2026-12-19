// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: reopening anywhere (board 15001, doc-24's "Reopening anywhere"): after any step of a
//! random workload, right after an error or an injected fault too, a daemon started afresh on a
//! copy of the host's durable state (its disk as a kill of its process leaves it, the bucket's
//! objects as they landed) computes the state the live daemon holds. A difference is a bug: an
//! error, retry, resume or restart path left memory differing from what is stored, which a restart,
//! or the daemon's own next read of it, turns into another state (boards 14755, 14767, 14773: each
//! such a bug, found by reading the code).
//!
//! The world: one host, its part cache on two disks of a JBOD (`cache`, `cache1`, 24 KiB total so
//! incompressible 4 KiB blocks force real evictions), the bucket's requests failing and stalling as
//! every world's do, BUGGIFY on as the seed says. A guest-driven workload ([`Step`]) across
//! multiple tenants writes and commits at every level, frees, makes versions, opens and closes
//! cells, restores versions (some never made), forks, drops versions, deletes cells, forgets tenant
//! keys (`ForgetTenantKeys`), reads (through the part cache, for what restores inherit), and turns
//! faults on and off: the host's disk failing calls, a cache disk dying and coming back, the bucket
//! out of reach, and host crashes.
//!
//! A check ([`check`]), after a step as the seed says, more often after one that failed: at one
//! instant, what the live daemon holds ([`cladefs::cladefsd::held`]), a copy of its disk
//! ([`host_fs::copy_disk`]) and of the bucket's objects; a shadow daemon booted on them, at an
//! address of its own, its own bucket fault-free, sharing nothing with the live world; fresh
//! simulated guests open the same cells on the shadow. The check compares:
//!
//! - **The cells open**: each opens again; its kind and capacity are the live one's; and, if the
//!   live cell's last commit was told done at rest (Local or Uploaded) with nothing written since
//!   ([`Opened::decided`]), its extents and their lengths, its own and inherited bytes, its last
//!   commit's number and its versions' IDs, uploaded or not. Not its uploads' progress, nor its
//!   head's epoch: a fresh daemon takes the head anew, and uploads what the live one had yet to.
//! - **The part cache**: each disk's objects, by key, and the parts of each, and their bytes, as the
//!   shadow's cache finds them as it opens, before it reads or keeps anything: not as its boot
//!   leaves them, as an upload the boot goes on with, acknowledging segments the bucket already
//!   holds, adopts them into the small cache, evicting others' parts the live one keeps (board
//!   19027). Not their order of use, which
//!   a cache opening has from its files' times. Parts being written or punched, and objects being
//!   removed, are left out on both sides. An unwritten part whose 4 KiB filesystem blocks are all
//!   already allocated by a kept part of the same object (e.g. a small segment's tail) is
//!   indistinguishable from data to `SEEK_DATA` on reopen (`bucket_cell::cache::Shard::part`), so
//!   only parts covering an unshared 4 KiB block (or whole objects) count as discrepancies.
//! - **The KEKs**: each the live KMS keeps of a cell (made here, or unwrapped and held) is the
//!   cell's head's, unwrapped afresh by the shadow from the bucket's copy.
//! - **What a fresh start throws away**: every file or directory the shadow's boot and openings
//!   removed from the disk, but the cells' own (compared above, as recovery moves acknowledged
//!   segments into the cache and drops uncommitted extents' files) and the cells at versions the
//!   live daemon keeps open for forks (its own, made again as forks ask), and the files of objects
//!   the shadow's part cache opened with, which its work evicted after (compared above, as it
//!   opened): what the live daemon left that no state of its accounts for, and a restart drops (a
//!   leak, or worse, state a restart loses).
//!
//! Left out, as what legitimately differs: what a fresh daemon starts empty and fills as it works
//! (the extent cache and its placements, kept cells, footprints of closed cells, connections,
//! quotas, weights, upload intervals and other settings the control API gives, which their callers
//! give again after a restart), its runtime state (disk health, governors, timers), and anything
//! of a cell not decided.
//!
//! Once the workload ends, the faults heal, every open cell commits uploaded, and a last check
//! runs.

use crate::{Home, Kept, Seat, connect, guest};
use bucket_cell::object_bucket::ObjectBucket;
use cladefs::cladefsd::control::proto::{
    DeleteCellRequest, DropVersionsRequest, ForgetTenantKeysRequest, ForkCellRequest,
    SyncCellRequest,
};
use cladefs::cladefsd::guest::Guest;
use cladefs::cladefsd::held::{Cell, Held};
use cladefs::{CellId, Commit, Errno, ExtentId};
use madsim::rand::Rng as _;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The host's part cache on two disks of a JBOD, each dying alone ([`Step::ShardDies`]), and
/// small (24 KiB across two shards), so that incompressible blocks trigger real evictions.
const KEPT: Kept = Kept { more_shards: 1, cache_bytes: Some(24 << 10), ..Kept::peers(1) };

/// The tenants the workload spreads cells across, so `ForgetTenantKeys` and per-tenant KEKs run.
const TENANTS: u64 = 3;

/// The host's placement token, which its shadows boot with too: theirs is its.
const HOST: u8 = 1;

/// How many steps a run takes.
const STEPS: usize = 80;

/// How often a step is checked after: and one that failed, more often, as what an error path left
/// is what the checks are for.
const CHECKED: f64 = 0.25;
const CHECKED_AFTER_FAILING: f64 = 0.6;

/// The most cells the workload has open at once.
const MOST_OPEN: usize = 4;

/// How long a shadow may take to boot, and to open a cell, in the simulation's time: a boot in the
/// world takes well under a second.
const SHADOW_WITHIN: Duration = Duration::from_secs(60);

/// How long a run may take in the simulation's time: one takes a few minutes; past it, it is
/// hung, a finding as any other (a fifth of FoundationDB's simulation's finds were hangs).
const RUN_WITHIN: Duration = Duration::from_secs(3600);

/// How long the VM manager waits for a control call's answer before giving up on it, as its
/// deadline: a call to a host that died as it was answering is answered never.
const CALLED_WITHIN: Duration = Duration::from_secs(30);

/// The capacity of the cells the workload makes.
const CAPACITY: u64 = 64 << 20;

/// cladefs: board 15001: a daemon started afresh on what the live one left durable, at any step of a
/// random workload, computes the state the live one holds (the module's docs).
#[madsim::test]
async fn reopened_daemons_compute_what_live_ones_hold() {
    if let Err(found) = reopening().await {
        panic!("{found}");
    }
}

/// Board 16816 + review 947 #5456: a cell deleted or local fork given up before its head ever
/// landed leaves a `Head::FINAL` tombstone with empty `keks`. `Daemon::head_kek` must treat that
/// tombstone like a missing head (`Ok(None)`), while still rejecting a live head lacking
/// generation 1.
#[madsim::test]
async fn head_kek_treats_never_born_tombstone_as_absent_but_rejects_corrupt_live_head() {
    let (bucket, _) = crate::world();
    let (nodes, _) = crate::hosts_keeping(1, &bucket, KEPT);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let host = nodes[0].id();
    let daemon = served(host, crate::STARTED_WITHIN).await.unwrap();
    let handle = madsim::runtime::Handle::current();
    let node = handle.get_node(host).unwrap();
    let check_bucket = bucket.clone();
    node.spawn(async move {
        let unborn = CellId { tenant: 1, id: 100 };
        assert!(
            bucket_cell::lifecycle::give_up_fork(&*check_bucket, unborn, 0x42, 1, (1, 0))
                .await
                .unwrap(),
            "give_up_fork on absent head writes a never-born tombstone"
        );
        assert!(
            daemon.head_kek(unborn, 1).await.unwrap().is_none(),
            "never-born tombstone must be treated as absent"
        );

        let deleted_unborn = CellId { tenant: 1, id: 101 };
        bucket_cell::lifecycle::delete(&*check_bucket, deleted_unborn, 1, 0).await.unwrap();
        assert!(
            daemon.head_kek(deleted_unborn, 1).await.unwrap().is_none(),
            "deleted never-born tombstone must be treated as absent"
        );

        let live_without_kek = CellId { tenant: 1, id: 102 };
        bucket_cell::lifecycle::create(&*check_bucket, live_without_kek, 1).await.unwrap();
        let err = daemon
            .head_kek(live_without_kek, 1)
            .await
            .expect_err("live head missing KEK generation 1 must still error");
        assert!(err.contains("has no KEK of generation 1"), "unexpected error: {err}");
    })
    .await
    .unwrap();
}

/// Board 15027: a host whose part cache disk died serves on, that shard offline, and boots again,
/// the shard offline from the start: one disk of a JBOD dying, and a restart, take no host down;
/// once the disk returns, probes initialize the shard and bring it back online.
#[madsim::test]
async fn hosts_whose_cache_disk_died_boot_again() {
    let (bucket, _) = crate::world();
    let (nodes, roots) = crate::hosts_keeping(1, &bucket, KEPT);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let host = nodes[0].id();
    served(host, crate::STARTED_WITHIN).await.unwrap();
    host_fs::faults::kill_disk(host, &roots[0].join("cache1"));
    crate::restart_host(host).await;
    let daemon =
        served(host, crate::STARTED_WITHIN).await.expect("a host with one cache disk dead boots");
    let held = daemon.held();
    let cache = held.part_cache.expect("part cache open in degraded mode");
    assert!(cache.shards[0].is_some(), "healthy shard 0 initialized");
    assert!(cache.shards[1].is_none(), "dead shard 1 starts offline/uninitialized");

    host_fs::faults::revive_disk(host, &roots[0].join("cache1"));
    let deadline = madsim::time::Instant::now() + Duration::from_secs(30);
    loop {
        let cache = daemon.held().part_cache.expect("part cache");
        if cache.shards.iter().all(Option::is_some) && cache.bytes.is_some() {
            break;
        }
        assert!(
            madsim::time::Instant::now() < deadline,
            "revived shard 1 did not initialize within 30s: {cache:?}"
        );
        madsim::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A stalled or slow part-cache shard (`stall_disk` / `slow_disk`) blocks or slows only async
/// disk scopes touching that mount; operations on healthy shards and daemon control calls continue
/// serving until the stalled disk is released.
#[madsim::test]
async fn stalled_cache_disk_does_not_stall_healthy_host_or_shard() {
    let (bucket, _) = crate::world();
    let (nodes, roots) = crate::hosts_keeping(1, &bucket, KEPT);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let host = nodes[0].id();
    let _daemon = served(host, crate::STARTED_WITHIN).await.unwrap();
    let handle = madsim::runtime::Handle::current();
    let node = handle.get_node(host).unwrap();

    let cache0 = roots[0].join("part-cache");
    let cache1_mount = roots[0].join("cache1");
    let cache1 = cache1_mount.join("part-cache");
    host_fs::faults::stall_disk(host, &cache1_mount);

    let stalled_path = cache1.join("stall-probe");
    let stalled_task = node.spawn(async move {
        host_fs::blocking_async(move || host_fs::write(&stalled_path, b"probe")).await.unwrap();
    });

    // Give the stalled task a chance to hit the stalled mount.
    madsim::time::sleep(Duration::from_millis(20)).await;
    assert!(!stalled_task.is_finished(), "task touching stalled cache1 must remain blocked");

    // Healthy shard cache0 completes promptly while cache1 is stalled.
    let healthy_path = cache0.join("healthy-probe");
    node.spawn(async move {
        host_fs::blocking_async(move || host_fs::write(&healthy_path, b"ok")).await.unwrap();
    })
    .await
    .unwrap();
    assert!(!stalled_task.is_finished(), "stalled cache1 task stays blocked until unstalled");

    // Releasing the stall unblocks the waiting task promptly.
    host_fs::faults::unstall_disk(host, &cache1_mount);
    stalled_task.await.unwrap();

    // Slowing cache1 adds virtual latency only to scopes touching cache1, not cache0.
    let extra = Duration::from_millis(40);
    host_fs::faults::slow_disk(host, &cache1_mount, extra);
    let slow_path = cache1.join("slow-probe");
    let fast_path = cache0.join("fast-probe");
    let (slow_elapsed, fast_elapsed) = node
        .spawn(async move {
            let t0 = madsim::time::Instant::now();
            host_fs::blocking_async(move || host_fs::write(&slow_path, b"slow")).await.unwrap();
            let slow_elapsed = t0.elapsed();

            let t1 = madsim::time::Instant::now();
            host_fs::blocking_async(move || host_fs::write(&fast_path, b"fast")).await.unwrap();
            let fast_elapsed = t1.elapsed();
            (slow_elapsed, fast_elapsed)
        })
        .await
        .unwrap();
    host_fs::faults::heal_slow_disk(host, &cache1_mount);
    assert!(
        slow_elapsed >= extra,
        "slow cache1 op took only {slow_elapsed:?}, expected >= {extra:?}"
    );
    assert!(
        fast_elapsed < extra,
        "healthy cache0 op should not inherit cache1 delay: {fast_elapsed:?}"
    );
}

/// Board 19027: a shadow daemon booting on a disk holding an unborn cell's making record resumes
/// that making and uploads its local segments through the small 24 KiB part cache, evicting parts
/// and whole objects of unrelated cells during boot (often before `served()` returns). The reopen
/// part-cache oracle must compare against the part cache captured as it opened
/// (`Held::part_cache_opened`), before background boot tasks mutate it.
#[madsim::test]
async fn part_cache_reopen_check_survives_resumed_making_evictions() {
    let (bucket, faults, objects) = crate::world_of_objects();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = crate::hosts_keeping(1, &bucket, KEPT);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let world = Arc::new(World { host: nodes[0].id(), root: roots[0].clone(), objects, faults });
    let live = served(world.host, crate::STARTED_WITHIN).await.unwrap();

    // Fill both 12 KiB part-cache shards with uploaded 2-block (~8.5 KiB) segments of cell A so
    // adopting any additional ~8.5 KiB segment onto either shard must evict cell A's part 0.
    let guest_a = world.guest().await.unwrap();
    let cell_a = CellId { tenant: 0, id: guest_a.open_new(0, CAPACITY).await.unwrap() };
    let mut seq = 0u64;
    let shard_bytes = |cache: &bucket_cell::cache::Holdings, shard: usize| -> u64 {
        cache.shards[shard]
            .as_ref()
            .map_or(0, |m| m.values().flat_map(|p| p.values()).map(|r| r.end - r.start).sum())
    };
    let mut both_full = false;
    for _ in 0..32 {
        for _ in 0..2 {
            let extent = ExtentId { cell: cell_a.id, sequence: seq };
            let block = block_for(cell_a, seq);
            guest_a.write(extent, 0, &block).await.unwrap();
            seq += 1;
        }
        guest_a.commit(Commit::Uploaded).await.unwrap();
        if let Some(cache) = live.held().part_cache
            && cache.bytes.is_some()
            && shard_bytes(&cache, 0) >= 8192
            && shard_bytes(&cache, 1) >= 8192
        {
            both_full = true;
            break;
        }
    }
    assert!(both_full, "both part-cache shards should hold >= 8 KiB of cell A's segments");

    // Black-hole the live host's bucket so cell B stays unborn with a making record and a closed
    // ~8.5 KiB local WAL segment on disk.
    world
        .faults
        .set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let guest_b = world.guest().await.unwrap();
    let cell_b = CellId { tenant: 0, id: guest_b.open_new(0, CAPACITY).await.unwrap() };
    for s in 0..2 {
        let extent = ExtentId { cell: cell_b.id, sequence: s };
        let block = block_for(cell_b, s);
        guest_b.write(extent, 0, &block).await.unwrap();
    }
    guest_b.commit(Commit::Ordered).await.unwrap();
    guest_b.make_version().await.unwrap();
    guest_b.close();

    // Wait for cell B's connection to finish closing on the live daemon so `shadowed` does not try
    // to reopen B concurrently with its resumed making.
    let deadline = madsim::time::Instant::now() + Duration::from_secs(5);
    while {
        let held = live.held();
        held.cells.contains_key(&cell_b) || held.failed.contains_key(&cell_b)
    } {
        assert!(madsim::time::Instant::now() < deadline, "cell B did not close within 5s");
        madsim::time::sleep(Duration::from_millis(10)).await;
    }

    let disk = host_fs::walk_disk(world.host);
    assert!(
        disk.keys().any(|p| p.file_name() == Some(local_cell::making_record::MAKING.as_ref())),
        "cell B must leave a making record on disk while the bucket is out of reach"
    );

    let decided = BTreeMap::from([(cell_a, Decided { state: true, cell: true })]);
    let found = shadowed(&world, 0, &decided).await.unwrap();
    assert!(found.is_empty(), "reopen check reported spurious findings: {found:#?}");

    // Prove the scenario actually triggers post-open resumed-making evictions on the shadow's live
    // part cache (so this test cannot silently go vacuous if cache sizing or boot timing changes).
    let live_held = live.held();
    let objects: Arc<dyn object_store::ObjectStore> = Arc::new(world.objects.fork());
    let shadow_bucket = Arc::new(ObjectBucket::new(objects, "").unrouted());
    let ip = shadow_ip(1);
    let seat = Seat { ip, token: u64::from(HOST), peers: Some(vec![ip]) };
    let root = world.root.clone();
    let shadow = node_local::build_node(
        |b| b.name(String::from("shadow 1")).ip(ip),
        move || {
            let (seat, root, home) =
                (seat.clone(), root.clone(), Home::Shared(shadow_bucket.clone()));
            async move { crate::boot_at(seat, &root, home, KEPT).await }
        },
    );
    host_fs::copy_disk(world.host, shadow.id());
    let shadow_daemon = served(shadow.id(), SHADOW_WITHIN).await.unwrap();
    let shadow_held = shadow_daemon.held();
    assert!(
        shadow_held.part_cache_opened.is_some(),
        "serving shadow recorded its opened part cache"
    );
    let opened_diffs = compare_caches(&live_held, &shadow_held);
    assert!(
        opened_diffs.is_empty(),
        "opened part-cache holdings must match live holdings: {opened_diffs:#?}"
    );
    let cell_a_prefix = cell_a.prefix();
    let cell_b_prefix = cell_b.prefix();
    let live_cache = live_held.part_cache.as_ref().expect("live part cache");
    let evict_deadline = madsim::time::Instant::now() + SHADOW_WITHIN;
    let mut observed_eviction = false;
    while madsim::time::Instant::now() < evict_deadline {
        let shadow_now = shadow_daemon.held().part_cache;
        if let Some(shadow_cache) = shadow_now.as_ref() {
            let adopted_b = shadow_cache
                .shards
                .iter()
                .flatten()
                .any(|m| m.keys().any(|k| k.starts_with(&cell_b_prefix)));
            let evicted_a =
                live_cache.shards.iter().zip(&shadow_cache.shards).any(|(live, now)| {
                    let (Some(live), Some(now)) = (live, now) else { return false };
                    live.iter().filter(|(k, _)| k.starts_with(&cell_a_prefix)).any(
                        |(key, parts)| {
                            parts.keys().any(|part| {
                                !now.get(key).is_some_and(|now_parts| now_parts.contains_key(part))
                            })
                        },
                    )
                });
            if adopted_b && evicted_a {
                observed_eviction = true;
                break;
            }
        }
        madsim::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node_local::kill(shadow.id()).await, "the shadow host started again as it was killed");
    host_fs::lose(shadow.id());
    crate::forget_daemon(shadow.id());
    assert!(
        observed_eviction,
        "resumed making for {cell_b} did not adopt into and evict from the shadow's live part cache"
    );
    guest_a.close();
}

/// Board 15049: a failed part-cache eviction (`Evicted::Punch` / `Evicted::Remove` EIO) restores
/// parts or objects to memory (or queues pending removal) so nothing is left unaccounted on disk.
#[test]
fn part_cache_failed_evictions_leave_nothing_unaccounted_on_disk() {
    replays(18, "the part cache holds ");
}

/// Board 15050 used to require a retry queue. Any version directory
/// left by this workload is now unaccounted, even before the next retry.
#[test]
fn version_reads_leave_no_directories_for_a_fresh_daemon() {
    replays(123, "/cladefs-versions/");
}

/// Board 15051: empty parent directories under `cladefs-parts/` left by evictions (`Files::remove`)
/// or failed `create`/`rename` are pruned immediately rather than leaking until restart.
#[test]
fn part_cache_empty_directories_do_not_leak_until_restart() {
    replays(1, "/cladefs-parts/tenants/");
}

/// Board 15110: `local_cell::upload::Uploader::drop_versions` calls `cell.forget_versions(ids)`
/// before `writer.drop_versions` and `self.uploaded(commit)` succeed; when upload fails (e.g. EIO
/// recording WAL ack), the live daemon forgets the local version in memory while its cut remains
/// in the unacknowledged local segment footer on disk, so a fresh daemon resurrects it.
#[test]
fn failed_local_version_drops_do_not_forget_versions_in_memory() {
    replays(139, "'s versions: ");
}

/// Board 17659: a local fork's making held (BUGGIFY) after its child's head landed, being made, a
/// fresh daemon's opening of the child refused it (`NoCell`), nothing finishing the fork, which
/// stayed being made for good, its head and reference with it. Found at 4 seeds of 200 with the
/// opening's resume taken out, the first this one.
#[test]
fn forks_left_being_made_are_finished_by_a_fresh_daemon() {
    replays(51, "its making stranded");
}

/// What a run says on its standard output before each finding, on a line: what a sweep reads.
const FOUND: &str = "cladefs-madsim-reopen found: ";

/// How long a sweep lets a seed's run take, in real time, before it kills it: a run takes a
/// second or so.
const SEED_TIME: Duration = Duration::from_secs(120);

/// cladefs: the reopening over `CLADEFS_MADSIM_SEEDS` seeds (200 unless said) from
/// `MADSIM_TEST_SEED`'s (1 unless said), each a run of
/// [`reopened_daemons_compute_what_live_ones_hold`] in a process of its own, as that seed's
/// `MADSIM_TEST_SEED=N` replays it, as many at once as the host has CPUs (board 15001): each kind
/// of finding said, with how many seeds found it and the first, and the seeds whose run ended
/// otherwise (a crash, past its time). What measures what the check finds, as the rule searches
/// measure what the attrition does.
#[test]
#[ignore = "measures the reopening over many seeds (board 15001)"]
fn reopen_sweep() {
    let test = crate::test_path(module_path!(), "reopened_daemons_compute_what_live_ones_hold");
    let var = |name: &str, or: u64| std::env::var(name).map_or(or, |value| value.parse().unwrap());
    let first = var("MADSIM_TEST_SEED", 1);
    let seeds = first..first + var("CLADEFS_MADSIM_SEEDS", 200);
    let binary = std::env::current_exe().unwrap();
    let next = std::sync::Mutex::new(seeds.clone());
    let ran = std::sync::Mutex::new(BTreeMap::new());
    let at_once = std::thread::available_parallelism().map_or(4, |cpus| cpus.get());
    std::thread::scope(|scope| {
        for _ in 0..at_once {
            scope.spawn(|| {
                while let Some(seed) = next.lock().unwrap().next() {
                    let output = seed_run(&binary, &test, seed);
                    ran.lock().unwrap().insert(seed, output);
                }
            });
        }
    });
    // Each kind of finding: its words, IDs and numbers left out, with the seeds that found it.
    let mut kinds: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut ended_otherwise = Vec::new();
    for (seed, output) in ran.into_inner().unwrap() {
        let Some(output) = output else {
            ended_otherwise.push(seed);
            continue;
        };
        let found = output.lines().filter_map(|line| Some(line.split_once(FOUND)?.1));
        for kind in found.map(kind).collect::<BTreeSet<String>>() {
            kinds.entry(kind).or_default().push(seed);
        }
    }
    eprintln!("{} seeds from {first}", seeds.end - first);
    for (kind, seeds) in &kinds {
        eprintln!("{:5} seeds, first {}: {kind}", seeds.len(), seeds[0]);
    }
    eprintln!("crashed or ran past their time: {ended_otherwise:?}");
}

/// Runs `test` of `binary` at `seed`, in a process of its own: what it said on its standard
/// output, if it passed or failed, none if it crashed otherwise or ran past [`SEED_TIME`].
fn seed_run(binary: &Path, test: &str, seed: u64) -> Option<String> {
    use std::io::Read as _;
    let mut child = std::process::Command::new(binary)
        .args(["--exact", test, "--nocapture", "--test-threads", "1"])
        .env("MADSIM_TEST_SEED", seed.to_string())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let reading = std::thread::spawn(move || {
        let mut said = String::new();
        // What it said before it went, whatever ended it.
        let _ = stdout.read_to_string(&mut said);
        said
    });
    let deadline = std::time::Instant::now() + SEED_TIME;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            eprintln!("seed {seed} of {test} ran past {SEED_TIME:?}: killed");
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let said = reading.join().unwrap();
    // libtest's: 0 passed, 101 failed (its findings); any other, a crash.
    matches!(status.code(), Some(0 | 101)).then_some(said)
}

/// Runs the reopening at `seed` in a process of its own, as [`reopen_sweep`] runs each, and fails
/// if any of its findings says `said`: the reproducer of an open bug the reopening found, a seed
/// that replays it, ignored until the bug's fix. A change anywhere may move what a seed does: one
/// that no longer finds its bug before the fix is replaced by one a sweep shows does.
fn replays(seed: u64, said: &str) {
    let test = crate::test_path(module_path!(), "reopened_daemons_compute_what_live_ones_hold");
    let output = seed_run(&std::env::current_exe().unwrap(), &test, seed);
    let output = output.unwrap_or_else(|| panic!("seed {seed}'s run crashed or ran past its time"));
    let found = output.lines().filter_map(|line| Some(line.split_once(FOUND)?.1));
    let found: Vec<&str> = found.filter(|finding| finding.contains(said)).collect();
    assert!(found.is_empty(), "seed {seed} found {said:?}: {found:#?}");
}

/// The kind of `finding`: what it says past which check found it after which step, each word
/// holding a digit (a number, an ID, a key) left out.
fn kind(finding: &str) -> String {
    let said = finding.split_once("): ").map_or(finding, |(_, said)| said);
    let mut kind = String::new();
    let mut word = String::new();
    let end = |word: &mut String, kind: &mut String| {
        match word.chars().any(|c| c.is_ascii_digit()) {
            true => kind.push('#'),
            false => kind.push_str(word),
        }
        word.clear();
    };
    for c in said.chars() {
        match c.is_ascii_alphanumeric() {
            true => word.push(c),
            false => {
                end(&mut word, &mut kind);
                kind.push(c);
            }
        }
    }
    end(&mut word, &mut kind);
    kind
}

/// The run (the module's docs): what its checks found, if anything.
pub(crate) async fn reopening() -> Result<(), String> {
    let (bucket, faults, objects) = crate::world_of_objects();
    let (nodes, roots) = crate::hosts_keeping(1, &bucket, KEPT);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let world = Arc::new(World { host: nodes[0].id(), root: roots[0].clone(), objects, faults });
    // The workload drives the host from the VM manager's node, which outlives the host's crashes.
    let manager = crate::manager();
    let at = Arc::new(std::sync::Mutex::new(String::from("its start")));
    let running = manager.spawn(run(world, at.clone()));
    let found = match madsim::time::timeout(RUN_WITHIN, running).await {
        Ok(found) => found.map_err(|err| format!("the workload: {err}"))?,
        Err(_) => {
            let hung = format!("the workload ran past {RUN_WITHIN:?}, at {}", at.lock().unwrap());
            println!("{FOUND}{hung}");
            vec![hung]
        }
    };
    match found.is_empty() {
        true => Ok(()),
        false => Err(found.join("\n")),
    }
}

/// What the workload and its checks work on.
struct World {
    /// The host's node.
    host: madsim::task::NodeId,
    /// Its root, on its disk.
    root: PathBuf,
    /// The bucket's objects, as they landed, behind its faults.
    objects: Arc<object_store::memory::InMemory>,
    faults: Arc<bucket_cell::faults::Gate>,
}

impl World {
    /// A guest of the host's daemon, once it serves: its connection the host's, gone with it.
    async fn guest(&self) -> Result<Guest, String> {
        let host = madsim::runtime::Handle::current().get_node(self.host).unwrap();
        host.spawn(guest()).await.map_err(|err| format!("the host went: {err}"))
    }
}

/// A cell the workload has open, through a guest of its own.
struct Opened {
    guest: Guest,
    cell: CellId,
    /// The blocks written and committed at rest, Local or Uploaded, not freed since, by their
    /// extents: of its own, and those it inherits.
    blocks: BTreeMap<ExtentId, Vec<u8>>,
    /// The blocks written and committed ordered since: at rest with the next commit at rest, and
    /// what a crash before it may lose.
    ordered: BTreeMap<ExtentId, Vec<u8>>,
    /// Whether its last commit was told done at rest, Local or Uploaded, and nothing was written
    /// or freed since, nor failed: what a fresh daemon's recovery finds as the live cell has it.
    decided: bool,
    /// Whether the cell itself is durable, which a fresh daemon drops if not: a restore's fork is
    /// from its first flush on, a commit at rest, or its close (board 7420,
    /// `local_cell::deferral`), its restore the VM manager's to make again; a cell made on its host
    /// (a new one, a local fork) from its head's making on, which a commit at rest or a sync waits
    /// for, a host lost before it losing the cell, as the Ordered level allows (doc-33 "Cells made
    /// off the bucket path", board 16370).
    durable: bool,
}

impl Opened {
    /// Its last commit told done at rest, nothing since: what it committed ordered at rest with
    /// it, its state decided, the cell durable.
    fn at_rest(&mut self) {
        self.blocks.append(&mut self.ordered);
        self.decided = true;
        self.durable = true;
    }

    /// A cell `guest` opened, holding `blocks` the workload knows of, `durable` or not yet.
    fn opened(
        guest: Guest,
        cell: CellId,
        blocks: BTreeMap<ExtentId, Vec<u8>>,
        durable: bool,
    ) -> Self {
        Self { guest, cell, blocks, ordered: BTreeMap::new(), decided: true, durable }
    }
}

/// A cell the workload made and closed, or forked, not deleted.
#[derive(Clone, Copy, Debug)]
struct Closed {
    cell: CellId,
    /// Whether it is durable ([`Opened::durable`]) as far as the workload knows: one made on its
    /// host closed before a commit at rest may be lost with its host yet, as may a ForkCell's child
    /// (a local fork, its protocol in the background).
    durable: bool,
}

/// What the workload has made and holds.
#[derive(Default)]
struct Run {
    open: Vec<Opened>,
    /// The cells made and closed, or forked, not deleted.
    closed: Vec<Closed>,
    /// The versions made, of which cell, with the blocks they hold.
    versions: Vec<(CellId, u64, BTreeMap<ExtentId, Vec<u8>>)>,
    /// What the host's disk's calls fail at now.
    disk: Option<host_fs::faults::Odds>,
    /// Whether the second cache disk is dead.
    shard_dead: bool,
    /// How many checks ran.
    checks: usize,
    found: Vec<String>,
}

/// A step of the workload.
#[derive(Clone, Copy, Debug)]
enum Step {
    Write,
    Free,
    Version,
    OpenNew,
    Restore,
    Fork,
    Close,
    Reopen,
    DropVersion,
    Delete,
    Read,
    Sync,
    ForgetTenant,
    DiskFaults,
    ShardDies,
    BucketOut,
    Crash,
}

impl Step {
    /// The steps, each with its weight.
    const ALL: [(Step, u32); 17] = [
        (Step::Write, 28),
        (Step::Free, 6),
        (Step::Version, 8),
        (Step::OpenNew, 4),
        (Step::Restore, 7),
        (Step::Fork, 4),
        (Step::Close, 5),
        (Step::Reopen, 4),
        (Step::DropVersion, 4),
        (Step::Delete, 3),
        (Step::Read, 10),
        (Step::Sync, 4),
        (Step::ForgetTenant, 3),
        (Step::DiskFaults, 3),
        (Step::ShardDies, 3),
        (Step::BucketOut, 2),
        (Step::Crash, 3),
    ];

    /// One, as the seed draws it.
    fn drawn() -> Step {
        let total: u32 = Self::ALL.iter().map(|(_, weight)| weight).sum();
        let mut at = madsim::rand::thread_rng().gen_range(0..total);
        for (step, weight) in Self::ALL {
            if at < weight {
                return step;
            }
            at -= weight;
        }
        unreachable!("a draw below the weights' total")
    }
}

/// The workload, from the VM manager's node: its steps, each checked after as the seed says, then the
/// heal and a last check. What the checks found.
async fn run(world: Arc<World>, at: Arc<std::sync::Mutex<String>>) -> Vec<String> {
    let mut run = Run::default();
    if let Err(failed) = served(world.host, crate::STARTED_WITHIN).await {
        let finding = format!("check 0, at its start: {failed}");
        println!("{FOUND}{finding}");
        return vec![finding];
    }
    // A cell to begin with.
    if let Err(failed) = step(&world, &mut run, Step::OpenNew).await {
        log::info!("reopen: the first cell: {failed}");
    }
    for number in 0..STEPS {
        let drawn = Step::drawn();
        *at.lock().unwrap() = format!("step {number} ({drawn:?})");
        let failed = match step(&world, &mut run, drawn).await {
            Ok(()) => false,
            Err(failed) => {
                log::info!("reopen: step {number} ({drawn:?}) failed: {failed}");
                true
            }
        };
        let odds = if failed { CHECKED_AFTER_FAILING } else { CHECKED };
        if madsim::rand::thread_rng().gen_bool(odds) {
            let after =
                format!("step {number} ({drawn:?}{})", if failed { ", failed" } else { "" });
            *at.lock().unwrap() = format!("a check after {after}");
            check(&world, &mut run, &after).await;
        }
    }
    *at.lock().unwrap() = String::from("the heal");
    heal(&world, &mut run).await;
    *at.lock().unwrap() = String::from("the check after the heal");
    check(&world, &mut run, "the heal").await;
    run.found
}

/// Takes `step`: `Err` if it failed, as the daemon or the bucket refused it.
async fn step(world: &World, run: &mut Run, step: Step) -> Result<(), String> {
    let mut rng = madsim::rand::thread_rng();
    match step {
        Step::Write => {
            let Some(opened) = pick_mut(&mut run.open) else { return Ok(()) };
            write(opened, rng.gen_range(1..=3)).await
        }
        Step::Free => {
            let Some(opened) = pick_mut(&mut run.open) else { return Ok(()) };
            free(opened).await
        }
        Step::Version => {
            let Some(opened) = pick_mut(&mut run.open) else { return Ok(()) };
            let version = opened.guest.make_version().await.map_err(|errno| {
                opened.decided = false;
                format!("a version of cell {}: {errno:?}", opened.cell)
            })?;
            // Made once committed at rest: what the cell held at rest so far, and ordered.
            let mut held = opened.blocks.clone();
            held.extend(opened.ordered.clone());
            let made = (opened.cell, version, held);
            run.versions.push(made);
            Ok(())
        }
        Step::OpenNew if run.open.len() < MOST_OPEN => {
            let tenant = rng.gen_range(0..TENANTS);
            let guest = world.guest().await?;
            let id =
                guest.open_new(tenant, CAPACITY).await.map_err(|errno| format!("{errno:?}"))?;
            let cell = CellId { tenant, id };
            // Made on the host, its head made in the background: durable once that is done.
            run.open.push(Opened::opened(guest, cell, BTreeMap::new(), false));
            Ok(())
        }
        Step::Restore if run.open.len() < MOST_OPEN => {
            let Some((from, version, blocks)) = pick(&run.versions).cloned() else {
                return Ok(());
            };
            // A version never made, now and then: refused, and leaving nothing behind (board
            // 14767).
            let (version, blocks) = match rng.gen_range(0..10) {
                0 => (version + 1_000_000, BTreeMap::new()),
                1 => (u64::MAX, BTreeMap::new()),
                _ => (version, blocks),
            };
            let guest = world.guest().await?;
            let restored = guest.open_forked(from.tenant, from, version, CAPACITY).await;
            let id = restored.map_err(|errno| format!("restoring {from}v{version}: {errno:?}"))?;
            let child = CellId { tenant: from.tenant, id };
            // Its durability deferred until its first flush (board 7420).
            run.open.push(Opened::opened(guest, child, blocks, false));
            Ok(())
        }
        Step::Fork => {
            let Some(&(from, version, _)) = pick(&run.versions) else { return Ok(()) };
            let mut daemon = connect(HOST).await;
            let forking = ForkCellRequest {
                tenant: from.tenant,
                cell: from.id,
                version,
                ..ForkCellRequest::default()
            };
            let forked = daemon.fork_cell(forking).await;
            let child = forked.map_err(|status| format!("forking {from}v{version}: {status}"))?;
            // A local fork: its protocol in the background, the child lost with its host until it
            // created the child's head, which a fresh daemon's opening goes on from (board 17659).
            let cell = CellId { tenant: from.tenant, id: child.into_inner().cell };
            run.closed.push(Closed { cell, durable: false });
            Ok(())
        }
        Step::Close => {
            if run.open.is_empty() {
                return Ok(());
            }
            let opened = run.open.swap_remove(rng.gen_range(0..run.open.len()));
            run.closed.push(Closed { cell: opened.cell, durable: opened.durable });
            opened.guest.close();
            Ok(())
        }
        Step::Reopen if run.open.len() < MOST_OPEN => {
            if run.closed.is_empty() {
                return Ok(());
            }
            let closed = run.closed.swap_remove(rng.gen_range(0..run.closed.len()));
            let Closed { cell, durable } = closed;
            let guest = world.guest().await?;
            match guest.open_cell(cell).await {
                Ok(_) => {
                    // What it holds the workload knows not, written before it closed: none read.
                    run.open.push(Opened::opened(guest, cell, BTreeMap::new(), durable));
                    Ok(())
                }
                Err(errno) => {
                    run.closed.push(closed);
                    Err(format!("reopening {cell}: {errno:?}"))
                }
            }
        }
        Step::DropVersion => {
            if run.versions.is_empty() {
                return Ok(());
            }
            let (cell, version, _) = run.versions.swap_remove(rng.gen_range(0..run.versions.len()));
            let mut daemon = connect(HOST).await;
            let dropping =
                DropVersionsRequest { tenant: cell.tenant, cell: cell.id, versions: vec![version] };
            match daemon.drop_versions(dropping).await {
                Ok(_) => Ok(()),
                Err(status) => Err(format!("dropping {cell}v{version}: {status}")),
            }
        }
        Step::Delete => {
            if run.closed.is_empty() {
                return Ok(());
            }
            let closed = run.closed.swap_remove(rng.gen_range(0..run.closed.len()));
            let cell = closed.cell;
            let mut daemon = connect(HOST).await;
            match daemon.delete_cell(DeleteCellRequest { tenant: cell.tenant, cell: cell.id }).await
            {
                Ok(_) => Ok(()),
                Err(status) => {
                    run.closed.push(closed);
                    Err(format!("deleting {cell}: {status}"))
                }
            }
        }
        Step::Read => {
            let Some(opened) = pick_mut(&mut run.open) else { return Ok(()) };
            let Some((&extent, block)) = pick_entry(&opened.blocks) else { return Ok(()) };
            let read = opened.guest.read(extent, 0, block.len() as u64).await;
            let read = read.map_err(|errno| format!("reading {extent:?}: {errno:?}"))?;
            if read != *block {
                let cell = opened.cell;
                run.found.push(format!("cell {cell} read {extent:?} otherwise than committed"));
            }
            Ok(())
        }
        Step::Sync => {
            let Some(opened) = pick_mut(&mut run.open) else { return Ok(()) };
            let cell = opened.cell;
            let mut daemon = connect(HOST).await;
            match daemon.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }).await {
                // A cell told synced is in the bucket, its head made.
                Ok(_) => {
                    opened.durable = true;
                    Ok(())
                }
                Err(status) => Err(format!("syncing {cell}: {status}")),
            }
        }
        Step::ForgetTenant => {
            let tenant = rng.gen_range(0..TENANTS);
            let mut daemon = connect(HOST).await;
            let request = ForgetTenantKeysRequest { tenant, why: String::from("reopen workload") };
            daemon
                .forget_tenant_keys(request)
                .await
                .map_err(|status| format!("forgetting tenant {tenant}: {status}"))?;
            // Open cells of `tenant` were halted; their state is undecided until reopened.
            for opened in &mut run.open {
                if opened.cell.tenant == tenant {
                    opened.decided = false;
                }
            }
            Ok(())
        }
        Step::DiskFaults => {
            run.disk = match run.disk {
                None => Some(crate::DISK_FAULTS),
                Some(_) => None,
            };
            host_fs::faults::set(run.disk.unwrap_or(host_fs::faults::Odds::NONE));
            Ok(())
        }
        Step::ShardDies => {
            let shard = world.root.join("cache1");
            match run.shard_dead {
                false => host_fs::faults::kill_disk(world.host, &shard),
                true => host_fs::faults::revive_disk(world.host, &shard),
            }
            run.shard_dead = !run.shard_dead;
            Ok(())
        }
        Step::BucketOut => {
            let out = bucket_cell::faults::Odds { out_of_reach: 0.2, ..crate::ODDS };
            world.faults.set(out);
            madsim::time::sleep(Duration::from_millis(rng.gen_range(100..2000))).await;
            world.faults.set(crate::ODDS);
            Ok(())
        }
        Step::Crash => crash(world, run).await,
        // Too many open to open more.
        Step::OpenNew | Step::Restore | Step::Reopen => Ok(()),
    }
}

/// Kills the host's process at a moment the seed draws, a fork or a restore under way as it dies
/// now and then, and starts it again with its disk as the crash left it. Fresh simulated guests
/// reopen the cells (board 14773's forks resumed by a start, 14755's adoptions by a recovery).
async fn crash(world: &World, run: &mut Run) -> Result<(), String> {
    let mut rng = madsim::rand::thread_rng();
    let version = pick(&run.versions).map(|&(cell, version, _)| (cell, version));
    let under_way = match (rng.gen_range(0..3), version) {
        (0, Some((from, version))) => Some(madsim::task::spawn(async move {
            let forking = ForkCellRequest {
                tenant: from.tenant,
                cell: from.id,
                version,
                ..ForkCellRequest::default()
            };
            let forked = connect(HOST).await.fork_cell(forking).await;
            forked.map(|forked| CellId { tenant: from.tenant, id: forked.into_inner().cell }).ok()
        })),
        (1, Some((from, version))) => {
            let guest = world.guest().await?;
            Some(madsim::task::spawn(async move {
                guest
                    .open_forked(from.tenant, from, version, CAPACITY)
                    .await
                    .ok()
                    .map(|id| CellId { tenant: from.tenant, id })
            }))
        }
        _ => None,
    };
    madsim::time::sleep(Duration::from_micros(rng.gen_range(0..30_000))).await;
    crate::restart_host(world.host).await;
    // What it was doing told done or not: a child told made is the workload's to delete, lost
    // with the host if its making was not done.
    if let Some(task) = under_way
        && let Ok(Ok(Some(child))) = madsim::time::timeout(CALLED_WITHIN, task).await
    {
        run.closed.push(Closed { cell: child, durable: false });
    }
    for opened in std::mem::take(&mut run.open) {
        let cell = opened.cell;
        let guest = world.guest().await?;
        match guest.open_cell(cell).await {
            // What its last commits at rest left, which nothing since decides.
            Ok(_) => {
                run.open.push(Opened { guest, decided: false, ordered: BTreeMap::new(), ..opened })
            }
            // A restore's fork, or a cell made here, not durable yet, gone with the crash (board
            // 7420, doc-33).
            Err(errno) if !opened.durable => {
                log::info!("reopen: cell {cell}, not durable yet, after the crash: {errno:?}");
            }
            Err(errno) => {
                log::info!("reopen: cell {cell} after the crash: {errno:?}");
                run.closed.push(Closed { cell, durable: true });
            }
        }
    }
    Ok(())
}

/// Deterministic, incompressible 4 KiB block for `(cell, sequence)` so uploaded segments are at
/// least one filesystem block and fill the part cache enough to evict.
fn block_for(cell: CellId, sequence: u64) -> Vec<u8> {
    let mut state = cell
        .id
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(cell.tenant.wrapping_mul(0xbf58_476d_1ce4_e5b9))
        ^ sequence.wrapping_mul(0x94d0_49bb_1331_11eb)
        ^ 0xa076_1d64_78bd_642f;
    let mut block = Vec::with_capacity(4096);
    for _ in 0..4096 / 8 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        block.extend_from_slice(&z.to_le_bytes());
    }
    block
}

/// Writes `count` blocks to `opened`'s cell from its next sequence on, then commits them at a
/// level the seed draws.
async fn write(opened: &mut Opened, count: u64) -> Result<(), String> {
    let cell = opened.cell;
    // Whatever goes wrong from here, the cell is decided again only by a commit told done.
    opened.decided = false;
    let first = opened.guest.next_sequence().await.map_err(|errno| format!("{errno:?}"))?;
    let mut written = Vec::new();
    for sequence in first..first + count {
        let extent = ExtentId { cell: cell.id, sequence };
        let block = block_for(cell, sequence);
        let wrote = opened.guest.write(extent, 0, &block).await;
        wrote.map_err(|errno| format!("writing {extent:?}: {errno:?}"))?;
        written.push((extent, block));
    }
    let level = match madsim::rand::thread_rng().gen_range(0..10) {
        0..5 => Commit::Ordered,
        _ => Commit::Uploaded,
    };
    let committed = opened.guest.commit(level).await;
    committed.map_err(|errno| format!("committing {level:?}: {errno:?}"))?;
    opened.ordered.extend(written);
    if level != Commit::Ordered {
        opened.at_rest();
    }
    Ok(())
}

/// Frees one of `opened`'s cell's own blocks, as the seed picks, and commits at rest.
async fn free(opened: &mut Opened) -> Result<(), String> {
    let cell = opened.cell.id;
    let own: Vec<ExtentId> =
        opened.blocks.keys().filter(|extent| extent.cell == cell).copied().collect();
    let Some(&extent) = pick(&own) else { return Ok(()) };
    opened.decided = false;
    opened.blocks.remove(&extent);
    opened.ordered.remove(&extent);
    opened.guest.free(extent).await.map_err(|errno| format!("freeing {extent:?}: {errno:?}"))?;
    opened
        .guest
        .commit(Commit::Uploaded)
        .await
        .map_err(|errno| format!("committing: {errno:?}"))?;
    opened.at_rest();
    Ok(())
}

/// Heals the faults, and has every open cell commit uploaded, trying again a while.
async fn heal(world: &World, run: &mut Run) {
    run.disk = None;
    host_fs::faults::set(host_fs::faults::Odds::NONE);
    if run.shard_dead {
        host_fs::faults::revive_disk(world.host, &world.root.join("cache1"));
        run.shard_dead = false;
    }
    world.faults.set(bucket_cell::faults::Odds::NONE);
    for opened in &mut run.open {
        for _ in 0..20 {
            // Decided as before once it is told done: a commit of nothing new decides nothing a
            // failure left undecided, whose outcome only a read would tell.
            match opened.guest.commit(Commit::Uploaded).await {
                Ok(()) => {
                    // Decided as before: but what it committed ordered is at rest now.
                    let decided = opened.decided;
                    opened.at_rest();
                    opened.decided = decided;
                    break;
                }
                Err(errno) => {
                    log::info!("reopen: healing, cell {}'s commit: {errno:?}", opened.cell);
                    madsim::time::sleep(Duration::from_millis(500)).await;
                    // As its VM process does once its cell failed: opened again, its state as
                    // the cell has it, which nothing decided yet.
                    if let Err(errno) = reopened(world, opened).await {
                        log::info!("reopen: healing, cell {} again: {errno:?}", opened.cell);
                    }
                }
            }
        }
    }
    // Wait for background recovery (probing revived JBOD shards, draining pending part-cache
    // forgets, and verifying the cache is ready) before the post-heal check.
    if let Ok(live) = served(world.host, crate::STARTED_WITHIN).await {
        let deadline = madsim::time::Instant::now() + Duration::from_secs(30);
        loop {
            let held = live.held();
            let cache_ready = held
                .part_cache
                .as_ref()
                .is_none_or(|c| c.bytes.is_some() && c.shards.iter().all(Option::is_some));
            if cache_ready {
                break;
            }
            if madsim::time::Instant::now() >= deadline {
                if !cache_ready {
                    let finding = format!(
                        "after the heal: part cache did not finish recovering: {:?}",
                        held.part_cache
                    );
                    println!("{FOUND}{finding}");
                    run.found.push(finding);
                }
                break;
            }
            madsim::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

/// Opens `opened`'s cell again through a guest of its own, as its VM process does once its cell
/// failed, the one before closed: undecided, what the failure left unknown.
async fn reopened(world: &World, opened: &mut Opened) -> Result<(), String> {
    let guest = world.guest().await?;
    std::mem::replace(&mut opened.guest, guest).close();
    opened.decided = false;
    let open = opened.guest.open_cell(opened.cell).await;
    open.map(drop).map_err(|errno| format!("{errno:?}"))
}

/// One of `items`, as the seed picks.
fn pick<T>(items: &[T]) -> Option<&T> {
    (!items.is_empty()).then(|| &items[madsim::rand::thread_rng().gen_range(0..items.len())])
}

/// One of `items`, as the seed picks, to change.
fn pick_mut<T>(items: &mut [T]) -> Option<&mut T> {
    match items.len() {
        0 => None,
        len => Some(&mut items[madsim::rand::thread_rng().gen_range(0..len)]),
    }
}

/// One of `map`'s entries, as the seed picks.
fn pick_entry<K, V>(map: &BTreeMap<K, V>) -> Option<(&K, &V)> {
    match map.len() {
        0 => None,
        len => map.iter().nth(madsim::rand::thread_rng().gen_range(0..len)),
    }
}

/// A check (the module's docs), after `after`: what it found goes in `run.found`.
async fn check(world: &World, run: &mut Run, after: &str) {
    let number = run.checks;
    run.checks += 1;
    let decided: BTreeMap<CellId, Decided> = (run.open.iter())
        .map(|opened| (opened.cell, Decided { state: opened.decided, cell: opened.durable }))
        .collect();
    // The shadow's disk calls fail never: what a fresh daemon finds is the live one's state, not
    // the faults'.
    host_fs::faults::set(host_fs::faults::Odds::NONE);
    let found = match shadowed(world, number, &decided).await {
        Ok(found) => found,
        Err(failed) => vec![failed],
    };
    host_fs::faults::set(run.disk.unwrap_or(host_fs::faults::Odds::NONE));
    for finding in found {
        let finding = format!("check {number}, after {after}: {finding}");
        println!("{FOUND}{finding}");
        run.found.push(finding);
    }
}

/// What the workload knows of a cell it has open, as a check compares it: whether its state is
/// decided ([`Opened::decided`]), and whether the cell itself is durable ([`Opened::durable`]).
#[derive(Clone, Copy, Debug)]
struct Decided {
    state: bool,
    cell: bool,
}

/// The address of the shadow of check `number`: each its own, a node's address never taken again
/// after it is killed.
fn shadow_ip(number: usize) -> IpAddr {
    let (high, low) = (number / 250, number % 250);
    IpAddr::V4(Ipv4Addr::new(10, 1, u8::try_from(high).unwrap(), u8::try_from(low + 1).unwrap()))
}

/// The shadow of check `number`, booted on a copy of the host's disk and bucket taken at one
/// instant with what its daemon holds, and compared with it: what differs. `decided` says of each
/// cell the workload has open whether it is decided ([`Opened::decided`]).
async fn shadowed(
    world: &World,
    number: usize,
    decided: &BTreeMap<CellId, Decided>,
) -> Result<Vec<String>, String> {
    // Not between a crashed boot and the next, whose daemon holds nothing yet.
    let live = served(world.host, crate::STARTED_WITHIN).await?;
    // One instant, nothing awaited: what the live daemon holds, its disk, the bucket's objects.
    let held = live.held();
    let objects: Arc<dyn object_store::ObjectStore> = Arc::new(world.objects.fork());
    let bucket = Arc::new(ObjectBucket::new(objects, "").unrouted());
    let ip = shadow_ip(number);
    let seat = Seat { ip, token: u64::from(HOST), peers: Some(vec![ip]) };
    let root = world.root.clone();
    let shadow = node_local::build_node(
        |b| b.name(format!("shadow {number}")).ip(ip),
        move || {
            let (seat, root, home) = (seat.clone(), root.clone(), Home::Shared(bucket.clone()));
            async move { crate::boot_at(seat, &root, home, KEPT).await }
        },
    );
    host_fs::copy_disk(world.host, shadow.id());
    let before = host_fs::walk_disk(shadow.id());
    let compared = compared_on(&shadow, &held, decided, &before, &world.root).await;
    // Nothing else starts the shadow again: down, as its kill leaves it.
    assert!(node_local::kill(shadow.id()).await, "the shadow host started again as it was killed");
    host_fs::lose(shadow.id());
    crate::forget_daemon(shadow.id());
    compared
}

/// Compares what `held`, the live daemon's, says with what the shadow on `shadow` computes,
/// `before` its disk as the live one left it: what differs.
async fn compared_on(
    shadow: &madsim::runtime::NodeHandle,
    held: &Held,
    decided: &BTreeMap<CellId, Decided>,
    before: &BTreeMap<PathBuf, host_fs::mem::Stat>,
    root: &Path,
) -> Result<Vec<String>, String> {
    let daemon = served(shadow.id(), SHADOW_WITHIN).await;
    let daemon = daemon.map_err(|err| format!("the shadow: {err}"))?;
    // Its files on disk as its boot left them, before opening cells reads into the small cache and
    // evicts valid cached objects.
    let after_boot = host_fs::walk_disk(shadow.id());
    // Keep the shadow's new guests alive until we read its state.
    let cells: Vec<CellId> = held.cells.keys().chain(held.failed.keys()).copied().collect();
    let opening = daemon.clone();
    let mut found = Vec::new();
    let opened = shadow
        .spawn(async move {
            let mut opened = Vec::new();
            for cell in cells {
                let guest = match Guest::connect(&opening) {
                    Ok(guest) => guest,
                    Err(errno) => {
                        opened.push((cell, Err(errno), None));
                        continue;
                    }
                };
                let open = madsim::time::timeout(SHADOW_WITHIN, guest.open_cell(cell)).await;
                let open = open.unwrap_or(Err(Errno::ETIMEDOUT));
                opened.push((cell, open, Some(guest)));
            }
            opened
        })
        .await
        .map_err(|err| format!("the shadow's openings: {err}"))?;
    let mut reopened = daemon.held();
    // Wait on the shadow daemon if any live reopened cell's lazy open is still settling so
    // `compare_cells` has a settled shadow snapshot instead of a `(false, false)` unsettled pair
    // (review 1036 #5673). Use `SHADOW_WITHIN` rather than 1 s because `ObjectBucket::put_opts`
    // can hold `states::create` up to `ZOMBIE_HOLD` (8 s) under BUGGIFY, and stop early if a
    // cell's uploader permanently failed so errors are never masked (board 17030).
    let shadow_settling = |held: &Held| {
        held.cells
            .values()
            .any(|cell| cell.upload_failed.is_none() && matches!(cell.versions, Some((_, false))))
    };
    if shadow_settling(&reopened) {
        let settle_deadline = madsim::time::Instant::now() + SHADOW_WITHIN;
        while shadow_settling(&reopened) && madsim::time::Instant::now() < settle_deadline {
            madsim::time::sleep(Duration::from_millis(5)).await;
            reopened = daemon.held();
        }
    }
    // A cell the shadow opened that failed there, refusing all: as a cell it can't open.
    for (cell, why) in &reopened.failed {
        found.push(format!("cell {cell}, opened on a fresh daemon, failed there: {why}"));
    }
    let after = host_fs::walk_disk(shadow.id());
    for (cell, open, _) in &opened {
        let known = decided.get(cell);
        // A cell not durable yet is a fresh daemon's to drop (`ENOENT`, board 7420): one the
        // workload has open says whether it is; one it closed, its close settling it, may not be
        // yet. Not a local fork whose head its making created, being made still, of the host's
        // placement: its directory and its head hold all its making goes on from, which a fresh
        // daemon's opening finishes (board 17659); refused, it is stranded, its head and
        // reference kept for good.
        if let (Err(Errno::ENOENT), None | Some(Decided { cell: false, .. })) = (open, known) {
            let (checking, id) = (daemon.clone(), *cell);
            let being_made = async move { checking.head_being_made(id, u64::from(HOST)).await };
            match shadow.spawn(being_made).await {
                Ok(Ok(false)) => continue,
                Ok(Ok(true)) => found.push(format!(
                    "cell {cell}, a fork whose head is being made, did not open on a fresh daemon \
                     (ENOENT): its making stranded"
                )),
                Ok(Err(why)) => found.push(format!("cell {cell}'s head, on a fresh daemon: {why}")),
                Err(err) => found.push(format!("cell {cell}'s head, on a fresh daemon: {err}")),
            }
            continue;
        }
        // Only excuse `EROFS` when the snapshot bucket head itself proves the cell was ended
        // (`head.deleted()`, e.g. a local fork given up before landing or a closed cell deleted
        // since) and either it was not a live durable cell or the live uploader already observed
        // `EROFS` (board 16816, review 949 #5464). For `ESTALE`, require the live uploader to
        // agree. Never excuse `EIO` or unproven `EROFS` on a live head (review 947 #5457).
        if let Err(Errno::EROFS) = open {
            let live_erofs =
                held.cells.get(cell).and_then(|c| c.upload_failed) == Some(Errno::EROFS);
            let may_be_ended =
                live_erofs || matches!(known, None | Some(Decided { cell: false, .. }));
            if may_be_ended {
                let (checking, id) = (daemon.clone(), *cell);
                let deleted = shadow.spawn(async move { checking.head_deleted(id).await }).await;
                if matches!(deleted, Ok(Ok(true))) {
                    continue;
                }
            }
        }
        if let Err(Errno::ESTALE) = open
            && held.cells.get(cell).and_then(|c| c.upload_failed) == Some(Errno::ESTALE)
        {
            continue;
        }
        if let Err(errno) = open {
            let decided = match known {
                Some(Decided { state: true, .. }) => "decided",
                Some(Decided { state: false, .. }) => "undecided",
                None => "not the workload's",
            };
            let here = match held.cells.get(cell) {
                Some(live) => {
                    format!("at commit {}, {} extents", live.last_commit, live.extents.len())
                }
                None => format!("failed: {}", held.failed[cell]),
            };
            found.push(format!(
                "cell {cell}, open here ({decided}, {here}), opens not on a fresh daemon: {errno:?}"
            ));
        }
    }
    found.extend(compare_cells(held, &reopened, decided));
    found.extend(compare_caches(held, &reopened));
    found.extend(compare_keks(shadow, &daemon, held).await);
    found.extend(thrown_away(held, &reopened, before, &after_boot, &after, root));
    drop(opened);
    Ok(found)
}

/// The daemon on `node`, once it serves, within `within`.
async fn served(
    node: madsim::task::NodeId,
    within: Duration,
) -> Result<Arc<cladefs::cladefsd::Daemon>, String> {
    let booting = madsim::time::Instant::now();
    while booting.elapsed() < within {
        if let Some(daemon) = crate::daemon_on(node).filter(|daemon| daemon.serving()) {
            return Ok(daemon);
        }
        madsim::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("its daemon served not within {within:?}"))
}

/// What differs of the cells open (the module's docs).
fn compare_cells(live: &Held, shadow: &Held, decided: &BTreeMap<CellId, Decided>) -> Vec<String> {
    let mut found = Vec::new();
    for (cell, held) in &live.cells {
        let Some(again) = shadow.cells.get(cell) else { continue };
        let mut differ = |what: &str, live: String, fresh: String| {
            if live != fresh {
                found.push(format!("cell {cell}'s {what}: {live} here, {fresh} on a fresh daemon"));
            }
        };
        differ("kind", format!("{:?}", held.kind), format!("{:?}", again.kind));
        differ("capacity", held.capacity.to_string(), again.capacity.to_string());
        // The workload's own cells say whether they are decided; any other a writer has open, the
        // workload knows nothing of.
        if !decided.get(cell).is_some_and(|decided| decided.state) {
            continue;
        }
        differ("last commit", held.last_commit.to_string(), again.last_commit.to_string());
        differ("own bytes", held.own.to_string(), again.own.to_string());
        differ("inherited bytes", held.inherited.to_string(), again.inherited.to_string());
        differ("extents", extents(held), extents(again));
        if let (Some((live, live_settled)), Some((fresh, fresh_settled))) =
            (&held.versions, &again.versions)
        {
            match (*live_settled, *fresh_settled) {
                (true, true) => differ("versions", format!("{live:?}"), format!("{fresh:?}")),
                (false, true) if !live.is_subset(fresh) => {
                    differ("versions", format!("{live:?} (unsettled)"), format!("{fresh:?}"));
                }
                (true, false) if !fresh.is_subset(live) => {
                    differ("versions", format!("{live:?}"), format!("{fresh:?} (unsettled)"));
                }
                (false, false) => {
                    found.push(format!(
                        "cell {cell}'s versions: {live:?} (unsettled) here, \
                         {fresh:?} (unsettled) on a fresh daemon"
                    ));
                }
                _ => {}
            }
        }
    }
    found
}

/// `cell`'s extents, as said in a finding.
fn extents(cell: &Cell) -> String {
    let shown: Vec<String> = (cell.extents.iter())
        .map(|(extent, len)| format!("{}.{}:{len}", extent.cell, extent.sequence))
        .collect();
    format!("[{}]", shown.join(" "))
}

/// The 4 KiB filesystem blocks (`DIRECT_BLOCK`) overlapped by `range`.
fn fs_blocks(range: &Range<u64>) -> Range<u64> {
    const BLOCK: u64 = 4096;
    if range.is_empty() {
        return 0..0;
    }
    range.start / BLOCK..range.end.div_ceil(BLOCK)
}

/// Whether every 4 KiB filesystem block of `part` is already allocated by some part kept in `kept`:
/// `Files::found` uses `SEEK_DATA` at 4 KiB block granularity, so an unwritten part sharing a 4 KiB
/// block with a kept part (e.g. a small segment's tail) is counted unread on reopen until read and
/// rejected by CRC (`bucket_cell::cache::Shard::part`).
fn shares_fs_blocks(kept: &BTreeMap<u64, Range<u64>>, part: &Range<u64>) -> bool {
    let needed = fs_blocks(part);
    if needed.is_empty() {
        return false;
    }
    (needed.start..needed.end)
        .all(|block| kept.values().any(|other| fs_blocks(other).contains(&block)))
}

/// What differs of the part caches (the module's docs): the live one's, and the shadow's as it
/// opened (`fresh`'s [`Held::part_cache_opened`]), whatever the shadow's boot kept in it after:
/// the makings it resumed and the uploads it went on with among them (boards 18522, 19027).
fn compare_caches(live: &Held, fresh: &Held) -> Vec<String> {
    let (here, there) = match (&live.part_cache, &fresh.part_cache_opened) {
        (None, None) => return Vec::new(),
        (Some(here), Some(there)) => (here, there),
        (here, there) => {
            let (here, there) = (here.is_some(), there.is_some());
            return vec![format!("a part cache here: {here}; on a fresh daemon: {there}")];
        }
    };
    let mut found = Vec::new();
    let mut shared_block_bytes = 0u64;
    for (disk, (on_disk, there)) in here.shards.iter().zip(&there.shards).enumerate() {
        let Some(on_disk) = on_disk else { continue };
        let Some(there) = there else {
            found.push(format!(
                "part cache disk {disk} initialized here, offline on a fresh daemon"
            ));
            continue;
        };
        let keys: BTreeSet<&String> = on_disk.keys().chain(there.keys()).collect();
        for key in keys {
            let (kept, fresh) = (on_disk.get(key), there.get(key));
            let (kept_parts, fresh_parts): (Option<BTreeSet<u64>>, Option<BTreeSet<u64>>) =
                match (kept, fresh) {
                    (Some(kept), Some(fresh)) => {
                        let kept_set: BTreeSet<u64> = kept.keys().copied().collect();
                        let mut fresh_set: BTreeSet<u64> = BTreeSet::new();
                        for (&part, range) in fresh {
                            if !kept.contains_key(&part) && shares_fs_blocks(kept, range) {
                                shared_block_bytes += range.end - range.start;
                            } else {
                                fresh_set.insert(part);
                            }
                        }
                        if kept_set == fresh_set {
                            continue;
                        }
                        (Some(kept_set), Some(fresh_set))
                    }
                    (kept, fresh) => {
                        let kept_set = kept.map(|m| m.keys().copied().collect());
                        let fresh_set = fresh.map(|m| m.keys().copied().collect());
                        if kept_set == fresh_set {
                            continue;
                        }
                        (kept_set, fresh_set)
                    }
                };
            // A copy a fresh daemon finds that this one keeps on another disk, as one an
            // adoption there superseded (board 14755), or none at all, as one it forgot.
            let elsewhere: Vec<usize> = (here.shards.iter().enumerate())
                .filter(|&(other, shard)| {
                    other != disk && shard.as_ref().is_some_and(|m| m.contains_key(key))
                })
                .map(|(other, _)| other)
                .collect();
            let elsewhere = match (&kept_parts, elsewhere.as_slice()) {
                (None, []) => String::new(),
                (None, others) => format!(", kept here on disk {others:?}"),
                (Some(_), _) => String::new(),
            };
            found.push(format!(
                "part cache disk {disk}'s {key}: parts {kept_parts:?} here{elsewhere}, \
                 {fresh_parts:?} on a fresh daemon"
            ));
        }
    }
    if let (Some(here), Some(there)) = (here.bytes, there.bytes)
        && here + shared_block_bytes != there
    {
        found.push(format!("the part cache holds {here} bytes here, {there} on a fresh daemon"));
    }
    found
}

/// What differs of the KEKs (the module's docs): each the live KMS keeps, against its cell's head's
/// as the shadow on `node` unwraps it afresh.
async fn compare_keks(
    node: &madsim::runtime::NodeHandle,
    shadow: &Arc<cladefs::cladefsd::Daemon>,
    live: &Held,
) -> Vec<String> {
    let mut found = Vec::new();
    for (cell, generation, kek) in &live.keks {
        let (daemon, cell, generation) = (shadow.clone(), *cell, *generation);
        let unwrapped = node.spawn(async move { daemon.head_kek(cell, generation).await }).await;
        match unwrapped {
            Ok(Ok(Some(head))) if head.expose() == kek.expose() => {}
            Ok(Ok(Some(_))) => found.push(format!(
                "cell {cell}'s KEK of generation {generation} kept here is not its head's"
            )),
            // A cell whose head never landed: nothing to hold its KEK against.
            Ok(Ok(None)) => {}
            Ok(Err(err)) => found.push(format!(
                "cell {cell}'s KEK of generation {generation}, kept here, unwraps not from its \
                 head on a fresh daemon: {err}"
            )),
            Err(err) => found.push(format!("unwrapping cell {cell}'s KEK: {err}")),
        }
    }
    found
}

/// What the shadow's boot and openings removed from the disk the live daemon left, `before`, and
/// `after_boot` (for part-cache directories, before `open_cell` reads into the small cache and
/// evicts valid cached objects) / `after` (for all other directories), that no state of the live
/// daemon's accounts for (the module's docs). Not the files of objects `fresh`'s part cache kept
/// as it opened ([`Held::part_cache_opened`]), nor their directories: its work evicted them after,
/// as a cache does (an upload its boot goes on with adopting segments, board 19027);
/// [`compare_caches`] holds what it opened with against what the live one keeps.
fn thrown_away(
    live: &Held,
    fresh: &Held,
    before: &BTreeMap<PathBuf, host_fs::mem::Stat>,
    after_boot: &BTreeMap<PathBuf, host_fs::mem::Stat>,
    after: &BTreeMap<PathBuf, host_fs::mem::Stat>,
    root: &Path,
) -> Vec<String> {
    // The disk's paths are relative to its root, `/`.
    let relative = |path: &Path| path.strip_prefix("/").unwrap_or(path).to_owned();
    let cells = relative(&root.join("cells"));
    // Per-disk POSIX WALs (`<disk>/wal`) rotate segments and prealloc files on boot.
    let wal_dirs: Vec<PathBuf> = std::iter::once(relative(&root.join("wal")))
        .chain(
            (1..=KEPT.more_shards).map(|shard| relative(&root.join(format!("cache{shard}/wal")))),
        )
        .collect();
    let kept: Vec<PathBuf> = live.open.iter().map(|dir| relative(dir)).collect();
    let busy_cache = live.part_cache.as_ref().is_some_and(|cache| cache.bytes.is_none());
    let shards = KEPT.shards(root);
    let shard_roots: Vec<PathBuf> = shards.iter().map(|dir| relative(dir)).collect();
    let uninitialized_shards: Vec<PathBuf> = shards
        .iter()
        .enumerate()
        .filter(|&(i, _)| {
            live.part_cache
                .as_ref()
                .is_some_and(|cache| cache.shards.get(i).is_some_and(Option::is_none))
        })
        .map(|(_, dir)| relative(dir))
        .collect();
    let cache_parts: Vec<PathBuf> = shards
        .iter()
        .flat_map(|dir| {
            [relative(&dir.join("cladefs-parts")), relative(&dir.join("cladefs-superseding"))]
        })
        .collect();
    // Of each shard the shadow's cache opened, the directory of its objects' files, and their keys.
    let opened: Vec<(PathBuf, Vec<&String>)> = match &fresh.part_cache_opened {
        Some(cache) => (shards.iter().zip(&cache.shards))
            .filter_map(|(dir, kept)| {
                Some((relative(&dir.join("cladefs-parts")), kept.as_ref()?.keys().collect()))
            })
            .collect(),
        None => Vec::new(),
    };
    let removed = before.keys().filter(|path| {
        let in_shard = shard_roots.iter().any(|dir| path.starts_with(dir));
        let checked = if in_shard { after_boot } else { after };
        !checked.contains_key(*path)
    });
    let unaccounted = removed.filter(|path| {
        // A cell's own files: compared as its state, above. Its tenant's staging directories are
        // not a cell's.
        let of_a_cell = path.strip_prefix(&cells).ok().is_some_and(|within| {
            let mut names = within.components().skip(1);
            names.next().is_some_and(|cell| !cell.as_os_str().to_string_lossy().starts_with('.'))
        });
        let kept = kept.iter().any(|dir| path.starts_with(dir));
        let uninitialized = uninitialized_shards.iter().any(|dir| path.starts_with(dir));
        let cache_busy = busy_cache && cache_parts.iter().any(|dir| path.starts_with(dir));
        let in_wal = wal_dirs.iter().any(|dir| path.starts_with(dir));
        // An object's file, or a directory holding one, the shadow's cache opened with.
        let evicted = opened.iter().any(|(parts, keys)| {
            let within = path.strip_prefix(parts).ok().and_then(Path::to_str);
            within.is_some_and(|within| {
                keys.iter().any(|key| {
                    key.strip_prefix(within)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                })
            })
        });
        !(of_a_cell || kept || uninitialized || cache_busy || in_wal || evicted)
    });
    // A directory removed with what it held: said once.
    let mut said: Vec<&PathBuf> = Vec::new();
    for path in unaccounted {
        log::debug!("reopen: thrown away /{} ({:?})", path.display(), before.get(path));
        if !said.iter().any(|dir| path.starts_with(dir)) {
            said.push(path);
        }
    }
    said.into_iter()
        .map(|path| format!("/{} left here, thrown away by a fresh daemon", path.display()))
        .collect()
}
