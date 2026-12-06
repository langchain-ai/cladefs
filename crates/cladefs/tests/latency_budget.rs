// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: board 16307: the control RPCs of a VM's boot, each within its latency budget
//! (`common/budgets.rs`: 100 ms), at the Ordered and the Fast WAL levels, against a daemon whose
//! file bucket spaces its writes of one key a second apart, as GCS takes them
//! (`CLADEFS_BUCKET_REWRITE_EVERY`, through the spacing GCS buckets use). No test paid GCS's
//! spacing before, so none found a boot's RPCs waiting it out, 6.6 s of 8.4 s on GCS (board 16305).
//!
//! A boot as a VM manager makes one: a fork of a shared version (ForkCell), sized (ResizeCell) and
//! placed at the boot's token (PlaceCell), stated (StatCell), a memory cell made at the token
//! (CreateCell) and served (ServeMemory); and the fork deleted at the VM's end (DeleteCell). The
//! base is made, versioned, uploaded and shared beforehand, and left a spacing's time, as a base is
//! made long before the boots of its forks. What each RPC waited for the bucket shows in the
//! daemon's metrics, by RPC (`cladefsd_bucket_rewritable_wait_seconds`).
//!
//! `CLADEFS_BUDGET_BUCKET`, if set, names a real bucket to time them against instead, such as GCS's
//! (`gs://BUCKET/PREFIX`, its credentials as object_store reads them), which spaces its writes
//! itself: a world tests/budget-known lists nothing of, so that any RPC over its budget fails
//! (scripts/gcs-budgets.sh, a scheduled run's).

#![cfg(target_os = "linux")]

#[path = "common/budgets.rs"]
mod budgets;
mod common;

use budgets::{Level, Timings, World};
use cladefs::CellId;
use cladefs::cladefsd::control::proto::*;
use common::daemon::{CAPACITY, Daemon, name};
use std::time::Duration;

/// How far apart the bucket takes writes of one key: GCS's second.
const SPACING: Duration = Duration::from_secs(1);

/// The boot's placement token, past the daemon's own (`CLADEFSD_TOKEN`).
const TOKEN: u64 = 2;

#[test]
fn a_boots_control_rpcs_meet_their_budgets_at_ordered() {
    boot_within_budgets(Level::Ordered);
}

#[test]
fn a_boots_control_rpcs_meet_their_budgets_at_fast_wal() {
    boot_within_budgets(Level::FastWal);
}

/// How long each request of the test's buckets waits, as a GCS bucket's from a host in its
/// region does: a CreateCell at the Fast WAL level making one request (its zonal made record,
/// doc-33) fits its budget; one waiting for its cold record, its first state and their GET (three)
/// cannot.
const GCS_LATENCY_MS: u64 = 40;

/// cladefs: a daemon whose buckets' every request waits [`GCS_LATENCY_MS`], its fast WAL bucket
/// configured, in `dir`: the daemon, its cold bucket's directory, its fast WAL bucket's.
fn at_gcs_latency(dir: &std::path::Path) -> (Daemon, std::path::PathBuf, std::path::PathBuf) {
    let bucket = dir.join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    let fast = dir.join("fast-wal");
    std::fs::create_dir(&fast).unwrap();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
        std::env::set_var("CLADEFS_BUCKET_LATENCY_MS", GCS_LATENCY_MS.to_string());
    }
    let daemon = Daemon::new(dir);
    let config = cladefs::config::FastWalSectionConfig {
        bucket: Some(format!("file://{}", fast.display())),
        large_extent_bytes: None,
        allowed_buckets: Vec::new(),
    };
    daemon.runtime.block_on(daemon.inner.open_fast_wal(&config)).unwrap();
    (daemon, bucket, fast)
}

/// cladefs: waits for `cell`'s zonal made record in the fast WAL bucket at `fast` to go, as its
/// maker deletes it once its first state names its WAL, in the background: refused if it stays.
fn made_goes(fast: &std::path::Path, cell: CellId) {
    let made_key =
        bucket_cell::layout::made(bucket_cell::layout::CellId { tenant: cell.tenant, id: cell.id });
    let zonal = fast.join(&made_key);
    for _ in 0..500 {
        if !zonal.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!zonal.exists(), "cell {cell:?}'s zonal made record left at {}", zonal.display());
}

/// cladefs: board 16305 (doc-33, "Cells made off the bucket path"): a CreateCell at the Fast WAL
/// level, every request of its buckets waiting [`GCS_LATENCY_MS`], is made within its budget,
/// 100 ms: its zonal made record created before it returns, its cold record and first state behind.
/// The cell, made, is then the bucket's in its final form, and the zonal record gone.
#[test]
fn a_fast_wal_create_cell_is_made_within_budget_at_gcs_latency() {
    let dir = tempfile::tempdir().unwrap();
    let (mut daemon, _, fast) = at_gcs_latency(dir.path());
    let making = |kind: CellKind| CreateCellRequest {
        capacity: CAPACITY,
        kind: kind.into(),
        token: Some(TOKEN),
        fast_wal: Some(true),
        fsync: FsyncLevel::FastWal.into(),
        ..CreateCellRequest::default()
    };
    // The host's first, which takes a block of IDs and its tenant's KEK: not a making's own cost.
    let first = daemon.client.create_cell(making(CellKind::Disk));
    daemon.runtime.block_on(first).unwrap();
    for kind in [CellKind::Memory, CellKind::Disk] {
        let began = std::time::Instant::now();
        let made = daemon.runtime.block_on(daemon.client.create_cell(making(kind))).unwrap();
        let took = began.elapsed();
        let made = made.into_inner();
        println!("CreateCell of a {kind:?} cell at the Fast WAL level: {took:?}");
        assert!(
            took < budgets::BUDGET,
            "CreateCell of a {kind:?} cell at the Fast WAL level took {took:?}, over {:?}",
            budgets::BUDGET
        );
        // Made: its record in the bucket, its first state naming its WAL, the zonal record gone.
        let cell = CellId { tenant: made.tenant, id: made.cell };
        let stat = daemon.stat(cell).unwrap();
        assert_eq!(stat.placement_token, TOKEN);
        made_goes(&fast, cell);
    }
}

/// cladefs: board 16393 (doc-33, "Cells made off the bucket path": "one zonal append; fork protocol
/// in background"): a ForkCell of a version at the Fast WAL level, every request of its buckets
/// waiting [`GCS_LATENCY_MS`], is made within its budget, 100 ms: the child's zonal made record
/// created before it returns, its fork's protocol (its record, its reference, the version read
/// again, the fork made) and its first state behind. The child, made, is then at the Fast WAL
/// level, its zonal record gone.
#[test]
fn a_fast_wal_fork_cell_is_made_within_budget_at_gcs_latency() {
    let dir = tempfile::tempdir().unwrap();
    let (mut daemon, _, fast) = at_gcs_latency(dir.path());
    // The base, made long before the boots of its forks, at the Ordered level: versioned, uploaded,
    // shared, and kept open here, as a host forking a base's version holds it.
    let making = CreateCellRequest {
        capacity: CAPACITY,
        kind: CellKind::Disk.into(),
        ..CreateCellRequest::default()
    };
    let base = daemon.runtime.block_on(daemon.client.create_cell(making)).unwrap().into_inner();
    let base = CellId { tenant: base.tenant, id: base.cell };
    let version = daemon.version(base).unwrap().version;
    daemon.sync(base).unwrap();
    daemon.share(base, version, true).unwrap();
    let forking = ForkCellRequest {
        tenant: base.tenant,
        cell: base.id,
        version,
        token: Some(TOKEN),
        fast_wal: Some(true),
        fsync: FsyncLevel::FastWal.into(),
        ..Default::default()
    };
    // The host's first fork, which takes its tenant's pool of new cells' KEKs: not a making's own.
    let first = daemon.client.fork_cell(forking);
    daemon.runtime.block_on(first).unwrap();
    for _ in 0..2 {
        let began = std::time::Instant::now();
        let forked = daemon.runtime.block_on(daemon.client.fork_cell(forking)).unwrap();
        let took = began.elapsed();
        let forked = forked.into_inner();
        println!("ForkCell at the Fast WAL level: {took:?}");
        assert!(
            took < budgets::BUDGET,
            "ForkCell at the Fast WAL level took {took:?}, over {:?}",
            budgets::BUDGET
        );
        // Made: its fork's protocol done, its first state naming its WAL, the zonal record gone.
        let child = CellId { tenant: forked.tenant, id: forked.cell };
        made_goes(&fast, child);
        let stat = daemon.stat(child).unwrap();
        assert_eq!(stat.placement_token, TOKEN);
        assert!(stat.fast_wal, "the fork's child at the Fast WAL level: {stat:?}");
        assert_eq!(stat.fsync, FsyncLevel::FastWal as i32, "{stat:?}");
    }
}

/// A boot's RPCs at `level`, each timed and judged against its budget.
fn boot_within_budgets(level: Level) {
    let dir = tempfile::tempdir().unwrap();
    let (world, bucket) = match std::env::var("CLADEFS_BUDGET_BUCKET") {
        Ok(given) if !given.is_empty() => {
            // Of its own, the other level's run beside it.
            let at = format!("{}/{level:?}", given.trim_end_matches('/'));
            (World::Real, at)
        }
        _ => {
            let bucket = dir.path().join("bucket");
            std::fs::create_dir(&bucket).unwrap();
            (World::Daemon, format!("file://{}", bucket.display()))
        }
    };
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", &bucket);
        std::env::set_var("CLADEFSD_TOKEN", "1");
        if world == World::Daemon {
            std::env::set_var(bucket_cell::object_bucket::REWRITE_EVERY_VAR, "1s");
        }
    }
    let mut daemon = Daemon::new(dir.path());
    let (fast_wal, fsync) = match level {
        Level::Ordered => (None, FsyncLevel::Ordered),
        Level::FastWal => {
            let fast = dir.path().join("fast-wal");
            std::fs::create_dir(&fast).unwrap();
            let config = cladefs::config::FastWalSectionConfig {
                bucket: Some(format!("file://{}", fast.display())),
                large_extent_bytes: None,
                allowed_buckets: Vec::new(),
            };
            daemon.runtime.block_on(daemon.inner.open_fast_wal(&config)).unwrap();
            (Some(true), FsyncLevel::FastWal)
        }
    };
    let making = |kind: CellKind, token| CreateCellRequest {
        capacity: CAPACITY,
        kind: kind.into(),
        token,
        fast_wal,
        fsync: fsync.into(),
        ..CreateCellRequest::default()
    };

    // The base, made long before the boots of its forks: versioned, uploaded, shared.
    let base = daemon.runtime.block_on(daemon.client.create_cell(making(CellKind::Disk, None)));
    let base = base.unwrap().into_inner();
    let base = CellId { tenant: base.tenant, id: base.cell };
    let version = daemon.version(base).unwrap().version;
    daemon.sync(base).unwrap();
    daemon.share(base, version, true).unwrap();
    std::thread::sleep(SPACING + SPACING / 10);

    let before = daemon.inner.metrics();
    let mut timings = Timings::new(world, level);
    // At the default level, Ordered, whatever the boot's: the fork is opened again by each RPC
    // after, and a Fast WAL cell opened again after its take fails on this branch (board 16494,
    // which asks it at the boot's level once fixed). ForkCell at the Fast WAL level is timed by
    // `a_fast_wal_fork_cell_is_made_within_budget_at_gcs_latency`.
    let forked = timings.time("ForkCell", || {
        let forking =
            ForkCellRequest { tenant: base.tenant, cell: base.id, version, ..Default::default() };
        daemon.runtime.block_on(daemon.client.fork_cell(forking)).unwrap().into_inner()
    });
    let fork = CellId { tenant: forked.tenant, id: forked.cell };
    timings.time("ResizeCell", || daemon.resize(fork, 2 * CAPACITY).unwrap());
    timings.time("PlaceCell", || daemon.place(fork, TOKEN).unwrap());
    let stat = timings.time("StatCell", || daemon.stat(fork).unwrap());
    assert_eq!((stat.capacity, stat.placement_token), (2 * CAPACITY, TOKEN));
    let memory = timings.time("CreateCell", || {
        let made = daemon.client.create_cell(making(CellKind::Memory, Some(TOKEN)));
        daemon.runtime.block_on(made).unwrap().into_inner()
    });
    timings.time("ServeMemory", || {
        let serving = ServeMemoryRequest {
            tenant: memory.tenant,
            cell: memory.cell,
            socket: name(&dir.path().join("memory.sock")),
            ..Default::default()
        };
        daemon.runtime.block_on(daemon.client.serve_memory(serving)).unwrap()
    });
    timings.time("DeleteCell", || daemon.delete(fork).unwrap());

    // What the RPCs waited for the bucket, each's own (board 16307): every head write asks the
    // spacing whether it may go, the memory cell's making's among them; none may wait it out.
    let after = daemon.inner.metrics();
    let made = Timings::charged(&after, "CreateCell") - Timings::charged(&before, "CreateCell");
    assert!(made > 0.0, "the memory cell's making was charged no wait");
    timings.spaced_between(&before, &after);
    timings.judge(&[]);
}
