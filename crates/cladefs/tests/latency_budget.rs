// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: board 16307: the control RPCs of a VM's boot, each within its latency budget
//! (`common/budgets.rs`: 100 ms), at the Ordered and the Fast WAL levels, against a daemon whose
//! file bucket spaces its writes of one key a second apart, as GCS takes them
//! (`CLADEFS_BUCKET_REWRITE_EVERY`, through the spacing GCS buckets use). No test paid GCS's spacing
//! before, so none found a boot's RPCs waiting it out, 6.6 s of 8.4 s on GCS (board 16305).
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

/// The control service's name, as the daemon's metrics label its calls.
const CONTROL: &str = "cladefs.cladefsd.v1.Cladefsd";

#[test]
fn a_boots_control_rpcs_meet_their_budgets_at_ordered() {
    boot_within_budgets(Level::Ordered);
}

#[test]
fn a_boots_control_rpcs_meet_their_budgets_at_fast_wal() {
    boot_within_budgets(Level::FastWal);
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
    // spacing whether it may go, the memory cell's making's among them.
    let after = daemon.inner.metrics();
    for rpc in budgets::RPCS {
        let (waited, count) = (waits(&after, rpc, "sum"), waits(&after, rpc, "count"));
        eprintln!("{rpc}: waited {waited:.3} s for the bucket in all, {count} waits");
    }
    let made = waits(&after, "CreateCell", "count") - waits(&before, "CreateCell", "count");
    assert!(made > 0.0, "the memory cell's making was charged no wait");
    timings.judge(&[]);
}

/// The value of the series `what` (`sum`, `count`) of what calls of the control API's `rpc`
/// waited for the bucket, as `metrics`, the daemon's, say.
fn waits(metrics: &str, rpc: &str, what: &str) -> f64 {
    let series = format!(
        "cladefsd_bucket_rewritable_wait_seconds_{what}{{service=\"{CONTROL}\",method=\"{rpc}\"}} "
    );
    let value = metrics.lines().find_map(|line| line.strip_prefix(series.as_str()));
    value.unwrap_or_else(|| panic!("no {series}in the daemon's metrics")).parse().unwrap()
}
