// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: board 16307: the control RPCs of a VM's boot, each within its latency budget
//! (`common/budgets.rs`: 100 ms), at the Ordered level, against a daemon whose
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

/// A boot's RPCs at `level`, each timed and judged against its budget.
fn boot_within_budgets(level: Level) {
    let (dir, world, bucket) = match std::env::var("CLADEFS_BUDGET_BUCKET") {
        Ok(given) if !given.is_empty() => {
            let at = format!("{}/{level:?}", given.trim_end_matches('/'));
            (tempfile::tempdir().unwrap(), World::Real, at)
        }
        _ => {
            let dir = common::daemon::isolated_test_dir();
            let bucket = dir.path().join("bucket");
            std::fs::create_dir(&bucket).unwrap();
            (dir, World::Daemon, format!("file://{}", bucket.display()))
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
    let fsync = match level {
        Level::Ordered => FsyncLevel::Ordered,
    };
    let making = |kind: CellKind, token| CreateCellRequest {
        capacity: CAPACITY,
        kind: kind.into(),
        token,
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

    let after = daemon.inner.metrics();
    timings.spaced_between(&before, &after);
    timings.judge(&[]);

    // A new memory cell's head write may outlive CreateCell (board 17894). Only waits
    // while the RPC is in flight count. Taking the existing base at a higher token
    // must write its head before answering, so check attribution there, outside the boot.
    daemon.drop_cell(base).unwrap();
    let before_take = Timings::charged(&daemon.inner.metrics(), "CreateCell");
    assert_eq!(daemon.create(base, Some(TOKEN)).unwrap(), base);
    let after_take = Timings::charged(&daemon.inner.metrics(), "CreateCell");
    assert!(after_take > before_take, "CreateCell was charged no wait for taking the base");
}
