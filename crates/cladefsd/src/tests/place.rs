// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 15726: lifecycle invariants for `cells::place` (`PlaceCell`).

use super::{control, host};
use bucket_cell::cell::Kind;
use cladefs_core::{CellOf, Errno, OpenCell};
use std::path::Path;
use std::sync::Arc;

fn make_bucket_cell(daemon: &Arc<crate::Daemon>, path: &Path, token: u64) {
    let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
    control(OpenCell::create_placed_on(
        &daemon.host,
        path,
        (1 << 20, CellOf::New(0), Some(token)),
        Kind::Disk,
        keeping,
    ))
    .unwrap();
}

fn make_ephemeral_cell(daemon: &Arc<crate::Daemon>, path: &Path) {
    let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
    control(OpenCell::create_ephemeral_closed_on(
        &daemon.host,
        path,
        1 << 20,
        0,
        Kind::Disk,
        &keeping,
    ))
    .unwrap();
}

/// Board 15726: `PlaceCell` returns `EBUSY` and leaves `store` untouched whenever
/// `PROMOTING_MARKER` is on disk (both before and after `store` flips from ephemeral to
/// bucket-backed).
#[test]
fn place_refuses_promoting_marker_with_ebusy() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::new();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open_on(
        &daemon.host,
        &dir.path().join("ephemeral"),
    ))
    .unwrap();

    // 1. Ephemeral cell crashed mid-promotion before flipping `store`.
    let eph_path = dir.path().join("eph-promoting");
    make_ephemeral_cell(&daemon, &eph_path);
    std::fs::write(eph_path.join(local_cell::PROMOTING_MARKER), b"1").unwrap();
    let eph_store_before = std::fs::read(eph_path.join(local_cell::DESCRIPTION)).unwrap();

    assert_eq!(
        control(crate::cells::place(&daemon, eph_path.clone(), 42)).map_err(|e| e.errno),
        Err(Errno::EBUSY),
        "PlaceCell must return EBUSY when ephemeral cell carries PROMOTING_MARKER"
    );
    assert_eq!(
        std::fs::read(eph_path.join(local_cell::DESCRIPTION)).unwrap(),
        eph_store_before,
        "refused PlaceCell must not overwrite ephemeral store"
    );
    assert_eq!(host_fs::may_block(|| local_cell::host_token(&eph_path).unwrap()), None);

    // 2. Bucket-backed cell crashed after flipping `store` before clearing `PROMOTING_MARKER`.
    let bucket_path = dir.path().join("bucket-promoting");
    make_bucket_cell(&daemon, &bucket_path, 3);
    std::fs::write(bucket_path.join(local_cell::PROMOTING_MARKER), b"1").unwrap();
    let bucket_store_before = std::fs::read(bucket_path.join(local_cell::DESCRIPTION)).unwrap();

    assert_eq!(
        control(crate::cells::place(&daemon, bucket_path.clone(), 42)).map_err(|e| e.errno),
        Err(Errno::EBUSY),
        "PlaceCell must return EBUSY when bucket-backed cell carries PROMOTING_MARKER"
    );
    assert_eq!(
        std::fs::read(bucket_path.join(local_cell::DESCRIPTION)).unwrap(),
        bucket_store_before,
        "refused PlaceCell must not overwrite bucket-backed store while PROMOTING_MARKER exists"
    );
    assert_eq!(host_fs::may_block(|| local_cell::host_token(&bucket_path).unwrap()), Some(3));
}

/// Board 15726: `PlaceCell` acquires `migration::guard_delete` and `promote::guard_delete` so it
/// returns `EBUSY` instead of racing an active promotion or outgoing migration setup.
#[test]
fn place_refuses_active_promotion_and_migration_guards_with_ebusy() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::new();

    let cell_path = dir.path().join("guarded");
    make_bucket_cell(&daemon, &cell_path, 5);
    let key = crate::cells::cell_dir_key(&cell_path);
    let store_before = std::fs::read(cell_path.join(local_cell::DESCRIPTION)).unwrap();

    // Active promotion guard blocks `cells::place` with `EBUSY`.
    {
        let _promo_guard = crate::promote::guard_delete(&daemon, &key).unwrap();
        assert_eq!(
            control(crate::cells::place(&daemon, cell_path.clone(), 11)).map_err(|e| e.errno),
            Err(Errno::EBUSY),
            "PlaceCell must return EBUSY while a promotion guard is active"
        );
        assert_eq!(
            std::fs::read(cell_path.join(local_cell::DESCRIPTION)).unwrap(),
            store_before,
            "refused PlaceCell must leave store unchanged during active promotion"
        );
    }

    // Active outgoing migration guard blocks `cells::place` with `EBUSY`.
    {
        let _mig_guard = crate::migration::guard_delete(&daemon, &key).unwrap();
        assert_eq!(
            control(crate::cells::place(&daemon, cell_path.clone(), 11)).map_err(|e| e.errno),
            Err(Errno::EBUSY),
            "PlaceCell must return EBUSY while an outgoing migration guard is active"
        );
        assert_eq!(
            std::fs::read(cell_path.join(local_cell::DESCRIPTION)).unwrap(),
            store_before,
            "refused PlaceCell must leave store unchanged during active migration"
        );
    }

    // Once both guards are released, placing the bucket-backed cell succeeds.
    assert_eq!(control(crate::cells::place(&daemon, cell_path.clone(), 11)), Ok(()));
    assert_eq!(host_fs::may_block(|| local_cell::host_token(&cell_path).unwrap()), Some(11));
}

/// Board 15726: `PlaceCell` rejects `unmade` directories (even when they already carry a partial
/// `store` file) and nonexistent paths with `ENOENT`, without mutating `store`.
#[test]
fn place_refuses_unmade_directory_with_enoent() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::new();

    // 1. Directory with both `unmade` marker and a `store` description file.
    let unmade_path = dir.path().join("unmade-with-store");
    make_bucket_cell(&daemon, &unmade_path, 7);
    std::fs::write(unmade_path.join("unmade"), b"").unwrap();
    let store_before = std::fs::read(unmade_path.join(local_cell::DESCRIPTION)).unwrap();

    assert_eq!(
        control(crate::cells::place(&daemon, unmade_path.clone(), 99)).map_err(|e| e.errno),
        Err(Errno::ENOENT),
        "PlaceCell must return ENOENT for an unmade directory carrying a store file"
    );
    assert_eq!(
        std::fs::read(unmade_path.join(local_cell::DESCRIPTION)).unwrap(),
        store_before,
        "refused PlaceCell must not mutate store in an unmade directory"
    );
    assert_eq!(host_fs::may_block(|| local_cell::host_token(&unmade_path).unwrap()), Some(7));

    // 2. Directory marked `left_unmade` in memory on this host (even without the `unmade` file).
    let left_unmade_path = dir.path().join("left-unmade");
    make_bucket_cell(&daemon, &left_unmade_path, 8);
    local_cell::left_unmade_on(daemon.host.local(), &left_unmade_path);
    std::fs::remove_file(left_unmade_path.join("unmade")).unwrap();
    let left_before = std::fs::read(left_unmade_path.join(local_cell::DESCRIPTION)).unwrap();

    assert_eq!(
        control(crate::cells::place(&daemon, left_unmade_path.clone(), 99)).map_err(|e| e.errno),
        Err(Errno::ENOENT),
        "PlaceCell must return ENOENT for a left_unmade directory"
    );
    assert_eq!(std::fs::read(left_unmade_path.join(local_cell::DESCRIPTION)).unwrap(), left_before);

    // 3. Nonexistent path.
    let missing_path = dir.path().join("missing");
    assert_eq!(
        control(crate::cells::place(&daemon, missing_path, 99)).map_err(|e| e.errno),
        Err(Errno::ENOENT)
    );
}

/// Board 15726: `PlaceCell` rejects owned ephemeral cells with `ENOTSUP` so it never writes a
/// bucket fencing token onto an ephemeral cell, while bucket-backed cells still place cleanly.
#[test]
fn place_refuses_ephemeral_cell_with_enotsup() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::new();
    let _ephemeral = futures::executor::block_on(cladefs_core::ephemeral_host::open_on(
        &daemon.host,
        &dir.path().join("ephemeral"),
    ))
    .unwrap();

    let eph_path = dir.path().join("owned-ephemeral");
    make_ephemeral_cell(&daemon, &eph_path);
    let store_before = std::fs::read(eph_path.join(local_cell::DESCRIPTION)).unwrap();

    assert_eq!(
        control(crate::cells::place(&daemon, eph_path.clone(), 77)).map_err(|e| e.errno),
        Err(Errno::ENOTSUP),
        "PlaceCell must refuse owned ephemeral cells with ENOTSUP"
    );
    assert_eq!(
        std::fs::read(eph_path.join(local_cell::DESCRIPTION)).unwrap(),
        store_before,
        "refused PlaceCell must not mutate ephemeral store"
    );
    assert_eq!(host_fs::may_block(|| local_cell::host_token(&eph_path).unwrap()), None);
    assert!(host_fs::may_block(|| local_cell::host_ephemeral(&eph_path).unwrap()));

    // Sanity check: bucket-backed cells still accept `cells::place`.
    let bucket_path = dir.path().join("bucket-backed");
    make_bucket_cell(&daemon, &bucket_path, 2);
    assert_eq!(control(crate::cells::place(&daemon, bucket_path.clone(), 77)), Ok(()));
    assert_eq!(host_fs::may_block(|| local_cell::host_token(&bucket_path).unwrap()), Some(77));
}
