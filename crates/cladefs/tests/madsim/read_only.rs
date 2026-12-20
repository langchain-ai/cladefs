// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! MadSim tests for the unified immutable `Version` model:
//! - Control-API `MakeVersion` waits for upload + `EpochState` count (`states::count`) and fails
//!   fenced when its writer has been taken over.
//! - `ForkCell` refuses live forks (`version == 0`) with `INVALID_ARGUMENT`.
//! - Cold read-only opens (`Opening::DiskVersion` / `Opening::SqliteVersion`) serve immutable
//!   versions through shared `VersionReader`s (backed by expiring `ReaderPin`s) and survive
//!   version drops, overwrites, and GC passes until the last reader closes.

use super::{Ended, block_of, connect, guest, hosts, manager, master_key, world, world_of_objects};
use bucket_cell::Bucket as _;
use bucket_cell::collector::Collector;
use bucket_cell::faults::Odds;
use bucket_cell::object_bucket::ObjectBucket;
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, DropVersionsRequest, ForkCellRequest, MakeVersionRequest,
};
use cladefs::{CellId, Commit, Errno, ExtentId};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const CAPACITY: u64 = 16 << 20;

/// Control-API `MakeVersion` waits for upload + `states::count` fencing before returning,
/// returns a version immediately readable/forkable cold on another host without `SyncCell`,
/// fails fenced on a superseded writer, and `ForkCell` refuses `version == 0`.
#[madsim::test]
async fn make_version_waits_for_upload_and_fences_taken_over_writer() {
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts(2, &bucket);
    let ended = Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();

    let cell = mgr
        .spawn(async {
            let made = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: CAPACITY,
                    kind: CellKind::Disk as i32,
                    token: Some(10),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            CellId { tenant: made.tenant, id: made.cell }
        })
        .await
        .unwrap();

    // Refuse live forks (`version == 0`) with INVALID_ARGUMENT.
    mgr.spawn(async move {
        let err = connect(1)
            .await
            .fork_cell(ForkCellRequest {
                tenant: cell.tenant,
                cell: cell.id,
                version: 0,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    })
    .await
    .unwrap();

    // Open writer on host 1, upload extent 1, then black-hole the bucket and write extent 2
    // locally (`Ordered`) while keeping the writer open across `MakeVersion`.
    let ext1 = ExtentId { cell: cell.id, sequence: 1 };
    let data1 = block_of(11, 1);
    let data1_write = data1.clone();
    let ext2 = ExtentId { cell: cell.id, sequence: 2 };
    let data2 = block_of(22, 2);
    let data2_write = data2.clone();
    let writer_node_id = nodes[0].id();
    let reader_node_id = nodes[1].id();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (blackholed_tx, blackholed_rx) = tokio::sync::oneshot::channel();
    let (written_tx, written_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let writer1 = nodes[0].spawn(async move {
        let g = guest().await;
        g.open_cell(cell).await.unwrap();
        g.write(ext1, 0, &data1_write).await.unwrap();
        g.commit(Commit::Uploaded).await.unwrap();
        let _ = ready_tx.send(());
        let _ = blackholed_rx.await;
        g.write(ext2, 0, &data2_write).await.unwrap();
        g.commit(Commit::Ordered).await.unwrap();
        let _ = written_tx.send(());
        let _ = release_rx.await;
        g.close();
    });
    ready_rx.await.unwrap();
    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    let _ = blackholed_tx.send(());
    written_rx.await.unwrap();

    // Start `MakeVersion` while the bucket is black-holed: it must wait for upload, NOT return
    // locally before the cut is durable and counted in the bucket.
    let mut make_ver = mgr.spawn(async move {
        connect(1)
            .await
            .make_version(MakeVersionRequest { tenant: cell.tenant, cell: cell.id, keep_last: 0 })
            .await
    });
    assert!(
        madsim::time::timeout(Duration::from_secs(2), &mut make_ver).await.is_err(),
        "MakeVersion must wait for bucket upload + fencing instead of returning while black-holed"
    );

    // Heal the bucket: `MakeVersion` now finishes and returns a durable version immediately
    // readable and forkable cold on host 2 without any `SyncCell`.
    faults.set(Odds::NONE);
    let v1 = make_ver.await.unwrap().unwrap().into_inner().version;
    assert_ne!(v1, 0);
    let _ = release_tx.send(());
    writer1.await.unwrap();

    let data1_check = data1.clone();
    let data2_check = data2.clone();
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            g.open_disk_version(cell, v1).await.unwrap();
            assert_eq!(g.read(ext1, 0, data1_check.len() as u64).await.unwrap(), data1_check);
            assert_eq!(g.read(ext2, 0, data2_check.len() as u64).await.unwrap(), data2_check);
            assert_eq!(g.commit(Commit::Ordered).await, Err(Errno::EROFS));
            g.close();
        })
        .await
        .unwrap();

    let forked_cell = mgr
        .spawn(async move {
            let forked = connect(2)
                .await
                .fork_cell(ForkCellRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    version: v1,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            CellId { tenant: forked.tenant, id: forked.cell }
        })
        .await
        .unwrap();
    let data2_fork = data2.clone();
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            g.open_cell(forked_cell).await.unwrap();
            assert_eq!(g.read(ext2, 0, data2_fork.len() as u64).await.unwrap(), data2_fork);
            g.close();
        })
        .await
        .unwrap();

    // Now test fencing: keep host 1's writer open, take over `cell` on host 2 at a higher token,
    // and verify host 1's `MakeVersion` fails fenced (`EROFS` / `FAILED_PRECONDITION` / error)
    // instead of returning an uncounted version ID.
    let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let writer_handle =
        madsim::runtime::Handle::current().get_node(writer_node_id).unwrap().spawn(async move {
            let g = guest().await;
            g.open_cell(cell).await.unwrap();
            let _ = opened_tx.send(());
            let _ = done_rx.await;
            g.close();
        });
    opened_rx.await.unwrap();

    // Host 2 takes `cell` at token 20 and writes a new commit.
    mgr.spawn(async move {
        connect(2)
            .await
            .create_cell(CreateCellRequest {
                tenant: cell.tenant,
                cell: cell.id,
                capacity: CAPACITY,
                kind: CellKind::Disk as i32,
                token: Some(20),
                ..Default::default()
            })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    madsim::runtime::Handle::current()
        .get_node(reader_node_id)
        .unwrap()
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cell).await.unwrap();
            g.commit(Commit::Uploaded).await.unwrap();
            g.close();
        })
        .await
        .unwrap();

    // Host 1's stale writer must fail `MakeVersion` when `states::count` detects takeover.
    let fenced_err = mgr
        .spawn(async move {
            connect(1)
                .await
                .make_version(MakeVersionRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    keep_last: 0,
                })
                .await
                .expect_err("superseded writer MakeVersion must fail fenced")
        })
        .await
        .unwrap();
    assert_eq!(
        cladefs::cladefsd::control::errno(&fenced_err),
        Some(Errno::EROFS),
        "unexpected error for fenced MakeVersion: {fenced_err}"
    );

    let _ = done_tx.send(());
    writer_handle.await.unwrap();
    drop(ended);
    let violations = bucket_cell::buggify::violations();
    assert!(violations.is_empty(), "protocol violations: {violations:?}");
}

/// An immutable SQLite version opened via `Opening::SqliteVersion` on a second host holds a
/// non-expiring `VersionReader` reference (no `ReaderPin`), survives version drop + writer
/// overwrite + GC passes byte-for-byte, refuses late opens after drop, and lets GC reclaim the
/// dropped version's objects once the last reader closes.
#[madsim::test]
async fn sqlite_version_survives_drop_overwrite_gc_and_reclaims_on_close() {
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts(2, &bucket);
    let ended = Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();

    let cell = mgr
        .spawn(async {
            let made = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: CAPACITY,
                    kind: CellKind::Sqlite as i32,
                    token: Some(10),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            CellId { tenant: made.tenant, id: made.cell }
        })
        .await
        .unwrap();

    let ext1 = ExtentId { cell: cell.id, sequence: 1 };
    let data1 = block_of(7, 1);
    let data1_write = data1.clone();
    nodes[0]
        .spawn(async move {
            let g = guest().await;
            g.open_sqlite_cell(cell).await.unwrap();
            g.write(ext1, 0, &data1_write).await.unwrap();
            g.commit(Commit::Ordered).await.unwrap();
            g.close();
        })
        .await
        .unwrap();

    // Cut an uploaded, fenced version on host 1.
    let v1 = mgr
        .spawn(async move {
            connect(1)
                .await
                .make_version(MakeVersionRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    keep_last: 0,
                })
                .await
                .unwrap()
                .into_inner()
                .version
        })
        .await
        .unwrap();

    // Host 2 opens `v1` cold via `Opening::SqliteVersion` (wrong kind `DiskVersion` is refused).
    let (reader_ready_tx, reader_ready_rx) = tokio::sync::oneshot::channel();
    let (reader_verify_tx, reader_verify_rx) = tokio::sync::oneshot::channel();
    let (reader_done_tx, reader_done_rx) = tokio::sync::oneshot::channel();
    let data1_expected = data1.clone();
    let reader_task = nodes[1].spawn(async move {
        let wrong = guest().await;
        assert_eq!(wrong.open_disk_version(cell, v1).await, Err(Errno::EINVAL));
        wrong.close();

        let g = guest().await;
        g.open_sqlite_version(cell, v1).await.unwrap();
        assert_eq!(g.commit(Commit::Ordered).await, Err(Errno::EROFS));
        assert_eq!(g.read(ext1, 0, data1_expected.len() as u64).await.unwrap(), data1_expected);
        let _ = reader_ready_tx.send(());

        // Wait until writer drops `v1`, overwrites `ext1`, and GC runs.
        reader_verify_rx.await.unwrap();
        assert_eq!(g.read(ext1, 0, data1_expected.len() as u64).await.unwrap(), data1_expected);
        g.close();
        let _ = reader_done_tx.send(());
    });
    reader_ready_rx.await.unwrap();

    // VersionReader holds one expiring `ReaderPin` internally (reaped automatically on crash).
    let pins: Vec<_> = bucket_cell::bucket::list(&*bucket, &cell.prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| {
            matches!(bucket_cell::layout::kind(&m.key), bucket_cell::layout::Kind::ReaderPin { .. })
        })
        .collect();
    assert_eq!(pins.len(), 1, "VersionReader must hold one ReaderPin while open: {pins:?}");

    // Drop `v1`, free `ext1` and write new data on host 1, then run GC.
    mgr.spawn(async move {
        connect(1)
            .await
            .drop_versions(DropVersionsRequest {
                tenant: cell.tenant,
                cell: cell.id,
                versions: vec![v1],
            })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    let ext2 = ExtentId { cell: cell.id, sequence: 2 };
    nodes[0]
        .spawn(async move {
            let g = guest().await;
            g.open_sqlite_cell(cell).await.unwrap();
            g.free(ext1).await.unwrap();
            g.write(ext2, 0, &block_of(99, 2)).await.unwrap();
            g.commit(Commit::Uploaded).await.unwrap();
            g.close();
        })
        .await
        .unwrap();
    // Flush a deterministic checkpoint past `v1` while host 2's reader still pins it, so `v1`'s
    // segment is superseded for the live cell (surviving GC pass 1 via the reader's ref, then
    // reclaimed on pass 2 once the reader closes).
    mgr.spawn(async move {
        connect(1)
            .await
            .sync_cell(cladefs::cladefsd::control::proto::SyncCellRequest {
                tenant: cell.tenant,
                cell: cell.id,
            })
            .await
            .unwrap();
    })
    .await
    .unwrap();

    let mut gc = Collector::new();
    gc.collect(&*bucket, 1).await.unwrap();

    // A late open of dropped `v1` fails with ENOENT, while the existing open reader still reads it.
    nodes[1]
        .spawn(async move {
            let late = guest().await;
            assert_eq!(late.open_sqlite_version(cell, v1).await, Err(Errno::ENOENT));
            late.close();
        })
        .await
        .unwrap();

    let _ = reader_verify_tx.send(());
    reader_done_rx.await.unwrap();
    reader_task.await.unwrap();

    // Wait for the version reader's host reference to retire after the last reader closes, then
    // verify GC reclaims the dropped version's objects.
    let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
    while !bucket_cell::cleanup::list_refs(&*bucket, cell).await.unwrap().ats.is_empty() {
        assert!(madsim::time::Instant::now() < deadline, "host ref did not retire after close");
        madsim::time::sleep(Duration::from_millis(20)).await;
    }
    let after = gc.collect(&*bucket, 2).await.unwrap();
    assert!(after.deleted > 0, "GC must reclaim dropped version after last reader closes");

    drop(ended);
    let violations = bucket_cell::buggify::violations();
    assert!(violations.is_empty(), "protocol violations: {violations:?}");
}

struct AheadBucket {
    inner: ObjectBucket,
    ahead_ms: Arc<AtomicU64>,
}

impl bucket_cell::Bucket for AheadBucket {
    async fn get(
        &self,
        key: &str,
    ) -> Result<bucket_cell::bucket::Object, bucket_cell::bucket::Error> {
        self.inner.get(key).await
    }
    async fn get_range(
        &self,
        key: &str,
        range: bucket_cell::bucket::ByteRange,
    ) -> Result<Vec<u8>, bucket_cell::bucket::Error> {
        self.inner.get_range(key, range).await
    }
    async fn head(
        &self,
        key: &str,
    ) -> Result<bucket_cell::bucket::Meta, bucket_cell::bucket::Error> {
        self.inner.head(key).await
    }
    async fn put(
        &self,
        key: &str,
        bytes: bucket_cell::Bytes,
        mode: bucket_cell::bucket::PutMode,
    ) -> Result<bucket_cell::bucket::Version, bucket_cell::bucket::Error> {
        self.inner.put(key, bytes, mode).await
    }
    async fn delete(&self, key: &str) -> Result<(), bucket_cell::bucket::Error> {
        self.inner.delete(key).await
    }
    async fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<bucket_cell::bucket::Meta>, bucket_cell::bucket::Error> {
        self.inner.list(prefix).await
    }
    async fn list_delimited(
        &self,
        prefix: &str,
        page: bucket_cell::bucket::Page<'_>,
    ) -> Result<bucket_cell::bucket::Listing, bucket_cell::bucket::Error> {
        self.inner.list_delimited(prefix, page).await
    }
    fn now(&self) -> u64 {
        self.inner.now().saturating_add(self.ahead_ms.load(Ordering::Relaxed))
    }
    fn stopping(&self) -> impl std::future::Future<Output = ()> + Send {
        self.inner.stopping()
    }

    fn ratchet(&self) -> &formats::Ratchet {
        self.inner.ratchet()
    }
}

/// Board 18895: multi-host madsim verification for `OpenCell::create_at_version_with_on` (the
/// standalone / FSKit version-open path):
/// 1. Background `PinKeeper` refresh keeps a long-open at-version reader alive past `PIN_STALE`
///    even after the version is dropped, its extent freed, and GC + writer inline cleanup run.
/// 2. Clean close deletes the pin immediately and lets GC reclaim the dropped origin.
/// 3. Killing a reader process (host kill) leaves its pin unrefreshed until `PIN_STALE`, after
///    which GC reaps the stale pin and reclaims the dropped origin.
/// 4. Prolonged bucket outage past `PIN_LIVE` halts reads with `ESTALE` without resurrecting the
///    pin when the bucket heals.
/// 5. Concurrent opens racing `DropVersions` + GC/inline cleanup under BUGGIFY either hold the
///    version and read exact bytes or fail cleanly, never reading garbage and leaking zero pins.
#[madsim::test]
async fn at_version_open_pin_refresh_crash_reap_and_race() {
    use bucket_cell::collector::Collector;
    use bucket_cell::object_bucket::ObjectBucket;
    use bucket_cell::reader_pin::{PIN_LIVE, PIN_RELEASE_TIMEOUT, PIN_STALE};
    use cladefs::Errno;
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, DropCellRequest, DropVersionsRequest, MakeVersionRequest,
        SyncCellRequest,
    };

    let (bucket, faults, objects) = world_of_objects();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts(3, &bucket);
    let handle = madsim::runtime::Handle::current();
    let node_ids: Vec<_> = nodes.iter().map(madsim::runtime::NodeHandle::id).collect();
    let node = |host: usize| handle.get_node(node_ids[host]).unwrap();
    let manager = manager();

    let made = manager
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 1 << 24,
                    kind: CellKind::Disk as i32,
                    token: Some(10),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
        })
        .await
        .unwrap();
    let cell = cladefs::CellId { tenant: made.tenant, id: made.cell };

    async fn open_standalone(
        bucket: Arc<bucket_cell::object_bucket::RoutedBucket>,
        cell: cladefs::CellId,
        path: &str,
        vid: u64,
    ) -> Result<cladefs::OpenCell, cladefs::Error> {
        let host = cladefs::Host::new();
        let url = format!("memory:///madsim-ver-{:p}", Arc::as_ptr(&bucket));
        let mut cfg = cladefs_config::Config::default();
        cfg.bucket.url = Some(url.clone());
        host.configure_with_vars(&cfg, [("CLADEFS_MASTER_KEY".to_owned(), master_key())])
            .map_err(|err| cladefs::Error::new(anyhow::anyhow!(err)))?;
        cladefs_core::host_cell::use_bucket_on(&host, &url, bucket);
        let dir = std::path::PathBuf::from(path);
        let desc = local_cell::Description {
            block_size: cladefs::OpenCell::BLOCK_SIZE,
            capacity: 1 << 24,
            cell,
        };
        host_fs::may_block(|| {
            if let Some(parent) = dir.parent() {
                host_fs::create_dir_all_durably(parent).map_err(cladefs::Error::new)?;
            }
            cladefs::OpenCell::create_at_version_with_on(
                &host,
                &dir,
                (&url, bucket_cell::cell::Kind::Disk),
                desc,
                vid,
                || Ok(()),
            )
        })?;
        let keeping = cladefs_core::host_cell::keeping_on(&host)?;
        let arena = cladefs_core::pages::Arena::new_on(&host).map_err(cladefs::Error::new)?;
        cladefs_core::open_cell::Opening::keeping_on(
            host,
            keeping,
            cladefs_core::ArenaChoice::Tenant(arena),
        )
        .for_host()
        .open(&dir)
        .await
    }

    async fn read_block(
        open: &cladefs::OpenCell,
        ext: cladefs::ExtentId,
    ) -> Result<Vec<u8>, cladefs::Errno> {
        let mut buf = vec![0u8; 4096];
        open.read_uncached(ext, 0, &mut buf).await?;
        Ok(buf)
    }

    let ahead_ms = Arc::new(AtomicU64::new(0));
    let gc_bucket =
        AheadBucket { inner: ObjectBucket::new(objects.clone(), ""), ahead_ms: ahead_ms.clone() };
    async fn list_pins(b: &AheadBucket, cell: cladefs::CellId) -> Vec<bucket_cell::bucket::Meta> {
        b.list(&cell.prefix())
            .await
            .unwrap()
            .into_iter()
            .filter(|m| {
                matches!(
                    bucket_cell::layout::kind(&m.key),
                    bucket_cell::layout::Kind::ReaderPin { .. }
                )
            })
            .collect()
    }
    async fn list_segments(
        b: &AheadBucket,
        cell: cladefs::CellId,
    ) -> std::collections::BTreeSet<String> {
        b.list(&cell.prefix())
            .await
            .unwrap()
            .into_iter()
            .filter(|m| {
                matches!(
                    bucket_cell::layout::kind(&m.key),
                    bucket_cell::layout::Kind::Segment { .. }
                )
            })
            .map(|m| m.key)
            .collect()
    }

    // --- 1. Long-open refresh past PIN_STALE + clean close ---
    let ext1 = cladefs::ExtentId { cell: cell.id, sequence: 1 };
    let ext2 = cladefs::ExtentId { cell: cell.id, sequence: 2 };
    let writer_guest = node(0)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(cell).await.unwrap(), cell.id);
            g.write(ext1, 0, &block_of(1, 1)).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g
        })
        .await
        .unwrap();
    let vid1 = manager
        .spawn(async move {
            let v = connect(1)
                .await
                .make_version(MakeVersionRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    keep_last: 0,
                })
                .await
                .unwrap()
                .into_inner()
                .version;
            connect(1)
                .await
                .sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id })
                .await
                .unwrap();
            v
        })
        .await
        .unwrap();

    // Open vid1 on host 1 (kept inside a task owned by node 1).
    let (r1_ready_tx, r1_ready_rx) = tokio::sync::oneshot::channel::<String>();
    let (r1_check_tx, r1_check_rx) = tokio::sync::oneshot::channel::<()>();
    let (r1_done_tx, r1_done_rx) = tokio::sync::oneshot::channel::<()>();
    let b1 = bucket.clone();
    node(1).spawn(async move {
        let ver = open_standalone(b1, cell, "/tmp/ver-refresh", vid1).await.unwrap();
        assert_eq!(read_block(&ver, ext1).await.unwrap(), block_of(1, 1));
        let key = ver.version_pin_key().expect("at-version open must hold a reader pin");
        // Test waits on ready signal.
        let _ = r1_ready_tx.send(key);
        // Wait for test to advance past PIN_STALE and run GC.
        let _ = r1_check_rx.await;
        assert_eq!(
            read_block(&ver, ext1).await.unwrap(),
            block_of(1, 1),
            "refreshed reader pin must keep dropped version readable past PIN_STALE"
        );
        ver.close().await;
        // Signal clean close finished.
        let _ = r1_done_tx.send(());
    });
    let r1_pin_key = r1_ready_rx.await.unwrap();
    let pins_before = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_before.len(), 1);
    assert_eq!(pins_before[0].key, r1_pin_key);

    // Drop vid1, free ext1, write ext2, upload (forcing checkpoints + inline cleanup + GC).
    manager
        .spawn(async move {
            connect(1)
                .await
                .drop_versions(DropVersionsRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    versions: vec![vid1],
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    let writer_guest = node(0)
        .spawn(async move {
            writer_guest.free(ext1).await.unwrap();
            writer_guest.write(ext2, 0, &block_of(2, 2)).await.unwrap();
            writer_guest.commit(cladefs::Commit::Uploaded).await.unwrap();
            writer_guest
        })
        .await
        .unwrap();

    // Advance virtual time past PIN_STALE + 60s while reader 1 stays open: PinKeeper refreshes
    // the pin so it stays fresh and GC keeps vid1's segment.
    madsim::time::sleep(Duration::from_millis(PIN_STALE) + Duration::from_secs(60)).await;
    let pins_after_refresh = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_after_refresh.len(), 1);
    assert_ne!(
        pins_after_refresh[0].version, pins_before[0].version,
        "PinKeeper must refresh at-version reader pin past PIN_STALE"
    );
    let mut gc = Collector::new();
    let _ = gc.collect(&gc_bucket, 1).await.unwrap();

    // Test waits for reader check to finish.
    let _ = r1_check_tx.send(());
    r1_done_rx.await.unwrap();
    assert!(
        list_pins(&gc_bucket, cell).await.is_empty(),
        "clean close of at-version OpenCell must delete its reader pin immediately"
    );

    // --- 2. Crashed reader process leaves stale pin -> reaped after PIN_STALE -> origin reclaimed ---
    let ext3 = cladefs::ExtentId { cell: cell.id, sequence: 3 };
    let vid2 = manager
        .spawn(async move {
            let v = connect(1)
                .await
                .make_version(MakeVersionRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    keep_last: 0,
                })
                .await
                .unwrap()
                .into_inner()
                .version;
            connect(1)
                .await
                .sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id })
                .await
                .unwrap();
            v
        })
        .await
        .unwrap();
    let segs_at_vid2 = list_segments(&gc_bucket, cell).await;

    let (r2_ready_tx, r2_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let b2 = bucket.clone();
    node(2).spawn(async move {
        let ver = open_standalone(b2, cell, "/tmp/ver-crash", vid2).await.unwrap();
        assert_eq!(read_block(&ver, ext2).await.unwrap(), block_of(2, 2));
        // Notify main task, then stay open until killed.
        let _ = r2_ready_tx.send(());
        std::future::pending::<()>().await;
        // Unreachable; keeps `ver` alive until node kill.
        ver.close().await;
    });
    r2_ready_rx.await.unwrap();
    assert_eq!(list_pins(&gc_bucket, cell).await.len(), 1);

    // Drop vid2, free ext2, write ext3, checkpoint by writing enough commits and uploading.
    manager
        .spawn(async move {
            connect(1)
                .await
                .drop_versions(DropVersionsRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    versions: vec![vid2],
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    node(0)
        .spawn(async move {
            writer_guest.free(ext2).await.unwrap();
            writer_guest.write(ext3, 0, &block_of(3, 3)).await.unwrap();
            writer_guest.commit(cladefs::Commit::Uploaded).await.unwrap();
            writer_guest.close();
        })
        .await
        .unwrap();
    // Drop and retake the cell on host 1 so its clean-shutdown checkpoint lands past vid2
    // (making vid2's segments eligible for GC once the crashed reader's pin is reaped).
    manager
        .spawn(async move {
            let mut client = connect(1).await;
            client.drop_cell(DropCellRequest { tenant: cell.tenant, cell: cell.id }).await.unwrap();
            client
                .create_cell(CreateCellRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    capacity: 1 << 24,
                    kind: CellKind::Disk as i32,
                    token: Some(11),
                    ..Default::default()
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    let writer_guest = node(0)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(cell).await.unwrap(), cell.id);
            g
        })
        .await
        .unwrap();

    // Kill node 2 (process death without clean close): pin stays in bucket.
    handle.kill(node_ids[2]);
    let _ = gc.collect(&gc_bucket, 2).await.unwrap();
    assert_eq!(
        list_pins(&gc_bucket, cell).await.len(),
        1,
        "fresh pin from recently killed reader must not be reaped before PIN_STALE"
    );

    // Advance bucket clock past PIN_STALE: one collector pass reaps the stale pin, keeping the
    // origin it found under `refs/<at>/` for that pass (`collector::active_referenced`); the pass
    // after it finds `refs/<at>/` empty and reclaims vid2's segments (none of `segs_at_vid2`
    // remain needed by ext3's checkpointed state).
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let _ = gc.collect(&gc_bucket, 3).await.unwrap();
    assert!(
        list_pins(&gc_bucket, cell).await.is_empty(),
        "stale reader pin from crashed process must be reaped after PIN_STALE"
    );
    let _ = gc.collect(&gc_bucket, 30).await.unwrap();
    let segs_after_reap = list_segments(&gc_bucket, cell).await;
    let remaining_from_vid2: Vec<_> = segs_at_vid2.intersection(&segs_after_reap).collect();
    assert!(
        remaining_from_vid2.len() < segs_at_vid2.len(),
        "origin segments must be reclaimed after stale pin is reaped: at_vid2={segs_at_vid2:?}, after={segs_after_reap:?}"
    );

    // --- 3. Local lease expiry during prolonged bucket outage (no resurrection) ---
    let vid3 = manager
        .spawn(async move {
            let v = connect(1)
                .await
                .make_version(MakeVersionRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    keep_last: 0,
                })
                .await
                .unwrap()
                .into_inner()
                .version;
            connect(1)
                .await
                .sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id })
                .await
                .unwrap();
            v
        })
        .await
        .unwrap();

    let (r3_ready_tx, r3_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (r3_check_tx, r3_check_rx) = tokio::sync::oneshot::channel::<()>();
    let (r3_checked_tx, r3_checked_rx) = tokio::sync::oneshot::channel::<()>();
    let (r3_close_tx, r3_close_rx) = tokio::sync::oneshot::channel::<()>();
    let (r3_done_tx, r3_done_rx) = tokio::sync::oneshot::channel::<()>();
    let b3 = bucket.clone();
    node(1).spawn(async move {
        let ver = open_standalone(b3, cell, "/tmp/ver-outage", vid3).await.unwrap();
        let _window = ver.create_dax_window(4096 * 4, None).unwrap();
        assert_eq!(read_block(&ver, ext3).await.unwrap(), block_of(3, 3));
        ver.map(ext3, 0, 4096, 0).await.unwrap();
        // Signal reader is open.
        let _ = r3_ready_tx.send(());
        // Wait for outage window to exceed PIN_LIVE.
        let _ = r3_check_rx.await;
        assert_eq!(
            read_block(&ver, ext3).await,
            Err(Errno::ESTALE),
            "at-version OpenCell must halt with ESTALE once local PIN_LIVE expires"
        );
        // Review 1478 #6351 & #6352: stale open must refuse metadata queries and window maps.
        assert_eq!(ver.stored_extent(ext3), Err(Errno::ESTALE));
        assert_eq!(ver.holds_what(&ver), Err(Errno::ESTALE));
        assert_eq!(ver.holds_extents_of(&ver), Err(Errno::ESTALE));
        assert_eq!(ver.extent_for_list(ext3, 0, 4096).await.err(), Some(Errno::ESTALE));
        assert_eq!(ver.map(ext3, 0, 4096, 4096).await, Err(Errno::ESTALE));
        assert_eq!(
            ver.map_many(&[cladefs::WindowMapping {
                window_offset: 8192,
                len: 4096,
                contents: cladefs::MappingContents::Extent { extent: ext3, offset: 0 },
            }])
            .await,
            Err(Errno::ESTALE)
        );
        assert_eq!(ver.window_mappings().err(), Some(Errno::ESTALE));
        // Signal ESTALE observed.
        let _ = r3_checked_tx.send(());
        // Wait for heal check before closing.
        let _ = r3_close_rx.await;
        ver.close().await;
        // Signal clean close finished.
        let _ = r3_done_tx.send(());
    });
    r3_ready_rx.await.unwrap();
    let pins_before_outage = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_before_outage.len(), 1);

    faults.set(bucket_cell::faults::Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    });
    madsim::time::sleep(PIN_LIVE + Duration::from_secs(5)).await;
    // Wake reader to assert ESTALE.
    let _ = r3_check_tx.send(());
    r3_checked_rx.await.unwrap();

    // Heal bucket: halted PinKeeper must not send a resurrection refresh.
    faults.set(bucket_cell::faults::Odds::NONE);
    madsim::time::sleep(Duration::from_secs(15)).await;
    let pins_after_heal = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_after_heal.len(), 1);
    assert_eq!(
        pins_after_heal[0].version, pins_before_outage[0].version,
        "halted at-version reader must never resurrect a pin after exceeding PIN_LIVE"
    );
    // Wake reader to close.
    let _ = r3_close_tx.send(());
    r3_done_rx.await.unwrap();
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let _ = gc.collect(&gc_bucket, 4).await.unwrap();
    assert!(list_pins(&gc_bucket, cell).await.is_empty());

    // Review 1478 #6350: closing an open version reader during a permanent bucket outage must
    // finish promptly (bounded by PIN_RELEASE_TIMEOUT) rather than hanging unmount forever.
    let (r3b_ready_tx, r3b_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (r3b_close_tx, r3b_close_rx) = tokio::sync::oneshot::channel::<()>();
    let (r3b_done_tx, r3b_done_rx) = tokio::sync::oneshot::channel::<()>();
    let b3b = bucket.clone();
    node(1).spawn(async move {
        let ver = open_standalone(b3b, cell, "/tmp/ver-outage-close", vid3).await.unwrap();
        let _ = r3b_ready_tx.send(());
        let _ = r3b_close_rx.await;
        ver.close().await;
        let _ = r3b_done_tx.send(());
    });
    r3b_ready_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    });
    // Trigger close WHILE the bucket is completely unreachable.
    let _ = r3b_close_tx.send(());
    madsim::time::timeout(PIN_RELEASE_TIMEOUT + Duration::from_secs(3), r3b_done_rx)
        .await
        .expect("closing at-version OpenCell during bucket outage must not hang")
        .unwrap();
    faults.set(bucket_cell::faults::Odds::NONE);
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let _ = gc.collect(&gc_bucket, 5).await.unwrap();
    assert!(list_pins(&gc_bucket, cell).await.is_empty());

    // Reset synthetic GC clock offset before Part 4 so freshly acquired pins stay fresh under GC.
    ahead_ms.store(0, Ordering::Relaxed);

    // --- 4. Open racing version drop + reclamation (inline cleanup + GC) under BUGGIFY ---
    // Review 1478 #6354: require expected refusals (never EIO) on failed opens, and hold any
    // winning open alive across drop_versions + free + checkpoint/inline-cleanup + GC before
    // reading exact bytes and closing.
    let mut writer_guest = writer_guest;
    let mut next_token = 12u64;
    for round in 0..4u64 {
        let ext = cladefs::ExtentId { cell: cell.id, sequence: 10 + round };
        let expected = block_of(10 + round, 7);
        writer_guest = node(0)
            .spawn(async move {
                writer_guest.write(ext, 0, &block_of(10 + round, 7)).await.unwrap();
                writer_guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                writer_guest
            })
            .await
            .unwrap();
        let vid = manager
            .spawn(async move {
                let v = connect(1)
                    .await
                    .make_version(MakeVersionRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        keep_last: 0,
                    })
                    .await
                    .unwrap()
                    .into_inner()
                    .version;
                connect(1)
                    .await
                    .sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id })
                    .await
                    .unwrap();
                v
            })
            .await
            .unwrap();

        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel::<bool>();
        let b_race = bucket.clone();
        let path = format!("/tmp/ver-race-{round}");
        let open_task = node(1).spawn(async move {
            match open_standalone(b_race, cell, &path, vid).await {
                Ok(ver) => {
                    let _ = opened_tx.send(true);
                    // Stay open while writer frees `ext`, checkpoints/cleans up, and GC sweeps.
                    let _ = hold_rx.await;
                    let got = read_block(&ver, ext).await.unwrap();
                    assert_eq!(
                        got, expected,
                        "open that won race against drop must survive reclamation and read exact bytes"
                    );
                    ver.close().await;
                    let _ = closed_tx.send(());
                }
                Err(err) => {
                    assert!(
                        matches!(
                            err.errno(),
                            Some(Errno::ENOENT | Errno::EROFS | Errno::ESTALE)
                        ),
                        "raced open must fail with expected refusal, never EIO: {err:?}"
                    );
                    let _ = opened_tx.send(false);
                    let _ = closed_tx.send(());
                }
            }
        });
        let drop_task = manager.spawn(async move {
            connect(1)
                .await
                .drop_versions(DropVersionsRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    versions: vec![vid],
                })
                .await
                .unwrap();
        });
        let (won, r_drop) = tokio::join!(opened_rx, drop_task);
        let won = won.unwrap();
        r_drop.unwrap();

        // Free `ext`, checkpoint via clean drop+retake (driving writer inline cleanup), and sweep
        // with GC while any winning reader is STILL open.
        node(0)
            .spawn(async move {
                writer_guest.free(ext).await.unwrap();
                writer_guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                writer_guest.close();
            })
            .await
            .unwrap();
        let tok = next_token;
        next_token += 1;
        manager
            .spawn(async move {
                let mut client = connect(1).await;
                client
                    .drop_cell(DropCellRequest { tenant: cell.tenant, cell: cell.id })
                    .await
                    .unwrap();
                client
                    .create_cell(CreateCellRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        capacity: 1 << 24,
                        kind: CellKind::Disk as i32,
                        token: Some(tok),
                        ..Default::default()
                    })
                    .await
                    .unwrap();
            })
            .await
            .unwrap();
        writer_guest = node(0)
            .spawn(async move {
                let g = guest().await;
                assert_eq!(g.open_cell(cell).await.unwrap(), cell.id);
                g
            })
            .await
            .unwrap();
        let _ = gc.collect(&gc_bucket, 10 + round).await.unwrap();
        if won {
            // Release the winning reader to verify its bytes AFTER reclamation and close cleanly.
            let _ = hold_tx.send(());
        }
        closed_rx.await.unwrap();
        open_task.await.unwrap();
        assert!(
            list_pins(&gc_bucket, cell).await.is_empty(),
            "race round {round} must leave zero leaked pins after open/close"
        );
    }

    node(0)
        .spawn(async move {
            writer_guest.close();
        })
        .await
        .unwrap();
    let violations = bucket_cell::buggify::violations();
    bucket_cell::buggify::disable();
    assert!(violations.is_empty(), "BUGGIFY violations recorded: {violations:?}");
}
