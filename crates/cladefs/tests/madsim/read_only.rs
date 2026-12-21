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

/// An immutable SQLite version opened via `Opening::SqliteVersion` on a second host holds one
/// expiring `ReaderPin` through its shared `VersionReader`, survives version drop + writer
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

    fn ratchet_shared(&self) -> std::sync::Arc<formats::Ratchet> {
        self.inner.ratchet_shared()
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
        bucket: Arc<bucket_cell::object_bucket::ObjectBucket>,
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

/// Board 19209: a host stall past `PIN_LIVE` (or a shared cached `VersionReader` halting before
/// a one-shot fork runs) must not fail `ForkCell` or at-version `OpenCell` with a spurious
/// `ESTALE` or `Error::Lost`. Re-verifying the trusted head must:
/// 1. Succeed with a fresh `ReaderPin` when the version is still live (cached reader retired
///    between `versions.open` and `reader.fork_into`, cached reader retired during `admitted()`,
///    or host stalled past `PIN_LIVE` inside `VersionReader::recover`).
/// 2. Return `ENOENT` (never `ESTALE` or `EIO`/`Error::Lost`) when the parent cell is deleted and
///    GC reaps both the stale `ReaderPin` and parent recovery objects during the stall.
/// 3. Recover identically in the kin `local_cell::upload::Shared::version` at-version open path.
#[madsim::test]
async fn version_fork_and_open_recover_from_reader_pin_expiry() {
    use super::{Home, Kept, ROOTS, boot, control, current_daemon};
    use bucket_cell::collector::Collector;
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::ObjectBucket;
    use bucket_cell::reader_pin::{PIN_LIVE, PIN_STALE};
    use cladefs::Errno;
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, DeleteCellRequest, ForkCellRequest, MakeVersionRequest,
        SyncCellRequest,
    };
    use futures::stream::BoxStream;
    use object_store::path::Path as Location;
    use object_store::{
        CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
        PutMultipartOptions, PutOptions, PutPayload, PutResult,
    };
    use std::path::Path;
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Get,
        Put,
    }

    struct Hook {
        op: Op,
        contains: String,
        node: madsim::task::NodeId,
        action: HookAction,
    }

    enum HookAction {
        Pause { hit: tokio::sync::oneshot::Sender<()>, release: tokio::sync::oneshot::Receiver<()> },
        Run(Box<dyn FnOnce() + Send>),
    }

    struct HookStore {
        inner: Arc<object_store::memory::InMemory>,
        hook: Arc<Mutex<Option<Hook>>>,
    }

    impl std::fmt::Debug for HookStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("HookStore")
        }
    }

    impl HookStore {
        fn new(inner: Arc<object_store::memory::InMemory>) -> Self {
            Self { inner, hook: Arc::default() }
        }

        fn arm_pause(
            &self,
            op: Op,
            contains: impl Into<String>,
            node: madsim::task::NodeId,
        ) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
            let (hit_tx, hit_rx) = tokio::sync::oneshot::channel();
            let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
            *self.hook.lock().unwrap() = Some(Hook {
                op,
                contains: contains.into(),
                node,
                action: HookAction::Pause { hit: hit_tx, release: rel_rx },
            });
            (hit_rx, rel_tx)
        }

        fn arm_run(
            &self,
            op: Op,
            contains: impl Into<String>,
            node: madsim::task::NodeId,
            f: impl FnOnce() + Send + 'static,
        ) {
            *self.hook.lock().unwrap() = Some(Hook {
                op,
                contains: contains.into(),
                node,
                action: HookAction::Run(Box::new(f)),
            });
        }

        fn take_matching(&self, op: Op, key: &str) -> Option<(madsim::task::NodeId, HookAction)> {
            let mut slot = self.hook.lock().unwrap();
            let matches = slot.as_ref().is_some_and(|h| {
                h.op == op && key.contains(&h.contains) && madsim::plugin::node() == h.node
            });
            if matches {
                let hook = slot.take().unwrap();
                Some((hook.node, hook.action))
            } else {
                None
            }
        }

        async fn fire(matched: Option<(madsim::task::NodeId, HookAction)>) {
            match matched {
                Some((node, HookAction::Pause { hit, release })) => {
                    node_local::pause(node);
                    let _ = hit.send(());
                    let _ = release.await;
                }
                Some((_, HookAction::Run(f))) => f(),
                None => {}
            }
        }
    }

    impl std::fmt::Display for HookStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "HookStore")
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for HookStore {
        async fn put_opts(
            &self,
            location: &Location,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            let matched = self.take_matching(Op::Put, location.as_ref());
            Self::fire(matched).await;
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &Location,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }

        async fn get_opts(
            &self,
            location: &Location,
            options: GetOptions,
        ) -> object_store::Result<GetResult> {
            let matched = self.take_matching(Op::Get, location.as_ref());
            Self::fire(matched).await;
            self.inner.get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<Location>>,
        ) -> BoxStream<'static, object_store::Result<Location>> {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&Location>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&Location>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &Location,
            to: &Location,
            options: CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }

    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::disable();
    let objects = Arc::new(object_store::memory::InMemory::new());
    let hooked = Arc::new(HookStore::new(objects.clone()));
    let bucket1 = Arc::new(ObjectBucket::new(hooked.clone(), ""));
    let bucket2 = Arc::new(ObjectBucket::new(hooked.clone(), ""));
    let own = ObjectBucket::new(objects.clone(), "");
    // Give each host its own `ObjectBucket` (separate `Decoded` checkpoint cache and allocator),
    // matching production hosts so host 2 actually fetches host 1's checkpoints from object storage.
    let nodes: Vec<_> = [(1u8, bucket1), (2u8, bucket2)]
        .into_iter()
        .map(|(host, b)| {
            let root = Path::new(ROOTS).join(format!("host{host}"));
            node_local::build_node(
                |builder| builder.name(format!("host{host}")).ip(control(host).ip()),
                move || {
                    let (root, home) = (root.clone(), Home::Shared(b.clone()));
                    async move { boot(host, &root, home, Kept::NONE).await }
                },
            )
        })
        .collect();
    let handle = madsim::runtime::Handle::current();
    let node_ids: Vec<_> = nodes.iter().map(madsim::runtime::NodeHandle::id).collect();
    let node = |idx: usize| handle.get_node(node_ids[idx]).unwrap();
    let manager = manager();

    async fn list_pins(b: &ObjectBucket, cell: cladefs::CellId) -> Vec<bucket_cell::bucket::Meta> {
        b.list(&cell.prefix())
            .await
            .unwrap()
            .into_iter()
            .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
            .collect()
    }

    async fn make_parent_version(
        manager: &madsim::runtime::NodeHandle,
        writer_node: madsim::runtime::NodeHandle,
        tag: u64,
    ) -> (cladefs::CellId, u64, cladefs::ExtentId, Vec<u8>) {
        let made = manager
            .spawn(async move {
                connect(1)
                    .await
                    .create_cell(CreateCellRequest {
                        capacity: 1 << 24,
                        kind: CellKind::Disk as i32,
                        token: Some(10 + tag),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner()
            })
            .await
            .unwrap();
        let cell = cladefs::CellId { tenant: made.tenant, id: made.cell };
        let ext = cladefs::ExtentId { cell: cell.id, sequence: 1 };
        let expected = block_of(tag, 1);
        let payload = expected.clone();
        writer_node
            .spawn(async move {
                let g = guest().await;
                assert_eq!(g.open_cell(cell).await.unwrap(), cell.id);
                g.write(ext, 0, &payload).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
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
        (cell, vid, ext, expected)
    }

    let (cell1, vid1, ext1, expected1) = make_parent_version(&manager, node(0), 1).await;

    // --- 1. Shared cached VersionReader halted between `versions.open` and `reader.fork_into` ---
    let cached1 = node(1)
        .spawn(async move {
            let daemon = loop {
                if let Some(d) = current_daemon().filter(|d| d.serving()) {
                    break d;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            };
            daemon.open_version_reader(cell1, vid1).await.unwrap()
        })
        .await
        .unwrap();
    struct RemoveFailpoint(&'static str);
    impl Drop for RemoveFailpoint {
        fn drop(&mut self) {
            fail::remove(self.0);
        }
    }
    let retired = Arc::clone(&cached1);
    let fork_kept_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_cb = Arc::clone(&fork_kept_fired);
    let simulation = std::thread::current().id();
    let n1 = node_ids[1];
    let _clear_fork_kept = RemoveFailpoint("cladefsd::fork_kept");
    fail::cfg_callback("cladefsd::fork_kept", move || {
        if std::thread::current().id() == simulation
            && madsim::plugin::node() == n1
            && !fired_cb.swap(true, Ordering::SeqCst)
        {
            retired.retire();
        }
    })
    .unwrap();
    let forked_3b = manager
        .spawn(async move {
            connect(2)
                .await
                .fork_cell(ForkCellRequest {
                    tenant: cell1.tenant,
                    cell: cell1.id,
                    version: vid1,
                    ..Default::default()
                })
                .await
        })
        .await
        .unwrap()
        .expect("fork must reopen when cached VersionReader halts before fork_into")
        .into_inner();
    drop(_clear_fork_kept);
    assert!(fork_kept_fired.load(Ordering::SeqCst), "cladefsd::fork_kept callback must have fired");
    drop(cached1);
    let child_3b = cladefs::CellId { tenant: forked_3b.tenant, id: forked_3b.cell };
    let got_3b = node(1)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(child_3b).await.unwrap(), child_3b.id);
            let data = g.read(ext1, 0, 4096).await.unwrap();
            g.close();
            data
        })
        .await
        .unwrap();
    assert_eq!(got_3b, expected1);

    // --- 2. Shared cached VersionReader halted while `admitted()` is in flight ---
    let cached2 =
        node(1)
            .spawn(async move {
                current_daemon().unwrap().open_version_reader(cell1, vid1).await.unwrap()
            })
            .await
            .unwrap();
    let retired2 = Arc::clone(&cached2);
    hooked.arm_run(Op::Get, layout::head(cell1), node_ids[1], move || {
        retired2.retire();
    });
    let forked_3a = manager
        .spawn(async move {
            connect(2)
                .await
                .fork_cell(ForkCellRequest {
                    tenant: cell1.tenant,
                    cell: cell1.id,
                    version: vid1,
                    ..Default::default()
                })
                .await
        })
        .await
        .unwrap()
        .expect("fork must fall through when cached VersionReader halts during admitted()")
        .into_inner();
    assert!(hooked.hook.lock().unwrap().is_none(), "head hook must have fired");
    drop(cached2);
    let child_3a = cladefs::CellId { tenant: forked_3a.tenant, id: forked_3a.cell };
    let got_3a = node(1)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(child_3a).await.unwrap(), child_3a.id);
            let data = g.read(ext1, 0, 4096).await.unwrap();
            g.close();
            data
        })
        .await
        .unwrap();
    assert_eq!(got_3a, expected1);

    // --- 3. Host stalled past `PIN_LIVE` during `VersionReader::recover` (version still live) ---
    // Matches seed 20261220000013's exact failure window: pause host 2 on the checkpoint GET
    // inside `VersionReader::recover` (after `ReaderPin::acquire` and `PinKeeper::start`).
    let (cell3, vid3, ext3, expected3) = make_parent_version(&manager, node(0), 3).await;
    let (hit_live, rel_live) = hooked.arm_pause(Op::Get, "/ckpt/", node_ids[1]);
    let fork_live = manager.spawn(async move {
        connect(2)
            .await
            .fork_cell(ForkCellRequest {
                tenant: cell3.tenant,
                cell: cell3.id,
                version: vid3,
                ..Default::default()
            })
            .await
    });
    madsim::time::timeout(Duration::from_secs(30), hit_live)
        .await
        .expect("timed out waiting for checkpoint GET pause in live stall case")
        .unwrap();
    madsim::time::sleep(PIN_LIVE + Duration::from_secs(30)).await;
    node_local::resume(node_ids[1]);
    let _ = rel_live.send(());
    let forked_live = fork_live
        .await
        .unwrap()
        .expect("fork stalled past PIN_LIVE on live version must retry and succeed")
        .into_inner();
    let child_live = cladefs::CellId { tenant: forked_live.tenant, id: forked_live.cell };
    let got_live = node(1)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(child_live).await.unwrap(), child_live.id);
            let data = g.read(ext3, 0, 4096).await.unwrap();
            g.close();
            data
        })
        .await
        .unwrap();
    assert_eq!(got_live, expected3);
    madsim::time::sleep(Duration::from_secs(1)).await;
    assert!(
        list_pins(&own, cell3).await.is_empty(),
        "live fork retry must leave zero leaked reader pins"
    );

    // --- 4. Host stalled past `PIN_STALE` during `VersionReader::recover`, parent deleted & GC ---
    let (cell2, vid2, _, _) = make_parent_version(&manager, node(0), 2).await;
    let (hit_dead, rel_dead) = hooked.arm_pause(Op::Get, "/ckpt/", node_ids[1]);
    let fork_dead = manager.spawn(async move {
        connect(2)
            .await
            .fork_cell(ForkCellRequest {
                tenant: cell2.tenant,
                cell: cell2.id,
                version: vid2,
                ..Default::default()
            })
            .await
    });
    madsim::time::timeout(Duration::from_secs(30), hit_dead)
        .await
        .expect("timed out waiting for checkpoint GET pause in deleted stall case")
        .unwrap();
    manager
        .spawn(async move {
            connect(1)
                .await
                .delete_cell(DeleteCellRequest { tenant: cell2.tenant, cell: cell2.id })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    madsim::time::sleep(Duration::from_millis(PIN_STALE) + Duration::from_secs(30)).await;
    let mut gc = Collector::new();
    let _ = gc.collect(&own, 1).await.unwrap();
    assert!(
        list_pins(&own, cell2).await.is_empty(),
        "collector must reap stale pin of paused host before resume"
    );
    node_local::resume(node_ids[1]);
    let _ = rel_dead.send(());
    let err = fork_dead
        .await
        .unwrap()
        .expect_err("fork of deleted parent after stall must fail with ENOENT");
    assert_eq!(
        cladefs::cladefsd::control::errno(&err),
        Some(Errno::ENOENT),
        "expected ENOENT (not ESTALE/EIO) when parent was deleted and collected during stall: {err}"
    );
    assert!(
        list_pins(&own, cell2).await.is_empty(),
        "failed fork after stall must leave zero reader pins"
    );

    // --- 5. Kin path: `local_cell::upload::Shared::version` stalled past `PIN_LIVE` after pin ---
    let hooked_for_pin = hooked.clone();
    let n1 = node_ids[1];
    let head_key = layout::head(cell1);
    let (pin_written_tx, pin_written_rx) = tokio::sync::oneshot::channel::<()>();
    let (ver_hit_tx, ver_hit_rx) = tokio::sync::oneshot::channel::<()>();
    let (ver_rel_tx, ver_rel_rx) = tokio::sync::oneshot::channel::<()>();
    hooked.arm_run(Op::Put, "reader-pins/", n1, move || {
        let _ = pin_written_tx.send(());
        *hooked_for_pin.hook.lock().unwrap() = Some(Hook {
            op: Op::Get,
            contains: head_key,
            node: n1,
            action: HookAction::Pause { hit: ver_hit_tx, release: ver_rel_rx },
        });
    });
    let b_ver = Arc::new(ObjectBucket::new(hooked.clone(), ""));
    let open_ver = node(1).spawn(async move {
        let host = cladefs::Host::new();
        let url = format!("memory:///madsim-pin-retry-{:p}", Arc::as_ptr(&b_ver));
        let mut cfg = cladefs_config::Config::default();
        cfg.bucket.url = Some(url.clone());
        host.configure_with_vars(&cfg, [("CLADEFS_MASTER_KEY".to_owned(), master_key())]).unwrap();
        cladefs_core::host_cell::use_bucket_on(&host, &url, b_ver);
        let dir = std::path::PathBuf::from("/tmp/ver-pin-retry");
        let desc = local_cell::Description {
            block_size: cladefs::OpenCell::BLOCK_SIZE,
            capacity: 1 << 24,
            cell: cell1,
        };
        host_fs::may_block(|| {
            host_fs::create_dir_all_durably(dir.parent().unwrap()).unwrap();
            cladefs::OpenCell::create_at_version_with_on(
                &host,
                &dir,
                (&url, bucket_cell::cell::Kind::Disk),
                desc,
                vid1,
                || Ok(()),
            )
        })
        .unwrap();
        let keeping = cladefs_core::host_cell::keeping_on(&host).unwrap();
        let arena = cladefs_core::pages::Arena::new_on(&host).unwrap();
        let opened = cladefs_core::open_cell::Opening::keeping_on(
            host,
            keeping,
            cladefs_core::ArenaChoice::Tenant(arena),
        )
        .for_host()
        .open(&dir)
        .await
        .expect("at-version OpenCell stalled past PIN_LIVE after pin must retry and succeed");
        let mut buf = vec![0u8; 4096];
        opened.read_uncached(ext1, 0, &mut buf).await.unwrap();
        opened.close().await;
        buf
    });
    madsim::time::timeout(Duration::from_secs(30), pin_written_rx)
        .await
        .expect("timed out waiting for reader-pins PUT in Shared::version case")
        .unwrap();
    madsim::time::timeout(Duration::from_secs(30), ver_hit_rx)
        .await
        .expect("timed out waiting for post-pin head GET pause in Shared::version case")
        .unwrap();
    madsim::time::sleep(PIN_LIVE + Duration::from_secs(30)).await;
    node_local::resume(node_ids[1]);
    let _ = ver_rel_tx.send(());
    assert_eq!(open_ver.await.unwrap(), expected1);
    // Allow background best-effort pin release tasks to finish before asserting zero leaked pins.
    madsim::time::sleep(Duration::from_secs(1)).await;
    assert!(
        list_pins(&own, cell1).await.is_empty(),
        "version fork/open retries must leave zero leaked reader pins"
    );
}

/// Board 19244: wrong-kind version opens and mid-open `PIN_LIVE` expiry retries must never create
/// or leave behind extra `ReaderPin`s:
/// 1. Wrong-kind version opens (`DiskVersion` on a SQLite cell, `SqliteVersion` on a Disk cell)
///    must reject with `EINVAL` before acquiring any `ReaderPin` (zero `reader-pins/` PUTs).
/// 2. When `PinKeeper`'s own refresh loop detects local `PIN_LIVE` expiry — both when
///    `remaining.is_zero()` fires on resume after a host pause before `VersionReader::recover`
///    resumes, and when refresh updates fail/time out at the local lease deadline while the host
///    keeps running — retrying the open must still delete the expired pin on
///    `PinKeeper::release_arc` instead of leaking it until `PIN_STALE`.
#[madsim::test]
async fn wrong_kind_and_expired_pin_retry_leave_no_extra_reader_pins() {
    use super::{Home, Kept, ROOTS, boot, control};
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::ObjectBucket;
    use bucket_cell::reader_pin::PIN_LIVE;
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, ForkCellRequest, MakeVersionRequest, SyncCellRequest,
    };
    use futures::stream::BoxStream;
    use object_store::path::Path as Location;
    use object_store::{
        CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
        PutMultipartOptions, PutOptions, PutPayload, PutResult,
    };
    use std::path::Path;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Get,
    }

    struct Hook {
        op: Op,
        contains: String,
        node: madsim::task::NodeId,
        pause_node: bool,
        hit: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    }

    struct HookStore {
        inner: Arc<object_store::memory::InMemory>,
        hook: Arc<Mutex<Option<Hook>>>,
        pin_puts: Arc<AtomicUsize>,
        fail_pin_updates: Arc<AtomicBool>,
    }

    impl std::fmt::Debug for HookStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("HookStore")
        }
    }

    impl HookStore {
        fn new(inner: Arc<object_store::memory::InMemory>) -> Self {
            Self {
                inner,
                hook: Arc::default(),
                pin_puts: Arc::default(),
                fail_pin_updates: Arc::default(),
            }
        }

        fn arm_pause(
            &self,
            op: Op,
            contains: impl Into<String>,
            node: madsim::task::NodeId,
            pause_node: bool,
        ) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
            let (hit_tx, hit_rx) = tokio::sync::oneshot::channel();
            let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
            *self.hook.lock().unwrap() = Some(Hook {
                op,
                contains: contains.into(),
                node,
                pause_node,
                hit: hit_tx,
                release: rel_rx,
            });
            (hit_rx, rel_tx)
        }

        fn take_matching(&self, op: Op, key: &str) -> Option<Hook> {
            let mut slot = self.hook.lock().unwrap();
            let matches = slot.as_ref().is_some_and(|h| {
                h.op == op && key.contains(&h.contains) && madsim::plugin::node() == h.node
            });
            if matches { slot.take() } else { None }
        }

        async fn pause(matched: Option<Hook>) {
            if let Some(hook) = matched {
                if hook.pause_node {
                    node_local::pause(hook.node);
                }
                let _ = hook.hit.send(());
                let _ = hook.release.await;
            }
        }
    }

    impl std::fmt::Display for HookStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "HookStore")
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for HookStore {
        async fn put_opts(
            &self,
            location: &Location,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            if location.as_ref().contains("reader-pins/") {
                if self.fail_pin_updates.load(Ordering::Acquire)
                    && matches!(opts.mode, object_store::PutMode::Update(_))
                {
                    return Err(object_store::Error::Generic {
                        store: "HookStore",
                        source: "HTTP status server error (503 Service Unavailable): pin refresh blocked".into(),
                    });
                }
                if matches!(opts.mode, object_store::PutMode::Create) {
                    self.pin_puts.fetch_add(1, Ordering::SeqCst);
                }
            }
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &Location,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }

        async fn get_opts(
            &self,
            location: &Location,
            options: GetOptions,
        ) -> object_store::Result<GetResult> {
            let matched = self.take_matching(Op::Get, location.as_ref());
            Self::pause(matched).await;
            self.inner.get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<Location>>,
        ) -> BoxStream<'static, object_store::Result<Location>> {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&Location>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&Location>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &Location,
            to: &Location,
            options: CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }

    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::disable();
    let objects = Arc::new(object_store::memory::InMemory::new());
    let hooked = Arc::new(HookStore::new(objects.clone()));
    let bucket1 = Arc::new(ObjectBucket::new(hooked.clone(), ""));
    let bucket2 = Arc::new(ObjectBucket::new(hooked.clone(), ""));
    let own = ObjectBucket::new(objects.clone(), "");
    let nodes: Vec<_> = [(1u8, bucket1), (2u8, bucket2)]
        .into_iter()
        .map(|(host, b)| {
            let root = Path::new(ROOTS).join(format!("host{host}"));
            node_local::build_node(
                |builder| builder.name(format!("host{host}")).ip(control(host).ip()),
                move || {
                    let (root, home) = (root.clone(), Home::Shared(b.clone()));
                    async move { boot(host, &root, home, Kept::NONE).await }
                },
            )
        })
        .collect();
    let handle = madsim::runtime::Handle::current();
    let node_ids: Vec<_> = nodes.iter().map(madsim::runtime::NodeHandle::id).collect();
    let node = |idx: usize| handle.get_node(node_ids[idx]).unwrap();
    let mgr = manager();

    async fn list_pins(b: &ObjectBucket, cell: CellId) -> Vec<bucket_cell::bucket::Meta> {
        b.list(&cell.prefix())
            .await
            .unwrap()
            .into_iter()
            .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
            .collect()
    }

    async fn make_version_of(
        mgr: &madsim::runtime::NodeHandle,
        writer: madsim::runtime::NodeHandle,
        kind: CellKind,
        tag: u64,
    ) -> (CellId, u64, ExtentId, Vec<u8>) {
        let made = mgr
            .spawn(async move {
                connect(1)
                    .await
                    .create_cell(CreateCellRequest {
                        capacity: CAPACITY,
                        kind: kind as i32,
                        token: Some(10 + tag),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner()
            })
            .await
            .unwrap();
        let cell = CellId { tenant: made.tenant, id: made.cell };
        let ext = ExtentId { cell: cell.id, sequence: 1 };
        let expected = block_of(tag, 1);
        let payload = expected.clone();
        writer
            .spawn(async move {
                let g = guest().await;
                match kind {
                    CellKind::Sqlite => g.open_sqlite_cell(cell).await.unwrap(),
                    _ => g.open_cell(cell).await.unwrap(),
                };
                g.write(ext, 0, &payload).await.unwrap();
                g.commit(Commit::Uploaded).await.unwrap();
                g.close();
            })
            .await
            .unwrap();
        let vid = mgr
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
        (cell, vid, ext, expected)
    }

    let (sql_cell, sql_vid, sql_ext, sql_expected) =
        make_version_of(&mgr, node(0), CellKind::Sqlite, 1).await;
    let (disk_cell, disk_vid, _disk_ext, _disk_expected) =
        make_version_of(&mgr, node(0), CellKind::Disk, 2).await;

    // --- 1. Wrong-kind opens must fail EINVAL without acquiring any ReaderPin ---
    assert_eq!(hooked.pin_puts.load(Ordering::SeqCst), 0);
    node(1)
        .spawn(async move {
            let wrong_sql = guest().await;
            assert_eq!(wrong_sql.open_disk_version(sql_cell, sql_vid).await, Err(Errno::EINVAL));
            wrong_sql.close();

            let wrong_disk = guest().await;
            assert_eq!(
                wrong_disk.open_sqlite_version(disk_cell, disk_vid).await,
                Err(Errno::EINVAL)
            );
            wrong_disk.close();
        })
        .await
        .unwrap();
    assert_eq!(
        hooked.pin_puts.load(Ordering::SeqCst),
        0,
        "wrong-kind version opens must never write a ReaderPin"
    );
    assert!(list_pins(&own, sql_cell).await.is_empty());
    assert!(list_pins(&own, disk_cell).await.is_empty());

    // Valid open right after the rejected wrong-kind opens writes exactly one pin.
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    let sql_expected_copy = sql_expected.clone();
    let reader = node(1).spawn(async move {
        let g = guest().await;
        g.open_sqlite_version(sql_cell, sql_vid).await.unwrap();
        assert_eq!(
            g.read(sql_ext, 0, sql_expected_copy.len() as u64).await.unwrap(),
            sql_expected_copy
        );
        let _ = ready_tx.send(());
        let _ = close_rx.await;
        g.close();
    });
    ready_rx.await.unwrap();
    assert_eq!(hooked.pin_puts.load(Ordering::SeqCst), 1);
    assert_eq!(list_pins(&own, sql_cell).await.len(), 1);
    let _ = close_tx.send(());
    reader.await.unwrap();
    let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
    while !list_pins(&own, sql_cell).await.is_empty() {
        assert!(madsim::time::Instant::now() < deadline, "reader pin did not delete after close");
        madsim::time::sleep(Duration::from_millis(20)).await;
    }

    // --- 2. Mid-open PIN_LIVE expiry via `remaining.is_zero()` after node pause ---
    // Pause host 2 on `/ckpt/` past `PIN_LIVE`, resume host 2 while keeping `/ckpt/` paused briefly
    // so `PinKeeper`'s own timer wakes first and takes the `remaining.is_zero()` branch before
    // `VersionReader::recover` resumes. Retrying must still delete the expired pin.
    let (pause_cell, pause_vid, pause_ext, pause_expected) =
        make_version_of(&mgr, node(0), CellKind::Disk, 3).await;
    let (pause_hit, pause_rel) = hooked.arm_pause(Op::Get, "/ckpt/", node_ids[1], true);
    let fork_pause = mgr.spawn(async move {
        connect(2)
            .await
            .fork_cell(ForkCellRequest {
                tenant: pause_cell.tenant,
                cell: pause_cell.id,
                version: pause_vid,
                ..Default::default()
            })
            .await
    });
    madsim::time::timeout(Duration::from_secs(30), pause_hit)
        .await
        .expect("timed out waiting for checkpoint GET node pause")
        .unwrap();
    assert_eq!(list_pins(&own, pause_cell).await.len(), 1);
    madsim::time::sleep(PIN_LIVE + Duration::from_secs(30)).await;
    node_local::resume(node_ids[1]);
    // Let host 2's PinKeeper tick and observe `remaining.is_zero()` before releasing `/ckpt/`.
    madsim::time::sleep(Duration::from_millis(100)).await;
    let _ = pause_rel.send(());
    let forked_pause = fork_pause
        .await
        .unwrap()
        .expect("fork whose PinKeeper hit remaining.is_zero() must retry and succeed")
        .into_inner();
    assert_eq!(
        hooked.pin_puts.load(Ordering::SeqCst),
        3,
        "host-pause expiry must retry with a second ReaderPin"
    );
    let pause_child = CellId { tenant: forked_pause.tenant, id: forked_pause.cell };
    let pause_len = pause_expected.len() as u64;
    let got_pause = node(1)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(pause_child).await.unwrap(), pause_child.id);
            let data = g.read(pause_ext, 0, pause_len).await.unwrap();
            g.close();
            data
        })
        .await
        .unwrap();
    assert_eq!(got_pause, pause_expected);
    let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
    while !list_pins(&own, pause_cell).await.is_empty() {
        assert!(
            madsim::time::Instant::now() < deadline,
            "expired PinKeeper pin (remaining.is_zero) leaked after mid-open retry: {:?}",
            list_pins(&own, pause_cell).await
        );
        madsim::time::sleep(Duration::from_millis(20)).await;
    }

    // --- 3. Mid-open PIN_LIVE expiry via refresh failure/timeout while host stays running ---
    // Pausing only the checkpoint GET leaves host 2's `PinKeeper` running while refresh `Update`s
    // fail past `PIN_LIVE`, exercising the refresh-timeout/error expiry branch before
    // `VersionReader::recover` resumes. Retrying must still delete the expired pin.
    let (exp_cell, exp_vid, exp_ext, exp_expected) =
        make_version_of(&mgr, node(0), CellKind::Disk, 4).await;
    hooked.fail_pin_updates.store(true, Ordering::Release);
    let (ckpt_hit, ckpt_rel) = hooked.arm_pause(Op::Get, "/ckpt/", node_ids[1], false);
    let fork_exp = mgr.spawn(async move {
        connect(2)
            .await
            .fork_cell(ForkCellRequest {
                tenant: exp_cell.tenant,
                cell: exp_cell.id,
                version: exp_vid,
                ..Default::default()
            })
            .await
    });
    madsim::time::timeout(Duration::from_secs(30), ckpt_hit)
        .await
        .expect("timed out waiting for checkpoint GET pause")
        .unwrap();
    assert_eq!(list_pins(&own, exp_cell).await.len(), 1);
    madsim::time::sleep(PIN_LIVE + Duration::from_secs(10)).await;
    hooked.fail_pin_updates.store(false, Ordering::Release);
    let _ = ckpt_rel.send(());
    let forked = fork_exp
        .await
        .unwrap()
        .expect("fork whose PinKeeper expired mid-recover must retry and succeed")
        .into_inner();
    assert_eq!(
        hooked.pin_puts.load(Ordering::SeqCst),
        5,
        "refresh-timeout expiry must retry with a second ReaderPin"
    );
    let child = CellId { tenant: forked.tenant, id: forked.cell };
    let exp_len = exp_expected.len() as u64;
    let got = node(1)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(child).await.unwrap(), child.id);
            let data = g.read(exp_ext, 0, exp_len).await.unwrap();
            g.close();
            data
        })
        .await
        .unwrap();
    assert_eq!(got, exp_expected);
    let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
    while !list_pins(&own, exp_cell).await.is_empty() {
        assert!(
            madsim::time::Instant::now() < deadline,
            "expired PinKeeper pin leaked after mid-open retry: {:?}",
            list_pins(&own, exp_cell).await
        );
        madsim::time::sleep(Duration::from_millis(20)).await;
    }
}
