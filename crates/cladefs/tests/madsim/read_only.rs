// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Read-only cell recovery, SQLite reader pins and collector races.

use super::*;
use bucket_cell::Bucket as _;
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Board 17158. A GET can acknowledge a whole run before its next EpochState.
/// Read on a different host for the first time *after* collecting the deleted cell.
#[madsim::test]
async fn read_only_deleted_before_state() {
    use bucket_cell::layout::{self, Kind};
    use cladefs::cladefsd::control::proto::CellKind;

    let (bucket, faults, objects) = world_of_objects();
    // Keep background BUGGIFY checkpointing off (world_of_objects enables BUGGIFY) so the 3
    // commits stay acknowledged by GET ahead of `EpochState` (`at >= head.end`) on every seed.
    bucket_cell::buggify::disable();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts(2, &bucket);
    let cell = manager()
        .spawn(async {
            let made = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 1 << 24,
                    kind: CellKind::Sqlite as i32,
                    token: Some(10),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            cladefs::CellId { tenant: made.tenant, id: made.cell }
        })
        .await
        .unwrap();
    let extent = move |sequence| cladefs::ExtentId { cell: cell.id, sequence };
    let _writer = nodes[0]
        .spawn(async move {
            let g = guest().await;
            g.open_sqlite_cell(cell).await.unwrap();
            for i in 1..=3 {
                g.write(extent(i), 0, &block_of(i, i)).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
            }
            g
        })
        .await
        .unwrap();
    let reader = nodes[1]
        .spawn(async move {
            let g = guest().await;
            g.open_sqlite_cell_read_only(cell).await.unwrap();
            g
        })
        .await
        .unwrap();
    let own = ObjectBucket::new(objects, "");
    bucket_cell::lifecycle::delete(&own, cell, 11, 11).await.unwrap();
    let head = bucket_cell::head::get(&own, cell).await.unwrap().unwrap();
    assert!(head.deleted());
    let listed = own.list(&cell.prefix()).await.unwrap();
    let at = listed
        .iter()
        .find_map(|meta| match layout::kind(&meta.key) {
            Kind::ReaderPin { at, .. } => Some(at),
            _ => None,
        })
        .unwrap();
    assert!(at >= head.end, "pin at {at} must require walking from {}", head.end);
    let mut gc = bucket_cell::collector::Collector::new();
    gc.collect(&own, 1).await.unwrap();
    nodes[1]
        .spawn(async move {
            for i in 1..=3 {
                assert_eq!(reader.read(extent(i), 0, 4096).await.unwrap(), block_of(i, i));
            }
        })
        .await
        .unwrap();
}

/// Board 16957: read-only SQLite cell opens across multiple hosts alongside an active writer,
/// concurrent GC passes, background `ReaderPin` refresh, reader-host crash + expiry reaping, and
/// transient vs. prolonged bucket outages.
#[madsim::test]
async fn read_only_sqlite_pins_gc_crash_and_fault_recovery() {
    use bucket_cell::collector::Collector;
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::ObjectBucket;
    use bucket_cell::reader_pin::PIN_STALE;
    use cladefs::Errno;
    use cladefs::cladefsd::control::proto::{CellKind, CreateCellRequest, SyncCellRequest};

    // BUGGIFY on, as `world_of_objects` enables it (a `buggify::disable()` before it, here until
    // board 17464, did nothing): the writer's checkpoints, holds and early uploads race the
    // readers' pins and the collector's passes. The bucket's faults off, but where set below.
    let (bucket, faults, objects) = world_of_objects();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts(3, &bucket);
    let handle = madsim::runtime::Handle::current();
    let node_ids: Vec<_> = nodes.iter().map(madsim::runtime::NodeHandle::id).collect();
    let node = |host: usize| handle.get_node(node_ids[host]).unwrap();
    let manager = manager();

    // Create a SQLite cell on host 1 at token 10.
    let made = manager
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 1 << 24,
                    kind: CellKind::Sqlite as i32,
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

    // Host 1 writes extent 1 and uploads it.
    let ext1 = cladefs::ExtentId { cell: cell.id, sequence: 1 };
    let ext2 = cladefs::ExtentId { cell: cell.id, sequence: 2 };
    let writer_guest = node(0)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_sqlite_cell(cell).await.unwrap(), cell.id);
            g.write(ext1, 0, &block_of(1, 1)).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g
        })
        .await
        .unwrap();
    manager
        .spawn(async move {
            connect(1)
                .await
                .sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id })
                .await
                .unwrap();
        })
        .await
        .unwrap();

    let ahead_ms = Arc::new(AtomicU64::new(0));
    let gc_bucket =
        AheadBucket { inner: ObjectBucket::new(objects.clone(), ""), ahead_ms: ahead_ms.clone() };
    let head_before = bucket_cell::head::read(&gc_bucket, cell).await.unwrap();

    // Hosts 2 and 3 (never placed the cell) open it read-only concurrently.
    let reader2_guest = node(1)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_sqlite_cell_read_only(cell).await.unwrap(), cell.id);
            assert_eq!(g.read(ext1, 0, 4096).await.unwrap(), block_of(1, 1));
            assert_eq!(g.write(ext2, 0, &block_of(9, 2)).await, Err(Errno::EROFS));
            g
        })
        .await
        .unwrap();
    let reader3_guest = node(2)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_sqlite_cell_read_only(cell).await.unwrap(), cell.id);
            assert_eq!(g.read(ext1, 0, 4096).await.unwrap(), block_of(1, 1));
            g
        })
        .await
        .unwrap();

    // The readers wrote nothing of the head: its record is the same object, of the same taking.
    // Its newest state, if any, is the writer's, which may have gone on since (board 17464): a
    // cell made new opens with nothing to carry, writing no state until one is due, and with
    // BUGGIFY on its uploader begins a checkpoint after any acknowledged segment, whose state
    // lands after `SyncCell` returned. Two ReaderPins exist in the bucket.
    let head_after = bucket_cell::head::read(&gc_bucket, cell).await.unwrap();
    assert_eq!(head_before.version(), head_after.version());
    let (before, after) =
        (head_before.head().unwrap().unwrap(), head_after.head().unwrap().unwrap());
    let taking = |head: &bucket_cell::layout::Head| {
        (head.epoch, head.holder, head.shredded, head.paths, head.origin_paths, head.legacy.clone())
    };
    assert!(taking(&before) == taking(&after), "the readers' opens changed the head's taking");
    // None, or its writer's: of the epoch its taking claimed.
    let writers =
        |head: &bucket_cell::layout::Head| head.state.is_none_or(|(epoch, _)| epoch == head.epoch);
    assert!(
        writers(&before) && writers(&after) && after.state >= before.state,
        "the head's newest state is its writer's, gone on at most: {:?}, then {:?}",
        before.state,
        after.state
    );
    async fn list_pins(b: &AheadBucket, cell: cladefs::CellId) -> Vec<bucket_cell::bucket::Meta> {
        b.list(&cell.prefix())
            .await
            .unwrap()
            .into_iter()
            .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
            .collect()
    }
    let pins_initial = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_initial.len(), 2, "two live reader pins expected: {pins_initial:?}");

    // Writer frees ext1, writes ext2, and uploads; collector runs while both pins are fresh.
    let writer_guest = node(0)
        .spawn(async move {
            writer_guest.free(ext1).await.unwrap();
            writer_guest.write(ext2, 0, &block_of(2, 2)).await.unwrap();
            writer_guest.commit(cladefs::Commit::Uploaded).await.unwrap();
            writer_guest
        })
        .await
        .unwrap();
    let mut gc = Collector::new();
    let _ = gc.collect(&gc_bucket, 1).await.unwrap();

    // Advance virtual time past PIN_STALE while both readers stay alive: PinKeeper refreshes
    // their pins (changing their object versions) and keeps the snapshot readable.
    madsim::time::sleep(Duration::from_secs(7 * 60)).await;
    let pins_refreshed = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_refreshed.len(), 2);
    assert!(
        pins_refreshed.iter().all(|now| {
            pins_initial
                .iter()
                .find(|old| old.key == now.key)
                .is_some_and(|old| old.version != now.version)
        }),
        "PinKeeper must refresh both reader pins over 7 minutes"
    );
    let _ = gc.collect(&gc_bucket, 2).await.unwrap();
    let reader2_guest = node(1)
        .spawn(async move {
            assert_eq!(reader2_guest.read(ext1, 0, 4096).await.unwrap(), block_of(1, 1));
            reader2_guest
        })
        .await
        .unwrap();

    // Crash host 2 (orphaning its pin) and cleanly close host 3 (deleting its pin immediately).
    drop(reader2_guest);
    handle.kill(node_ids[1]);
    node(2)
        .spawn(async move {
            reader3_guest.close();
        })
        .await
        .unwrap();
    madsim::time::sleep(Duration::from_secs(1)).await;
    let pins_after_close = list_pins(&gc_bucket, cell).await;
    assert_eq!(
        pins_after_close.len(),
        1,
        "host 3 pin deleted on close, host 2 crashed pin still present"
    );

    // Advance bucket clock past PIN_STALE: GC reaps the crashed host's orphaned pin.
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let _ = gc.collect(&gc_bucket, 3).await.unwrap();
    assert!(
        list_pins(&gc_bucket, cell).await.is_empty(),
        "crashed host's stale reader pin must be reaped by GC"
    );

    // Host 3 reopens read-only at the newer uploaded state (sees ext2) and exercises transient
    // and prolonged bucket outages during pin refresh.
    let reader3_new = node(2)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_sqlite_cell_read_only(cell).await.unwrap(), cell.id);
            assert_eq!(g.read(ext2, 0, 4096).await.unwrap(), block_of(2, 2));
            g
        })
        .await
        .unwrap();
    let pins_before_outage = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_before_outage.len(), 1);

    // Transient outage (4 min > PIN_REFRESH): PinKeeper retries and recovers once bucket returns.
    faults.set(bucket_cell::faults::Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    });
    madsim::time::sleep(Duration::from_secs(4 * 60)).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    madsim::time::sleep(Duration::from_secs(15)).await;
    let pins_after_transient = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_after_transient.len(), 1);
    assert_ne!(
        pins_after_transient[0].version, pins_before_outage[0].version,
        "PinKeeper must refresh pin after transient bucket outage heals"
    );
    let reader3_new = node(2)
        .spawn(async move {
            assert_eq!(reader3_new.read(ext2, 0, 4096).await.unwrap(), block_of(2, 2));
            reader3_new
        })
        .await
        .unwrap();

    // Prolonged outage: bucket unreachable while GC reaps the expired pin directly. Once the
    // bucket returns, PinKeeper sees Ok(false) and halts the snapshot with EIO.
    faults.set(bucket_cell::faults::Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    });
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let _ = gc.collect(&gc_bucket, 4).await.unwrap();
    assert!(list_pins(&gc_bucket, cell).await.is_empty(), "GC reaped expired pin during outage");
    madsim::time::sleep(Duration::from_secs(4 * 60)).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    madsim::time::sleep(Duration::from_secs(15)).await;
    node(2)
        .spawn(async move {
            assert_eq!(
                reader3_new.read(ext2, 0, 4096).await,
                Err(Errno::ESTALE),
                "reaped reader pin must halt the read-only snapshot with ESTALE"
            );
            reader3_new.close();
        })
        .await
        .unwrap();

    // Local lease deadline (review 1006 #5606): if a bucket outage outlasts `PIN_LIVE` (9 min)
    // WITHOUT GC having deleted the pin yet, the reader halts locally with `ESTALE` and refuses
    // to send a resurrection refresh once the bucket heals (preventing the race where a late
    // refresh lands after a collector pass already decided to reap the pin).
    let reader3_deadline = node(2)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_sqlite_cell_read_only(cell).await.unwrap(), cell.id);
            assert_eq!(g.read(ext2, 0, 4096).await.unwrap(), block_of(2, 2));
            g
        })
        .await
        .unwrap();
    let pins_before_deadline = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_before_deadline.len(), 1);

    faults.set(bucket_cell::faults::Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    });
    madsim::time::sleep(bucket_cell::reader_pin::PIN_LIVE + Duration::from_secs(5)).await;
    // Pin is still present in the bucket (GC has not run), yet reads must already fail with ESTALE.
    assert_eq!(list_pins(&gc_bucket, cell).await.len(), 1);
    let reader3_deadline = node(2)
        .spawn(async move {
            assert_eq!(
                reader3_deadline.read(ext2, 0, 4096).await,
                Err(Errno::ESTALE),
                "local lease deadline must halt the snapshot with ESTALE even before GC reaps the pin"
            );
            reader3_deadline
        })
        .await
        .unwrap();

    // Restore the bucket before closing: PinKeeper must NOT send a resurrection refresh.
    faults.set(bucket_cell::faults::Odds::NONE);
    madsim::time::sleep(Duration::from_secs(15)).await;
    let pins_after_heal = list_pins(&gc_bucket, cell).await;
    assert_eq!(pins_after_heal.len(), 1);
    assert_eq!(
        pins_after_heal[0].version, pins_before_deadline[0].version,
        "halted reader must never refresh/resurrect a pin after exceeding PIN_LIVE"
    );
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let _ = gc.collect(&gc_bucket, 5).await.unwrap();
    assert!(
        list_pins(&gc_bucket, cell).await.is_empty(),
        "GC must reap the unrefreshed pin after PIN_STALE"
    );
    node(2)
        .spawn(async move {
            reader3_deadline.close();
        })
        .await
        .unwrap();

    node(0)
        .spawn(async move {
            writer_guest.close();
        })
        .await
        .unwrap();
}

/// Board 16957: BUGGIFY-enabled randomized multi-host simulation combining concurrent SQLite
/// writes/checkpoints, end-0 fork creation & deletion, concurrent read-only opens across two
/// reader hosts, concurrent GC sweeps, transient bucket faults, and a reader-host crash/restart.
#[madsim::test]
async fn read_only_sqlite_buggify_storm() {
    use bucket_cell::collector::Collector;
    use bucket_cell::layout::{self, Kind};
    use bucket_cell::object_bucket::ObjectBucket;
    use bucket_cell::reader_pin::PIN_STALE;
    use cladefs::Errno;
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, DeleteCellRequest, ForkCellRequest, MakeVersionRequest,
        SyncCellRequest,
    };
    use madsim::rand::Rng as _;
    use std::sync::atomic::AtomicBool;

    let seed = madsim::runtime::Handle::current().seed();
    bucket_cell::buggify::enable(seed);
    drop(bucket_cell::buggify::violations());

    let (bucket, faults, objects) = world_of_objects();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts(3, &bucket);
    let handle = madsim::runtime::Handle::current();
    let node_ids: Vec<_> = nodes.iter().map(madsim::runtime::NodeHandle::id).collect();
    let node = |host: usize| handle.get_node(node_ids[host]).unwrap();
    let manager = manager();

    // Create root SQLite cell on host 1 (node 0) and write generation 1.
    let made = manager
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 1 << 24,
                    kind: CellKind::Sqlite as i32,
                    token: Some(10),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
        })
        .await
        .unwrap();
    let root = cladefs::CellId { tenant: made.tenant, id: made.cell };
    let ext_a = move |g: u64| cladefs::ExtentId { cell: root.id, sequence: g * 2 - 1 };
    let ext_b = move |g: u64| cladefs::ExtentId { cell: root.id, sequence: g * 2 };

    let writer_guest = node(0)
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_sqlite_cell(root).await.unwrap(), root.id);
            g.write(ext_a(1), 0, &block_of(1, 1)).await.unwrap();
            g.write(ext_b(1), 0, &block_of(1, 2)).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g
        })
        .await
        .unwrap();
    manager
        .spawn(async move {
            connect(1)
                .await
                .sync_cell(SyncCellRequest { tenant: root.tenant, cell: root.id })
                .await
                .unwrap();
        })
        .await
        .unwrap();

    // Cut a version and fork an untouched (end == 0) SQLite child cell from it.
    let forked = manager
        .spawn(async move {
            let mut client = connect(1).await;
            let version = client
                .make_version(MakeVersionRequest {
                    tenant: root.tenant,
                    cell: root.id,
                    keep_last: 0,
                })
                .await
                .unwrap()
                .into_inner()
                .version;
            client.sync_cell(SyncCellRequest { tenant: root.tenant, cell: root.id }).await.unwrap();
            client
                .fork_cell(ForkCellRequest {
                    tenant: root.tenant,
                    cell: root.id,
                    version,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
        })
        .await
        .unwrap();
    let child = cladefs::CellId { tenant: forked.tenant, id: forked.cell };

    let ahead_ms = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    // Concurrent collector sweeping both root and child continuously.
    let gc_objects = objects.clone();
    let gc_ahead = ahead_ms.clone();
    let gc_stop = stop.clone();
    let gc_task = madsim::task::spawn(async move {
        let gc_bucket =
            AheadBucket { inner: ObjectBucket::new(gc_objects, ""), ahead_ms: gc_ahead };
        let mut gc = Collector::new();
        let mut pass = 1u64;
        while !gc_stop.load(Ordering::Relaxed) {
            let pause = Duration::from_millis(madsim::rand::thread_rng().gen_range(50..400));
            madsim::time::sleep(pause).await;
            let _ = gc.collect(&gc_bucket, pass).await;
            pass += 1;
        }
    });

    // Concurrent read-only readers on host 2 (node 1) and host 3 (node 2), asserting snapshot
    // consistency (ext1 and ext2 always match the same committed generation, never torn/missing)
    // and EROFS on writes across BUGGIFY holds, early refreshes, GC passes, and fork deletion.
    let first_open = Arc::new(tokio::sync::Notify::new());
    let mut reader_tasks = Vec::new();
    for host_idx in [1usize, 2usize] {
        let stop_r = stop.clone();
        let opened_once = first_open.clone();
        let n = node(host_idx);
        reader_tasks.push(n.spawn(async move {
            let mut opens = 0usize;
            while !stop_r.load(Ordering::Relaxed) {
                let target =
                    if madsim::rand::thread_rng().gen_bool(0.35) { child } else { root };
                let g = guest().await;
                match g.open_sqlite_cell_read_only(target).await {
                    Ok(opened) => {
                        assert_eq!(opened, target.id);
                        opens += 1;
                        if opens == 1 {
                            opened_once.notify_one();
                        }
                        // Writes through a read-only open must always fail EROFS.
                        assert_eq!(
                            g.write(ext_a(99), 0, &block_of(99, 1)).await,
                            Err(Errno::EROFS)
                        );
                        // Find the single committed generation present in this snapshot.
                        let mut found_gen = None;
                        let mut halted = false;
                        for candidate in 1u64..=6 {
                            match g.read(ext_a(candidate), 0, 4096).await {
                                Ok(bytes) => {
                                    assert_eq!(
                                        bytes,
                                        block_of(candidate, 1),
                                        "snapshot ext_a({candidate}) mismatch"
                                    );
                                    assert!(
                                        found_gen.replace(candidate).is_none(),
                                        "snapshot must contain exactly one committed generation"
                                    );
                                }
                                Err(Errno::ENOENT) => {}
                                Err(Errno::ESTALE) => {
                                    halted = true;
                                    break;
                                }
                                Err(err) => panic!("read-only snapshot probe failed: {err:?}"),
                            }
                        }
                        if halted {
                            g.close();
                            continue;
                        }
                        let generation = found_gen
                            .expect("read-only snapshot must contain a committed generation");
                        // Re-read both extents across sleeps while writer frees them & GC sweeps.
                        for _ in 0..3 {
                            let pause = Duration::from_millis(
                                madsim::rand::thread_rng().gen_range(20..300),
                            );
                            madsim::time::sleep(pause).await;
                            match (
                                g.read(ext_a(generation), 0, 4096).await,
                                g.read(ext_b(generation), 0, 4096).await,
                            ) {
                                (Ok(b1), Ok(b2)) => {
                                    assert_eq!(b1, block_of(generation, 1), "snapshot ext_a drifted");
                                    assert_eq!(b2, block_of(generation, 2), "snapshot ext_b drifted");
                                }
                                (Err(Errno::ESTALE), _) | (_, Err(Errno::ESTALE)) => break,
                                (r1, r2) => panic!(
                                    "live read-only snapshot failed unexpectedly: ext_a={r1:?} ext_b={r2:?}"
                                ),
                            }
                        }
                        g.close();
                    }
                    Err(Errno::ENOENT | Errno::ESTALE | Errno::EIO | Errno::EAGAIN) => {}
                    Err(err) => panic!("unexpected read-only open error: {err:?}"),
                }
                let pause = Duration::from_millis(madsim::rand::thread_rng().gen_range(20..200));
                madsim::time::sleep(pause).await;
            }
            opens
        }));
    }

    // Writer advances through generations 2..=6 (freeing previous generation's extents so GC
    // reclaims superseded segments whenever no reader pin holds them) with transient bucket faults,
    // and deletes `child` midway while readers are actively opening/reading both `root` and `child`.
    let mut writer_guest = writer_guest;
    for generation in 2u64..=6 {
        if generation == 4 {
            // Board 18032: keep racing both readers against the first writes, but
            // require a successful open before injecting faults and deleting the fork.
            // A late-booting reader can otherwise miss the entire writer loop.
            madsim::time::timeout(STARTED_WITHIN, first_open.notified())
                .await
                .expect("no reader opened a snapshot before the fault window");
            faults.set(bucket_cell::faults::Odds {
                fail_before: 0.15,
                fail_after: 0.05,
                out_of_reach: 0.0,
                out_for: Duration::ZERO,
            });
        } else if generation == 5 {
            faults.set(bucket_cell::faults::Odds::NONE);
            let _ = manager
                .spawn(async move {
                    connect(1)
                        .await
                        .delete_cell(DeleteCellRequest { tenant: child.tenant, cell: child.id })
                        .await
                })
                .await
                .unwrap();
        }
        writer_guest = node(0)
            .spawn(async move {
                writer_guest.free(ext_a(generation - 1)).await.unwrap();
                writer_guest.free(ext_b(generation - 1)).await.unwrap();
                writer_guest.write(ext_a(generation), 0, &block_of(generation, 1)).await.unwrap();
                writer_guest.write(ext_b(generation), 0, &block_of(generation, 2)).await.unwrap();
                writer_guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                writer_guest
            })
            .await
            .unwrap();
        let _ = manager
            .spawn(async move {
                connect(1)
                    .await
                    .sync_cell(SyncCellRequest { tenant: root.tenant, cell: root.id })
                    .await
            })
            .await
            .unwrap();
        madsim::time::sleep(Duration::from_millis(400)).await;
    }

    // Heal faults, stop readers and collector, and verify zero leaked pins or protocol violations.
    faults.set(bucket_cell::faults::Odds::NONE);
    stop.store(true, Ordering::Relaxed);
    let mut total_opens = 0usize;
    for task in reader_tasks {
        total_opens += task.await.unwrap();
    }
    gc_task.await.unwrap();
    assert!(total_opens > 0, "readers must complete at least one read-only open under storm");

    // Allow async pin releases on close to settle, then reap any stragglers past PIN_STALE.
    madsim::time::sleep(Duration::from_secs(2)).await;
    ahead_ms.fetch_add(PIN_STALE + 1, Ordering::Relaxed);
    let gc_bucket =
        AheadBucket { inner: ObjectBucket::new(objects.clone(), ""), ahead_ms: ahead_ms.clone() };
    let mut gc = Collector::new();
    let _ = gc.collect(&gc_bucket, 1000).await.unwrap();
    let leftover: Vec<_> = gc_bucket
        .list(&root.prefix())
        .await
        .unwrap()
        .into_iter()
        .filter(|m| matches!(layout::kind(&m.key), Kind::ReaderPin { .. }))
        .collect();
    assert!(leftover.is_empty(), "no reader pins may leak after storm heal + GC: {leftover:?}");

    // Verify writer's final state is completely intact and no BUGGIFY violations occurred.
    node(0)
        .spawn(async move {
            assert_eq!(writer_guest.read(ext_a(6), 0, 4096).await.unwrap(), block_of(6, 1));
            assert_eq!(writer_guest.read(ext_b(6), 0, 4096).await.unwrap(), block_of(6, 2));
            writer_guest.close();
        })
        .await
        .unwrap();
    let violations = bucket_cell::buggify::violations();
    bucket_cell::buggify::disable();
    assert!(violations.is_empty(), "BUGGIFY storm recorded protocol violations: {violations:?}");
}

/// Board 18895: multi-host madsim verification for `OpenCell::create_at_version_with_on` (the
/// standalone / FSKit version-open path) and `OpenCell::fork_local`:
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
