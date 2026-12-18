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
    assert!(head.deleted() && head.of_states());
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
