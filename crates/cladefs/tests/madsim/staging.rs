// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 17409: a streamed F_DISK commit has two views. A nested backing read needs
//! staged bytes, but a listing may only map sealed extents (boards 16700, 17386).

use super::{
    Kept, MadsimGuestDevice, WalLatencyGuard, check_bytes, connect, create_wal_disk, guest,
    hosts_keeping, kill_down, manager, open_cell_retrying, take_wal_cell, verify_bd, wal_block,
    world,
};
use block_device::{BlockDevice, Contents, Extents};
use bucket_cell::faults::Odds;
use bucket_cell::object_bucket::Request;
use std::sync::Arc;
use std::time::Duration;

const PAGE: usize = 4096;
const CHUNK: usize = 4 << 20;
const TAIL: usize = 1 << 20;
const SIZE: usize = CHUNK + TAIL + 2 * PAGE;

// wal_block repeats after 256 pages. Mark each page so a misplaced whole
// part also fails the byte oracle.
fn payload(generation: u64, len: usize) -> Vec<u8> {
    let mut bytes = wal_block(810, generation, len);
    for (index, page) in bytes.chunks_exact_mut(PAGE).enumerate() {
        page[..8].copy_from_slice(&(index as u64).to_le_bytes());
    }
    bytes
}

async fn check_listing(cell: &cladefs::OpenCell, runs: Extents, sealed: &[u8]) {
    let mut cursor = 0;
    for (range, contents) in runs {
        assert_eq!(range.start, cursor);
        assert!(range.end > cursor);
        cursor = range.end;
        let start = range.start as usize;
        let len = range.end - range.start;
        let want = &sealed[start..range.end as usize];
        let Some(Contents::Extent { extent, offset }) = contents else {
            assert!(want.iter().all(|&b| b == 0), "spurious hole at {start:#x}");
            continue;
        };
        // Demand populates the cache so a miss on either subsequent path cannot
        // silently skip its checks. Check the actual returned bytes as well as 'within'.
        let (cached, within) = cell.extent_for_list(extent, offset, len).await.unwrap();
        assert_eq!(within, len, "short demand mapping at {start:#x}");
        let mut got = vec![0; want.len()];
        cached.read(offset, &mut got).await.unwrap();
        check_bytes(&got, want, start, "demand");
        for (view, mapped) in [
            ("hot", cell.try_extent_for_list_hot(extent, offset, len)),
            ("lookahead", cell.extent_for_lookahead(extent, offset, len)),
        ] {
            let (cached, within) = mapped.unwrap().expect("just read this extent");
            assert_eq!(within, len, "short {view} mapping at {start:#x}");
            got.fill(0);
            assert!(cached.try_read_present(offset, &mut got).unwrap());
            check_bytes(&got, want, start, view);
        }
        madsim::time::sleep(crate::SCHEDULED_EVERY).await;
    }
    assert_eq!(cursor, SIZE as u64);
}

async fn check_backing(bd: &BlockDevice, expected: &[u8]) {
    let mut got = vec![0; SIZE];
    assert_eq!(bd.read_async(0, &mut got).await.unwrap(), SIZE);
    check_bytes(&got, expected, 0, "backing");
}

#[madsim::test]
async fn streamed_commit_lists_only_sealed_extents_across_crash() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peer_wal(2));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    let gc = crate::collector(&bucket);
    mgr.spawn(async {
        let _ = connect(1).await;
        let _ = connect(2).await;
    })
    .await
    .unwrap();
    let id = create_wal_disk(&mgr).await;
    let (ready, crash) = futures::channel::oneshot::channel();
    let storage = bucket.clone();
    let gate = faults.clone();
    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, id).await);
        let cell = crate::current_daemon()
            .unwrap()
            .simulated_open_cell(cladefs::CellId { tenant: 0, id })
            .await
            .unwrap();
        assert!(cell.waits_for_wal());
        let dev = MadsimGuestDevice::new(g, id, SIZE as u64, Arc::default(), false);
        let wire = dev.guest.clone();
        let bd = BlockDevice::open_async(
            extent_device::DeviceHolder::new(dev),
            block_device::Options { max_extent_blocks: 64 },
        )
        .await
        .unwrap();
        let mut sealed = payload(1, SIZE);
        bd.write_async(0, &sealed).await.unwrap();
        bd.flush_async().await.unwrap();
        wire.commit(cladefs::Commit::Uploaded).await.unwrap();
        // Attach a Peer WAL backup after syncing the seed to the bucket.
        let end = SIZE - PAGE;
        sealed[end..].copy_from_slice(&payload(5, PAGE));
        bd.write_async(end as u64, &sealed[end..]).await.unwrap();
        bd.flush_async().await.unwrap();
        assert!(cell.wal_peer().is_some(), "seed root must attach a Peer WAL backup");
        let epoch = bd.tree_epoch();

        // Leave one block of the first extent live. The next stage compacts it,
        // while a pinned listing still needs its old location.
        let mut pending = sealed.clone();
        pending[PAGE..PAGE + CHUNK].copy_from_slice(&payload(2, CHUNK));
        bd.write_async(PAGE as u64, &pending[PAGE..PAGE + CHUNK]).await.unwrap();
        bd.stage_async().await.unwrap();
        check_backing(&bd, &pending).await;
        let (runs, seen, lease) = bd.runs_async_pinned(0, SIZE as u64).await.unwrap();
        assert_eq!(seen, epoch);
        let first = runs[0].1;
        let tail = PAGE + CHUNK..SIZE - PAGE;
        pending[tail.clone()].copy_from_slice(&payload(3, TAIL));
        let gc_bucket = storage.clone();
        let collect = gc.spawn(async move {
            bucket_cell::collector::Collector::new().collect(&*gc_bucket, 1).await.unwrap();
        });
        futures::join!(
            check_listing(&cell, runs, &sealed),
            async {
                bd.write_async(tail.start as u64, &pending[tail]).await.unwrap();
                bd.stage_async().await.unwrap();
            },
            async { collect.await.unwrap() },
        );
        drop(lease);
        check_backing(&bd, &pending).await;
        let (runs, seen, lease) = bd
            .try_runs_cached_pinned(0, SIZE as u64)
            .unwrap()
            .expect("pinned demand walk warmed the sealed tree");
        assert_eq!(seen, epoch);

        // Hold the old lease across publication. No bucket upload can rescue the
        // acknowledged WAL root, and recovery must ignore the next partial group.
        let host_bucket = crate::current_daemon()
            .expect("host 1 daemon")
            .home_bucket()
            .expect("host 1 home bucket");
        let failed_uploads = host_bucket.stats().failures(Request::Create);
        gate.set(Odds { fail_before: 1.0, ..Odds::NONE });
        futures::join!(check_listing(&cell, runs, &sealed), async {
            bd.flush_async().await.unwrap();
            wire.commit(cladefs::Commit::Ordered).await.unwrap();
        });
        drop(lease);
        sealed = pending;
        let (runs, seen, lease) = bd.runs_async_pinned(0, SIZE as u64).await.unwrap();
        assert_ne!(seen, epoch);
        assert_ne!(first, runs[0].1, "sparse survivor was never compacted");
        check_listing(&cell, runs, &sealed).await;
        drop(lease);

        let mut torn = sealed.clone();
        torn[..CHUNK].copy_from_slice(&payload(4, CHUNK));
        bd.write_async(0, &torn[..CHUNK]).await.unwrap();
        bd.stage_async().await.unwrap();
        check_backing(&bd, &torn).await;
        let (runs, _, _lease) = bd.runs_async_pinned(0, SIZE as u64).await.unwrap();
        check_listing(&cell, runs, &sealed).await;
        // Ask for upload of the sealed root without committing the open group.
        let upload = cell.wait_uploaded_future().unwrap();
        let failed = Box::pin(async {
            while host_bucket.stats().failures(Request::Create) == failed_uploads {
                madsim::time::sleep(Duration::from_millis(10)).await;
            }
        });
        if let futures::future::Either::Left((result, _)) =
            futures::future::select(upload, failed).await
        {
            panic!("upload completed during outage: {result:?}");
        }
        ready.send(sealed).unwrap();
        std::future::pending::<()>().await;
    });

    let want = madsim::time::timeout(Duration::from_secs(60), crash)
        .await
        .expect("staging, listing or WAL commit stalled")
        .unwrap();
    writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(Odds::NONE);
    // Host 2 holds the Peer WAL replica; taking the cell on Host 2 fences and replays the
    // acknowledged tail (ignoring the uncommitted staged group) and uploads it to the bucket.
    mgr.spawn(async move { take_wal_cell(2, id, 20, false).await.unwrap() }).await.unwrap();
    verify_bd(nodes[1].clone(), id, SIZE as u64, want, "recovered streamed commit").await;
}
