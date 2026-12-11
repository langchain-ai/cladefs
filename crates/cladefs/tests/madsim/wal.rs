// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 16717: MadSim deterministic simulation of the host-shared POSIX WAL (`Fsync::Wal`),
//! exercising per-syscall `host_fs::aio` NVMe disk latency and mount-stall faults across
//! `write_aligned` / `sync_data` / segment rolls, multi-cell group commit, Kubernetes StatefulSet
//! PVC detach/reattach onto empty-JBOD hosts, startup drainer recovery under bucket and disk
//! faults, GCS rewrite pacing, `force_drop_wal` disaster recovery, and negative protocol rule
//! searches (`_needs_`).

use super::{
    DISK_FAULTS, Kept, LOST, SEARCH_SEED, SEARCH_SEED_TIME, block_of, calling, connect,
    forget_daemon, guest, hosts_keeping, manager, searched, test_path, wal_dir, world,
    world_spaced,
};
use bucket_cell::object_bucket::{GCS_REWRITE_EVERY, RoutedBucket};
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, DropCellRequest, FsyncLevel, GetStatsRequest, StatCellRequest,
    SyncCellRequest,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Enables `host_fs::faults::Latency::NVME` for the duration of a WAL simulation test so every
/// `host_fs::aio` syscall yields independently on the MadSim virtual clock, resetting to
/// `Latency::NONE` on drop.
struct WalLatencyGuard;

impl WalLatencyGuard {
    fn nvme() -> Self {
        host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
        Self
    }
}

impl Drop for WalLatencyGuard {
    fn drop(&mut self) {
        host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
    }
}

fn wal_block(tag: u64, seq: u64, len: usize) -> Vec<u8> {
    let base = block_of(tag, seq);
    let mut out = vec![0u8; len];
    for (i, chunk) in out.chunks_mut(base.len()).enumerate() {
        let xor = (i as u8).wrapping_mul(17);
        for (dst, &src) in chunk.iter_mut().zip(&base) {
            *dst = src ^ xor;
        }
    }
    out
}

async fn wait_for_wal_id(host: u8) -> String {
    for _ in 0..100 {
        let mut client = connect(host).await;
        if let Ok(resp) = client.get_stats(GetStatsRequest::default()).await {
            let wal_id = resp.into_inner().wal_id;
            if !wal_id.is_empty() {
                return wal_id;
            }
        }
        madsim::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("host {host} never reported a non-empty wal_id in GetStats");
}

async fn wait_head_wal_cleared(
    bucket: &Arc<RoutedBucket>,
    cell: u64,
    within: Duration,
) -> Result<(), String> {
    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let deadline = madsim::time::Instant::now() + within;
    loop {
        if let Ok(Some(head)) = bucket_cell::head::get(&**bucket, cell_id).await
            && head.wal.is_none()
        {
            return Ok(());
        }
        if madsim::time::Instant::now() >= deadline {
            return Err(format!("cell {cell} head.wal did not clear within {within:?}"));
        }
        madsim::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open_cell_retrying(g: &cladefs::cladefsd::guest::Guest, cell: u64) -> bool {
    for _ in 0..20 {
        if g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.is_ok() {
            return true;
        }
        madsim::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

async fn take_wal_cell(
    host: u8,
    cell: u64,
    token: u64,
    force_drop_wal: bool,
) -> Result<(), tonic::Status> {
    let mut client = connect(host).await;
    let req = CreateCellRequest {
        tenant: 0,
        cell,
        capacity: 64 << 20,
        kind: CellKind::Disk as i32,
        token: Some(token),
        fsync: FsyncLevel::Wal as i32,
        force_drop_wal,
        ..CreateCellRequest::default()
    };
    let mut last_err = None;
    for _ in 0..80 {
        match client.create_cell(req.clone()).await {
            Ok(_) => return Ok(()),
            Err(status) if status.code() == tonic::Code::AlreadyExists => {
                let _ = client.drop_cell(DropCellRequest { tenant: 0, cell }).await;
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
            Err(status) if status.code() == tonic::Code::FailedPrecondition => {
                return Err(status);
            }
            Err(status) => {
                last_err = Some(status);
                madsim::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| tonic::Status::deadline_exceeded("take timed out")))
}

#[derive(Debug)]
enum VerifyError {
    /// Confirmed data loss or corruption: an acknowledged extent was missing (`ENOENT`) or
    /// returned mismatched bytes (review 916 #5366).
    Lost(String),
    /// Unrelated harness / open / transport / cancellation failure (never treated as a data-loss
    /// witness in negative rule searches).
    Harness(String),
}

async fn verify_blocks(
    node: madsim::runtime::NodeHandle,
    cell: u64,
    expected: BTreeMap<u64, Vec<u8>>,
) -> Result<(), VerifyError> {
    node.spawn(async move {
        let g = guest().await;
        g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.map_err(|e| {
            VerifyError::Harness(format!("open cell {cell} for verification failed: {e:?}"))
        })?;
        for (seq, want) in &expected {
            let ext = cladefs::ExtentId { cell, sequence: *seq };
            let got = match g.read(ext, 0, want.len() as u64).await {
                Ok(got) => got,
                Err(cladefs::Errno::ENOENT) => {
                    g.close();
                    return Err(VerifyError::Lost(format!(
                        "cell {cell} lost acked extent {seq}: ENOENT"
                    )));
                }
                Err(e) => {
                    g.close();
                    return Err(VerifyError::Harness(format!(
                        "cell {cell} read extent {seq} failed with non-ENOENT error: {e:?}"
                    )));
                }
            };
            if got != *want {
                g.close();
                return Err(VerifyError::Lost(format!("cell {cell} extent {seq} data mismatch")));
            }
        }
        g.close();
        Ok(())
    })
    .await
    .map_err(|e| VerifyError::Harness(format!("verification task cancelled: {e}")))?
}

/// Board 16717: Full end-to-end Kubernetes StatefulSet PVC simulation under MadSim:
/// - 3 hosts booted with async POSIX WAL volumes (64 KiB segments, `host_fs::aio` + `Latency::NVME`
///   per-syscall virtual-clock yields), bucket faults (`ODDS`), and disk faults (`DISK_FAULTS`).
/// - 2 concurrent `Fsync::Wal` cells on Host 1 write small + 96 KiB (3 x 32 KiB) multi-part
///   commits with `Commit::Ordered` (upgraded to `make_wal_durable`; NOT yet uploaded to cold).
/// - Host 1 is killed mid-workload, its local JBOD is WIPED (`host_fs::lose`), and its crashed WAL
///   PVC is detached (`host_fs::detach_crashed_volume`).
/// - Foreign Host 3 (different WAL UUID) is refused takeover with `FAILED_PRECONDITION` (`WalHeld`)
///   naming `W_1`.
/// - The crashed PVC is attached onto Host 2 (empty JBOD!); Host 2's startup drainer automatically
///   replays both cells from PVC + cold bucket + KMS, uploads them to cold storage, and clears
///   `<C>head.wal = None` without any VM ever opening the cells on Host 2.
/// - Host 3 then cleanly takes both cells and reads back every acknowledged block identically.
#[madsim::test]
async fn wal_commits_survive_crashes_and_pvc_reattach() {
    let _latency = WalLatencyGuard::nvme();
    const BUCKET_OUTAGE: bucket_cell::faults::Odds = bucket_cell::faults::Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    };
    // 5s head-rewrite spacing exceeds max `buggify::hold` (2s) so neither cell can detach while
    // both writers synchronize their fresh `head.wal = Some(W_1)` attachment before `BUCKET_OUTAGE`.
    const HEAD_SPACE: Duration = Duration::from_secs(5);

    let (bucket, faults, _) = world_spaced(HEAD_SPACE);
    let (nodes, roots) = hosts_keeping(3, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    // Verify each host initialized a distinct persistent RFC 9562 UUIDv7 WAL identity.
    let (wal1, wal2, wal3) = mgr
        .spawn(async move {
            (wait_for_wal_id(1).await, wait_for_wal_id(2).await, wait_for_wal_id(3).await)
        })
        .await
        .unwrap();
    assert_ne!(wal1, wal2);
    assert_ne!(wal1, wal3);
    assert_ne!(wal2, wal3);

    // Create two Fsync::Wal cells on Host 1 with placement token 10 (deliberately higher than
    // Host 2's default token 2 so the startup drainer's `head.token` preservation is exercised!).
    let (cell_a, cell_b) = mgr
        .spawn(async move {
            let a = calling(1, || async move {
                connect(1)
                    .await
                    .create_cell(CreateCellRequest {
                        tenant: 0,
                        cell: 0,
                        capacity: 64 << 20,
                        kind: CellKind::Disk as i32,
                        token: Some(10),
                        fsync: FsyncLevel::Wal as i32,
                        ..Default::default()
                    })
                    .await
            })
            .await
            .unwrap()
            .into_inner()
            .cell;
            let b = calling(1, || async move {
                connect(1)
                    .await
                    .create_cell(CreateCellRequest {
                        tenant: 0,
                        cell: 0,
                        capacity: 64 << 20,
                        kind: CellKind::Disk as i32,
                        token: Some(10),
                        fsync: FsyncLevel::Wal as i32,
                        ..Default::default()
                    })
                    .await
            })
            .await
            .unwrap()
            .into_inner()
            .cell;
            calling(1, || async move {
                connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: a }).await
            })
            .await
            .unwrap();
            calling(1, || async move {
                connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: b }).await
            })
            .await
            .unwrap();
            (a, b)
        })
        .await
        .unwrap();

    // Enable disk fault injection while concurrent writers hammer both cells.
    host_fs::faults::set(DISK_FAULTS);

    let acked_a: Arc<Mutex<BTreeMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let acked_b: Arc<Mutex<BTreeMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let (burst_a_tx, burst_a_rx) = futures::channel::oneshot::channel::<()>();
    let (burst_b_tx, burst_b_rx) = futures::channel::oneshot::channel::<()>();
    let (go_drain_a_tx, go_drain_a_rx) = futures::channel::oneshot::channel::<()>();
    let (go_drain_b_tx, go_drain_b_rx) = futures::channel::oneshot::channel::<()>();
    let (drained_a_tx, drained_a_rx) = futures::channel::oneshot::channel::<()>();
    let (drained_b_tx, drained_b_rx) = futures::channel::oneshot::channel::<()>();
    let (go_attach_a_tx, go_attach_a_rx) = futures::channel::oneshot::channel::<()>();
    let (go_attach_b_tx, go_attach_b_rx) = futures::channel::oneshot::channel::<()>();
    let (attached_a_tx, attached_a_rx) = futures::channel::oneshot::channel::<()>();
    let (attached_b_tx, attached_b_rx) = futures::channel::oneshot::channel::<()>();
    let (go_outage_a_tx, go_outage_a_rx) = futures::channel::oneshot::channel::<()>();
    let (go_outage_b_tx, go_outage_b_rx) = futures::channel::oneshot::channel::<()>();
    let (outage_a_tx, outage_a_rx) = futures::channel::oneshot::channel::<()>();
    let (outage_b_tx, outage_b_rx) = futures::channel::oneshot::channel::<()>();

    // Spawn two concurrent guest writers on Host 1 so commits coalesce into shared WAL group-commit
    // batches across segment rolls (including 3 x 32 KiB = 96 KiB multi-part commits in 64 KiB segs!).
    let writer_a = node(0).spawn({
        let acked = Arc::clone(&acked_a);
        let bucket = bucket.clone();
        async move {
            let g = guest().await;
            if open_cell_retrying(&g, cell_a).await {
                let mut next_seq = 1u64;
                for step in 0u64..4 {
                    let mut staged = Vec::new();
                    let count = if step == 2 { 3u64 } else { 1u64 };
                    let len = if step == 2 { 32 * 1024 } else { 4096 };
                    let mut ok = true;
                    for _ in 0..count {
                        let seq = next_seq;
                        next_seq += 1;
                        let data = wal_block(101, seq, len);
                        let ext = cladefs::ExtentId { cell: cell_a, sequence: seq };
                        if g.write(ext, 0, &data).await.is_err() {
                            ok = false;
                            break;
                        }
                        staged.push((seq, data));
                    }
                    if !ok {
                        break;
                    }
                    if g.commit(cladefs::Commit::Ordered).await.is_ok() {
                        let mut map = acked.lock().unwrap();
                        for (seq, data) in staged {
                            map.insert(seq, data);
                        }
                    } else {
                        break;
                    }
                }
            }
            let _ = burst_a_tx.send(());
            if go_drain_a_rx.await.is_err() {
                return;
            }
            // Re-open after the disk-fault burst and flush any pre-existing un-WALed local commits
            // (`wal_cold_floor`, review 899 #5305) cleanly to cold storage.
            g.close();
            let g2 = guest().await;
            assert!(
                open_cell_retrying(&g2, cell_a).await,
                "cell A reopen after burst must succeed"
            );
            g2.commit(cladefs::Commit::Uploaded).await.unwrap();
            let _ = drained_a_tx.send(());
            if go_attach_a_rx.await.is_err() {
                return;
            }
            // Attach `<C>head.wal = Some(W_1)` freshly (exercising `ChunkKind::Reset`, #5289) and
            // keep it attached until the coordinator injects `BUCKET_OUTAGE` (preventing a slow
            // peer-attach seed such as seed 156 from letting an idle cell's cold uploader finish
            // and detach before both cells enter `BUCKET_OUTAGE`).
            let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell_a };
            let mut seq = g2.next_sequence().await.unwrap();
            let mut go_outage = go_outage_a_rx;
            let mut attached_tx = Some(attached_a_tx);
            loop {
                let is_attached = tokio::select! {
                    biased;
                    res = &mut go_outage => {
                        if res.is_err() {
                            return;
                        }
                        break;
                    }
                    head = bucket_cell::head::get(&*bucket, cell_id) => {
                        head.unwrap().and_then(|h| h.wal).is_some()
                    }
                };
                if is_attached {
                    if let Some(tx) = attached_tx.take() {
                        let _ = tx.send(());
                    }
                    tokio::select! {
                        biased;
                        res = &mut go_outage => {
                            if res.is_err() {
                                return;
                            }
                            break;
                        }
                        // If the peer cell takes a full `HEAD_SPACE` window to attach (e.g. seed
                        // 156 under `Latency::NVME`), fall through after 500ms to issue a
                        // keepalive WAL commit so cold catch-up cannot detach this cell out of
                        // phase before both cells hold `head.wal` simultaneously.
                        () = madsim::time::sleep(Duration::from_millis(500)) => {}
                    }
                }
                let data = wal_block(101, seq, 4096);
                let ext = cladefs::ExtentId { cell: cell_a, sequence: seq };
                g2.write(ext, 0, &data).await.unwrap();
                g2.commit(cladefs::Commit::Ordered).await.unwrap();
                acked.lock().unwrap().insert(seq, data);
                seq += 1;
            }
            // Under 100% bucket outage, steady-state `Fsync::Wal` MUST succeed with zero bucket I/O
            // for a 3 x 32 KiB = 96 KiB multi-part commit (guaranteed un-uploaded on crash!).
            let mut staged = Vec::new();
            for _ in 0..3 {
                let data = wal_block(101, seq, 32 * 1024);
                let ext = cladefs::ExtentId { cell: cell_a, sequence: seq };
                g2.write(ext, 0, &data).await.unwrap();
                staged.push((seq, data));
                seq += 1;
            }
            g2.commit(cladefs::Commit::Ordered)
                .await
                .expect("steady-state Fsync::Wal commit must succeed during 100% bucket outage");
            {
                let mut map = acked.lock().unwrap();
                for (s, data) in staged {
                    map.insert(s, data);
                }
            }
            let _ = outage_a_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    let writer_b = node(0).spawn({
        let acked = Arc::clone(&acked_b);
        let bucket = bucket.clone();
        async move {
            let g = guest().await;
            if open_cell_retrying(&g, cell_b).await {
                let mut next_seq = 1u64;
                for step in 0u64..4 {
                    let mut staged = Vec::new();
                    let count = if step == 2 { 3u64 } else { 1u64 };
                    let len = if step == 2 { 32 * 1024 } else { 4096 };
                    let mut ok = true;
                    for _ in 0..count {
                        let seq = next_seq;
                        next_seq += 1;
                        let data = wal_block(202, seq, len);
                        let ext = cladefs::ExtentId { cell: cell_b, sequence: seq };
                        if g.write(ext, 0, &data).await.is_err() {
                            ok = false;
                            break;
                        }
                        staged.push((seq, data));
                    }
                    if !ok {
                        break;
                    }
                    if g.commit(cladefs::Commit::Ordered).await.is_ok() {
                        let mut map = acked.lock().unwrap();
                        for (seq, data) in staged {
                            map.insert(seq, data);
                        }
                    } else {
                        break;
                    }
                }
            }
            let _ = burst_b_tx.send(());
            if go_drain_b_rx.await.is_err() {
                return;
            }
            g.close();
            let g2 = guest().await;
            assert!(
                open_cell_retrying(&g2, cell_b).await,
                "cell B reopen after burst must succeed"
            );
            g2.commit(cladefs::Commit::Uploaded).await.unwrap();
            let _ = drained_b_tx.send(());
            if go_attach_b_rx.await.is_err() {
                return;
            }
            let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell_b };
            let mut seq = g2.next_sequence().await.unwrap();
            let mut go_outage = go_outage_b_rx;
            let mut attached_tx = Some(attached_b_tx);
            loop {
                let is_attached = tokio::select! {
                    biased;
                    res = &mut go_outage => {
                        if res.is_err() {
                            return;
                        }
                        break;
                    }
                    head = bucket_cell::head::get(&*bucket, cell_id) => {
                        head.unwrap().and_then(|h| h.wal).is_some()
                    }
                };
                if is_attached {
                    if let Some(tx) = attached_tx.take() {
                        let _ = tx.send(());
                    }
                    tokio::select! {
                        biased;
                        res = &mut go_outage => {
                            if res.is_err() {
                                return;
                            }
                            break;
                        }
                        // If the peer cell takes a full `HEAD_SPACE` window to attach (e.g. seed
                        // 156 under `Latency::NVME`), fall through after 500ms to issue a
                        // keepalive WAL commit so cold catch-up cannot detach this cell out of
                        // phase before both cells hold `head.wal` simultaneously.
                        () = madsim::time::sleep(Duration::from_millis(500)) => {}
                    }
                }
                let data = wal_block(202, seq, 4096);
                let ext = cladefs::ExtentId { cell: cell_b, sequence: seq };
                g2.write(ext, 0, &data).await.unwrap();
                g2.commit(cladefs::Commit::Ordered).await.unwrap();
                acked.lock().unwrap().insert(seq, data);
                seq += 1;
            }
            let mut staged = Vec::new();
            for _ in 0..3 {
                let data = wal_block(202, seq, 32 * 1024);
                let ext = cladefs::ExtentId { cell: cell_b, sequence: seq };
                g2.write(ext, 0, &data).await.unwrap();
                staged.push((seq, data));
                seq += 1;
            }
            g2.commit(cladefs::Commit::Ordered)
                .await
                .expect("steady-state Fsync::Wal commit must succeed during 100% bucket outage");
            {
                let mut map = acked.lock().unwrap();
                for (s, data) in staged {
                    map.insert(s, data);
                }
            }
            let _ = outage_b_tx.send(());
            std::future::pending::<()>().await;
        }
    });

    // Wait for both concurrent bursts (which ran under full bucket ODDS + DISK_FAULTS), then
    // heal faults, drain any pre-existing `wal_cold_floor` commits + verify clean detach, re-attach
    // `head.wal = Some(W_1)`, and inject a 100% bucket outage so both writers commit 96 KiB
    // multi-part WAL-only commits before sudden power loss.
    let _ = burst_a_rx.await;
    let _ = burst_b_rx.await;
    host_fs::faults::set(host_fs::faults::Odds::NONE);
    faults.set(bucket_cell::faults::Odds::NONE);
    let _ = go_drain_a_tx.send(());
    let _ = go_drain_b_tx.send(());
    drained_a_rx.await.unwrap();
    drained_b_rx.await.unwrap();
    wait_head_wal_cleared(&bucket, cell_a, Duration::from_secs(15)).await.unwrap();
    wait_head_wal_cleared(&bucket, cell_b, Duration::from_secs(15)).await.unwrap();
    // Advance past the prior detach's head-rewrite pacing window so both cells attach in lockstep
    // and hold `head.wal == Some(W_1)` for a full `HEAD_SPACE` window before `BUCKET_OUTAGE`.
    madsim::time::sleep(HEAD_SPACE).await;
    let _ = go_attach_a_tx.send(());
    let _ = go_attach_b_tx.send(());
    attached_a_rx.await.unwrap();
    attached_b_rx.await.unwrap();
    // Wait until both cells hold `head.wal == Some(W_1)` simultaneously, then immediately inject
    // `BUCKET_OUTAGE` and wake both writers in the same cooperative turn so neither cell detaches
    // before entering the outage phase.
    let deadline = madsim::time::Instant::now() + Duration::from_secs(15);
    loop {
        let a_head =
            bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell_a })
                .await
                .unwrap();
        let b_head =
            bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell_b })
                .await
                .unwrap();
        let a_wal = a_head.as_ref().and_then(|h| h.wal);
        let b_wal = b_head.as_ref().and_then(|h| h.wal);
        if a_wal.is_some() && b_wal.is_some() {
            break;
        }
        assert!(
            madsim::time::Instant::now() < deadline,
            "cells A and B must both hold head.wal right before BUCKET_OUTAGE \
             (a={a_wal:?} epoch={:?} acked={}, b={b_wal:?} epoch={:?} acked={})",
            a_head.as_ref().map(|h| h.epoch),
            acked_a.lock().unwrap().len(),
            b_head.as_ref().map(|h| h.epoch),
            acked_b.lock().unwrap().len(),
        );
        madsim::time::sleep(Duration::from_millis(25)).await;
    }
    faults.set(BUCKET_OUTAGE);
    let _ = go_outage_a_tx.send(());
    let _ = go_outage_b_tx.send(());
    outage_a_rx.await.unwrap();
    outage_b_rx.await.unwrap();
    assert!(!acked_a.lock().unwrap().is_empty(), "cell A acked no WAL commits");
    assert!(!acked_b.lock().unwrap().is_empty(), "cell B acked no WAL commits");

    // Verify owning Host 1's StatCell reports Fsync::Wal and wal_id == W_1 before crash.
    let wal1_before = wal1.clone();
    mgr.spawn(async move {
        let stat_a = calling(1, || async move {
            connect(1).await.stat_cell(StatCellRequest { tenant: 0, cell: cell_a }).await
        })
        .await
        .unwrap()
        .into_inner();
        assert_eq!(stat_a.fsync, FsyncLevel::Wal as i32);
        assert_eq!(stat_a.wal_id, wal1_before);
    })
    .await
    .unwrap();

    // Sudden power loss on Host 1 while writers are still open (and possibly mid-write/mid-sync)!
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer_a);
    drop(writer_b);

    // Detach crashed WAL PVC W_1 (applying power-loss sector tearing) and WIPE Host 1's JBOD!
    let pvc_w1 = host_fs::detach_crashed_volume(nodes[0].id(), &wal_dir(&roots[0]));
    host_fs::lose(nodes[0].id());

    // Restore bucket faults so Host 3 refusal and Host 2 PVC reattach recovery run under ODDS.
    faults.set(super::ODDS);

    // Foreign Host 3 (holding W_3 != W_1) must be refused takeover with FAILED_PRECONDITION
    // naming W_1.
    let wal1_expected = wal1.clone();
    mgr.spawn(async move {
        let err = take_wal_cell(3, cell_a, 20, false)
            .await
            .expect_err("foreign host must be refused WAL-held takeover");
        assert_eq!(err.code(), tonic::Code::FailedPrecondition, "unexpected status: {err}");
        assert!(
            err.message().contains(&wal1_expected),
            "WalHeld error must name {wal1_expected}, got: {}",
            err.message()
        );
    })
    .await
    .unwrap();

    // Kubernetes StatefulSet PVC reattach onto Host 2: kill Host 2, WIPE Host 2's local JBOD,
    // mount crashed PVC W_1 at Host 2's WAL dir, and boot Host 2!
    let _ = node_local::kill(nodes[1].id()).await;
    forget_daemon(nodes[1].id());
    host_fs::lose(nodes[1].id());
    host_fs::attach_volume(nodes[1].id(), &wal_dir(&roots[1]), &pvc_w1);
    node_local::start(nodes[1].id());

    // Verify Host 2 boots with W_1's persistent identity and its startup drainer automatically
    // drains BOTH cells to cold storage and clears head.wal == None even while bucket faults run!
    let wal1_on_host2 = mgr.spawn(async move { wait_for_wal_id(2).await }).await.unwrap();
    assert_eq!(wal1_on_host2, wal1, "reattached PVC must preserve persistent UUIDv7 wal_id");

    // Let drainer ride out transient bucket faults, then heal and verify both heads detach cleanly
    // with zero guest opens on Host 2.
    madsim::time::sleep(Duration::from_secs(2)).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    wait_head_wal_cleared(&bucket, cell_a, Duration::from_secs(30)).await.unwrap();
    wait_head_wal_cleared(&bucket, cell_b, Duration::from_secs(30)).await.unwrap();

    // Now foreign Host 3 takes BOTH cells cleanly and reads back every acknowledged block!
    mgr.spawn(async move {
        take_wal_cell(3, cell_a, 21, false).await.unwrap();
        take_wal_cell(3, cell_b, 21, false).await.unwrap();
    })
    .await
    .unwrap();

    let want_a = acked_a.lock().unwrap().clone();
    let want_b = acked_b.lock().unwrap().clone();
    verify_blocks(node(2), cell_a, want_a).await.unwrap();
    verify_blocks(node(2), cell_b, want_b).await.unwrap();
}

/// Board 16717: Multi-round `Fsync::Wal` attrition under MadSim with bucket faults, disk faults,
/// random mid-burst kills, same-host reboots (keeping crashed JBOD + WAL), StatefulSet PVC
/// reattachments (wiping JBOD), and cold catch-up detachment.
#[madsim::test]
async fn wal_commits_survive_attrition() {
    use madsim::rand::Rng as _;
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    let (nodes, roots) = hosts_keeping(3, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    // Create one Fsync::Wal cell on Host 1.
    let cell = mgr
        .spawn(async move {
            let cell = calling(1, || async move {
                connect(1)
                    .await
                    .create_cell(CreateCellRequest {
                        tenant: 0,
                        cell: 0,
                        capacity: 64 << 20,
                        kind: CellKind::Disk as i32,
                        token: Some(1),
                        fsync: FsyncLevel::Wal as i32,
                        ..Default::default()
                    })
                    .await
            })
            .await
            .unwrap()
            .into_inner()
            .cell;
            // Ensure the cell's bucket head is born before fault-injected kills can wipe host 1's
            // local disk (unborn cells may delay `create_taken` by 2s under `buggify!(0.2)`).
            calling(1, || async move {
                connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await
            })
            .await
            .unwrap();
            cell
        })
        .await
        .unwrap();

    let acked: Arc<Mutex<BTreeMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    // Seed one acknowledged WAL commit before starting chaotic mid-burst kills so every seed has
    // at least one durable WAL commit to verify even if all subsequent rounds are killed early.
    {
        let acked_init = Arc::clone(&acked);
        node(0)
            .spawn(async move {
                let g = guest().await;
                assert!(open_cell_retrying(&g, cell).await, "initial open must succeed");
                let seq = g.next_sequence().await.unwrap();
                let data = wal_block(299, seq, 4096);
                g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &data).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                acked_init.lock().unwrap().insert(seq, data);
                g.close();
            })
            .await
            .unwrap();
    }

    host_fs::faults::set(DISK_FAULTS);
    let mut owner_host: usize = 0; // 0-based index into nodes/roots
    let mut token: u64 = 1;

    for round in 0u64..4 {
        let h = owner_host;
        let acked_round = Arc::clone(&acked);
        let mut writer = node(h).spawn(async move {
            let g = guest().await;
            if !open_cell_retrying(&g, cell).await {
                return;
            }
            let Ok(mut next_seq) = g.next_sequence().await else {
                g.close();
                return;
            };
            for step in 0u64..4 {
                let mut staged = Vec::new();
                let count = if (round + step).is_multiple_of(3) { 3u64 } else { 1u64 };
                let len = if count > 1 { 32 * 1024 } else { 4096 };
                let mut ok = true;
                for _ in 0..count {
                    let seq = next_seq;
                    next_seq += 1;
                    let data = wal_block(300 + round, seq, len);
                    let ext = cladefs::ExtentId { cell, sequence: seq };
                    if g.write(ext, 0, &data).await.is_err() {
                        ok = false;
                        break;
                    }
                    staged.push((seq, data));
                }
                if !ok {
                    break;
                }
                if g.commit(cladefs::Commit::Ordered).await.is_ok() {
                    let mut map = acked_round.lock().unwrap();
                    for (seq, data) in staged {
                        map.insert(seq, data);
                    }
                } else {
                    break;
                }
            }
            g.close();
        });

        let wait_ms = madsim::rand::thread_rng().gen_range(20..250);
        let finished = madsim::time::timeout(Duration::from_millis(wait_ms), &mut writer).await;
        if finished.is_err() {
            // Mid-burst kill!
            let _ = node_local::kill(nodes[h].id()).await;
            forget_daemon(nodes[h].id());
            drop(writer);

            if madsim::rand::thread_rng().gen_bool(0.5) {
                // StatefulSet PVC reattach onto next host with wiped JBOD!
                let next = (h + 1) % 3;
                let pvc = host_fs::detach_crashed_volume(nodes[h].id(), &wal_dir(&roots[h]));
                host_fs::lose(nodes[h].id());
                node_local::start(nodes[h].id());

                let _ = node_local::kill(nodes[next].id()).await;
                forget_daemon(nodes[next].id());
                host_fs::lose(nodes[next].id());
                host_fs::attach_volume(nodes[next].id(), &wal_dir(&roots[next]), &pvc);
                node_local::start(nodes[next].id());

                // Wait for next host's daemon to come up; take cell on `next` (same WAL W_h!).
                token += 1;
                let next_host_num = (next + 1) as u8;
                let tok = token;
                mgr.spawn(async move {
                    let _ = wait_for_wal_id(next_host_num).await;
                    let _ = take_wal_cell(next_host_num, cell, tok, false).await;
                })
                .await
                .unwrap();
                owner_host = next;
            } else {
                // Same-host crash & reboot keeping both crashed JBOD and crashed WAL!
                node_local::start(nodes[h].id());
                let host_num = (h + 1) as u8;
                mgr.spawn(async move {
                    let _ = wait_for_wal_id(host_num).await;
                })
                .await
                .unwrap();
            }
        }
    }

    // Heal bucket + disk faults, wait for the owning host's WAL drainer/uploader to detach head.wal,
    // then take cleanly on another host and verify every single acknowledged block!
    faults.set(bucket_cell::faults::Odds::NONE);
    host_fs::faults::set(host_fs::faults::Odds::NONE);

    let owner_num = (owner_host + 1) as u8;
    let verifier = (owner_host + 1) % 3;
    let verifier_num = (verifier + 1) as u8;
    let final_token = token + 10;
    mgr.spawn(async move {
        let mut c = connect(owner_num).await;
        let _ = c.sync_cell(SyncCellRequest { tenant: 0, cell }).await;
    })
    .await
    .unwrap();

    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(30)).await.unwrap();

    mgr.spawn(async move {
        take_wal_cell(verifier_num, cell, final_token, false).await.unwrap();
    })
    .await
    .unwrap();

    let want = acked.lock().unwrap().clone();
    assert!(!want.is_empty(), "attrition run must acknowledge at least one WAL commit");
    verify_blocks(node(verifier), cell, want).await.unwrap();
}

/// Board 16717: Under GCS 1s head-rewrite spacing, `WalHeadController::maybe_detach` automatically
/// clears `<C>head.wal = None` while the cell stays open once cold uploads catch up, allowing
/// clean cross-host takeover without closing the cell first.
#[madsim::test]
async fn wal_cold_catchup_detaches_while_open_under_gcs_spacing() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults, _) = world_spaced(GCS_REWRITE_EVERY);
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let wal1 = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let cell = mgr
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell
        })
        .await
        .unwrap();

    let block1 = wal_block(77, 1, 4096);
    let (release_tx, release_rx) = futures::channel::oneshot::channel::<()>();
    let (wrote_tx, wrote_rx) = futures::channel::oneshot::channel::<()>();
    let (uploaded_tx, uploaded_rx) = futures::channel::oneshot::channel::<()>();

    let writer = node(0).spawn({
        let b1 = block1.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let ext = cladefs::ExtentId { cell, sequence: 1 };
            g.write(ext, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = wrote_tx.send(());
            // Wait until manager checked attached wal_id, then trigger cold upload while STILL OPEN!
            release_rx.await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            let _ = uploaded_tx.send(());
            // Hold the cell open while verifying automatic background detach!
            std::future::pending::<()>().await;
        }
    });

    wrote_rx.await.unwrap();
    // Right after Commit::Ordered, owning Host 1's StatCell MUST report head.wal == W_1.
    let stat_attached = mgr
        .spawn(async move {
            connect(1)
                .await
                .stat_cell(StatCellRequest { tenant: 0, cell })
                .await
                .unwrap()
                .into_inner()
        })
        .await
        .unwrap();
    assert_eq!(stat_attached.wal_id, wal1);

    let _ = release_tx.send(());
    uploaded_rx.await.unwrap();

    // Even though the guest is STILL holding the cell open, background maybe_detach respects
    // GCS_REWRITE_EVERY and clears head.wal to None!
    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(10)).await.unwrap();

    // Foreign Host 2 can now take the cell cleanly!
    mgr.spawn(async move {
        take_wal_cell(2, cell, 2, false).await.unwrap();
    })
    .await
    .unwrap();
    writer.abort();

    let mut expected = BTreeMap::new();
    expected.insert(1, block1);
    verify_blocks(node(1), cell, expected).await.unwrap();
}

/// Board 16717: Disaster-recovery `--force-drop-wal` after permanent WAL volume loss clears
/// `<C>head.wal = None` and recovers all cold-uploaded state cleanly.
#[madsim::test]
async fn wal_force_drop_recovers_after_permanent_volume_loss() {
    let _latency = WalLatencyGuard::nvme();
    const HEAD_SPACE: Duration = Duration::from_secs(5);
    const BUCKET_OUTAGE: bucket_cell::faults::Odds =
        bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE };
    let (bucket, faults, _store) = world_spaced(HEAD_SPACE);
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let wal1 = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let cell = mgr
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell
        })
        .await
        .unwrap();

    let cold_block = wal_block(88, 1, 4096);
    let attach_block = wal_block(88, 3, 4096);
    let wal_only_block = wal_block(88, 2, 4096);
    let (attached_tx, attached_rx) = futures::channel::oneshot::channel::<()>();
    let (go_outage_tx, go_outage_rx) = futures::channel::oneshot::channel::<()>();
    let (ready_tx, ready_rx) = futures::channel::oneshot::channel::<()>();
    let writer = node(0).spawn({
        let b1 = cold_block.clone();
        let b_attach = attach_block.clone();
        let b2 = wal_only_block.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            // Attach `head.wal = Some(wal1)` under `HEAD_SPACE` so the cell stays attached across
            // the outage window.
            g.write(cladefs::ExtentId { cell, sequence: 3 }, 0, &b_attach).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = attached_tx.send(());
            let _ = go_outage_rx.await;
            // Commit block 2 strictly while object storage is 100% unreachable so it is guaranteed
            // to exist ONLY in the local WAL (never uploaded to cold storage before Host 1 dies).
            g.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &b2).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    attached_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go_outage_tx.send(());
    ready_rx.await.unwrap();

    // Permanently destroy Host 1 and its WAL volume.
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer);
    host_fs::lose(nodes[0].id());
    faults.set(bucket_cell::faults::Odds::NONE);

    // Normal foreign take is refused with WalHeld; force_drop_wal succeeds and clears head.wal.
    let wal1_copy = wal1.clone();
    mgr.spawn(async move {
        let err = take_wal_cell(2, cell, 2, false).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains(&wal1_copy));

        take_wal_cell(2, cell, 2, true).await.unwrap();
        let stat = connect(2)
            .await
            .stat_cell(StatCellRequest { tenant: 0, cell })
            .await
            .unwrap()
            .into_inner();
        assert!(stat.wal_id.is_empty(), "force_drop_wal must clear head.wal");
    })
    .await
    .unwrap();

    // Cold-uploaded block 1 survives; permanently-lost WAL-only block 2 is absent (ENOENT).
    node(1)
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            assert_eq!(
                g.read(cladefs::ExtentId { cell, sequence: 1 }, 0, 4096).await.unwrap(),
                cold_block
            );
            assert_eq!(
                g.read(cladefs::ExtentId { cell, sequence: 2 }, 0, 4096).await,
                Err(cladefs::Errno::ENOENT)
            );
            g.close();
        })
        .await
        .unwrap();
}

/// Stalling the POSIX WAL volume (`host_fs::faults::stall_disk` on `wal_dir`) blocks `Fsync::Wal`
/// commits inside `host_fs::aio` until `unstall_disk` is called, while a non-WAL `Fsync::Ordered`
/// cell on the same host continues committing and serving reads uninterrupted.
#[madsim::test]
async fn wal_stalled_disk_blocks_wal_commits_without_stalling_non_wal_cell() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let (wal_cell, ordered_cell) = mgr
        .spawn(async move {
            let _ = wait_for_wal_id(1).await;
            let wal_cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            let ordered_cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            (wal_cell, ordered_cell)
        })
        .await
        .unwrap();

    // Keep the WAL guest open across both writes so `stall_disk` is applied strictly after
    // `write(seq 2)` has finished and only `g.commit(Commit::Ordered)` runs under the stall
    // (review 971 #5500).
    let block1 = wal_block(55, 1, 4096);
    let block2 = wal_block(55, 2, 4096);
    let (ready_tx, ready_rx) = futures::channel::oneshot::channel::<()>();
    let (go_commit_tx, go_commit_rx) = futures::channel::oneshot::channel::<()>();
    let (commit_done_tx, mut commit_done_rx) = futures::channel::oneshot::channel::<()>();
    let wal_task = node.spawn({
        let b1 = block1.clone();
        let b2 = block2.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: wal_cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell: wal_cell, sequence: 1 }, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.write(cladefs::ExtentId { cell: wal_cell, sequence: 2 }, 0, &b2).await.unwrap();
            let _ = ready_tx.send(());
            go_commit_rx.await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = commit_done_tx.send(());
            g.close();
        }
    });

    ready_rx.await.unwrap();

    // Stall ONLY the WAL volume mount on Host 1 right before the WAL commit begins.
    let wal_mount = wal_dir(&roots[0]);
    host_fs::faults::stall_disk(nodes[0].id(), &wal_mount);
    let _ = go_commit_tx.send(());

    madsim::time::sleep(Duration::from_millis(100)).await;
    assert!(
        commit_done_rx.try_recv().unwrap().is_none(),
        "Fsync::Wal commit must stay blocked while its WAL mount is stalled"
    );

    // Non-WAL cell on the same host continues committing and serving reads without stalling.
    let ordered_block = wal_block(66, 1, 4096);
    node.spawn({
        let b = ordered_block.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: ordered_cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell: ordered_cell, sequence: 1 }, 0, &b).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            assert_eq!(
                g.read(cladefs::ExtentId { cell: ordered_cell, sequence: 1 }, 0, 4096)
                    .await
                    .unwrap(),
                b
            );
            g.close();
        }
    })
    .await
    .unwrap();

    assert!(
        commit_done_rx.try_recv().unwrap().is_none(),
        "Fsync::Wal commit must remain stalled until unstall_disk is called"
    );

    // Releasing the WAL mount stall completes the queued commit cleanly.
    host_fs::faults::unstall_disk(nodes[0].id(), &wal_mount);
    commit_done_rx.await.unwrap();
    wal_task.await.unwrap();

    let mut expected = BTreeMap::new();
    expected.insert(1, block1);
    expected.insert(2, block2);
    verify_blocks(node, wal_cell, expected).await.unwrap();
}

/// Regression for review 971 #5499: cancelling `OsWalStore::create_segment` during MadSim's
/// post-`rename` latency sleep (after the simulated rename already moved the popped `prealloc-*`
/// spare to `seg-<seq>.wal`) must NOT requeue the moved spare path into `self.spares`.
#[madsim::test]
async fn wal_cancelled_rename_does_not_requeue_consumed_spare() {
    use local_cell::posix_wal::format::{PredecessorInfo, SECTOR_SIZE, SegmentHeader};
    use local_cell::posix_wal::{FORMAT, OsWalStore, WalStore as _};
    use std::path::PathBuf;

    let _latency = WalLatencyGuard::nvme();
    let handle = madsim::runtime::Handle::current();
    let node = handle
        .create_node()
        .name("wal-cancel-rename")
        .ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 1)))
        .build();
    let node_id = node.id();

    node.spawn(async move {
        let dir = PathBuf::from("/wal-cancel");
        let store = Arc::new(OsWalStore::open(&dir).await.unwrap());
        let seg_bytes = 64 * 1024;
        store.replenish_spares(seg_bytes, 1).await.unwrap();

        // Make metadata ops (including `rename`) sleep 50ms post-mutation so we can reliably
        // cancel `create_segment` after `rename` moved the spare to `seg-2.wal` and before the
        // `blocking_async` future returns.
        host_fs::faults::set_latency(host_fs::faults::Latency {
            pre_us: (0, 0),
            pre_yield: false,
            read_us: (0, 0),
            write_us: (0, 0),
            sync_us: (0, 0),
            meta_us: (50_000, 50_000),
        });

        let wal_id = [0x42u8; 16];
        let hdr = SegmentHeader {
            version: FORMAT.current,
            sector_size: SECTOR_SIZE as u32,
            wal_id,
            segment_seq: 2,
            segment_bytes: seg_bytes,
            predecessor: PredecessorInfo::default(),
            flags: 0,
        };
        let store_bg = Arc::clone(&store);
        let create_task =
            madsim::task::spawn(async move { store_bg.create_segment(2, seg_bytes, hdr).await });

        // Poll without latency-affected aio calls (direct `may_block` check on simulated FS)
        // until `rename` has actually created `seg-00000000000000000002.wal`, then abort while
        // `rename`'s 50ms post-op sleep is still pending.
        let dest = dir.join("seg-00000000000000000002.wal");
        let deadline = madsim::time::Instant::now() + Duration::from_secs(5);
        loop {
            if host_fs::may_block(|| host_fs::exists(&dest).unwrap()) {
                break;
            }
            assert!(
                madsim::time::Instant::now() < deadline,
                "timed out waiting for simulated rename to publish {dest:?}"
            );
            madsim::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !create_task.is_finished(),
            "create_segment must still be in post-rename sleep when cancelled"
        );
        create_task.abort();
        let _ = create_task.await;

        host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
        // If `SpareReservation::drop` had requeued the already-moved `prealloc-*` path,
        // `replenish_spares(seg_bytes, 1)` would see `len() == 1` and allocate nothing!
        store.replenish_spares(seg_bytes, 1).await.unwrap();

        let mut spares_on_disk = 0usize;
        let mut entries = host_fs::aio::read_dir(&dir).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            if entry.file_name().to_string_lossy().starts_with("prealloc-") {
                spares_on_disk += 1;
            }
        }
        assert_eq!(
            spares_on_disk, 1,
            "replenish_spares must allocate a real spare on disk after post-rename cancel (node {node_id})"
        );
    })
    .await
    .unwrap();
}

/// Focused WAL crash + foreign-takeover scenario used by negative rule searches (`_needs_`):
/// Host 1 acks `Commit::Ordered` (`Fsync::Wal`), crashes with JBOD wiped, and foreign Host 2
/// attempts takeover (which MUST be refused; if a disabled rule lets Host 2 steal the cell,
/// reading back the acknowledged block detects the data loss).
async fn wal_foreign_takeover_check() -> Result<(), VerifyError> {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let cell = mgr
        .spawn(async move {
            let _ = wait_for_wal_id(1).await;
            let _ = wait_for_wal_id(2).await;
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell
        })
        .await
        .unwrap();

    let block = wal_block(99, 1, 4096);
    let (acked_tx, acked_rx) = futures::channel::oneshot::channel::<()>();
    let writer = node(0).spawn({
        let b = block.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = acked_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    acked_rx.await.unwrap();

    // Crash Host 1 and keep its WAL PVC intact (detached).
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer);
    let _pvc = host_fs::detach_crashed_volume(nodes[0].id(), &wal_dir(&roots[0]));
    host_fs::lose(nodes[0].id());

    // Foreign Host 2 attempts takeover WITHOUT force_drop_wal.
    let stolen =
        mgr.spawn(async move { take_wal_cell(2, cell, 2, false).await.is_ok() }).await.unwrap();
    if stolen {
        let mut want = BTreeMap::new();
        want.insert(1, block);
        verify_blocks(node(1), cell, want).await?;
    }
    Ok(())
}

/// Focused crash-during-recovery scenario used by `wal_needs_preserve_wal_on_take`:
/// Host 1 acks `Commit::Ordered`, crashes; PVC W_1 reattaches to Host 2; Host 2 boots and its
/// drainer performs `head::take` (advancing `head.epoch` from 1 to 2); we kill Host 2 immediately
/// as `head.epoch >= 2` BEFORE cold segment upload finishes. With `wal_preserve_on_take = false`,
/// Host 2 cleared `head.wal = None` on take, letting foreign Host 3 steal the cell and lose the
/// acknowledged commit!
async fn wal_crash_during_recovery_check() -> Result<(), VerifyError> {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(3, &bucket, Kept::wal());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let cell = mgr
        .spawn(async move {
            let _ = wait_for_wal_id(1).await;
            let _ = wait_for_wal_id(2).await;
            let _ = wait_for_wal_id(3).await;
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell
        })
        .await
        .unwrap();

    let block = wal_block(123, 1, 4096);
    let (acked_tx, acked_rx) = futures::channel::oneshot::channel::<()>();
    let writer = node(0).spawn({
        let b = block.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = acked_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    acked_rx.await.unwrap();

    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let pre_take_epoch = bucket_cell::head::get(&*bucket, cell_id).await.unwrap().unwrap().epoch;

    // Crash Host 1 and move PVC W_1 to Host 2.
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer);
    let pvc = host_fs::detach_crashed_volume(nodes[0].id(), &wal_dir(&roots[0]));
    host_fs::lose(nodes[0].id());

    let _ = node_local::kill(nodes[1].id()).await;
    forget_daemon(nodes[1].id());
    host_fs::lose(nodes[1].id());
    host_fs::attach_volume(nodes[1].id(), &wal_dir(&roots[1]), &pvc);
    node_local::start(nodes[1].id());

    // Poll every 100us (faster than SCHEDULED_EVERY=200us) and kill Host 2 the instant its
    // drainer's `head::take` lands (`epoch > pre_take_epoch`) before cold upload finishes!
    for _ in 0..50_000 {
        if let Ok(Some(h)) = bucket_cell::head::get(&*bucket, cell_id).await
            && h.epoch > pre_take_epoch
        {
            break;
        }
        madsim::time::sleep(Duration::from_micros(100)).await;
    }
    let _ = node_local::kill(nodes[1].id()).await;
    forget_daemon(nodes[1].id());

    let stolen =
        mgr.spawn(async move { take_wal_cell(3, cell, 3, false).await.is_ok() }).await.unwrap();
    if stolen {
        let mut want = BTreeMap::new();
        want.insert(1, block);
        verify_blocks(node(2), cell, want).await?;
    }
    Ok(())
}

fn wal_needed<F, Fut>(name: &str, off: fn(), scenario: F, seeds: u64)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<(), VerifyError>>,
{
    if let Ok(seed) = std::env::var(SEARCH_SEED) {
        off();
        let seed: u64 = seed.parse().expect("a search's seed is a number");
        let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
        let run =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(scenario())));
        match run {
            Ok(Err(VerifyError::Lost(lost))) => println!("{LOST}{lost}"),
            Ok(Err(VerifyError::Harness(err))) => {
                // Inconclusive harness failure: do NOT emit `{LOST}` so the rule search keeps
                // searching for a genuine missing/corrupt data witness (review 916 #5366).
                eprintln!("seed {seed} inconclusive harness failure: {err}");
            }
            Ok(Ok(())) => {}
            Err(panic) => std::panic::resume_unwind(panic),
        }
        return;
    }
    let binary = std::env::current_exe().unwrap();
    let found = (1..=seeds).find_map(|seed| {
        let said = searched(&binary, name, seed, SEARCH_SEED_TIME)?;
        let (_, lost) = said.split_once(LOST)?;
        let lost = lost.lines().next().unwrap_or_default();
        Some((seed, lost.to_owned()))
    });
    let (seed, lost) =
        found.unwrap_or_else(|| panic!("no seed of {seeds} for {name} detected expected WAL loss"));
    eprintln!("seed {seed} lost: {lost}");
}

#[test]
fn wal_needs_refuse_foreign_wal() {
    wal_needed(
        &test_path(module_path!(), "wal_needs_refuse_foreign_wal"),
        || {
            bucket_cell::set_rules(bucket_cell::Rules {
                wal_refuse_foreign: false,
                ..bucket_cell::Rules::ALL
            })
        },
        wal_foreign_takeover_check,
        16,
    );
}

#[test]
fn wal_needs_cas_before_ack() {
    wal_needed(
        &test_path(module_path!(), "wal_needs_cas_before_ack"),
        || {
            bucket_cell::set_rules(bucket_cell::Rules {
                wal_cas_before_ack: false,
                ..bucket_cell::Rules::ALL
            })
        },
        wal_foreign_takeover_check,
        16,
    );
}

#[test]
fn wal_needs_preserve_wal_on_take() {
    wal_needed(
        &test_path(module_path!(), "wal_needs_preserve_wal_on_take"),
        || {
            bucket_cell::set_rules(bucket_cell::Rules {
                wal_preserve_on_take: false,
                ..bucket_cell::Rules::ALL
            })
        },
        wal_crash_during_recovery_check,
        32,
    );
}

/// Verifies `Fsync::Ordered` on the daemon's auto-local `<disks[0]>/wal` (when `[wal].dir` is NOT
/// configured):
/// 1. `GetStatsResponse.wal_id` stays empty and `FsyncLevel::Wal` is refused with `ENOTSUP`.
/// 2. Background 50ms `flush_behind` group-commits `Ordered` commits to `<disks[0]>/wal` without
///    attaching `<C>head.wal`, and same-host crash + restart recovers them.
/// 3. Foreign Host 2 can immediately take the `Ordered` cell (no `force_drop_wal`), commit new
///    data, and when Host 1 restarts its stale prior-epoch WAL entry is discarded cleanly.
#[madsim::test]
async fn ordered_auto_local_wal_crash_recovery_and_foreign_takeover() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    // Default hosts (`Kept::NONE`) have NO `[wal].dir` configured — boot auto-opens `<disks[0]>/wal`.
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::NONE);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    async fn wait_host_ready(host: u8) -> String {
        for _ in 0..100 {
            let mut client = connect(host).await;
            if let Ok(resp) = client
                .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
            {
                return resp.into_inner().wal_id;
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("host {host} did not become ready");
    }

    // Wait for both hosts to boot and verify auto-local WAL does NOT expose `wal_id` or unlock
    // `FSYNC_LEVEL_WAL`.
    let cell = mgr
        .spawn(async move {
            let wal_id = wait_host_ready(1).await;
            let _ = wait_host_ready(2).await;
            assert!(
                wal_id.is_empty(),
                "auto-local WAL must not advertise wal_id in GetStats: {wal_id:?}"
            );
            let err = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::FailedPrecondition, "got: {err}");

            let cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            // Birth `<C>head` in the bucket before injecting `BUCKET_OUTAGE`.
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();

    const BUCKET_OUTAGE: bucket_cell::faults::Odds =
        bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE };

    // Open `cell` while the bucket is reachable, then black-hole the bucket so commit 1 is
    // persisted ONLY in Host 1's auto-local WAL.
    let b1 = wal_block(7, 1, 4096);
    let (opened_tx, opened_rx) = futures::channel::oneshot::channel::<()>();
    let (go_tx, go_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
    let writer = node(0).spawn({
        let b1 = b1.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let _ = opened_tx.send(());
            go_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = done_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    opened_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go_tx.send(());
    done_rx.await.unwrap();
    // Wait for the 50ms `flush_behind` tick to sync commit 1 to `<disks[0]>/wal`.
    madsim::time::sleep(Duration::from_millis(250)).await;

    // Crash Host 1 (without wiping its local disk / auto-local WAL), restore bucket, restart Host 1.
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer);
    faults.set(bucket_cell::faults::Odds::NONE);
    let head =
        bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
            .await
            .unwrap()
            .unwrap();
    assert_eq!(head.wal, None, "Ordered commit must never attach <C>head.wal");

    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        let _ = wait_host_ready(1).await;
    })
    .await
    .unwrap();
    // Review 1040 #5683: even BEFORE any VM reopens `cell`, the boot drainer must locally replay
    // and frame the matching-epoch Ordered WAL commits and release `cell` from `<disks[0]>/wal`
    // (without taking `<C>head` or bumping `head.epoch`) so FIFO WAL reclamation never stalls.
    let head_epoch_before_drain = head.epoch;
    let cid = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let mut drained = false;
    for _ in 0..100 {
        if let Some(daemon) = crate::daemon_on(nodes[0].id())
            && let Some(wal) = daemon.wal()
            && !wal.has_recovered(cid)
        {
            drained = true;
            break;
        }
        madsim::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        drained,
        "boot drainer must locally frame and release matching-epoch Ordered WAL entries even \
         before the cell is reopened"
    );
    let head_after_drain =
        bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        head_after_drain.epoch, head_epoch_before_drain,
        "boot drainer must not bump <C>head.epoch when locally framing Ordered WAL entries"
    );
    let mut want = BTreeMap::new();
    want.insert(1, b1.clone());
    verify_blocks(node(0), cell, want.clone()).await.unwrap();
    // Upload commit 1 to cold storage before phase 2 crashes Host 1 and hands off to foreign
    // Host 2 (which recovers from the bucket, not Host 1's local disk).
    mgr.spawn(async move {
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
    })
    .await
    .unwrap();

    // Open `cell` while the bucket is reachable, then black-hole the bucket and write commit 2 on
    // Host 1, let 50ms WAL flush run, crash Host 1, and immediately take over on foreign Host 2
    // (must succeed without `force_drop_wal`).
    let b2_stale = wal_block(8, 2, 4096);
    let (opened2_tx, opened2_rx) = futures::channel::oneshot::channel::<()>();
    let (go2_tx, go2_rx) = futures::channel::oneshot::channel::<()>();
    let (done2_tx, done2_rx) = futures::channel::oneshot::channel::<()>();
    let writer2 = node(0).spawn({
        let b2 = b2_stale.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let _ = opened2_tx.send(());
            go2_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &b2).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = done2_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    opened2_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go2_tx.send(());
    done2_rx.await.unwrap();
    madsim::time::sleep(Duration::from_millis(250)).await;
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer2);
    faults.set(bucket_cell::faults::Odds::NONE);

    // Foreign Host 2 takes the cell immediately with `force_drop_wal = false` and commits block 3.
    let b3_foreign = wal_block(9, 3, 4096);
    mgr.spawn(async move {
        connect(2)
            .await
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(2),
                fsync: FsyncLevel::Ordered as i32,
                ..Default::default()
            })
            .await
            .expect("foreign Host 2 must immediately take Ordered cell without force_drop_wal");
    })
    .await
    .unwrap();
    node(1)
        .spawn({
            let b3 = b3_foreign.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 3 }, 0, &b3).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
            }
        })
        .await
        .unwrap();

    // Restart Host 1: its startup drainer / reopen must discard the stale prior-epoch WAL entry
    // (`b2_stale`) without resurrecting it, and Host 1 must observe Host 2's `b3_foreign`.
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        let _ = wait_host_ready(1).await;
    })
    .await
    .unwrap();
    madsim::time::sleep(Duration::from_millis(500)).await;
    mgr.spawn(async move {
        let mut client = connect(1).await;
        client.drop_cell(DropCellRequest { tenant: 0, cell }).await.unwrap();
        client
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(3),
                fsync: FsyncLevel::Ordered as i32,
                ..Default::default()
            })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    let mut want_final = BTreeMap::new();
    want_final.insert(1, b1);
    want_final.insert(3, b3_foreign);
    verify_blocks(node(0), cell, want_final).await.unwrap();
    // Confirm the stale prior-epoch block (`sequence = 2`) was NOT resurrected.
    node(0)
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let err = g.read(cladefs::ExtentId { cell, sequence: 2 }, 0, 4096).await.unwrap_err();
            assert_eq!(err, cladefs::Errno::ENOENT, "stale Ordered WAL block must not resurrect");
            g.close();
        })
        .await
        .unwrap();
}

/// Review 1040 #5683/#5684: during a bucket outage, an `Fsync::Ordered` cell on the bounded
/// auto-local `<disks[0]>/wal` releases WAL entries via local framing (`local_durable`) rather
/// than waiting on cold object-storage acks, keeping WAL usage bounded without stalling and
/// preserving every flushed commit across a crash.
#[madsim::test]
async fn ordered_auto_local_wal_releases_on_local_durable_during_bucket_outage() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(1, &bucket, Kept::NONE);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let cell = mgr
        .spawn(async move {
            for _ in 0..100 {
                let mut c = connect(1).await;
                if c.get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                    .await
                    .is_ok()
                {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            let cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            // Birth `<C>head` in the bucket before injecting `BUCKET_OUTAGE`.
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();

    const BUCKET_OUTAGE: bucket_cell::faults::Odds =
        bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE };

    // Open `cell` while reachable, then black-hole the bucket completely and flush 8 × 32 KiB
    // commits (256 KiB total, rolling multiple 64 KiB MadSim WAL segments) via the 50ms background
    // flush tick while cold_acked stays 0.
    let mut want = BTreeMap::new();
    for seq in 1..=8u64 {
        want.insert(seq, wal_block(90 + seq, seq, 32 * 1024));
    }
    let want_write = want.clone();
    let (opened_tx, opened_rx) = futures::channel::oneshot::channel::<()>();
    let (go_tx, go_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
    let writer = node().spawn(async move {
        let g = guest().await;
        g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
        let _ = opened_tx.send(());
        go_rx.await.unwrap();
        for (seq, data) in want_write {
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &data).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_millis(120)).await;
        }
        let _ = done_tx.send(());
        std::future::pending::<()>().await;
    });
    opened_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go_tx.send(());
    done_rx.await.unwrap();
    let daemon = crate::daemon_on(nodes[0].id()).expect("daemon live");
    let wal = daemon.wal().expect("auto-local WAL open");
    let max = wal.max_bytes().expect("auto-local WAL must have a bounded max_bytes");
    assert_eq!(
        max,
        2 * local_cell::posix_wal::MIN_SEGMENT_BYTES,
        "MadSim auto-local WAL max_bytes must be 128 KiB so 256 KiB of outage commits triggers \
         real budget pressure and local-framing release (review 1041 #5690)"
    );
    // If the final commit crossed the soft `max_bytes` admission threshold, wait briefly for the
    // woken uploader to locally frame and release its WAL segments back within budget.
    for _ in 0..20 {
        if wal.budget_used_bytes() <= max {
            break;
        }
        madsim::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        wal.budget_used_bytes() <= max,
        "Ordered WAL must stay within max_bytes during bucket outage (used={}, max={max})",
        wal.budget_used_bytes()
    );

    // Crash Host 1, restore bucket, restart Host 1, and verify all 8 flushed commits survived.
    let _ = node_local::kill(nodes[0].id()).await;
    forget_daemon(nodes[0].id());
    drop(writer);
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        for _ in 0..100 {
            let mut c = connect(1).await;
            if c.get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
                .is_ok()
            {
                break;
            }
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    verify_blocks(node(), cell, want).await.unwrap();
}
