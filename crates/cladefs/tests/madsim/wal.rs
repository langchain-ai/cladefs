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
    DISK_FAULTS, Kept, LOST, SEARCH_SEED, SEARCH_SEED_TIME, block_of, calling, connect, guest,
    hosts_keeping, kill_down, manager, searched, test_path, wal_dir, world, world_spaced,
};
use bucket_cell::object_bucket::{GCS_REWRITE_EVERY, RoutedBucket};
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, DiskHealthMode, DiskPlacementMode, DropCellRequest, FsyncLevel,
    GetStatsRequest, ListDisksRequest, SetDiskGovernanceRequest, StatCellRequest, SyncCellRequest,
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
    let (nodes, roots) = hosts_keeping(3, &bucket, Kept::wal().with_wal_detach_idle_secs(2));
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
    kill_down(nodes[0].id()).await;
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
    kill_down(nodes[1].id()).await;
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
            kill_down(nodes[h].id()).await;
            drop(writer);

            if madsim::rand::thread_rng().gen_bool(0.5) {
                // StatefulSet PVC reattach onto next host with wiped JBOD!
                let next = (h + 1) % 3;
                let pvc = host_fs::detach_crashed_volume(nodes[h].id(), &wal_dir(&roots[h]));
                host_fs::lose(nodes[h].id());
                node_local::start(nodes[h].id());

                kill_down(nodes[next].id()).await;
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
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::wal().with_wal_detach_idle_secs(2));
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
    kill_down(nodes[0].id()).await;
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
    kill_down(nodes[0].id()).await;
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
    kill_down(nodes[0].id()).await;
    drop(writer);
    let pvc = host_fs::detach_crashed_volume(nodes[0].id(), &wal_dir(&roots[0]));
    host_fs::lose(nodes[0].id());

    kill_down(nodes[1].id()).await;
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
    kill_down(nodes[1].id()).await;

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

/// Verifies default per-disk `<disk>/wal` (when `[wal].dir` is NOT configured, board 16996):
/// 1. `GetStatsResponse` advertises the disk's persistent `wal_id` (and `wal_ids`), `ListDisks`
///    reports the same `wal_id`, and `FsyncLevel::Wal` works out of the box.
/// 2. Background 50ms `flush_behind` group-commits `Ordered` commits to `<disk>/wal` without
///    attaching `<C>head.wal`, and same-host crash + restart recovers them.
/// 3. Foreign Host 2 can immediately take the `Ordered` cell (no `force_drop_wal`), commit new
///    data, and when Host 1 restarts its stale prior-epoch WAL entry is discarded cleanly.
#[madsim::test]
async fn ordered_auto_local_wal_crash_recovery_and_foreign_takeover() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    // Default hosts (`Kept::NONE`) have NO `[wal].dir` configured — boot opens per-disk `<disk>/wal`.
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::NONE);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    async fn wait_host_ready(host: u8) -> (String, Vec<String>) {
        for _ in 0..100 {
            let mut client = connect(host).await;
            if let Ok(resp) = client
                .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
            {
                let inner = resp.into_inner();
                return (inner.wal_id, inner.wal_ids);
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("host {host} did not become ready");
    }

    // Wait for both hosts to boot and verify default per-disk WAL advertises its UUIDv7 in
    // `GetStats` + `ListDisks` and unlocks `FSYNC_LEVEL_WAL` out of the box.
    let cell = mgr
        .spawn(async move {
            let (wal_id, wal_ids) = wait_host_ready(1).await;
            let (wal2_id, _) = wait_host_ready(2).await;
            assert!(!wal_id.is_empty(), "default per-disk WAL must advertise wal_id in GetStats");
            assert_eq!(wal_ids, vec![wal_id.clone()]);
            assert_ne!(wal_id, wal2_id, "distinct hosts must mint distinct WAL UUIDv7s");
            let disks =
                connect(1).await.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
            assert_eq!(disks.len(), 1);
            assert_eq!(disks[0].wal_id, wal_id);
            assert!(disks[0].wal_max_bytes > 0);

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
                .expect("default per-disk WAL must allow FSYNC_LEVEL_WAL out of the box")
                .into_inner()
                .cell;
            connect(1)
                .await
                .drop_cell(DropCellRequest { tenant: 0, cell: wal_cell })
                .await
                .unwrap();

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
    kill_down(nodes[0].id()).await;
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
    kill_down(nodes[0].id()).await;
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
    kill_down(nodes[0].id()).await;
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

/// Commits blocks on `g` until `<cell>head.wal` is set in `bucket`, returning the next unused
/// sequence number. A single `Fsync::Wal` commit may legally return early without setting
/// `head.wal` if the background cold uploader finishes and acknowledges that epoch first
/// (`cold_acked >= through` in `upload.rs`); retrying ensures an attached `head.wal` before
/// checking `StatCell.wal_id` or entering a 100% bucket outage.
async fn ensure_head_wal_attached(
    g: &cladefs::cladefsd::guest::Guest,
    bucket: &Arc<RoutedBucket>,
    cell: u64,
    tag: u64,
    mut seq: u64,
    first_block: Option<&[u8]>,
) -> u64 {
    let cid = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let mut first = first_block;
    for _ in 0..8 {
        let data = match first.take() {
            Some(buf) => buf.to_vec(),
            None => wal_block(tag, seq, 4096),
        };
        g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &data).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        seq += 1;
        if bucket_cell::head::get(&**bucket, cid).await.unwrap().and_then(|h| h.wal).is_some() {
            return seq;
        }
    }
    panic!("cell {cell} did not attach head.wal after 8 commits");
}

/// Board 16996: Multi-disk JBOD host with one independent `PosixWal` per disk (`<disk0>/wal` and
/// `<disk1>/wal`):
/// 1. `ListDisks`, `GetStats.wal_ids`, and `/metrics` advertise distinct per-disk WAL UUIDv7s and
///    per-disk WAL accounting (`cladefsd_wal_info{disk=...}`, `cladefsd_host_disk_wal_bytes`).
/// 2. Cells placed on `disk-0` and `disk-1` attach to their own disk's WAL (`W_0` vs `W_1`).
/// 3. Stalling `<disk0>/wal` blocks `disk-0`'s `Fsync::Wal` commit while `disk-1`'s `Fsync::Wal`
///    commits continue succeeding immediately with zero cross-disk head-of-line blocking.
/// 4. Under simulated NVMe per-disk `fdatasync` latency, staggered concurrent commits across 2
///    disks complete strictly faster with 2 per-disk WALs than with 1 shared `[wal].dir`.
#[madsim::test]
async fn multi_disk_per_disk_wals_isolation_and_parallel_speedup() {
    let _latency = WalLatencyGuard::nvme();
    // 10s head-rewrite spacing exceeds max `buggify::hold` + upload retry jitter so neither cell
    // prematurely detaches `head.wal` between warmup commits and `StatCell` / timed benchmark start.
    let (bucket, faults, _) = world_spaced(Duration::from_secs(10));
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::multi_disk(1).with_wal_max_bytes(4 << 20));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    // 1. Verify two distinct per-disk WALs are opened and advertised across ListDisks & GetStats.
    let (w0, w1, cell0, cell1) = mgr
        .spawn(async move {
            let mut stats = None;
            for _ in 0..100 {
                let mut c = connect(1).await;
                if let Ok(resp) =
                    c.get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() }).await
                {
                    let inner = resp.into_inner();
                    if inner.wal_ids.len() == 2 {
                        stats = Some(inner);
                        break;
                    }
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            let stats = stats.expect("2-disk host must advertise 2 wal_ids");
            let mut c = connect(1).await;
            let disks = c.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
            assert_eq!(disks.len(), 2);
            let d0 = disks.iter().find(|d| d.id == "disk-0").unwrap();
            let d1 = disks.iter().find(|d| d.id == "disk-1").unwrap();
            assert!(!d0.wal_id.is_empty() && !d1.wal_id.is_empty());
            assert_ne!(d0.wal_id, d1.wal_id, "each disk must open an independent WAL UUIDv7");
            assert_eq!(stats.wal_id, d0.wal_id);
            assert_eq!(stats.wal_ids, vec![d0.wal_id.clone(), d1.wal_id.clone()]);

            // Deterministically place cell0 on disk-0 and cell1 on disk-1 via placement policy.
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let cell0 = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: None,
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementReadWrite as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let cell1 = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: None,
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementReadWrite as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            // Birth both heads before writers attach `head.wal` so `buggify::hold` on head birth
            // cannot skew one cell's attachment far behind the other.
            c.sync_cell(SyncCellRequest { tenant: 0, cell: cell0 }).await.unwrap();
            c.sync_cell(SyncCellRequest { tenant: 0, cell: cell1 }).await.unwrap();
            (d0.wal_id.clone(), d1.wal_id.clone(), cell0, cell1)
        })
        .await
        .unwrap();

    // Verify Prometheus /metrics exports per-disk WAL labels and HostDisk WAL accounting.
    let daemon = crate::daemon_on(nodes[0].id()).expect("host 1 daemon");
    let metrics = daemon.metrics();
    assert!(
        metrics.contains(&format!("cladefsd_wal_info{{disk=\"disk-0\",wal_id=\"{w0}\"}} 1")),
        "missing disk-0 wal_info in metrics:\n{metrics}"
    );
    assert!(
        metrics.contains(&format!("cladefsd_wal_info{{disk=\"disk-1\",wal_id=\"{w1}\"}} 1")),
        "missing disk-1 wal_info in metrics:\n{metrics}"
    );
    assert!(metrics.contains("cladefsd_wal_used_bytes{disk=\"disk-0\"}"));
    assert!(metrics.contains("cladefsd_wal_used_bytes{disk=\"disk-1\"}"));
    assert!(metrics.contains("cladefsd_host_disk_wal_bytes"));

    // 2. Commit once on each cell and verify each cell attaches to its own disk's WAL UUIDv7.
    let (done0_tx, done0_rx) = tokio::sync::oneshot::channel::<()>();
    let (done1_tx, done1_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_stall_tx, go_stall_rx) = tokio::sync::oneshot::channel::<()>();
    let (stall_commit_tx, mut stall_commit_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_disk1_tx, go_disk1_rx) = tokio::sync::oneshot::channel::<()>();
    let (disk1_ok_tx, disk1_ok_rx) = tokio::sync::oneshot::channel::<()>();

    let b_w0 = Arc::clone(&bucket);
    let writer0 = node().spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell0).await);
        let next = ensure_head_wal_attached(&g, &b_w0, cell0, 1, 1, None).await;
        let _ = done0_tx.send(());
        go_stall_rx.await.unwrap();
        // This commit must stall while <disk0>/wal is stalled, then succeed after unstall.
        g.write(cladefs::ExtentId { cell: cell0, sequence: next }, 0, &wal_block(1, next, 4096))
            .await
            .unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        let _ = stall_commit_tx.send(());
    });
    let b_w1 = Arc::clone(&bucket);
    let writer1 = node().spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell1).await);
        let next = ensure_head_wal_attached(&g, &b_w1, cell1, 2, 1, None).await;
        let _ = done1_tx.send(());
        go_disk1_rx.await.unwrap();
        // While <disk0>/wal is stalled, disk-1's independent WAL MUST still commit immediately.
        for seq in next..next + 5 {
            g.write(cladefs::ExtentId { cell: cell1, sequence: seq }, 0, &wal_block(2, seq, 4096))
                .await
                .unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
        }
        let _ = disk1_ok_tx.send(());
    });

    done0_rx.await.unwrap();
    done1_rx.await.unwrap();
    let (w0_chk, w1_chk) = (w0.clone(), w1.clone());
    mgr.spawn(async move {
        let mut c = connect(1).await;
        let s0 =
            c.stat_cell(StatCellRequest { tenant: 0, cell: cell0 }).await.unwrap().into_inner();
        let s1 =
            c.stat_cell(StatCellRequest { tenant: 0, cell: cell1 }).await.unwrap().into_inner();
        assert_eq!(s0.wal_id, w0_chk, "cell0 on disk-0 must attach to disk-0 WAL");
        assert_eq!(s1.wal_id, w1_chk, "cell1 on disk-1 must attach to disk-1 WAL");
    })
    .await
    .unwrap();

    // 3. Stall ONLY disk-0's WAL mount and prove disk-1 commits unaffected!
    let disk0_wal = roots[0].join("disk0/wal");
    host_fs::faults::stall_disk(nodes[0].id(), &disk0_wal);
    let _ = go_stall_tx.send(());
    madsim::time::sleep(Duration::from_millis(100)).await;
    assert!(
        stall_commit_rx.try_recv().is_err(),
        "disk-0 Fsync::Wal commit must block while disk-0 WAL is stalled"
    );

    // Fire 5 sequential Fsync::Wal commits on disk-1 while disk-0's WAL remains stalled.
    let _ = go_disk1_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), disk1_ok_rx)
        .await
        .expect("disk-1 Fsync::Wal commits must not stall when disk-0 WAL is stalled")
        .unwrap();
    assert!(
        stall_commit_rx.try_recv().is_err(),
        "disk-0 commit must still be stalled before unstall_disk"
    );

    // Unstall disk-0's WAL -> disk-0 commit completes cleanly.
    host_fs::faults::unstall_disk(nodes[0].id(), &disk0_wal);
    tokio::time::timeout(Duration::from_secs(5), stall_commit_rx)
        .await
        .expect("disk-0 commit must complete after unstall_disk")
        .unwrap();
    writer0.await.unwrap();
    writer1.await.unwrap();

    // 4. Deterministic parallel speedup proof: run an identical staggered 2-cell commit stream
    // on fresh cells on this 2-WAL host vs a 2-disk host forced onto a single shared `[wal].dir`.
    // Each commit writes 4 KiB + syncs; staggering cell1 by half an NVMe sync ensures single-WAL
    // serializes every turn while 2 per-disk WALs overlap their sync_data calls in parallel.
    let (bench0, bench1) = mgr
        .spawn(async move {
            let mut c = connect(1).await;
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let b0 = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: None,
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementReadWrite as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let b1 = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: None,
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementReadWrite as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            (b0, b1)
        })
        .await
        .unwrap();

    async fn measure_two_cell_commits(
        node: madsim::runtime::NodeHandle,
        c0: u64,
        c1: u64,
        rounds: u64,
    ) -> Duration {
        let (r0_tx, r0_rx) = tokio::sync::oneshot::channel::<()>();
        let (r1_tx, r1_rx) = tokio::sync::oneshot::channel::<()>();
        let (g0_tx, g0_rx) = tokio::sync::oneshot::channel::<()>();
        let (g1_tx, g1_rx) = tokio::sync::oneshot::channel::<()>();
        let t0 = node.spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, c0).await, "open c0 failed");
            // Warmup initial head.wal CAS before starting the timed loop.
            g.write(cladefs::ExtentId { cell: c0, sequence: 99 }, 0, &wal_block(10, 99, 4096))
                .await
                .unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = r0_tx.send(());
            g0_rx.await.unwrap();
            for i in 0..rounds {
                let seq = 100 + i;
                g.write(
                    cladefs::ExtentId { cell: c0, sequence: seq },
                    0,
                    &wal_block(10, seq, 4096),
                )
                .await
                .unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
            }
        });
        let t1 = node.spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, c1).await, "open c1 failed");
            g.write(cladefs::ExtentId { cell: c1, sequence: 99 }, 0, &wal_block(20, 99, 4096))
                .await
                .unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = r1_tx.send(());
            g1_rx.await.unwrap();
            // Offset by half an NVMe write+sync so single-WAL cannot batch cell0 + cell1 together
            // and must serialize their sync turns sequentially, while dual-WAL overlaps them.
            madsim::time::sleep(Duration::from_micros(250)).await;
            for i in 0..rounds {
                let seq = 100 + i;
                g.write(
                    cladefs::ExtentId { cell: c1, sequence: seq },
                    0,
                    &wal_block(20, seq, 4096),
                )
                .await
                .unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
            }
        });
        r0_rx.await.unwrap();
        r1_rx.await.unwrap();
        let start = madsim::time::Instant::now();
        let _ = g0_tx.send(());
        let _ = g1_tx.send(());
        t0.await.unwrap();
        t1.await.unwrap();
        start.elapsed()
    }

    let dual_wal_elapsed = measure_two_cell_commits(node(), bench0, bench1, 30).await;

    // Now spin up a second 2-disk host forced onto a single shared `[wal].dir` and run the exact
    // same staggered 2-cell workload.
    let shared_root = roots[0].with_file_name("shared-wal-compare");
    let shared_bucket = Arc::clone(&bucket);
    let shared_root_boot = shared_root.clone();
    let shared_node = node_local::build_node(
        |b| b.name("host-2").ip(super::host_ip(2)),
        move || {
            let bucket = Arc::clone(&shared_bucket);
            let root = shared_root_boot.clone();
            async move {
                super::boot(
                    2,
                    &root,
                    super::Home::Shared(bucket),
                    Kept::multi_disk_shared_wal(1).with_wal_max_bytes(4 << 20),
                )
                .await;
            }
        },
    );
    let _ended_shared = crate::Ended(vec![shared_node.id()]);

    let (sc0, sc1) = mgr
        .spawn(async move {
            let _ = wait_for_wal_id(2).await;
            let mut c = connect(2).await;
            let stats = c
                .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(stats.wal_ids.len(), 1, "shared [wal].dir must expose exactly 1 WAL");
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let sc0 = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: None,
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementReadWrite as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let sc1 = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: None,
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            (sc0, sc1)
        })
        .await
        .unwrap();

    let sh_node = || handle.get_node(shared_node.id()).unwrap();
    let shared_wal_elapsed = measure_two_cell_commits(sh_node(), sc0, sc1, 30).await;
    eprintln!(
        "multi-wal MadSim timing (30x2 staggered commits): 2 per-disk WALs = {:?}, 1 shared WAL = {:?} ({:.2}x faster)",
        dual_wal_elapsed,
        shared_wal_elapsed,
        shared_wal_elapsed.as_secs_f64() / dual_wal_elapsed.as_secs_f64(),
    );
    assert!(
        dual_wal_elapsed < shared_wal_elapsed,
        "2 per-disk WALs must beat 1 shared WAL on staggered 2-disk commits \
         (dual={dual_wal_elapsed:?}, shared={shared_wal_elapsed:?})"
    );
}

/// Board 16996: Degraded JBOD boot when `disk-0` is offline (`EIO`):
/// 1. Boot a 2-disk host (`disk-0`, `disk-1`) with per-disk WALs, create both an `Fsync::Ordered`
///    cell and an `Fsync::Wal` cell on `disk-1`.
/// 2. Under 100% bucket outage, commit new data to both cells on `disk-1` (so commits live ONLY in
///    `<disk1>/wal`), crash the host, and kill `disk-0` (`EIO` at boot).
/// 3. Verify the host STILL boots cleanly in degraded JBOD mode, `ListDisks` shows `disk-0`
///    offline (`wal_id == ""`) and `disk-1` online (`wal_id == W_1`), and BOTH cells on `disk-1`
///    recover every committed byte from `<disk1>/wal`.
#[madsim::test]
async fn multi_disk_degraded_boot_disk0_offline_serves_disk1_wal() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults, _) = world_spaced(Duration::from_secs(5));
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::multi_disk(1));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let (w1, ordered_cell, wal_cell) = mgr
        .spawn(async move {
            for _ in 0..100 {
                let mut c = connect(1).await;
                if let Ok(resp) =
                    c.get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() }).await
                    && resp.into_inner().wal_ids.len() == 2
                {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            let mut c = connect(1).await;
            let disks = c.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
            let w1 = disks.iter().find(|d| d.id == "disk-1").unwrap().wal_id.clone();
            // Force both cells onto disk-1.
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let ordered_cell = c
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(10),
                    fsync: FsyncLevel::Ordered as i32,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            let wal_cell = c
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
                .unwrap()
                .into_inner()
                .cell;
            // Birth both heads in the bucket before injecting the bucket outage.
            c.sync_cell(SyncCellRequest { tenant: 0, cell: ordered_cell }).await.unwrap();
            c.sync_cell(SyncCellRequest { tenant: 0, cell: wal_cell }).await.unwrap();
            (w1, ordered_cell, wal_cell)
        })
        .await
        .unwrap();

    // Open both cells, attach wal_cell's head.wal, then black-hole the bucket and commit to both.
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u64>();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let b_ord = wal_block(31, 2, 8192);
    let b_wal_warm = wal_block(32, 1, 4096);
    let b_wal_outage = wal_block(32, 2, 8192);
    let (b_ord_w, b_wal_warm_w, b_wal_outage_w) =
        (b_ord.clone(), b_wal_warm.clone(), b_wal_outage.clone());
    let b_deg = Arc::clone(&bucket);
    let writer = node().spawn(async move {
        let g_ord = guest().await;
        assert!(open_cell_retrying(&g_ord, ordered_cell).await);
        let g_wal = guest().await;
        assert!(open_cell_retrying(&g_wal, wal_cell).await);
        let wal_next =
            ensure_head_wal_attached(&g_wal, &b_deg, wal_cell, 32, 1, Some(&b_wal_warm_w)).await;
        let _ = ready_tx.send(wal_next);
        go_rx.await.unwrap();
        g_ord
            .write(cladefs::ExtentId { cell: ordered_cell, sequence: 2 }, 0, &b_ord_w)
            .await
            .unwrap();
        g_ord.commit(cladefs::Commit::Ordered).await.unwrap();
        g_wal
            .write(cladefs::ExtentId { cell: wal_cell, sequence: wal_next }, 0, &b_wal_outage_w)
            .await
            .unwrap();
        g_wal.commit(cladefs::Commit::Ordered).await.unwrap();
        let _ = done_tx.send(());
    });
    let wal_outage_seq = ready_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = go_tx.send(());
    done_rx.await.unwrap();
    // Wait for 50ms flush_behind tick to sync ordered_cell's commit to <disk1>/wal.
    madsim::time::sleep(Duration::from_millis(150)).await;

    // Crash Host 1, KILL disk-0 (EIO on boot!), heal bucket, and restart Host 1.
    kill_down(nodes[0].id()).await;
    drop(writer);
    let disk0_root = roots[0].join("disk0");
    host_fs::faults::kill_disk(nodes[0].id(), &disk0_root);
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());

    // Host 1 MUST boot cleanly in degraded mode with disk-0 offline and disk-1's WAL live!
    let w1_expected = w1.clone();
    mgr.spawn(async move {
        let mut ready_stats = None;
        for _ in 0..120 {
            let mut c = connect(1).await;
            if let Ok(resp) =
                c.get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() }).await
            {
                ready_stats = Some(resp.into_inner());
                break;
            }
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
        let stats = ready_stats.expect("2-disk host must boot cleanly when disk-0 is offline");
        assert_eq!(stats.wal_ids, vec![w1_expected.clone()]);
        let disks =
            connect(1).await.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
        let d0 = disks.iter().find(|d| d.id == "disk-0").unwrap();
        let d1 = disks.iter().find(|d| d.id == "disk-1").unwrap();
        assert_eq!(d0.state, DiskHealthMode::DiskHealthOffline as i32);
        assert!(d0.wal_id.is_empty(), "offline disk-0 must not advertise a wal_id");
        assert_eq!(d1.state, DiskHealthMode::DiskHealthOnline as i32);
        assert_eq!(d1.wal_id, w1_expected);
    })
    .await
    .unwrap();

    // Verify the degraded host's background WAL drainer finishes draining `wal_cell` from
    // `<disk1>/wal`, and that BOTH `ordered_cell` and `wal_cell` recovered every committed byte.
    wait_head_wal_cleared(&bucket, wal_cell, Duration::from_secs(20)).await.unwrap();
    for attempt in 0..40 {
        match verify_blocks(node(), ordered_cell, BTreeMap::from([(2, b_ord.clone())])).await {
            Ok(()) => break,
            Err(VerifyError::Harness(msg)) if msg.contains("EBUSY") && attempt + 1 < 40 => {
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("ordered_cell degraded-boot verify failed: {err:?}"),
        }
    }
    for attempt in 0..40 {
        match verify_blocks(
            node(),
            wal_cell,
            BTreeMap::from([(1, b_wal_warm.clone()), (wal_outage_seq, b_wal_outage.clone())]),
        )
        .await
        {
            Ok(()) => break,
            Err(VerifyError::Harness(msg)) if msg.contains("EBUSY") && attempt + 1 < 40 => {
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("wal_cell degraded-boot verify failed: {err:?}"),
        }
    }
}

/// Board 16996: Per-disk WAL PVC (`[[disks]].wal_dir`) reattach onto a multi-disk replacement host:
/// - Host 1 mounts `pvc0` on `disk-0` and `pvc1` on `disk-1`.
/// - Commits `Fsync::Wal` cells `C1` and `C2` on `disk-1` (`head.wal == W_1`) under bucket outage,
///   then crashes Host 1.
/// - Reattaches ONLY `pvc1` onto Host 2's `disk-1` (empty local JBOD on Host 2).
/// - Verifies Host 2's background drainer drains `C1` (`head.wal` clears to `None`) AND immediate
///   `CreateCell(cell = C2)` routes `C2` onto `disk-1` and recovers every committed byte!
#[madsim::test]
async fn multi_disk_pvc_wal_reattach_drains_and_places_on_owning_disk() {
    let _latency = WalLatencyGuard::nvme();
    // 10s head-rewrite spacing exceeds max `buggify::hold` + upload retry jitter so neither cell
    // can detach `head.wal` while both cells complete their warmup attachment before the outage.
    let (bucket, faults, _) = world_spaced(Duration::from_secs(10));
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) =
        hosts_keeping(2, &bucket, Kept::multi_disk_pvc_wals(1).with_wal_max_bytes(4 << 20));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let (w1, c1, c2) = mgr
        .spawn(async move {
            for h in [1u8, 2u8] {
                for _ in 0..100 {
                    let mut c = connect(h).await;
                    if let Ok(resp) = c
                        .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                        .await
                        && resp.into_inner().wal_ids.len() == 2
                    {
                        break;
                    }
                    madsim::time::sleep(Duration::from_millis(50)).await;
                }
            }
            let mut c = connect(1).await;
            let disks = c.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
            let w1 = disks.iter().find(|d| d.id == "disk-1").unwrap().wal_id.clone();
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let c1 = c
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
                .unwrap()
                .into_inner()
                .cell;
            let c2 = c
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
                .unwrap()
                .into_inner()
                .cell;
            // Birth both heads before writers attach `head.wal` so `buggify::hold` on head birth
            // cannot skew one cell's attachment far behind the other.
            c.sync_cell(SyncCellRequest { tenant: 0, cell: c1 }).await.unwrap();
            c.sync_cell(SyncCellRequest { tenant: 0, cell: c2 }).await.unwrap();
            (w1, c1, c2)
        })
        .await
        .unwrap();

    // Commit warmup (attaches head.wal = W_1), then outage commits to both c1 and c2 on disk-1.
    let (warm_tx, warm_rx) = tokio::sync::oneshot::channel::<(u64, u64)>();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let b1_1 = wal_block(41, 1, 4096);
    let b1_2 = wal_block(41, 2, 8192);
    let b2_1 = wal_block(42, 1, 4096);
    let b2_2 = wal_block(42, 2, 8192);
    let (b1_1w, b1_2w, b2_1w, b2_2w) = (b1_1.clone(), b1_2.clone(), b2_1.clone(), b2_2.clone());
    let b_reattach = Arc::clone(&bucket);
    let writer = node(0).spawn(async move {
        let g1 = guest().await;
        assert!(open_cell_retrying(&g1, c1).await);
        let g2 = guest().await;
        assert!(open_cell_retrying(&g2, c2).await);
        let (s1, s2) = tokio::join!(
            ensure_head_wal_attached(&g1, &b_reattach, c1, 41, 1, Some(&b1_1w)),
            ensure_head_wal_attached(&g2, &b_reattach, c2, 42, 1, Some(&b2_1w)),
        );
        let _ = warm_tx.send((s1, s2));
        go_rx.await.unwrap();
        g1.write(cladefs::ExtentId { cell: c1, sequence: s1 }, 0, &b1_2w).await.unwrap();
        g1.commit(cladefs::Commit::Ordered).await.unwrap();
        g2.write(cladefs::ExtentId { cell: c2, sequence: s2 }, 0, &b2_2w).await.unwrap();
        g2.commit(cladefs::Commit::Ordered).await.unwrap();
        let _ = done_tx.send(());
    });
    let (c1_outage_seq, c2_outage_seq) = warm_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = go_tx.send(());
    done_rx.await.unwrap();

    // Crash Host 1 & stop Host 2, detach pvc1 from Host 1 and attach it as Host 2's pvc1.
    kill_down(nodes[0].id()).await;
    drop(writer);
    let pvc1 = host_fs::detach_crashed_volume(nodes[0].id(), &roots[0].join("pvc1"));

    kill_down(nodes[1].id()).await;
    host_fs::attach_volume(nodes[1].id(), &roots[1].join("pvc1"), &pvc1);
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[1].id());

    // Wait for Host 2 to boot with pvc1's persistent UUIDv7 on disk-1. Set disk-1 to Drain before
    // taking c2 so we verify BOTH:
    // - `stage_for_cell` respects `DiskPlacement::Drain` (`accepts_new_cells()`, review 1046) and
    //   places c2's local cell directory on `disk-0` instead of `disk-1`, AND
    // - `resolve_wal_for_cell` still routes c2 to `disk-1`'s reattached `pvc1` (`W_1`) via
    //   `<C2>head.wal` / `has_recovered` across opens and post-boot commits in the same daemon!
    let w1_expected = w1.clone();
    mgr.spawn(async move {
        for _ in 0..100 {
            let mut c = connect(2).await;
            if let Ok(resp) = c.list_disks(ListDisksRequest {}).await {
                let disks = resp.into_inner().disks;
                if disks.iter().any(|d| d.id == "disk-1" && d.wal_id == w1_expected) {
                    break;
                }
            }
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
        let mut c = connect(2).await;
        c.set_disk_governance(SetDiskGovernanceRequest {
            id: "disk-1".to_owned(),
            placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
            ..Default::default()
        })
        .await
        .unwrap();
        // Take c2 on Host 2 (token 10 matches head.token).
        take_wal_cell(2, c2, 10, false).await.expect("Host 2 holding pvc1 must take c2");
    })
    .await
    .unwrap();

    // Verify c1's background drainer clears <C1>head.wal = None on Host 2 even without opening c1.
    wait_head_wal_cleared(&bucket, c1, Duration::from_secs(30)).await.unwrap();

    // Verify ALL committed bytes of c2 (placed on disk-0 while replaying from disk-1's pvc1),
    // verify `ListCells` reports c2 on `disk-0` (NOT Drain `disk-1`), then commit a post-boot
    // block on c2, close, and reopen c2 in the SAME daemon (review 1046: routing must follow
    // head.wal / has_recovered instead of flipping mid-lifetime to WalHeld).
    verify_blocks(node(1), c2, BTreeMap::from([(1, b2_1.clone()), (c2_outage_seq, b2_2.clone())]))
        .await
        .unwrap();
    let b2_3 = wal_block(42, 3, 4096);
    let b2_3w = b2_3.clone();
    let c2_post_seq = c2_outage_seq + 1;
    let (opened_tx, opened_rx) = tokio::sync::oneshot::channel::<()>();
    let (checked_tx, checked_rx) = tokio::sync::oneshot::channel::<()>();
    let post_writer = node(1).spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, c2).await, "reopen c2 on Host 2 failed");
        g.write(cladefs::ExtentId { cell: c2, sequence: c2_post_seq }, 0, &b2_3w).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        let _ = opened_tx.send(());
        checked_rx.await.unwrap();
        g.close();
    });
    opened_rx.await.unwrap();
    mgr.spawn(async move {
        let mut c = connect(2).await;
        let listed = c
            .list_cells(cladefs::cladefsd::control::proto::ListCellsRequest {})
            .await
            .unwrap()
            .into_inner()
            .stores;
        let c2_entry = listed.iter().find(|s| s.cell == c2).expect("open c2 listed on Host 2");
        assert_eq!(
            c2_entry.disk_id, "disk-0",
            "stage_for_cell must not place c2 onto Drain disk-1"
        );
    })
    .await
    .unwrap();
    let _ = checked_tx.send(());
    post_writer.await.unwrap();
    for attempt in 0..100 {
        match verify_blocks(
            node(1),
            c2,
            BTreeMap::from([
                (1, b2_1.clone()),
                (c2_outage_seq, b2_2.clone()),
                (c2_post_seq, b2_3.clone()),
            ]),
        )
        .await
        {
            Ok(()) => break,
            Err(VerifyError::Harness(msg)) if msg.contains("EBUSY") && attempt + 1 < 100 => {
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => panic!("c2 post-reopen verify failed: {err:?}"),
        }
    }

    mgr.spawn(async move {
        take_wal_cell(2, c1, 10, false).await.expect("Host 2 must take drained c1");
    })
    .await
    .unwrap();
    verify_blocks(node(1), c1, BTreeMap::from([(1, b1_1), (c1_outage_seq, b1_2)])).await.unwrap();
}

/// Review 1050 #5711: On a multi-disk host where an `Fsync::Ordered` cell lives on `disk-1` with
/// crash-recovered same-epoch commits in `disk-1`'s WAL, while `disk-0`'s WAL still holds stale
/// older-epoch entries for the same cell, opening the cell while `<C>head` GETs are slow (> 2 s)
/// must still route to `path_wal` (`disk-1`) instead of falling back to the first sibling WAL in
/// disk order (`disk-0`) and silently dropping `disk-1`'s acknowledged Ordered commits.
#[madsim::test]
async fn multi_disk_ordered_reopen_prefers_own_wal_on_slow_head_read() {
    let _latency = WalLatencyGuard::nvme();
    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::enable(madsim::runtime::Handle::current().seed());
    drop(bucket_cell::buggify::violations());

    let objects = Arc::new(object_store::memory::InMemory::new());
    let latency = bucket_cell::faults::Faults::new(Duration::ZERO, None);
    let slow_objects: Arc<dyn object_store::ObjectStore> =
        Arc::new(bucket_cell::faults::Faulty::new(objects, Arc::clone(&latency)));
    let seeded = Arc::new(bucket_cell::faults::Seeded::new(
        slow_objects,
        madsim::rand::random(),
        bucket_cell::faults::Odds::NONE,
    ));
    madsim::task::spawn(seeded.clone().schedule(crate::SCHEDULED_EVERY));
    let faults = seeded.gate();
    let bucket = Arc::new(
        bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(bucket_cell::faults::SeededBackend(seeded)),
            "",
        )
        .unrouted(),
    );

    let (nodes, roots) =
        hosts_keeping(2, &bucket, Kept::multi_disk_pvc_wals(1).with_wal_max_bytes(4 << 20));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    // Wait for both 2-disk hosts to boot, then create Ordered cell `c` on Host 1's `disk-0`.
    let c = mgr
        .spawn(async move {
            for h in [1u8, 2u8] {
                for _ in 0..100 {
                    let mut client = connect(h).await;
                    if let Ok(resp) = client
                        .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                        .await
                        && resp.into_inner().wal_ids.len() == 2
                    {
                        break;
                    }
                    madsim::time::sleep(Duration::from_millis(50)).await;
                }
            }
            let mut c1 = connect(1).await;
            c1.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let cell = c1
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(11),
                    fsync: FsyncLevel::Ordered as i32,
                    // Keep uploader from framing ahead of the 50 ms `flush_behind` tick.
                    upload_interval_ms: Some(60_000),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            c1.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();

    const BUCKET_OUTAGE: bucket_cell::faults::Odds =
        bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE };

    // Commit an epoch-1 Ordered block on Host 1 (`disk-0`) during a bucket outage so `pvc0` holds
    // un-uploaded epoch-1 WAL entries for `c`, then crash Host 1 and detach `pvc0`. If
    // `upload_task` wakes before the 50 ms `flush_behind` tick and frames the first commit locally,
    // it blocks retrying `PUT seg/0` against `BUCKET_OUTAGE`; repeating the Ordered commit once
    // every 150 ms guarantees a subsequent commit lands unframed in `pvc0` via `flush_behind`.
    let cid = bucket_cell::layout::CellId { tenant: 0, id: c };
    let h1_wal0 =
        crate::daemon_on(nodes[0].id()).expect("Host 1 daemon").disk_wal("disk-0").unwrap().clone();
    let b_stale = wal_block(51, 1, 4096);
    let b_stale_w = b_stale.clone();
    let h1_wal0_w = h1_wal0.clone();
    let (opened_tx, opened_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let w1 = node(0).spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, c).await);
        let _ = opened_tx.send(());
        go_rx.await.unwrap();
        let mut synced = false;
        'persist: for seq in 1u64..41 {
            g.write(cladefs::ExtentId { cell: c, sequence: seq }, 0, &b_stale_w).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            for _ in 0..4 {
                if h1_wal0_w.has_recovered(cid) {
                    synced = true;
                    break 'persist;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
        }
        assert!(synced, "Host 1 disk-0 WAL must persist epoch-1 Ordered commit before crash");
        let _ = done_tx.send(());
        std::future::pending::<()>().await;
    });
    opened_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go_tx.send(());
    done_rx.await.unwrap();
    assert!(
        h1_wal0.has_recovered(cid),
        "Host 1 disk-0 WAL must persist epoch-1 Ordered commit before crash"
    );
    kill_down(nodes[0].id()).await;
    drop(w1);
    let stale_pvc0 = host_fs::detach_crashed_volume(nodes[0].id(), &roots[0].join("pvc0"));

    // Restore bucket and take `c` onto Host 2's `disk-1` (bumping `head.epoch`), then commit a
    // current-epoch Ordered block `b_fresh` under bucket outage so Host 2's `pvc1` holds it.
    faults.set(bucket_cell::faults::Odds::NONE);
    mgr.spawn(async move {
        let mut c2 = connect(2).await;
        c2.set_disk_governance(SetDiskGovernanceRequest {
            id: "disk-0".to_owned(),
            placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
            ..Default::default()
        })
        .await
        .unwrap();
        c2.create_cell(CreateCellRequest {
            tenant: 0,
            cell: c,
            capacity: 64 << 20,
            kind: CellKind::Disk as i32,
            token: Some(11),
            fsync: FsyncLevel::Ordered as i32,
            upload_interval_ms: Some(60_000),
            ..Default::default()
        })
        .await
        .unwrap();
        c2.sync_cell(SyncCellRequest { tenant: 0, cell: c }).await.unwrap();
    })
    .await
    .unwrap();

    let h2_wal1 =
        crate::daemon_on(nodes[1].id()).expect("Host 2 daemon").disk_wal("disk-1").unwrap().clone();
    let b_fresh = wal_block(52, 2, 8192);
    let b_fresh_w = b_fresh.clone();
    let h2_wal1_w = h2_wal1.clone();
    let (opened2_tx, opened2_rx) = tokio::sync::oneshot::channel::<()>();
    let (go2_tx, go2_rx) = tokio::sync::oneshot::channel::<()>();
    let (done2_tx, done2_rx) = tokio::sync::oneshot::channel::<u64>();
    let w2 = node(1).spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, c).await);
        let _ = opened2_tx.send(());
        go2_rx.await.unwrap();
        let mut synced_seq = None;
        'persist: for seq in 2u64..42 {
            g.write(cladefs::ExtentId { cell: c, sequence: seq }, 0, &b_fresh_w).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            for _ in 0..4 {
                if h2_wal1_w.has_recovered(cid) {
                    synced_seq = Some(seq);
                    break 'persist;
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
        }
        let seq = synced_seq
            .expect("Host 2 disk-1 WAL must persist current-epoch Ordered commit before crash");
        let _ = done2_tx.send(seq);
        std::future::pending::<()>().await;
    });
    opened2_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go2_tx.send(());
    let fresh_seq = done2_rx.await.unwrap();
    assert!(
        h2_wal1.has_recovered(cid),
        "Host 2 disk-1 WAL must persist current-epoch Ordered commit before crash"
    );
    kill_down(nodes[1].id()).await;
    drop(w2);

    // Attach Host 1's stale epoch-1 `pvc0` onto Host 2's `disk-0`, while Host 2's `disk-1` retains
    // `c`'s local cell directory and current-epoch `pvc1` (`b_fresh`).
    host_fs::attach_volume(nodes[1].id(), &roots[1].join("pvc0"), &stale_pvc0);
    faults.set(bucket_cell::faults::Odds::NONE);
    // Slow bucket responses to 3 s (> `resolve_wal_for_cell`'s 2 s `head::get` timeout) so both
    // drainers remain blocked in `head::read` and the immediate open deterministically exercises
    // the timeout fallback.
    latency
        .set(bucket_cell::faults::Fault { latency: Duration::from_secs(3), ..Default::default() });
    node_local::start(nodes[1].id());

    mgr.spawn(async move {
        for _ in 0..200 {
            let mut client = connect(2).await;
            if let Ok(resp) = client
                .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
                && resp.into_inner().wal_ids.len() == 2
            {
                break;
            }
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();

    // Confirm both WALs currently hold un-released recovered entries for `c` (disk-0 stale,
    // disk-1 current epoch) right before the guest opens `c` under 3 s S3 latency.
    let daemon = crate::daemon_on(nodes[1].id()).expect("Host 2 daemon running");
    let wal0 = daemon.disk_wal("disk-0").expect("disk-0 WAL").clone();
    let wal1 = daemon.disk_wal("disk-1").expect("disk-1 WAL").clone();
    assert!(
        wal0.has_recovered(cid),
        "disk-0 WAL must still hold stale epoch-1 entries before slow open"
    );
    assert!(
        wal1.has_recovered(cid),
        "disk-1 WAL must still hold current-epoch Ordered entries before slow open"
    );

    // Open `c` while S3 latency is 3 s (> 2 s timeout): `resolve_wal_for_cell` must prefer
    // `path_wal` (`disk-1`) over sibling `disk-0` and replay `b_fresh` intact.
    verify_blocks(node(1), c, BTreeMap::from([(fresh_seq, b_fresh.clone())])).await.unwrap();

    // Heal bucket latency and confirm `disk-0`'s drainer discards the stale epoch-1 entry and
    // `disk-1`'s WAL entries are released while `b_fresh` remains intact.
    latency.set(bucket_cell::faults::Fault::default());
    let mut cleared = false;
    for _ in 0..300 {
        if !wal0.has_recovered(cid) && !wal1.has_recovered(cid) {
            cleared = true;
            break;
        }
        madsim::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        cleared,
        "both disk-0 (stale) and disk-1 (replayed) WAL entries must clear after S3 heals"
    );
    verify_blocks(node(1), c, BTreeMap::from([(fresh_seq, b_fresh)])).await.unwrap();
}

/// Process-wide lease serializing tests in this module that configure shared `fail::` failpoints
/// (`upload::after_take`, `cladefsd::wal_drainer_cell`) without holding a `MutexGuard` across
/// `.await` points.
static MID_TAKE_FP_STATE: (Mutex<bool>, std::sync::Condvar) =
    (Mutex::new(false), std::sync::Condvar::new());

struct FailpointLease;

impl FailpointLease {
    fn acquire() -> Self {
        let mut held = MID_TAKE_FP_STATE.0.lock().unwrap_or_else(|e| e.into_inner());
        while *held {
            held = MID_TAKE_FP_STATE.1.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        *held = true;
        Self
    }
}

impl Drop for FailpointLease {
    fn drop(&mut self) {
        fail::remove("upload::after_take");
        fail::remove("cladefsd::wal_drainer_cell");
        let mut held = MID_TAKE_FP_STATE.0.lock().unwrap_or_else(|e| e.into_inner());
        *held = false;
        MID_TAKE_FP_STATE.1.notify_one();
    }
}

/// Persists an `Fsync::Ordered` commit for `cell` on `host_node` under `BUCKET_OUTAGE` and
/// witnesses a brand-new `RecoveredEntry` (strictly greater `commit_seq` than any prior entry) in
/// the host's per-disk POSIX WAL, with ZERO un-uploaded local-JBOD gap before it.
///
/// Even with `upload_interval_ms = 60_000`, `buggify!()` may fire an early segment close on a
/// commit before `flush_behind`'s 50 ms WAL tick, framing it locally to JBOD without writing it to
/// POSIX WAL. If that happens, we temporarily lift `BUCKET_OUTAGE` so that locally-framed commit
/// uploads cleanly to cold storage (`Commit::Uploaded`), re-engage `BUCKET_OUTAGE`, and write the
/// next commit. That ensures the witnessed POSIX WAL entry starts immediately after cold storage's
/// acknowledged commit (critical for Phase 3/3b where `DropCell` deletes the local directory).
/// Returns `(writer_task, wal_only_seq, written_blocks)`.
async fn persist_ordered_wal_commit(
    host_node: madsim::runtime::NodeHandle,
    host_id: madsim::task::NodeId,
    faults: Arc<bucket_cell::faults::Gate>,
    cell: u64,
    cid: bucket_cell::layout::CellId,
    start_seq: u64,
    tag: u64,
    label: &str,
) -> (madsim::task::JoinHandle<()>, u64, Vec<(u64, Vec<u8>)>) {
    const BUCKET_OUTAGE: bucket_cell::faults::Odds =
        bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE };

    let prev_max_commit_seq = crate::daemon_on(host_id)
        .and_then(|d| d.wal().cloned())
        .map_or(0, |w| w.recovered_entries(cid).last().map_or(0, |e| e.commit_seq));

    let (opened_tx, opened_rx) = futures::channel::oneshot::channel::<()>();
    let (go_tx, go_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) =
        futures::channel::oneshot::channel::<Result<(u64, Vec<(u64, Vec<u8>)>), String>>();
    let label_owned = label.to_owned();
    let faults_w = Arc::clone(&faults);
    let writer = host_node.spawn(async move {
        let g = guest().await;
        if let Err(err) = g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await {
            let _ = done_tx.send(Err(format!("{label_owned}: open_cell failed: {err:?}")));
            return;
        }
        let _ = opened_tx.send(());
        go_rx.await.unwrap();

        let mut written = Vec::new();
        let mut wal_only_seq = None;
        'persist: for attempt in 0..16u64 {
            let seq = start_seq + attempt;
            let block = wal_block(tag, seq, 4096);
            if let Err(err) = g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &block).await {
                let _ = done_tx.send(Err(format!("{label_owned}: write seq {seq}: {err:?}")));
                return;
            }
            if let Err(err) = g.commit(cladefs::Commit::Ordered).await {
                let _ = done_tx.send(Err(format!("{label_owned}: commit seq {seq}: {err:?}")));
                return;
            }
            written.push((seq, block));
            for _ in 0..12 {
                if let Some(daemon) = crate::daemon_on(host_id)
                    && let Some(wal) = daemon.wal()
                    && wal.recovered_entries(cid).iter().any(|e| e.commit_seq > prev_max_commit_seq)
                {
                    wal_only_seq = Some(seq);
                    break 'persist;
                }
                madsim::time::sleep(Duration::from_millis(25)).await;
            }
            // Early BUGGIFY upload framed this commit locally instead of via POSIX WAL. Upload it
            // to cold storage before retrying so no un-uploaded local gap precedes the WAL entry.
            faults_w.set(bucket_cell::faults::Odds::NONE);
            if let Err(err) = g.commit(cladefs::Commit::Uploaded).await {
                let _ = done_tx.send(Err(format!(
                    "{label_owned}: catch-up Uploaded commit after seq {seq}: {err:?}"
                )));
                return;
            }
            faults_w.set(BUCKET_OUTAGE);
        }
        match wal_only_seq {
            Some(seq) => {
                let _ = done_tx.send(Ok((seq, written)));
                std::future::pending::<()>().await;
            }
            None => {
                let _ = done_tx.send(Err(format!(
                    "{label_owned}: commit must sync to POSIX WAL \
                     (prev_max_commit_seq={prev_max_commit_seq})"
                )));
            }
        }
    });

    opened_rx.await.unwrap();
    faults.set(BUCKET_OUTAGE);
    let _ = go_tx.send(());
    let (wal_only_seq, written) = done_rx.await.unwrap().unwrap_or_else(|e| panic!("{e}"));
    let witnessed = crate::daemon_on(host_id).and_then(|d| d.wal().cloned()).is_some_and(|w| {
        w.recovered_entries(cid).iter().any(|e| e.commit_seq > prev_max_commit_seq)
    });
    assert!(
        witnessed,
        "{label}: POSIX WAL must retain live entry past commit_seq {prev_max_commit_seq}"
    );
    (writer, wal_only_seq, written)
}

/// Waits up to 30 s virtual time (tolerating `ZOMBIE_HOLD` = 8 s + `BEHIND_HOLD` = 2 s under
/// BUGGIFY) for a foreground open or upgrade take to hit `upload::after_take`. Fails immediately
/// with the task's actual outcome if it finishes without hitting the failpoint.
async fn wait_until_after_take(
    stopped: &Arc<Mutex<bool>>,
    mut outcome_rx: futures::channel::oneshot::Receiver<String>,
    label: &str,
) {
    for _ in 0..600 {
        if *stopped.lock().unwrap() {
            return;
        }
        if let Ok(Some(outcome)) = outcome_rx.try_recv() {
            panic!("{label} finished before reaching upload::after_take: {outcome}");
        }
        madsim::time::sleep(Duration::from_millis(50)).await;
    }
    if let Ok(Some(outcome)) = outcome_rx.try_recv() {
        panic!("{label} finished before reaching upload::after_take: {outcome}");
    }
    panic!("{label} must reach upload::after_take");
}

/// Waits up to 60 s virtual time (tolerating multiple `ZOMBIE_HOLD` = 8 s object-store delays
/// during boot-drainer take + upload + state-ack) for `wal.has_recovered(cid)` to clear.
async fn wait_wal_drained(
    host_id: madsim::task::NodeId,
    cid: bucket_cell::layout::CellId,
    label: &str,
) {
    for _ in 0..600 {
        if let Some(daemon) = crate::daemon_on(host_id)
            && let Some(wal) = daemon.wal()
            && !wal.has_recovered(cid)
        {
            return;
        }
        madsim::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{label}");
}

/// Review 1068 #5759: Same-host `Fsync::Ordered` recovery across a second crash after
/// `head::take` advances `<C>head.epoch` and before the prior epoch's POSIX WAL entries are
/// framed locally:
/// 1. Commit `b2` reaches Host 1's per-disk POSIX WAL only (bucket black-holed), then Host 1
///    crashes.
/// 2. On restart, a foreground open beats the background drainer, advances `<C>head.epoch` via
///    `head::take`, and Host 1 crashes AGAIN before `Shared::opened` frames `b2`.
/// 3. With no foreign takeover, Host 1 restarts on the same disk: `b2` MUST survive (tested both
///    when the boot drainer wins after Crash 2 and when another foreground open beats the drainer
///    and crashes a third time).
/// 4. If a real foreign Host 2 takes `<C>head` after Crash 2 (both with NO foreign commits and
///    with a foreign commit), Host 1 MUST reject and discard the stale prior-epoch WAL entry.
#[madsim::test]
async fn ordered_same_host_second_crash_after_take_preserves_flushed_wal() {
    let _fp_lease = FailpointLease::acquire();
    let drainer_defer_cfg = format!("return({:?})", std::thread::current().id());

    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::NONE);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    async fn wait_host_ready(host: u8) {
        for _ in 0..100 {
            let mut client = connect(host).await;
            if client
                .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
                .is_ok()
            {
                return;
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("host {host} did not become ready");
    }

    // Boot both hosts and create an existing Fsync::Ordered cell on Host 1 with commit 1 uploaded
    // to cold storage.
    let cell = mgr
        .spawn(async move {
            wait_host_ready(1).await;
            wait_host_ready(2).await;
            let cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    // Keep uploader from framing ahead of the 50 ms `flush_behind` tick.
                    upload_interval_ms: Some(60_000),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();
    let cid = bucket_cell::layout::CellId { tenant: 0, id: cell };

    let b1 = wal_block(11, 1, 4096);
    node(0)
        .spawn({
            let b1 = b1.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();

    // Phase 1: write an Ordered commit synced ONLY to Host 1's POSIX WAL (bucket black-holed),
    // crash Host 1, restart with drainer deferred, let a foreground open beat the drainer, and
    // crash Host 1 again right after `head::take` advances `<C>head.epoch` and before framing.
    let (writer, _p1_seq, p1_written) = persist_ordered_wal_commit(
        node(0),
        nodes[0].id(),
        Arc::clone(&faults),
        cell,
        cid,
        2,
        12,
        "phase 1 commit 2",
    )
    .await;

    // Crash 1 (same disk & WAL preserved).
    kill_down(nodes[0].id()).await;
    drop(writer);
    faults.set(bucket_cell::faults::Odds::NONE);
    let head_after_crash1 = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    assert_eq!(head_after_crash1.wal, None, "Ordered cell must never attach head.wal");

    // Restart Host 1 while holding the background drainer in retry backoff so our foreground open
    // deterministically beats the background drainer.
    fail::cfg("cladefsd::wal_drainer_cell", &drainer_defer_cfg).unwrap();
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    {
        let daemon = crate::daemon_on(nodes[0].id()).expect("Host 1 daemon running");
        let wal = daemon.wal().expect("Host 1 WAL open");
        assert!(
            !wal.recovered_entries(cid).is_empty(),
            "Host 1 WAL must still hold un-drained commit 2 before foreground open"
        );
    }

    // Pause Host 1 immediately after `head::take` advances `<C>head.epoch` and before
    // `Shared::opened` replays/frames the prior epoch's WAL entries.
    let stopped = Arc::new(Mutex::new(false));
    let stopped_cb = Arc::clone(&stopped);
    let target_node = nodes[0].id();
    let simulation = std::thread::current().id();
    fail::cfg_callback("upload::after_take", move || {
        if std::thread::current().id() != simulation {
            return;
        }
        let current = madsim::plugin::node();
        if current == target_node {
            let mut flag = stopped_cb.lock().unwrap();
            if !*flag {
                *flag = true;
                node_local::pause(current);
            }
        }
    })
    .unwrap();

    // Issue a foreground open on Host 1, beating the background drainer.
    let (fg_outcome_tx, fg_outcome_rx) = futures::channel::oneshot::channel::<String>();
    let fg_open = node(0).spawn(async move {
        let g = guest().await;
        let res = g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await;
        let _ = fg_outcome_tx.send(format!("{res:?}"));
    });

    wait_until_after_take(&stopped, fg_outcome_rx, "phase 1 foreground open").await;
    let head_after_take = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    assert_eq!(
        head_after_take.epoch,
        head_after_crash1.epoch + 1,
        "foreground open must have advanced <C>head.epoch before Crash 2"
    );
    {
        let daemon = crate::daemon_on(nodes[0].id()).expect("Host 1 daemon running");
        let wal = daemon.wal().expect("Host 1 WAL open");
        assert!(
            !wal.recovered_entries(cid).is_empty(),
            "WAL entries must still be un-framed/un-discarded when Crash 2 hits"
        );
    }

    // Crash 2!
    fail::remove("upload::after_take");
    fail::remove("cladefsd::wal_drainer_cell");
    kill_down(nodes[0].id()).await;
    drop(fg_open);

    // Restart Host 1 on the same host and disk with NO foreign takeover: commit 2 MUST survive!
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    // Wait for boot drainer to finish processing recovered WAL entries without bumping epoch.
    wait_wal_drained(nodes[0].id(), cid, "boot drainer must finish after Crash 2").await;
    let head_after_drain = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    assert_eq!(
        head_after_drain.epoch, head_after_take.epoch,
        "boot drainer must locally frame chained Ordered lineage without bumping head.epoch"
    );

    let mut want = BTreeMap::new();
    want.insert(1, b1.clone());
    want.extend(p1_written);
    verify_blocks(node(0), cell, want.clone())
        .await
        .expect("flushed Ordered commit must survive second crash after head::take before framing");

    // Phase 2: Repeated mid-take crashes (Crash 1 -> foreground take -> Crash 2 -> second
    // foreground take -> Crash 3) followed by foreground open beating the drainer must STILL
    // preserve commit 3 on the same host and disk!
    mgr.spawn(async move {
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
    })
    .await
    .unwrap();
    let (writer3, _p2_seq, p2_written) = persist_ordered_wal_commit(
        node(0),
        nodes[0].id(),
        Arc::clone(&faults),
        cell,
        cid,
        20,
        13,
        "phase 2 commit 3",
    )
    .await;
    kill_down(nodes[0].id()).await;
    drop(writer3);
    faults.set(bucket_cell::faults::Odds::NONE);
    let head_phase2 = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();

    // Two consecutive foreground opens beating the drainer, each crashing right after head::take.
    for crash_round in 1..=2u64 {
        fail::cfg("cladefsd::wal_drainer_cell", &drainer_defer_cfg).unwrap();
        node_local::start(nodes[0].id());
        mgr.spawn(async move {
            wait_host_ready(1).await;
        })
        .await
        .unwrap();
        let stopped_r = Arc::new(Mutex::new(false));
        let stopped_r_cb = Arc::clone(&stopped_r);
        fail::cfg_callback("upload::after_take", move || {
            if std::thread::current().id() != simulation {
                return;
            }
            let current = madsim::plugin::node();
            if current == target_node {
                let mut flag = stopped_r_cb.lock().unwrap();
                if !*flag {
                    *flag = true;
                    node_local::pause(current);
                }
            }
        })
        .unwrap();
        let (r_outcome_tx, r_outcome_rx) = futures::channel::oneshot::channel::<String>();
        let fg = node(0).spawn(async move {
            let g = guest().await;
            let res = g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await;
            let _ = r_outcome_tx.send(format!("{res:?}"));
        });
        wait_until_after_take(
            &stopped_r,
            r_outcome_rx,
            &format!("phase 2 round {crash_round} foreground open"),
        )
        .await;
        let h = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
        assert_eq!(h.epoch, head_phase2.epoch + crash_round);
        fail::remove("upload::after_take");
        kill_down(nodes[0].id()).await;
        drop(fg);
    }

    // Restart with drainer STILL held so a third foreground open directly replays commit 3!
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    want.extend(p2_written);
    verify_blocks(node(0), cell, want.clone())
        .await
        .expect("foreground open must recover Ordered WAL across repeated mid-take crashes");
    fail::remove("cladefsd::wal_drainer_cell");

    // Phase 3 (review 1083 #5788, review 1086 #5792): Mid-take crash during an
    // `Ordered -> Fsync::Wal` upgrade! Sync commit 4 to POSIX WAL only under Ordered, crash, then
    // restart with drainer deferred and upgrade the cell to `FsyncLevel::Wal` (via `DropCell` +
    // `CreateCell`, advancing `head.epoch` and setting `head.level = Some(Wal)` with
    // `head.wal = None`), crashing right at `upload::after_take` before the replacement directory
    // is published. On restart with the boot drainer UNBLOCKED, the drainer must recognize the
    // chained pre-upgrade lineage and drain commit 4 to cold storage even though the local cell
    // directory is absent, without attaching `head.wal`.
    mgr.spawn(async move {
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
    })
    .await
    .unwrap();
    let (writer4, _p3_seq, p3_written) = persist_ordered_wal_commit(
        node(0),
        nodes[0].id(),
        Arc::clone(&faults),
        cell,
        cid,
        40,
        14,
        "phase 3 commit 4",
    )
    .await;
    kill_down(nodes[0].id()).await;
    drop(writer4);
    faults.set(bucket_cell::faults::Odds::NONE);
    let head_before_upgrade = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();

    fail::cfg("cladefsd::wal_drainer_cell", &drainer_defer_cfg).unwrap();
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    let stopped_upg = Arc::new(Mutex::new(false));
    let stopped_upg_cb = Arc::clone(&stopped_upg);
    fail::cfg_callback("upload::after_take", move || {
        if std::thread::current().id() != simulation {
            return;
        }
        let current = madsim::plugin::node();
        if current == target_node {
            let mut flag = stopped_upg_cb.lock().unwrap();
            if !*flag {
                *flag = true;
                node_local::pause(current);
            }
        }
    })
    .unwrap();
    let (upg_outcome_tx, upg_outcome_rx) = futures::channel::oneshot::channel::<String>();
    let upg_open = mgr.spawn(async move {
        let mut client = connect(1).await;
        client.drop_cell(DropCellRequest { tenant: 0, cell }).await.unwrap();
        let res = client
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(1),
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            })
            .await;
        let _ = upg_outcome_tx.send(format!("{res:?}"));
    });
    wait_until_after_take(&stopped_upg, upg_outcome_rx, "Phase 3 Ordered->Wal upgrade").await;
    let head_after_upgrade_take = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    assert_eq!(head_after_upgrade_take.epoch, head_before_upgrade.epoch + 1);
    assert_eq!(head_after_upgrade_take.level, Some(bucket_cell::layout::Fsync::Wal));
    assert_eq!(head_after_upgrade_take.wal, None);
    fail::remove("upload::after_take");
    kill_down(nodes[0].id()).await;
    drop(upg_open);

    // Unblock the boot drainer BEFORE restarting Host 1 so the drainer itself must recover
    // commit 4 from the chained pre-upgrade lineage while the local directory is absent, uploading
    // it to cold storage and releasing the WAL entries without attaching `head.wal` (review 1086
    // #5792).
    fail::remove("cladefsd::wal_drainer_cell");
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    wait_wal_drained(
        nodes[0].id(),
        cid,
        "boot drainer must recover and release WAL entries after Ordered->Wal mid-upgrade crash",
    )
    .await;
    let head_after_upgrade_drain = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    assert_eq!(head_after_upgrade_drain.level, Some(bucket_cell::layout::Fsync::Wal));
    assert_eq!(head_after_upgrade_drain.wal, None);
    mgr.spawn(async move {
        let mut client = connect(1).await;
        let mut last_err = None;
        for _ in 0..30 {
            match client
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
            {
                Ok(_) => return Ok(()),
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    last_err = Some(status);
                    madsim::time::sleep(Duration::from_millis(100)).await;
                }
                Err(status) => return Err(status),
            }
        }
        Err(last_err.unwrap())
    })
    .await
    .unwrap()
    .expect("recreating cell after Phase 3 boot drain must succeed");
    want.extend(p3_written);
    verify_blocks(node(0), cell, want)
        .await
        .expect("flushed Ordered commit must survive mid-take crash during Ordered->Wal upgrade");

    // Phase 3b (review 1086): Same `Ordered -> Fsync::Wal` mid-upgrade crash when an `UNMADE`
    // replacement directory already occupies the cell's canonical path on disk (matching
    // production `take_disk_cell_open`, which publishes an `UNMADE` dir before `OpenCell::take`).
    // Boot drainer must fall through to cold-storage drain instead of discarding on `Unmade`.
    let cell_unmade = mgr
        .spawn(async move {
            let cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    upload_interval_ms: Some(60_000),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();
    let cid_unmade = bucket_cell::layout::CellId { tenant: 0, id: cell_unmade };
    let unmade_cell_dir = roots[0]
        .join("cells")
        .join(base32_id::Padded(0).to_string())
        .join(base32_id::Padded(cell_unmade).to_string());
    let u1 = wal_block(31, 1, 4096);
    node(0)
        .spawn({
            let u1 = u1.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell_unmade }).await.unwrap();
                g.write(cladefs::ExtentId { cell: cell_unmade, sequence: 1 }, 0, &u1)
                    .await
                    .unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();
    let (writer_u, _u_seq, u_written) = persist_ordered_wal_commit(
        node(0),
        nodes[0].id(),
        Arc::clone(&faults),
        cell_unmade,
        cid_unmade,
        2,
        32,
        "phase 3b unmade-dir commit 2",
    )
    .await;
    kill_down(nodes[0].id()).await;
    drop(writer_u);
    faults.set(bucket_cell::faults::Odds::NONE);

    fail::cfg("cladefsd::wal_drainer_cell", &drainer_defer_cfg).unwrap();
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    let stopped_u = Arc::new(Mutex::new(false));
    let stopped_u_cb = Arc::clone(&stopped_u);
    fail::cfg_callback("upload::after_take", move || {
        if std::thread::current().id() != simulation {
            return;
        }
        let current = madsim::plugin::node();
        if current == target_node {
            let mut flag = stopped_u_cb.lock().unwrap();
            if !*flag {
                *flag = true;
                node_local::pause(current);
            }
        }
    })
    .unwrap();
    let (u_outcome_tx, u_outcome_rx) = futures::channel::oneshot::channel::<String>();
    let upg_u = mgr.spawn(async move {
        let mut client = connect(1).await;
        client.drop_cell(DropCellRequest { tenant: 0, cell: cell_unmade }).await.unwrap();
        let res = client
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell: cell_unmade,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(1),
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            })
            .await;
        let _ = u_outcome_tx.send(format!("{res:?}"));
    });
    wait_until_after_take(&stopped_u, u_outcome_rx, "Phase 3b upgrade").await;
    fail::remove("upload::after_take");
    kill_down(nodes[0].id()).await;
    drop(upg_u);

    // Plant an `UNMADE`-marked directory at the canonical cell path (the exact on-disk artifact
    // left by production `take_disk_cell_open` when crashing at `upload::after_take`), then
    // restart Host 1 with the boot drainer ACTIVE.
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    node(0)
        .spawn({
            let dir = unmade_cell_dir.clone();
            async move {
                host_fs::may_block(|| -> std::io::Result<()> {
                    host_fs::create_dir_all_durably(&dir)?;
                    let mut f = host_fs::File::create(dir.join("unmade"))?;
                    std::io::Write::write_all(&mut f, b"unmade\n")?;
                    f.sync_all()?;
                    host_fs::sync_dir(&dir)?;
                    Ok(())
                })
                .unwrap();
            }
        })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;
    fail::remove("cladefsd::wal_drainer_cell");
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    wait_wal_drained(
        nodes[0].id(),
        cid_unmade,
        "boot drainer must cold-drain and release Ordered WAL entries when replacement dir is UNMADE",
    )
    .await;
    mgr.spawn(async move {
        let mut client = connect(1).await;
        let mut last_err = None;
        for _ in 0..30 {
            match client
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: cell_unmade,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await
            {
                Ok(_) => return Ok(()),
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    last_err = Some(status);
                    madsim::time::sleep(Duration::from_millis(100)).await;
                }
                Err(status) => return Err(status),
            }
        }
        Err(last_err.unwrap())
    })
    .await
    .unwrap()
    .expect("recreating cell after Phase 3b boot drain must succeed");
    let mut want_u = BTreeMap::from([(1, u1)]);
    want_u.extend(u_written);
    verify_blocks(node(0), cell_unmade, want_u)
        .await
        .expect("flushed Ordered commit must survive boot drain with UNMADE replacement directory");
}

/// Review 1068 #5759: Verifies that a REAL foreign takeover after a mid-take crash breaks the
/// same-WAL recovery lineage and discards stale prior-epoch Ordered WAL entries on Host 1:
/// 1. Foreign Host 2 takes `<C>head` WITHOUT writing any new commits (read-only open + close):
///    Host 1 must NOT resurrect the stale WAL commit when restarting (neither via boot drainer nor
///    via foreground open).
/// 2. Foreign Host 2 takes `<C>head` AND commits a new extent (`b5_foreign`): Host 1 discards the
///    stale WAL entry and observes `b5_foreign`.
#[madsim::test]
async fn ordered_foreign_takeover_after_mid_take_crash_rejects_stale_wal() {
    let _fp_lease = FailpointLease::acquire();
    let drainer_defer_cfg = format!("return({:?})", std::thread::current().id());

    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::NONE);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    async fn wait_host_ready(host: u8) {
        for _ in 0..100 {
            let mut client = connect(host).await;
            if client
                .get_stats(GetStatsRequest { leave_out_vms: true, ..Default::default() })
                .await
                .is_ok()
            {
                return;
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("host {host} did not become ready");
    }

    let cell = mgr
        .spawn(async move {
            wait_host_ready(1).await;
            wait_host_ready(2).await;
            let cell = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    upload_interval_ms: Some(60_000),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .cell;
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();
    let cid = bucket_cell::layout::CellId { tenant: 0, id: cell };

    let b1 = wal_block(21, 1, 4096);
    node(0)
        .spawn({
            let b1 = b1.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();

    // Write stale commit on Host 1 to POSIX WAL only, crash, let foreground open take head (now
    // stamped with ordered_recovery_holder), and crash again before framing.
    let mut want_cold = BTreeMap::from([(1, b1.clone())]);
    let (writer, p1_stale_seq, p1_written) = persist_ordered_wal_commit(
        node(0),
        nodes[0].id(),
        Arc::clone(&faults),
        cell,
        cid,
        2,
        22,
        "foreign part 1 stale commit",
    )
    .await;
    for (seq, block) in p1_written {
        if seq != p1_stale_seq {
            want_cold.insert(seq, block);
        }
    }
    kill_down(nodes[0].id()).await;
    drop(writer);
    faults.set(bucket_cell::faults::Odds::NONE);

    fail::cfg("cladefsd::wal_drainer_cell", &drainer_defer_cfg).unwrap();
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    let stopped = Arc::new(Mutex::new(false));
    let stopped_cb = Arc::clone(&stopped);
    let target_node = nodes[0].id();
    let simulation = std::thread::current().id();
    fail::cfg_callback("upload::after_take", move || {
        if std::thread::current().id() != simulation {
            return;
        }
        let current = madsim::plugin::node();
        if current == target_node {
            let mut flag = stopped_cb.lock().unwrap();
            if !*flag {
                *flag = true;
                node_local::pause(current);
            }
        }
    })
    .unwrap();
    let (fg1_outcome_tx, fg1_outcome_rx) = futures::channel::oneshot::channel::<String>();
    let fg = node(0).spawn(async move {
        let g = guest().await;
        let res = g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await;
        let _ = fg1_outcome_tx.send(format!("{res:?}"));
    });
    wait_until_after_take(&stopped, fg1_outcome_rx, "foreign part 1 foreground open").await;
    fail::remove("upload::after_take");
    kill_down(nodes[0].id()).await;
    drop(fg);

    // Part 1: Foreign Host 2 takes <C>head WITHOUT writing any commit, verifies it sees only cold
    // commits (NOT Host 1's stale WAL-only `p1_stale_seq`), and closes the cell.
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
                upload_interval_ms: Some(60_000),
                ..Default::default()
            })
            .await
    })
    .await
    .unwrap()
    .expect("foreign Host 2 must take Ordered cell without force_drop_wal");
    let h2_check: Result<(), String> = node(1)
        .spawn({
            let b1 = b1.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell })
                    .await
                    .map_err(|e| format!("h2 open: {e:?}"))?;
                let got = g
                    .read(cladefs::ExtentId { cell, sequence: 1 }, 0, 4096)
                    .await
                    .map_err(|e| format!("h2 read 1: {e:?}"))?;
                if got != b1 {
                    return Err("h2 read 1 mismatch".to_owned());
                }
                let res = g.read(cladefs::ExtentId { cell, sequence: p1_stale_seq }, 0, 4096).await;
                g.close();
                if res != Err(cladefs::Errno::ENOENT) {
                    return Err(format!(
                        "h2 must not see stale WAL-only block {p1_stale_seq}: got {res:?}"
                    ));
                }
                Ok(())
            }
        })
        .await
        .unwrap();
    h2_check.unwrap();

    // Restart Host 1 with drainer HELD first so foreground open must reject stale `p1_stale_seq`
    // even though Host 2 wrote ZERO commits (same `last_commit`!).
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    mgr.spawn(async move {
        let mut client = connect(1).await;
        client.drop_cell(DropCellRequest { tenant: 0, cell }).await?;
        client
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(3),
                fsync: FsyncLevel::Ordered as i32,
                upload_interval_ms: Some(60_000),
                ..Default::default()
            })
            .await
            .map(|_| ())
    })
    .await
    .unwrap()
    .unwrap();
    verify_blocks(node(0), cell, want_cold.clone()).await.unwrap();
    let h1_check1: Result<(), String> = node(0)
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell })
                .await
                .map_err(|e| format!("h1 open: {e:?}"))?;
            let res = g.read(cladefs::ExtentId { cell, sequence: p1_stale_seq }, 0, 4096).await;
            g.close();
            if res != Err(cladefs::Errno::ENOENT) {
                return Err(format!(
                    "stale Ordered WAL block {p1_stale_seq} must NOT resurrect after zero-commit \
                     foreign takeover: got {res:?}"
                ));
            }
            Ok(())
        })
        .await
        .unwrap();
    h1_check1.unwrap();
    fail::remove("cladefsd::wal_drainer_cell");

    // Part 2: Same mid-take crash, followed by Foreign Host 2 taking <C>head AND committing
    // `b5_foreign`, then Host 1 restarts with boot drainer active -> drainer must discard stale
    // WAL-only `p2_stale_seq` and Host 1 must observe `b5_foreign`.
    let (writer4, p2_stale_seq, p2_written) = persist_ordered_wal_commit(
        node(0),
        nodes[0].id(),
        Arc::clone(&faults),
        cell,
        cid,
        20,
        24,
        "foreign part 2 stale commit",
    )
    .await;
    for (seq, block) in p2_written {
        if seq != p2_stale_seq {
            want_cold.insert(seq, block);
        }
    }
    kill_down(nodes[0].id()).await;
    drop(writer4);
    faults.set(bucket_cell::faults::Odds::NONE);

    fail::cfg("cladefsd::wal_drainer_cell", &drainer_defer_cfg).unwrap();
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    let stopped2 = Arc::new(Mutex::new(false));
    let stopped2_cb = Arc::clone(&stopped2);
    fail::cfg_callback("upload::after_take", move || {
        if std::thread::current().id() != simulation {
            return;
        }
        let current = madsim::plugin::node();
        if current == target_node {
            let mut flag = stopped2_cb.lock().unwrap();
            if !*flag {
                *flag = true;
                node_local::pause(current);
            }
        }
    })
    .unwrap();
    let (fg2_outcome_tx, fg2_outcome_rx) = futures::channel::oneshot::channel::<String>();
    let fg2 = node(0).spawn(async move {
        let g = guest().await;
        let res = g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await;
        let _ = fg2_outcome_tx.send(format!("{res:?}"));
    });
    wait_until_after_take(&stopped2, fg2_outcome_rx, "foreign part 2 foreground open").await;
    fail::remove("upload::after_take");
    fail::remove("cladefsd::wal_drainer_cell");
    kill_down(nodes[0].id()).await;
    drop(fg2);

    // Foreign Host 2 takes <C>head at token 4 and commits `b5_foreign` to cold storage.
    let b5_foreign = wal_block(25, 50, 4096);
    mgr.spawn(async move {
        let mut client = connect(2).await;
        client.drop_cell(DropCellRequest { tenant: 0, cell }).await?;
        client
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(4),
                fsync: FsyncLevel::Ordered as i32,
                upload_interval_ms: Some(60_000),
                ..Default::default()
            })
            .await
            .map(|_| ())
    })
    .await
    .unwrap()
    .unwrap();
    node(1)
        .spawn({
            let b5 = b5_foreign.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 50 }, 0, &b5).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();

    // Restart Host 1 with boot drainer active: drainer must discard stale WAL commits.
    node_local::start(nodes[0].id());
    mgr.spawn(async move {
        wait_host_ready(1).await;
    })
    .await
    .unwrap();
    wait_wal_drained(
        nodes[0].id(),
        cid,
        "boot drainer must discard stale Ordered WAL entries after foreign commit",
    )
    .await;
    mgr.spawn(async move {
        let mut client = connect(1).await;
        client.drop_cell(DropCellRequest { tenant: 0, cell }).await?;
        client
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(5),
                fsync: FsyncLevel::Ordered as i32,
                upload_interval_ms: Some(60_000),
                ..Default::default()
            })
            .await
            .map(|_| ())
    })
    .await
    .unwrap()
    .unwrap();
    want_cold.insert(50, b5_foreign);
    verify_blocks(node(0), cell, want_cold).await.unwrap();
    let h1_check2: Result<(), String> = node(0)
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell })
                .await
                .map_err(|e| format!("h1 open part 2: {e:?}"))?;
            let res = g.read(cladefs::ExtentId { cell, sequence: p2_stale_seq }, 0, 4096).await;
            g.close();
            if res != Err(cladefs::Errno::ENOENT) {
                return Err(format!(
                    "stale Ordered block {p2_stale_seq} must not resurrect: got {res:?}"
                ));
            }
            Ok(())
        })
        .await
        .unwrap();
    h1_check2.unwrap();
}

/// Board 17272: By default (`detach_idle_secs` unset), an open writable `Fsync::Wal` cell
/// attaches `<C>head.wal = Some(wal_id)` on the first write and keeps it attached across idle periods
/// longer than `WAL_DETACH_IDLE`, so subsequent writes during a 100% bucket outage complete
/// locally against the POSIX WAL with zero bucket CAS round trips, then drain once healed.
#[madsim::test]
async fn wal_keeps_head_attached_across_idle_and_survives_outage_without_cas() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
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

    let (ready_tx, ready_rx) = futures::channel::oneshot::channel::<()>();
    let (outage_go_tx, outage_go_rx) = futures::channel::oneshot::channel::<()>();
    let (outage_done_tx, outage_done_rx) = futures::channel::oneshot::channel::<()>();
    let (finish_tx, finish_rx) = futures::channel::oneshot::channel::<()>();

    let mut expected = BTreeMap::new();
    for seq in 1..=12u64 {
        expected.insert(seq, wal_block(91, seq, 4096));
    }
    let expected_writer = expected.clone();

    let writer = node(0).spawn(async move {
        let g = guest().await;
        g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
        // Seed one WAL-backed commit so `head.wal = Some(wal1)` attaches, then let cold upload
        // catch up during the idle period while verifying `head.wal` stays attached.
        g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &expected_writer[&1]).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        g.commit(cladefs::Commit::Uploaded).await.unwrap();
        let _ = ready_tx.send(());

        // Wait until manager verified head.wal stayed attached across a 5s idle window and
        // black-holed object storage.
        outage_go_rx.await.unwrap();
        for seq in 2..=12u64 {
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &expected_writer[&seq])
                .await
                .unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
        }
        let _ = outage_done_tx.send(());
        finish_rx.await.unwrap();
        g.commit(cladefs::Commit::Uploaded).await.unwrap();
        g.close();
    });

    ready_rx.await.unwrap();
    // Sleep well past `WAL_DETACH_IDLE` (2s) while caught up and idle: head.wal MUST stay attached.
    madsim::time::sleep(Duration::from_secs(5)).await;
    let stat = mgr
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
    assert_eq!(stat.wal_id, wal1, "open Fsync::Wal cell must stay attached across idle period");

    // Black-hole object storage completely: all 11 WAL commits must succeed without any bucket CAS.
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = outage_go_tx.send(());
    outage_done_rx.await.unwrap();

    // Heal bucket, let writer finish uploaded commit + close (clean detach), then verify on Host 2.
    faults.set(bucket_cell::faults::Odds::NONE);
    let _ = finish_tx.send(());
    writer.await.unwrap();
    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(20)).await.unwrap();

    mgr.spawn(async move {
        take_wal_cell(2, cell, 2, false).await.unwrap();
    })
    .await
    .unwrap();
    verify_blocks(node(1), cell, expected).await.unwrap();
}

/// Review 1117 #5849 regression: reopening a `Fsync::Wal` cell in keep-attached mode without
/// writing must NOT prematurely set `<C>head.wal = Some(W1)` before a durable `Reset` + commit.
/// If Host 1 previously had un-uploaded WAL commits 2 & 3 superseded by a foreign `--force-drop-wal`
/// commit 2' on Host 2, then Host 1 reopens the cell without writing and crashes, rebooting Host 1
/// must NOT phantom-replay stale commit 3 on top of 2'.
#[madsim::test]
async fn wal_reopen_without_write_stays_detached_preventing_stale_replay_after_crash() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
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

    let b1 = wal_block(101, 1, 4096);
    let b2_stale = wal_block(102, 2, 4096);
    let b3_stale = wal_block(103, 3, 4096);
    let b2_foreign = wal_block(202, 2, 4096);

    // Step 1: Host 1 attaches W1 via an Ordered commit, waits for commit 1 to upload (staying
    // attached in default keep-attached mode), then during a bucket outage writes un-uploaded WAL
    // commits 2 and 3 onto W1 and dies.
    let (seeded_tx, seeded_rx) = futures::channel::oneshot::channel::<()>();
    let (outage_tx, outage_rx) = futures::channel::oneshot::channel::<()>();
    let (wal_done_tx, wal_done_rx) = futures::channel::oneshot::channel::<()>();
    let h1_writer = node(0).spawn({
        let (b1, b2s, b3s) = (b1.clone(), b2_stale.clone(), b3_stale.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            let _ = seeded_tx.send(());
            outage_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &b2s).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 3 }, 0, &b3s).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = wal_done_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    seeded_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = outage_tx.send(());
    wal_done_rx.await.unwrap();

    // Kill Host 1 while commits 2 & 3 exist ONLY on W1.
    h1_writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);

    // Step 2: Foreign Host 2 takes via --force-drop-wal, uploads its own commit 2' (sequence 2),
    // and closes cleanly so head.wal == None and cold_acked == 2.
    mgr.spawn(async move {
        take_wal_cell(2, cell, 2, true).await.unwrap();
    })
    .await
    .unwrap();
    node(1)
        .spawn({
            let b2f = b2_foreign.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &b2f).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();
    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(20)).await.unwrap();

    // Step 3: Host 1 reboots with W1 still holding stale commits 2 & 3 on disk. Host 1 takes and
    // opens the cell writable WITHOUT writing; head.wal must stay None so no stale entry can
    // replay if Host 1 crashes before its first write.
    node_local::start(nodes[0].id());
    let wal1_again = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    assert_eq!(wal1_again, wal1);
    mgr.spawn(async move {
        take_wal_cell(1, cell, 3, false).await.unwrap();
    })
    .await
    .unwrap();
    let (opened_tx, opened_rx) = futures::channel::oneshot::channel::<()>();
    let h1_open = node(0).spawn(async move {
        let g = guest().await;
        g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
        let _ = opened_tx.send(());
        std::future::pending::<()>().await;
    });
    opened_rx.await.unwrap();
    madsim::time::sleep(Duration::from_millis(200)).await;
    let head =
        bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
            .await
            .unwrap()
            .unwrap();
    assert!(head.wal.is_none(), "idle open must not set head.wal before first WAL write");

    // Crash Host 1 before any write/fsync!
    h1_open.abort();
    kill_down(nodes[0].id()).await;

    // Step 4: Reboot Host 1 again and verify stale commit 3 was NOT replayed!
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let mut want = BTreeMap::new();
    want.insert(1, b1);
    want.insert(2, b2_foreign);
    verify_blocks(node(0), cell, want).await.unwrap();
    let stale_check: Result<(), String> = node(0)
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell })
                .await
                .map_err(|e| format!("reopen after crash: {e:?}"))?;
            let res = g.read(cladefs::ExtentId { cell, sequence: 3 }, 0, 4096).await;
            g.close();
            if res != Err(cladefs::Errno::ENOENT) {
                return Err(format!("stale commit 3 must not phantom-replay: got {res:?}"));
            }
            Ok(())
        })
        .await
        .unwrap();
    stale_check.unwrap();
}
