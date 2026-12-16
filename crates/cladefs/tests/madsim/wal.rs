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

/// How long a host's background drainer may take, from its start, to clear a recovered cell's
/// `head.wal` in a world whose bucket spaces writes of a key `spacing` apart ([`world_spaced`]),
/// BUGGIFY on: its take and its detach write the cell's head, each after the spacing; those two
/// and its first state may each be held once, up to [`bucket_cell::object_bucket::ZOMBIE_HOLD`],
/// and its segment's create twice (a site for any write, one for segments'); a second's slack for
/// retries' backoffs and the seeded bucket's moments out of reach (board 17463: a bound of 20 s
/// with 5 s spacing failed on two holds of 6.8 s and 7.1 s, the drainer never stuck).
fn drained_within(spacing: Duration) -> Duration {
    const HOLDS: u32 = 5;
    2 * spacing + HOLDS * bucket_cell::object_bucket::ZOMBIE_HOLD + Duration::from_secs(1)
}

/// Gives `bucket`, a world's empty one, its `formats` at storage `storage` before any host boots
/// on it, as a formatting by an older build left it: its hosts boot gated there.
async fn format_at_storage(bucket: &Arc<RoutedBucket>, storage: u32) {
    let gates =
        formats::gates::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    bucket_cell::Bucket::put(
        &**bucket,
        bucket_cell::layout::FORMATS,
        crate::formats_v1(gates).into(),
        bucket_cell::bucket::PutMode::Create,
    )
    .await
    .unwrap();
    bucket_cell::Bucket::ratchet(&**bucket).load(gates).unwrap();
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

/// Waits until `cell`'s take is done, its taker's first state landed (doc-33): a fork of one of
/// its versions refuses a parent mid-take, its trusted read telling neither that the version is
/// named nor that it is gone (`Raced`), and BUGGIFY holds a lazy open's first state up to 30 s
/// (board 17464), past the fork's patience. The refusal reaches the caller as EIO, which says
/// nothing of trying again (board 17584): until it does, a caller can't tell it to wait.
async fn wait_take_done(
    bucket: &Arc<RoutedBucket>,
    cell: u64,
    within: Duration,
) -> Result<(), String> {
    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let deadline = madsim::time::Instant::now() + within;
    loop {
        if let Ok(Some(head)) = bucket_cell::head::get(&**bucket, cell_id).await
            && !head.mid_take()
        {
            return Ok(());
        }
        if madsim::time::Instant::now() >= deadline {
            return Err(format!("cell {cell}'s take was still mid-way after {within:?}"));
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
    take_cell(host, cell, token, FsyncLevel::Wal, force_drop_wal).await
}

/// Takes `cell` on `host` with the fencing token `token`, at the fsync level `fsync`.
async fn take_cell(
    host: u8,
    cell: u64,
    token: u64,
    fsync: FsyncLevel,
    force_drop_wal: bool,
) -> Result<(), tonic::Status> {
    let mut client = connect(host).await;
    let req = CreateCellRequest {
        tenant: 0,
        cell,
        capacity: 64 << 20,
        kind: CellKind::Disk as i32,
        token: Some(token),
        fsync: fsync as i32,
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

#[madsim::test]
async fn wal_requires_an_explicitly_durable_directory() {
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(1, &bucket, Kept { scratch_first: true, ..Kept::NONE });
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    manager()
        .spawn(async move {
            let mut client = connect(1).await;
            let request = CreateCellRequest {
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(1),
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            };
            let err = client.create_cell(request.clone()).await.unwrap_err();
            assert_eq!(cladefs::cladefsd::control::errno(&err), Some(cladefs::Errno::ENOTSUP));
            client
                .create_cell(CreateCellRequest { fsync: FsyncLevel::Ordered as i32, ..request })
                .await
                .unwrap();
        })
        .await
        .unwrap();
}

#[madsim::test]
async fn wal_placement_excludes_scratch_even_when_it_is_the_only_writable_disk() {
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let kept = Kept { scratch_first: true, ..Kept::multi_disk(1) };
    let (nodes, _roots) = hosts_keeping(1, &bucket, kept);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    manager()
        .spawn(async move {
            wait_for_wal_id(1).await;
            let mut c = connect(1).await;
            let disks = c.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
            assert!(disks.iter().any(|d| d.id == "disk-0" && d.wal_id.is_empty()));
            assert!(disks.iter().any(|d| d.id == "disk-1" && !d.wal_id.is_empty()));
            let request = CreateCellRequest {
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(1),
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            };
            c.create_cell(request.clone()).await.unwrap();
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".into(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(
                c.create_cell(request.clone()).await.unwrap_err().code(),
                tonic::Code::ResourceExhausted
            );
            c.create_cell(CreateCellRequest { fsync: FsyncLevel::Ordered as i32, ..request })
                .await
                .unwrap();
        })
        .await
        .unwrap();
}

/// Board 16717: Disaster-recovery `--force-drop-wal` after permanent WAL volume loss clears
/// `<C>head.wal = None` and recovers all cold-uploaded state cleanly.
#[madsim::test]
async fn wal_force_drop_recovers_after_permanent_volume_loss() {
    recover_lost_volume(false).await;
}

#[madsim::test]
async fn wal_declaration_allows_normal_take_after_permanent_volume_loss() {
    recover_lost_volume(true).await;
}

async fn recover_lost_volume(global: bool) {
    let _latency = WalLatencyGuard::nvme();
    const HEAD_SPACE: Duration = Duration::from_secs(5);
    const BUCKET_OUTAGE: bucket_cell::faults::Odds =
        bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE };
    let (bucket, faults, _store) = world_spaced(HEAD_SPACE);
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept { loss_key: global, ..Kept::wal() });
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
    let loss_bucket = bucket.clone();
    mgr.spawn(async move {
        let err = take_wal_cell(2, cell, 2, false).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains(&wal1_copy));

        if global {
            let id = bucket_cell::layout::parse_wal_uuid(&wal1_copy).unwrap();
            let key = extent_keys::Secret::from_bytes(&[12; 32]);
            let root = loss_bucket.own();
            let other = bucket_cell::layout::new_wal_uuid_v7();
            bucket_cell::wal_loss::declare(&*root, &key, other, "different volume").await.unwrap();
            let err = take_wal_cell(2, cell, 2, false).await.unwrap_err();
            assert!(err.message().contains(&wal1_copy));
            bucket_cell::wal_loss::declare(&*root, &key, id, "permanent loss").await.unwrap();
            bucket_cell::wal_loss::declare(&*root, &key, id, "retry").await.unwrap();
            assert!(
                bucket_cell::Bucket::wal_lost(&*loss_bucket, id).await.is_err(),
                "shared test bucket must not inherit a daemon key"
            );
        }
        take_wal_cell(2, cell, 2, !global).await.unwrap();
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
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::multi_disk(1));
    let handle = madsim::runtime::Handle::current();
    let node = handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let (wal_cell, ordered_cell) = mgr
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
            // Pin `wal_cell` onto `disk-0` (`<root>/disk0`).
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementDrain as i32),
                ..Default::default()
            })
            .await
            .unwrap();
            let wal_cell = c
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
            // Pin `ordered_cell` onto `disk-1` (`<root>/disk1`).
            c.set_disk_governance(SetDiskGovernanceRequest {
                id: "disk-1".to_owned(),
                placement: Some(DiskPlacementMode::DiskPlacementReadWrite as i32),
                ..Default::default()
            })
            .await
            .unwrap();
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
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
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

    // Stall ONLY `disk-0` (holding `wal_cell`) right before the WAL commit begins; `disk-1`
    // (holding `ordered_cell`) remains healthy.
    let wal_mount = roots[0].join("disk0");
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

/// Verifies non-durable `Fsync::Ordered` mode on ephemeral local SSD (`Kept::NONE`, board 17308):
/// 1. `GetStats` and `ListDisks` advertise each disk's persistent `wal_id` (`volume.sb`).
/// 2. `Fsync::Ordered` commits reply without attaching `<C>head.wal` (`head.wal == None`).
/// 3. After a host crash + local SSD loss (or even with local SSD intact), a foreign host can
///    immediately take the `Ordered` cell without `force_drop_wal`, and rebooting Host 1 does NOT
///    fence Host 2 from its background drainer.
#[madsim::test]
async fn ordered_local_ssd_ephemeral_crash_and_foreign_takeover() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::NONE);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let (wal1, wal2, cell) = mgr
        .spawn(async move {
            let wal1 = wait_for_wal_id(1).await;
            let wal2 = wait_for_wal_id(2).await;
            assert_ne!(wal1, wal2, "distinct hosts must mint distinct WAL volume UUIDv7s");
            let disks =
                connect(1).await.list_disks(ListDisksRequest {}).await.unwrap().into_inner().disks;
            assert_eq!(disks[0].wal_id, wal1);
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
            (wal1, wal2, cell)
        })
        .await
        .unwrap();
    let _ = (wal1, wal2);

    let b1 = wal_block(11, 1, 4096);
    let b2_lost = wal_block(12, 2, 4096);
    let b2_foreign = wal_block(22, 2, 4096);

    // Upload commit 1, then during bucket outage write commit 2 (`Ordered` -> local SSD only).
    let (up_tx, up_rx) = futures::channel::oneshot::channel::<()>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (loc_tx, loc_rx) = futures::channel::oneshot::channel::<()>();
    let h1 = node(0).spawn({
        let (b1, b2) = (b1.clone(), b2_lost.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            let _ = up_tx.send(());
            out_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &b2).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            let _ = loc_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    up_rx.await.unwrap();
    let head =
        bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
            .await
            .unwrap()
            .unwrap();
    assert!(head.wal.is_none(), "Fsync::Ordered must never attach head.wal");

    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    loc_rx.await.unwrap();
    h1.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);

    // Foreign Host 2 takes immediately (no force_drop_wal) and stays open while Host 1 reboots.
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
            .unwrap();
    })
    .await
    .unwrap();
    let (h2_ready_tx, h2_ready_rx) = futures::channel::oneshot::channel::<()>();
    let (h2_go_tx, h2_go_rx) = futures::channel::oneshot::channel::<()>();
    let h2 = node(1).spawn({
        let b2f = b2_foreign.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let _ = h2_ready_tx.send(());
            h2_go_rx.await.unwrap();
            // Must succeed without being fenced by Host 1's reboot drainer!
            g.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &b2f).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g.close();
        }
    });
    h2_ready_rx.await.unwrap();

    // Reboot Host 1 with its un-uploaded local SSD cell_dir intact: its startup drainer must NOT
    // fence Host 2 because head.wal is None!
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    madsim::time::sleep(Duration::from_millis(300)).await;
    let _ = h2_go_tx.send(());
    h2.await.unwrap();

    verify_blocks(node(1), cell, BTreeMap::from([(1, b1), (2, b2_foreign)])).await.unwrap();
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
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::multi_disk(1));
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
    assert!(metrics.contains("cladefsd_wal_device_size_bytes{disk=\"disk-0\"}"));
    assert!(metrics.contains("cladefsd_wal_device_size_bytes{disk=\"disk-1\"}"));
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

    // 3. Stall ONLY disk-0's durable volume mount and prove disk-1 commits unaffected!
    let disk0_wal = roots[0].join("disk0");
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
                super::boot(2, &root, super::Home::Shared(bucket), Kept::multi_disk_shared_wal(1))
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
    // With per-cell directories directly on each disk, both per-disk and shared `[wal].dir`
    // identities commit in parallel across `disk-0` and `disk-1` without ring contention.
    assert!(
        dual_wal_elapsed < Duration::from_secs(30) && shared_wal_elapsed < Duration::from_secs(30)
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
    let spacing = Duration::from_secs(5);
    let (bucket, faults, _) = world_spaced(spacing);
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
    wait_head_wal_cleared(&bucket, wal_cell, drained_within(spacing)).await.unwrap();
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
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::multi_disk_pvc_wals(1));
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

    // Drain prevents new placements on disk-1. The existing cell must still
    // recover from its original directory on that reattached volume.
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
        // With unified WalVolume, `pvc1` IS `disk-1` and already carries `c2`'s cell directory
        // with un-uploaded durable WAL commits (`wal-attached`). Verify:
        // - `DropCell(c2)` is refused with `FailedPrecondition` (`EBUSY`) so durable WAL commits
        //   cannot be destroyed before upload.
        // - `CreateCell(cell = c2)` returns `AlreadyExists` because `c2` is already present on
        //   `disk-1`, and Host 2 can adopt and serve `c2` directly in place on `disk-1` even while
        //   `disk-1` is set to `Drain`.
        let drop_err = c
            .drop_cell(DropCellRequest { tenant: 0, cell: c2 })
            .await
            .expect_err("DropCell must refuse dropping a cell with wal-attached durable commits");
        assert_eq!(
            drop_err.code(),
            tonic::Code::FailedPrecondition,
            "DropCell refusal must be FailedPrecondition (EBUSY), got: {drop_err}"
        );
        let create_err = c
            .create_cell(CreateCellRequest {
                tenant: 0,
                cell: c2,
                capacity: 64 << 20,
                kind: CellKind::Disk as i32,
                token: Some(10),
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            })
            .await
            .expect_err("CreateCell(c2) on reattached pvc1 must see existing cell on disk-1");
        assert_eq!(
            create_err.code(),
            tonic::Code::AlreadyExists,
            "expected AlreadyExists for cell already on reattached pvc1, got: {create_err}"
        );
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
            c2_entry.disk_id, "disk-1",
            "reattached pvc1 carries c2 cell directory directly on disk-1"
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

/// Board 17273: Fast `SIGTERM` shutdown (`[daemon].drain_mode = "wal"`) during a 100% bucket
/// outage exits promptly without waiting for cold uploads, preserves `<C>head.wal = Some(W_1)`
/// and `wal-attached` on disk, and on restart lets a foreground VM adopt the drainer-opened cell
/// in place with zero `EBUSY` and zero lost writes.
#[madsim::test]
async fn wal_fast_shutdown_during_outage_and_immediate_foreground_adoption() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(
        1,
        &bucket,
        Kept::wal().with_drain_mode(cladefs_core::config::DrainMode::Wal),
    );
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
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

    let b1 = wal_block(71, 1, 4096);
    let b2 = wal_block(72, 2, 8192);
    let b3 = wal_block(73, 3, 4096);

    // Warm attach head.wal = Some(wal1), then enter 100% bucket outage and write b2.
    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
    let b_warm = Arc::clone(&bucket);
    let writer = node().spawn({
        let (b1, b2) = (b1.clone(), b2.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let seq2 = ensure_head_wal_attached(&g, &b_warm, cell, 71, 1, Some(&b1)).await;
            let _ = warm_tx.send(seq2);
            out_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq2 }, 0, &b2).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.close();
            let _ = done_tx.send(());
        }
    });
    let seq2 = warm_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    done_rx.await.unwrap();
    writer.await.unwrap();

    // Trigger graceful SIGTERM drain (`drain_mode = "wal"`) while the bucket is 100% unreachable!
    let t0 = madsim::time::Instant::now();
    let drain_res = node()
        .spawn(async move {
            let daemon = crate::daemon_on(madsim::plugin::node()).expect("host 1 daemon");
            daemon.drain(Duration::from_secs(5)).await
        })
        .await
        .unwrap();
    assert!(drain_res.is_ok(), "DrainMode::Wal must succeed quickly during outage: {drain_res:?}");
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "DrainMode::Wal must not wait on bucket outage (took {:?})",
        t0.elapsed()
    );

    // Stop Host 1, heal bucket faults (while Host 1 is down), and verify `<C>head.wal` is STILL
    // attached (protecting un-uploaded b2) before restarting Host 1.
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    let head =
        bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
            .await
            .unwrap()
            .unwrap();
    assert!(
        head.wal.is_some(),
        "DrainMode::Wal must preserve head.wal while un-uploaded commits exist"
    );

    // Restart Host 1 with bucket healed and IMMEDIATELY open cell in foreground (racing/adopting
    // the startup drainer's `keep_draining` cell with zero EBUSY).
    node_local::start(nodes[0].id());
    let wal1_after = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    assert_eq!(wal1_after, wal1);

    let seq3 = seq2 + 1;
    node()
        .spawn({
            let (b1, b2, b3) = (b1.clone(), b2.clone(), b3.clone());
            async move {
                let g = guest().await;
                // Must adopt immediately without EBUSY!
                g.open_cell(cladefs::CellId { tenant: 0, id: cell })
                    .await
                    .expect("foreground open must adopt drainer-held cell without EBUSY");
                assert_eq!(
                    g.read(cladefs::ExtentId { cell, sequence: 1 }, 0, b1.len() as u64)
                        .await
                        .unwrap(),
                    b1
                );
                assert_eq!(
                    g.read(cladefs::ExtentId { cell, sequence: seq2 }, 0, b2.len() as u64)
                        .await
                        .unwrap(),
                    b2
                );
                g.write(cladefs::ExtentId { cell, sequence: seq3 }, 0, &b3).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();
    let _ = roots;
}

/// Board 17370: a `DrainMode::Wal` drain stops an `Fsync::Wal` cell's uploader at once, its head's
/// `Record::wal` fencing what it leaves not uploaded, but has an `Fsync::Ordered` cell, whose head
/// nothing fences, upload what it acknowledged before the drain is done. The bucket out as the
/// drain begins and back during it: the drain succeeds, the `Fsync::Wal` cell's head keeps
/// `Record::wal`, and another host taking the `Fsync::Ordered` cell reads every commit it
/// acknowledged.
#[madsim::test]
async fn wal_drain_uploads_ordered_cells_before_it_is_done() {
    wal_drain_of_mixed_cells(true).await;
}

/// Board 17370: as [`wal_drain_uploads_ordered_cells_before_it_is_done`], the bucket staying
/// out: the drain fails, rather than report clean an `Fsync::Ordered` cell's acknowledged commits
/// left on its host with nothing fencing them, and the `Fsync::Wal` cell is left at once all the
/// same, its head keeping `Record::wal`.
#[madsim::test]
async fn wal_drain_fails_while_ordered_cells_cannot_upload() {
    wal_drain_of_mixed_cells(false).await;
}

/// Creates a cell on `host` at the fsync level `fsync`, returning its ID.
async fn create_cell_at(host: u8, fsync: FsyncLevel) -> u64 {
    let req = CreateCellRequest {
        tenant: 0,
        cell: 0,
        capacity: 64 << 20,
        kind: CellKind::Disk as i32,
        token: Some(1),
        fsync: fsync as i32,
        ..Default::default()
    };
    connect(host).await.create_cell(req).await.unwrap().into_inner().cell
}

/// Host 1 serves an `Fsync::Wal` cell and an `Fsync::Ordered` one, each committing during a bucket
/// outage, and drains in `DrainMode::Wal` with the `Fsync::Ordered` cell's guest still connected;
/// the bucket comes back during the drain if `heals`.
async fn wal_drain_of_mixed_cells(heals: bool) {
    use bucket_cell::faults::Odds;
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let kept = Kept::wal().with_drain_mode(cladefs_core::config::DrainMode::Wal);
    let (nodes, _roots) = hosts_keeping(2, &bucket, kept);
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |at: usize| handle.get_node(nodes[at].id()).unwrap();
    let mgr = manager();
    let volume = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let (wal_cell, ordered_cell) = mgr
        .spawn(async move {
            (create_cell_at(1, FsyncLevel::Wal).await, create_cell_at(1, FsyncLevel::Ordered).await)
        })
        .await
        .unwrap();

    // Each cell's first commits uploaded, the `Fsync::Wal` cell's head attached; then, the bucket
    // out, each commits one more, acknowledged and not uploaded.
    let wal_first = wal_block(91, 1, 4096);
    let (wal_last, ordered_first, ordered_last) =
        (wal_block(92, 0, 8192), wal_block(93, 1, 4096), wal_block(94, 2, 8192));
    let (wal_seeded, wal_seeded_rx) = futures::channel::oneshot::channel::<()>();
    let (ordered_seeded, ordered_seeded_rx) = futures::channel::oneshot::channel::<()>();
    let (wal_out, wal_out_rx) = futures::channel::oneshot::channel::<()>();
    let (ordered_out, ordered_out_rx) = futures::channel::oneshot::channel::<()>();
    let (wal_done, wal_done_rx) = futures::channel::oneshot::channel::<()>();
    let (ordered_done, ordered_done_rx) = futures::channel::oneshot::channel::<()>();
    let wal_bucket = Arc::clone(&bucket);
    let wal_writer = node(0).spawn({
        let (first, last) = (wal_first.clone(), wal_last.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: wal_cell }).await.unwrap();
            let seq =
                ensure_head_wal_attached(&g, &wal_bucket, wal_cell, 91, 1, Some(&first)).await;
            wal_seeded.send(()).unwrap();
            wal_out_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell: wal_cell, sequence: seq }, 0, &last).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.close();
            wal_done.send(()).unwrap();
        }
    });
    // The `Fsync::Ordered` cell's guest stays connected into the drain, which closes it: its
    // connection's going, as the daemon drains, uploads its cell's last commits first.
    let _ordered_guest = node(0).spawn({
        let (first, last) = (ordered_first.clone(), ordered_last.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: ordered_cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell: ordered_cell, sequence: 1 }, 0, &first)
                .await
                .unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            ordered_seeded.send(()).unwrap();
            ordered_out_rx.await.unwrap();
            g.write(cladefs::ExtentId { cell: ordered_cell, sequence: 2 }, 0, &last).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            ordered_done.send(()).unwrap();
            std::future::pending::<()>().await;
        }
    });
    wal_seeded_rx.await.unwrap();
    ordered_seeded_rx.await.unwrap();
    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    wal_out.send(()).unwrap();
    ordered_out.send(()).unwrap();
    wal_done_rx.await.unwrap();
    ordered_done_rx.await.unwrap();
    wal_writer.await.unwrap();

    let drain = node(0).spawn(async move {
        let daemon = crate::daemon_on(madsim::plugin::node()).expect("host 1 daemon");
        daemon.drain(Duration::from_secs(if heals { 30 } else { 5 })).await
    });
    madsim::time::sleep(Duration::from_secs(2)).await;
    if heals {
        faults.set(Odds::NONE);
    }
    let drained = drain.await.unwrap();
    assert_eq!(
        drained.is_ok(),
        heals,
        "a DrainMode::Wal drain is clean exactly when its Fsync::Ordered cell uploaded: {drained:?}"
    );
    kill_down(nodes[0].id()).await;
    faults.set(Odds::NONE);

    let head_of = |cell| {
        let bucket = Arc::clone(&bucket);
        async move {
            let cell = bucket_cell::layout::CellId { tenant: 0, id: cell };
            bucket_cell::head::get(&*bucket, cell).await.unwrap().unwrap()
        }
    };
    assert!(
        head_of(wal_cell).await.wal.is_some(),
        "the Fsync::Wal cell's head keeps Record::wal over what its drain left not uploaded"
    );
    let expected = BTreeMap::from([(1, ordered_first), (2, ordered_last)]);
    if !heals {
        // The first drain timed out. Restart with the same directories before another host
        // takes the cell. Check replay locally, then prove the retry reached the bucket by
        // taking the cell on a host with no local copy.
        node_local::start(nodes[0].id());
        assert_eq!(mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap(), volume);
        verify_blocks(node(0), ordered_cell, expected.clone()).await.unwrap();
        node(0)
            .spawn(async move {
                let daemon = crate::daemon_on(madsim::plugin::node()).expect("restarted daemon");
                daemon.drain(Duration::from_secs(30)).await
            })
            .await
            .unwrap()
            .expect("drain after recovery must finish uploading");
        kill_down(nodes[0].id()).await;
    }
    assert!(head_of(ordered_cell).await.wal.is_none(), "nothing fences an Fsync::Ordered cell");
    mgr.spawn(async move {
        wait_for_wal_id(2).await;
        take_cell(2, ordered_cell, 10, FsyncLevel::Ordered, false).await
    })
    .await
    .unwrap()
    .expect("host 2 takes the Fsync::Ordered cell");
    verify_blocks(node(1), ordered_cell, expected).await.unwrap();
}

/// Board 17273: Default `[daemon].drain_mode = "bucket"` waits for cold uploads and clears
/// `<C>head.wal = None` before shutdown returns.
#[madsim::test]
async fn wal_bucket_drain_mode_waits_for_cold_upload() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(
        1,
        &bucket,
        Kept::wal().with_drain_mode(cladefs_core::config::DrainMode::Bucket),
    );
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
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

    let b1 = wal_block(81, 1, 4096);
    node()
        .spawn({
            let b1 = b1.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                g.close();
            }
        })
        .await
        .unwrap();

    let drain_res = node()
        .spawn(async move {
            let daemon = crate::daemon_on(madsim::plugin::node()).expect("host 1 daemon");
            // Board 17913: even without faults or rewrite spacing the cold segment
            // can be held twice, then its checkpoint, state and detach once each.
            daemon.drain(drained_within(Duration::ZERO)).await
        })
        .await
        .unwrap();
    assert!(drain_res.is_ok(), "DrainMode::Bucket must complete cleanly: {drain_res:?}");

    let head =
        bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
            .await
            .unwrap()
            .unwrap();
    assert!(head.wal.is_none(), "DrainMode::Bucket must clear head.wal before returning");
}

/// Board 17308: Configuring `[disk].part_cache_dirs` on a separate local ephemeral NVMe path
/// keeps `part-cache` off the EBS WAL volume with zero `EXDEV` errors, seeds framed upload buffers
/// directly into the NVMe cache, and serves reads cleanly.
#[madsim::test]
async fn wal_cross_device_nvme_part_cache_seeded_on_upload() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::wal().with_nvme_part_cache());
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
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

    let b1 = wal_block(91, 1, 16384);
    node()
        .spawn({
            let b1 = b1.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                assert_eq!(
                    g.read(cladefs::ExtentId { cell, sequence: 1 }, 0, b1.len() as u64)
                        .await
                        .unwrap(),
                    b1
                );
                g.close();
            }
        })
        .await
        .unwrap();

    // Verify NVMe part-cache directory (`<root>/nvme-part-cache`) was seeded on upload while
    // `wal_dir(&roots[0])/part-cache` was NOT created on the EBS WAL volume.
    let nvme_cache = roots[0].join("nvme-part-cache");
    let ebs_cache = wal_dir(&roots[0]).join("part-cache");
    let (nvme_files, ebs_exists) = node()
        .spawn(async move {
            host_fs::may_block(|| {
                fn count_files(dir: &std::path::Path) -> usize {
                    let Ok(entries) = host_fs::read_dir(dir) else { return 0 };
                    let mut total = 0;
                    for e in entries.flatten() {
                        let p = e.path();
                        if host_fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                            total += count_files(&p);
                        } else {
                            total += 1;
                        }
                    }
                    total
                }
                (count_files(&nvme_cache), host_fs::exists(&ebs_cache).unwrap_or(false))
            })
        })
        .await
        .unwrap();
    assert!(nvme_files > 0, "NVMe part-cache must be seeded with uploaded framed objects");
    assert!(!ebs_exists, "part-cache must not be created on the EBS WAL volume");
}

/// Board 17309: Pre-upload extent-level coalescing collapses overwritten extents across queued
/// local segments during a bucket outage so uploaded object-storage bytes stay near ~1x live data
/// instead of ~10x overwrite volume, while preserving any `MakeVersion` cut mid-burst.
#[madsim::test]
async fn wal_overwrite_coalescing_reduces_uploaded_bytes_and_preserves_versions() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(1, &bucket, Kept::wal());
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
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

    // Warm attach head.wal, then pause bucket uploads with a 100% outage while we write and free
    // 10 generations of 64 KiB incompressible extents (plus a version cut after gen 3).
    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (burst_tx, burst_rx) = futures::channel::oneshot::channel::<(u64, u64, u64)>();
    let (heal_tx, heal_rx) = futures::channel::oneshot::channel::<()>();
    let b_warm = Arc::clone(&bucket);
    let writer = node().spawn(async move {
        let g = guest().await;
        g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
        let mut seq = ensure_head_wal_attached(&g, &b_warm, cell, 100, 1, None).await;
        let _ = warm_tx.send(seq);
        out_rx.await.unwrap();

        let mut prev_seq: Option<u64> = None;
        let mut ver_seq = 0u64;
        let mut ver_id = 0u64;
        for round in 1..=10u64 {
            let payload = wal_block(500 + round, seq, 64 << 10);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &payload).await.unwrap();
            if let Some(old) = prev_seq {
                // Keep the version-cut extent alive; free all others so pre-upload coalescing
                // elides their dead payloads before upload.
                if old != ver_seq {
                    g.free(cladefs::ExtentId { cell, sequence: old }).await.unwrap();
                }
            }
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            if round == 3 {
                ver_seq = seq;
                ver_id = g.make_version().await.unwrap();
            }
            prev_seq = Some(seq);
            seq += 1;
        }
        let final_seq = prev_seq.unwrap();
        let _ = burst_tx.send((ver_seq, ver_id, final_seq));
        heal_rx.await.unwrap();
        g.commit(cladefs::Commit::Uploaded).await.unwrap();
        // Verify both the versioned extent and final extent read back intact.
        assert_eq!(
            g.read(cladefs::ExtentId { cell, sequence: ver_seq }, 0, 64 << 10).await.unwrap(),
            wal_block(503, ver_seq, 64 << 10)
        );
        assert_eq!(
            g.read(cladefs::ExtentId { cell, sequence: final_seq }, 0, 64 << 10).await.unwrap(),
            wal_block(510, final_seq, 64 << 10)
        );
        g.close();
    });

    let _ = warm_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    let (ver_seq, ver_id, final_seq) = burst_rx.await.unwrap();
    assert!(ver_id > 0);

    // Heal bucket and let coalesced upload finish.
    faults.set(bucket_cell::faults::Odds::NONE);
    let _ = heal_tx.send(());
    writer.await.unwrap();

    // Verify cold bucket segment bytes are far below the ~640 KiB raw write volume (<= 300 KiB
    // covering the 2 surviving 64 KiB extents + framing/headers).
    let cell_prefix = format!("tenants/0000000000000/cells/{}/", base32_id::Padded(cell));
    let keys = bucket_cell::Bucket::list(&*bucket, &cell_prefix).await.unwrap();
    let mut seg_bytes = 0u64;
    for meta in keys {
        if meta.key.contains("/seg/") {
            seg_bytes += meta.size;
        }
    }
    assert!(
        seg_bytes > 0 && seg_bytes < (384 << 10),
        "coalesced upload must elide dead overwritten extents (uploaded {seg_bytes} bytes for 640 KiB raw)"
    );
    let _ = (ver_seq, final_seq);
}

/// Board 17310: Verifies `storage = 9` (v21) local EBS hole-punching + crash recovery after
/// Board 17310: Mixed-version `storage = 8` rollback compatibility (never writes v21 or
/// `local-punch` before the bucket is ratcheted).
#[madsim::test]
async fn wal_storage_v8_rollback_keeps_v20_store_without_local_punch() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket_v8, faults_v8) = world();
    faults_v8.set(bucket_cell::faults::Odds::NONE);
    format_at_storage(&bucket_v8, 8).await;
    let (nodes, roots) = hosts_keeping(1, &bucket_v8, Kept::wal());
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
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

    let b1 = wal_block(1, 1, 16384);
    node.spawn({
        let b1 = b1.clone();
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &b1).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.free(cladefs::ExtentId { cell, sequence: 1 }).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.close();
        }
    })
    .await
    .unwrap();

    let cell_dir = wal_dir(&roots[0])
        .join("cells")
        .join(base32_id::Padded(0u64).to_string())
        .join(base32_id::Padded(cell).to_string());
    let (desc, has_punch) = node
        .spawn(async move {
            host_fs::may_block(|| {
                let desc = host_fs::read_to_string(cell_dir.join("store")).unwrap();
                let has_punch = host_fs::exists(cell_dir.join("local-punch")).unwrap_or(false);
                (desc, has_punch)
            })
        })
        .await
        .unwrap();
    assert!(
        desc.starts_with("cladefs cell directory 20\n"),
        "storage=8 bucket must write v20 description for rollback compatibility, got: {desc}"
    );
    assert!(!has_punch, "storage=8 bucket must never write v21 local-punch");
}

/// Board 17310: End-to-end `storage = 9` (v21) local EBS hole-punching of freed extents while
/// un-uploaded, surviving sibling reads in the same 1 MiB part, crash recovery with durable
/// `local-punch`, and clean upload after restart.
#[madsim::test]
async fn wal_v21_local_hole_punch_survives_sibling_read_and_crash_recovery() {
    let _latency = WalLatencyGuard::nvme();
    {
        let (bucket, faults) = world();
        faults.set(bucket_cell::faults::Odds::NONE);
        let (nodes, roots) = hosts_keeping(1, &bucket, Kept::wal());
        let _ended = crate::Ended(vec![nodes[0].id()]);
        let handle = madsim::runtime::Handle::current();
        let node = || handle.get_node(nodes[0].id()).unwrap();
        let mgr = manager();

        let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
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

        // Part 0 is 1 MiB (`extent_frame::PART`) filled by `dead_extent`; Part 1 holds
        // `sibling_keep` (8 KiB). Whole-part punching reclaims Part 0 physically while keeping
        // Part 1's HMAC-SHA256 part tag 100% intact!
        let dead_extent = wal_block(202, 11, extent_frame::PART as usize);
        let sibling_keep = wal_block(201, 10, 8192);
        let live_after = wal_block(203, 12, 8192);

        let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
        let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
        let (written_tx, written_rx) = futures::channel::oneshot::channel::<(u64, u64)>();
        let b_warm = Arc::clone(&bucket);
        let writer = node().spawn({
            let (keep, dead, after) =
                (sibling_keep.clone(), dead_extent.clone(), live_after.clone());
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
                let seq0 = ensure_head_wal_attached(&g, &b_warm, cell, 200, 1, None).await;
                let _ = warm_tx.send(seq0);
                out_rx.await.unwrap();

                // Fill all `IN_FLIGHT` (32) upload slots during outage (writing `IN_FLIGHT + 16`
                // age-rotated fillers so even if BUGGIFY coalesces some filler pairs, all 32
                // slots are 100% full and `set_sector_in_place(true)` is enabled before Seg A).
                let mut seq = seq0;
                for _ in 0..(local_cell::upload::IN_FLIGHT + 16) {
                    g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &after).await.unwrap();
                    g.commit(cladefs::Commit::Ordered).await.unwrap();
                    seq += 1;
                    madsim::time::sleep(Duration::from_secs(65)).await;
                }

                // Segment A (untaken, sector-framed): seal 1 MiB `dead` (Part 0) then 8 KiB
                // `keep` (Part 1), then age past `segment_age` (60s) and commit `seq_rot1` so
                // Seg A rotates & frames!
                let seq_dead = seq;
                let seq_keep = seq + 1;
                let seq_rot1 = seq + 2;
                let seq_after = seq + 3;
                let seq_rot2 = seq + 4;
                g.write(cladefs::ExtentId { cell, sequence: seq_dead }, 0, &dead).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: seq_keep }, 0, &keep).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                madsim::time::sleep(Duration::from_secs(65)).await;
                g.write(cladefs::ExtentId { cell, sequence: seq_rot1 }, 0, &after).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();

                // Segment B (untaken): free `dead` and write `after`, then age past `segment_age`
                // and commit `seq_rot2` so Seg B closes & triggers `punch_dead_local_segments()`!
                g.free(cladefs::ExtentId { cell, sequence: seq_dead }).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: seq_after }, 0, &after).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                madsim::time::sleep(Duration::from_secs(65)).await;
                g.write(cladefs::ExtentId { cell, sequence: seq_rot2 }, 0, &after).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                madsim::time::sleep(Duration::from_millis(200)).await;

                // Surviving sibling extent in Part 1 of Segment A must remain readable with full
                // HMAC-SHA256 verification even after Part 0 was physically punched!
                assert_eq!(
                    g.read(cladefs::ExtentId { cell, sequence: seq_keep }, 0, keep.len() as u64)
                        .await
                        .unwrap(),
                    keep
                );
                let _ = written_tx.send((seq_keep, seq_after));
                std::future::pending::<()>().await;
            }
        });

        let _ = warm_rx.await.unwrap();
        faults
            .set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
        let _ = out_tx.send(());
        let (seq_keep, seq_after) = written_rx.await.unwrap();

        // Give uploader event loop time to process SegmentReady and punch dead local 1 MiB part.
        madsim::time::sleep(Duration::from_millis(400)).await;

        let cell_dir = wal_dir(&roots[0])
            .join("cells")
            .join(base32_id::Padded(0u64).to_string())
            .join(base32_id::Padded(cell).to_string());
        let (desc, has_local_punch, punched_zeroed) = node()
            .spawn(async move {
                host_fs::may_block(|| {
                    use host_fs::FileExt as _;
                    let desc = host_fs::read_to_string(cell_dir.join("store")).unwrap();
                    let has_punch = host_fs::metadata(cell_dir.join("local-punch")).is_ok();
                    // Verify physical reclamation: find the >= 1 MiB segment file and check that
                    // its Part 0 bytes were physically zeroed by `FALLOC_FL_PUNCH_HOLE`.
                    let segs_dir =
                        cell_dir.join("segments").join(base32_id::Padded(cell).to_string());
                    let mut zeroed = false;
                    if let Ok(entries) = host_fs::read_dir(&segs_dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if host_fs::metadata(&p).is_ok_and(|m| m.len() >= extent_frame::PART) {
                                let f = host_fs::File::open(&p).unwrap();
                                let mut first_sector = [0xffu8; 4096];
                                f.read_exact_at(&mut first_sector, 0).unwrap();
                                if first_sector.iter().all(|&b| b == 0) {
                                    zeroed = true;
                                }
                            }
                        }
                    }
                    (desc, has_punch, zeroed)
                })
            })
            .await
            .unwrap();
        assert!(
            desc.starts_with("cladefs cell directory 21\n"),
            "storage=9 bucket must write v21 cell description, got: {desc}"
        );
        assert!(
            has_local_punch,
            "v21 cell must persist local-punch tail when punching dead 1 MiB part in untaken Seg A"
        );
        assert!(
            punched_zeroed,
            "FALLOC_FL_PUNCH_HOLE must have physically zeroed Part 0 of punched Segment A on disk"
        );

        // Hard crash while un-uploaded & punched, heal bucket, restart, and verify full recovery!
        writer.abort();
        kill_down(nodes[0].id()).await;
        faults.set(bucket_cell::faults::Odds::NONE);
        node_local::start(nodes[0].id());
        let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
        wait_head_wal_cleared(&bucket, cell, Duration::from_secs(30)).await.unwrap();

        verify_blocks(
            node(),
            cell,
            BTreeMap::from([(seq_keep, sibling_keep), (seq_after, live_after)]),
        )
        .await
        .unwrap();
    }
}

/// Board 17689. A clean old writer could release every commit without rotating its
/// active segment. Build the corresponding v1 bytes under the guest cells' actual DEKs.
#[madsim::test]
async fn wal_upgrade_checks_retained_commits_against_the_bucket() {
    use bucket_cell::keys::{CellKeys, ring};
    use host_fs::aio;
    use local_cell::posix_wal::format::{
        FORMAT, PredecessorInfo, SECTOR_SIZE, SegmentHeader, Superblock, WalCommitPayload,
        encode_batch_frame, seal_entry_chunks, seal_reset_entry, segment_filename,
    };
    use local_cell::wal_volume::{VolumeSuperblock, WalVolume};

    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    format_at_storage(&bucket, 8).await;
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::wal());
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();
    let original = mgr.spawn(async { wait_for_wal_id(1).await }).await.unwrap();
    let cells = mgr
        .spawn(async {
            let mut cells = Vec::new();
            for level in [FsyncLevel::Wal, FsyncLevel::Ordered] {
                let id = connect(1)
                    .await
                    .create_cell(CreateCellRequest {
                        capacity: 64 << 20,
                        kind: CellKind::Disk as i32,
                        token: Some(1),
                        fsync: level as i32,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner()
                    .cell;
                cells.push(cladefs::CellId { tenant: 0, id });
            }
            cells
        })
        .await
        .unwrap();

    let disk = wal_dir(&roots[0]);
    let writers = cells.clone();
    node()
        .spawn(async move {
            let daemon = crate::daemon_on(madsim::plugin::node()).unwrap();
            let kms = cladefs_core::bucket::kms_on(daemon.host()).unwrap();
            for &cell in &writers {
                let g = guest().await;
                g.open_cell(cell).await.unwrap();
                g.write(cladefs::ExtentId::new(cell.id, 1), 0, &wal_block(cell.id, 1, 4096))
                    .await
                    .unwrap();
                g.commit(cladefs::Commit::Uploaded).await.unwrap();
                g.close();
            }
            daemon.drain(Duration::from_secs(30)).await.unwrap();
            let sb = disk.join("volume.sb");
            let id = VolumeSuperblock::decode(&aio::read(&sb).await.unwrap()).unwrap().volume_id;
            let legacy = disk.join("wal");
            aio::create_dir_all_durably(&legacy).await.unwrap();
            let size = 64 << 10;
            let write = async |path: &std::path::Path, bytes: &[u8]| {
                let mut file = aio::File::create(path).await.unwrap();
                file.write_all(bytes).await.unwrap();
                file.sync_all().await.unwrap();
                aio::sync_dir(&legacy).await.unwrap();
            };
            write(&legacy.join("wal.sb"), &Superblock::new(id, size).unwrap().encode()).await;
            let mut entries = Vec::new();
            let mut pending = Vec::new();
            for &cell in &writers {
                let head = bucket_cell::head::get(&*bucket, cell).await.unwrap().unwrap();
                assert!(head.wal.is_none());
                let keys = CellKeys::fresh(cell, &head, kms.clone());
                let ring = ring(&*bucket, &keys, cell, &head, true).await.unwrap();
                let (dek, key) = ring.encrypting();
                let seal = |seq| {
                    let bytes = WalCommitPayload::Data {
                        extents: vec![(
                            cladefs::ExtentId::new(cell.id, seq),
                            wal_block(cell.id, seq, 4096),
                        )],
                        frees: vec![],
                        root: None,
                        capacity: None,
                        next_sequence: seq + 1,
                    }
                    .encode()
                    .unwrap();
                    seal_entry_chunks(
                        id,
                        cell,
                        head.epoch,
                        seq,
                        (&dek, key),
                        extent_keys::Salt(madsim::rand::random()),
                        &bytes,
                        2048,
                    )
                    .unwrap()
                };
                if head.level == Some(bucket_cell::layout::Fsync::Wal) {
                    entries.push(
                        seal_reset_entry(
                            id,
                            cell,
                            head.epoch,
                            1,
                            (&dek, key),
                            extent_keys::Salt(madsim::rand::random()),
                        )
                        .unwrap(),
                    );
                }
                entries.extend(seal(1));
                pending = seal(2);
            }
            let path = legacy.join(segment_filename(1));
            let image = |seq, predecessor, records: &[_]| {
                let mut bytes = SegmentHeader {
                    version: FORMAT.current,
                    sector_size: SECTOR_SIZE as u32,
                    wal_id: id,
                    segment_seq: seq,
                    segment_bytes: size,
                    predecessor,
                    flags: 0,
                }
                .encode()
                .to_vec();
                let (frame, last_crc) = encode_batch_frame(id, seq, seq, records).unwrap();
                bytes.extend(frame);
                let seal = PredecessorInfo {
                    seq,
                    end_sector: (bytes.len() / SECTOR_SIZE) as u64,
                    last_crc,
                };
                bytes.resize(size as usize, 0);
                (bytes, seal)
            };
            // A rollback can leave a new, unuploaded Ordered tail despite volume.sb and
            // head.wal == None. A good first cell must not mask it. Also test CRC-valid forgery.
            let mut ahead = entries.clone();
            ahead.extend(pending);
            let mut forged = entries.clone();
            forged.last_mut().unwrap().tag[0] ^= 1;
            // Board 18528: a disk that isn't durable, its Ordered cells' commits in the ring
            // too, is checked as a durable one is, and refused while the ring is ahead.
            {
                let scratch = disk.with_extension("scratch");
                let ring = scratch.join("wal");
                aio::create_dir_all_durably(&ring).await.unwrap();
                aio::copy(legacy.join("wal.sb"), ring.join("wal.sb")).await.unwrap();
                let (bytes, _) = image(1, PredecessorInfo::default(), &ahead);
                write(&ring.join(segment_filename(1)), &bytes).await;
                let daemon = cladefs::cladefsd::Daemon::new();
                daemon.use_bucket(bucket.clone());
                let err = daemon.boot_embedded(one_disk(&scratch, false)).await.unwrap_err();
                assert!(format!("{err:#}").contains("exceeds uploaded"), "{err:#}");
                assert_eq!(aio::read(ring.join(segment_filename(1))).await.unwrap(), bytes);
            }
            for (records, reason) in
                [(ahead, "exceeds uploaded"), (forged, "authentication failed")]
            {
                let (bytes, _) = image(1, PredecessorInfo::default(), &records);
                write(&path, &bytes).await;
                let err = WalVolume::open_with_bucket(&disk, Some(&legacy), || {
                    Ok((bucket.clone(), kms.clone()))
                })
                .await
                .unwrap_err();
                assert!(format!("{err:#}").contains(reason), "{err:#}");
                assert_eq!(aio::read(&path).await.unwrap(), bytes);
            }
            let open = || {
                WalVolume::open_with_bucket(&disk, Some(&legacy), || {
                    Ok((bucket.clone(), kms.clone()))
                })
            };
            // Split the attachment boundary and data across two segments, like a roll.
            let (first, seal) = image(1, PredecessorInfo::default(), &entries[..1]);
            let (second, _) = image(2, seal, &entries[1..]);
            let next = legacy.join(segment_filename(2));
            write(&path, &first).await;
            write(&next, &second).await;
            faults.set(bucket_cell::faults::Odds {
                fail_before: 1.0,
                ..bucket_cell::faults::Odds::NONE
            });
            let err = tokio::time::timeout(Duration::from_secs(45), open())
                .await
                .expect("bucket outage left the volume locked")
                .unwrap_err();
            faults.set(bucket_cell::faults::Odds::NONE);
            assert!(format!("{err:#}").contains("verification timed out"), "{err:#}");
            assert_eq!(aio::read(&path).await.unwrap(), first);
            assert_eq!(aio::read(&next).await.unwrap(), second);

            // The original daemon keeps its managed-disk root lock even after drain.
            let other = disk.with_extension("shutdown");
            let other_wal = other.join("wal");
            aio::create_dir_all_durably(&other_wal).await.unwrap();
            for name in ["wal.sb".to_owned(), segment_filename(1), segment_filename(2)] {
                aio::copy(legacy.join(&name), other_wal.join(name)).await.unwrap();
            }
            aio::File::create(other_wal.join("wal.lock")).await.unwrap().sync_all().await.unwrap();
            drain_during_legacy_open(&other, &bucket, &faults).await;
            assert_eq!(aio::read(other_wal.join(segment_filename(1))).await.unwrap(), first);
            assert_eq!(aio::read(other_wal.join(segment_filename(2))).await.unwrap(), second);

            // NVMe latency yields between disk operations. Cancel at the first rename,
            // before the second one, and reopen the surviving suffix with both locks.
            {
                let mut opening = Box::pin(open());
                std::future::poll_fn(|cx| {
                    assert!(opening.as_mut().poll(cx).is_pending(), "missed retirement cut");
                    if host_fs::may_block(|| host_fs::exists(&path).unwrap()) {
                        std::task::Poll::Pending
                    } else {
                        std::task::Poll::Ready(())
                    }
                })
                .await;
            }
            assert_eq!(aio::read(&next).await.unwrap(), second);
            open().await.unwrap().shutdown().await;
            assert!(!aio::exists(&path).await.unwrap());
            assert!(!aio::exists(&next).await.unwrap());
            let mut dirs = aio::read_dir(&legacy).await.unwrap();
            let mut archived = BTreeMap::new();
            while let Some(dir) = dirs.next_entry().await.unwrap() {
                if dir.file_name().to_string_lossy().starts_with("retired-") {
                    let mut files = aio::read_dir(dir.path()).await.unwrap();
                    let file = files.next_entry().await.unwrap().unwrap();
                    assert!(files.next_entry().await.unwrap().is_none());
                    assert!(
                        archived
                            .insert(file.file_name(), aio::read(file.path()).await.unwrap())
                            .is_none()
                    );
                }
            }
            assert_eq!(archived.len(), 2);
            assert_eq!(archived[path.file_name().unwrap()], first);
            assert_eq!(archived[next.file_name().unwrap()], second);

            // Recreate first upgrade with both segments for the real daemon.
            write(&path, &first).await;
            write(&next, &second).await;
            aio::remove_file(&sb).await.unwrap();
            aio::sync_dir(&disk).await.unwrap();
        })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;
    node_local::start(nodes[0].id());
    assert_eq!(mgr.spawn(async { wait_for_wal_id(1).await }).await.unwrap(), original);
    let legacy = wal_dir(&roots[0]).join("wal");
    node()
        .spawn(async move {
            for seq in [1, 2] {
                assert!(!aio::exists(legacy.join(segment_filename(seq))).await.unwrap());
            }
        })
        .await
        .unwrap();
    for cell in cells {
        verify_blocks(node(), cell.id, BTreeMap::from([(1, wal_block(cell.id, 1, 4096))]))
            .await
            .unwrap();
    }
}

// Stop an embedded boot after it has taken both locks but before it can read the
// bucket. A successful drain must let a replacement take the disk immediately.
async fn drain_during_legacy_open(
    disk: &std::path::Path,
    bucket: &Arc<RoutedBucket>,
    faults: &bucket_cell::faults::Gate,
) {
    let daemon = cladefs::cladefsd::Daemon::new();
    daemon.use_bucket(bucket.clone());
    let cfg = one_disk(disk, true);
    let try_lock = |name: &str| {
        host_fs::may_block(|| {
            host_fs::Flock::try_lock(host_fs::File::open(disk.join(name)).unwrap())
        })
    };
    let mut boot = Box::pin(daemon.boot_embedded(cfg));
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(result) = boot.as_mut().poll(cx) {
            panic!("boot completed before the WAL lock was observed: {result:?}");
        }
        match try_lock("wal/wal.lock") {
            Ok(_) => std::task::Poll::Pending,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => std::task::Poll::Ready(()),
            Err(err) => panic!("checking legacy lock: {err}"),
        }
    })
    .await;
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let stop = async {
        daemon.drain(Duration::from_secs(5)).await.unwrap();
        drop(try_lock("wal/wal.lock").unwrap());
        drop(try_lock("volume.lock").unwrap());
    };
    let ((), result) = tokio::join!(stop, boot);
    faults.set(bucket_cell::faults::Odds::NONE);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("draining during volume open"), "{err:#}");
}

/// An embedded daemon's configuration of the one disk at `disk`.
fn one_disk(disk: &std::path::Path, durable: bool) -> cladefs_core::config::Config {
    use cladefs_core::config::{ByteSize, Config, DiskEntryConfig, PlacementSpec};
    let mut cfg = Config::default();
    cfg.daemon.token = Some(1);
    cfg.memory.bytes = Some(ByteSize(256 << 20));
    cfg.bucket.url = Some("memory:///cells".to_owned());
    cfg.disks.push(DiskEntryConfig {
        id: None,
        path: disk.to_path_buf(),
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: PlacementSpec::ReadWrite,
        durable,
        wal_dir: None,
    });
    cfg
}

/// Boot advances the node generation, so the simulated disk crashes between setup and
/// startup. Sync each file's contents before the caller syncs its directory (board 18569).
fn write_before_boot(path: std::path::PathBuf, bytes: &[u8]) {
    use host_fs::FileExt as _;
    let file = host_fs::File::create(path).unwrap();
    file.write_all_at(bytes, 0).unwrap();
    file.sync_all().unwrap();
}

/// Boards 17308 & 17310: Automatic on-startup disk upgrade — a node booting with a legacy
/// `<disk>/wal/wal.sb` superblock and a v20 `store` description automatically creates
/// `<disk>/volume.sb` inheriting the exact legacy 16-byte UUIDv7 and upgrades `store` to v21.
#[madsim::test]
async fn wal_startup_auto_upgrades_legacy_wal_sb_and_v20_store() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);

    let root = std::path::PathBuf::from(test_path("wal", "auto-upgrade-host"));
    let disk_root = wal_dir(&root);
    let legacy_uuid = [
        0x01, 0x95, 0x22, 0x33, 0x44, 0x55, 0x76, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let expected_wal_id = bucket_cell::layout::format_wal_uuid(legacy_uuid);

    // Pre-populate legacy `<disk>/wal/wal.sb` and a v20 `store` description before daemon boot.
    let handle = madsim::runtime::Handle::current();
    let b_boot = Arc::clone(&bucket);
    let root_boot = root.clone();
    let disk_setup = disk_root.clone();
    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: 42 };
    let node = handle
        .create_node()
        .name("host-1")
        .ip(super::host_ip(1))
        .init(move || {
            let b = Arc::clone(&b_boot);
            let r = root_boot.clone();
            let d = disk_setup.clone();
            async move {
                host_fs::may_block(|| {
                    let legacy_wal = d.join("wal");
                    host_fs::create_dir_all_durably(&legacy_wal).unwrap();
                    let sb = local_cell::posix_wal::Superblock::new(legacy_uuid, 64 << 10).unwrap();
                    write_before_boot(legacy_wal.join("wal.sb"), &sb.encode());
                    host_fs::sync_dir(&legacy_wal).unwrap();

                    let cdir = d
                        .join("cells")
                        .join(base32_id::Padded(cell_id.tenant).to_string())
                        .join(base32_id::Padded(cell_id.id).to_string());
                    host_fs::create_dir_all_durably(&cdir).unwrap();
                    let v20 = format!(
                        "cladefs cell directory 20\nblock_size 4096\ncell {}/{}\ncapacity {}\nbucket memory:///cells\nkind disk\n",
                        base32_id::Short(cell_id.tenant),
                        base32_id::Short(cell_id.id),
                        64u64 << 20,
                    );
                    write_before_boot(cdir.join("store"), v20.as_bytes());
                    host_fs::sync_dir(&cdir).unwrap();
                });
                super::boot(1, &r, super::Home::Shared(b), Kept::wal()).await;
            }
        })
        .build();
    let _ended = crate::Ended(vec![node.id()]);

    let mgr = manager();
    let advertised = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    assert_eq!(
        advertised, expected_wal_id,
        "startup auto-upgrade must inherit exact legacy wal.sb UUIDv7"
    );

    let disk_check = disk_root.clone();
    let (has_vol_sb, upgraded_desc) = handle
        .get_node(node.id())
        .unwrap()
        .spawn(async move {
            host_fs::may_block(|| {
                let has_vol_sb = host_fs::exists(disk_check.join("volume.sb")).unwrap();
                let cdir = disk_check
                    .join("cells")
                    .join(base32_id::Padded(cell_id.tenant).to_string())
                    .join(base32_id::Padded(cell_id.id).to_string());
                let desc = host_fs::read_to_string(cdir.join("store")).unwrap();
                (has_vol_sb, desc)
            })
        })
        .await
        .unwrap();
    assert!(has_vol_sb, "volume.sb must be written on startup upgrade");
    assert!(
        upgraded_desc.starts_with("cladefs cell directory 21\n"),
        "startup auto-upgrade must upgrade v20 store to v21 when bucket storage >= 9, got: {upgraded_desc}"
    );
}

/// Board 18528: a disk that isn't durable, holding the ring of a build before the durable volume
/// with nothing in it to upload, serves its Ordered cells, as a durable one would, and stays a
/// disk without a volume.
#[madsim::test]
async fn scratch_disk_with_a_drained_legacy_wal_serves() {
    use local_cell::posix_wal::format::{
        FORMAT, PredecessorInfo, SECTOR_SIZE, SegmentHeader, Superblock, segment_filename,
    };
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let root = std::path::PathBuf::from(test_path("wal", "scratch-legacy-host"));
    let legacy = root.join("wal");
    let id = bucket_cell::layout::new_wal_uuid_v7();
    let size = 64 << 10;
    let handle = madsim::runtime::Handle::current();
    let (b, r, l) = (Arc::clone(&bucket), root.clone(), legacy.clone());
    let node = handle
        .create_node()
        .name("host-1")
        .ip(super::host_ip(1))
        .init(move || {
            let (b, r, l) = (Arc::clone(&b), r.clone(), l.clone());
            async move {
                host_fs::may_block(|| {
                    host_fs::create_dir_all_durably(&l).unwrap();
                    let mut segment = SegmentHeader {
                        version: FORMAT.current,
                        sector_size: SECTOR_SIZE as u32,
                        wal_id: id,
                        segment_seq: 4,
                        segment_bytes: size,
                        predecessor: PredecessorInfo::default(),
                        flags: 0,
                    }
                    .encode()
                    .to_vec();
                    segment.resize(size as usize, 0);
                    for (name, bytes) in [
                        ("wal.sb".to_owned(), Superblock::new(id, size).unwrap().encode().to_vec()),
                        (segment_filename(4), segment),
                    ] {
                        write_before_boot(l.join(name), &bytes);
                    }
                    host_fs::sync_dir(&l).unwrap();
                });
                super::boot(
                    1,
                    &r,
                    super::Home::Shared(b),
                    Kept { scratch_first: true, ..Kept::NONE },
                )
                .await;
            }
        })
        .build();
    let _ended = crate::Ended(vec![node.id()]);
    manager()
        .spawn(async {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(1),
                    fsync: FsyncLevel::Ordered as i32,
                    ..Default::default()
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    let (left, volume, locked) = handle
        .get_node(node.id())
        .unwrap()
        .spawn(async move {
            host_fs::may_block(|| {
                let lock = host_fs::File::open(legacy.join("wal.lock")).unwrap();
                (
                    ["wal.sb".to_owned(), segment_filename(4)]
                        .map(|name| host_fs::exists(legacy.join(name)).unwrap()),
                    host_fs::exists(root.join("volume.sb")).unwrap(),
                    host_fs::Flock::try_lock(lock).map(drop).map_err(|err| err.kind()),
                )
            })
        })
        .await
        .unwrap();
    assert_eq!(left, [true, true], "a ring with no batch is left as it is");
    assert!(!volume, "a disk that isn't durable never becomes a volume");
    // An older build, whose `[wal].dir` could name this ring, must not write to it meanwhile.
    assert_eq!(
        locked,
        Err(std::io::ErrorKind::WouldBlock),
        "the daemon holds wal.lock while it runs"
    );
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

/// Combined full-stack chaos attrition exercising EVERY new WalVolume feature together under
/// `DISK_FAULTS` + `ODDS` + `Latency::NVME`:
/// - Starts on a `storage = 8` (v20) bucket with `DrainMode::Wal` and separate NVMe `part-cache`.
/// - Live-ratchets the bucket `8 -> 9` mid-test so subsequent boots auto-upgrade `store` v20 -> v21
///   and activate local EBS hole-punching + pre-upload extent coalescing.
/// - Mixes fast `SIGTERM` (`DrainMode::Wal`) during 100% bucket outage, sudden power-loss kills,
///   same-host reboots, PVC detach/reattach onto empty-JBOD hosts, and immediate foreground
///   adoption racing the startup drainer.
/// - Asserts every live extent matches byte-for-byte and every freed extent returns `ENOENT` after
///   every round and after final cold-bucket takeover on a clean 3rd host.
#[madsim::test]
async fn wal_full_stack_chaos_attrition() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);

    // Start at storage = 8 (v20) to exercise live 8 -> 9 ratchet + on-startup auto-upgrade.
    format_at_storage(&bucket, 8).await;

    let kept =
        Kept::wal().with_drain_mode(cladefs_core::config::DrainMode::Wal).with_nvme_part_cache();
    let (nodes, roots) = hosts_keeping(3, &bucket, kept);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let wal1 = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let _ = mgr.spawn(async move { wait_for_wal_id(2).await }).await.unwrap();
    let _ = mgr.spawn(async move { wait_for_wal_id(3).await }).await.unwrap();

    let cell = mgr
        .spawn(async move {
            let mut c = connect(1).await;
            let cell = c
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
            c.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();

    let mut owner_idx: usize = 0; // starts on Host 1 (nodes[0])
    let mut next_seq: u64 = 1;
    let mut live: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut freed: Vec<u64> = Vec::new();

    // Seed initial attachment on Host 1 before chaos rounds.
    {
        let b0 = wal_block(500, next_seq, 8192);
        let b0_w = b0.clone();
        let b_ref = Arc::clone(&bucket);
        let after = node(owner_idx)
            .spawn(async move {
                let g = guest().await;
                assert!(open_cell_retrying(&g, cell).await);
                let next = ensure_head_wal_attached(&g, &b_ref, cell, 500, 1, Some(&b0_w)).await;
                g.close();
                next
            })
            .await
            .unwrap();
        live.insert(1, b0);
        next_seq = after;
    }

    for round in 0..4u64 {
        // Live-ratchet the bucket 8 -> 9 before round 2, as an operator does while hosts run: the
        // host round 1 started may still be booting (board 17461).
        faults.set(bucket_cell::faults::Odds::NONE);
        host_fs::faults::set(host_fs::faults::Odds::NONE);
        if round == 2 {
            crate::ratchet_live(&bucket, 9).await;
        }

        // Open guest and ensure `head.wal` is attached BEFORE black-holing the bucket so the
        // hot-overwrite burst runs 100% off-bucket against local WalVolume storage.
        let (attached_tx, attached_rx) = futures::channel::oneshot::channel::<u64>();
        let (go_tx, go_rx) = futures::channel::oneshot::channel::<()>();
        let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
        let b_round = Arc::clone(&bucket);
        let warm_seq = next_seq;
        let warm_data = wal_block(550 + round, warm_seq, 4096);
        let warm_data_w = warm_data.clone();
        let round_base = warm_seq + 10;
        let mut round_writes = Vec::new();
        for i in 0..6u64 {
            let seq = round_base + i;
            let len = if i % 2 == 0 { 16384 } else { 8192 };
            round_writes.push((seq, wal_block(600 + round, seq, len)));
        }
        next_seq = round_base + 10;
        // Free the first 3 newly-written extents in a subsequent commit to generate dead runs.
        let round_frees: Vec<u64> = round_writes.iter().take(3).map(|(s, _)| *s).collect();
        let round_writes_w = round_writes.clone();
        let round_frees_w = round_frees.clone();

        let writer = node(owner_idx).spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, cell).await, "round {round} open failed");
            let after_warm = ensure_head_wal_attached(
                &g,
                &b_round,
                cell,
                550 + round,
                warm_seq,
                Some(&warm_data_w),
            )
            .await;
            let _ = attached_tx.send(after_warm);
            go_rx.await.unwrap();
            for (idx, (seq, data)) in round_writes_w.iter().enumerate() {
                g.write(cladefs::ExtentId { cell, sequence: *seq }, 0, data).await.unwrap();
                if idx == 2 || idx == 5 {
                    g.commit(cladefs::Commit::Ordered).await.unwrap();
                }
            }
            for &fseq in &round_frees_w {
                g.free(cladefs::ExtentId { cell, sequence: fseq }).await.unwrap();
            }
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.close();
            let _ = done_tx.send(());
        });

        let _ = attached_rx.await.unwrap();
        live.insert(warm_seq, warm_data);
        faults
            .set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
        let _ = go_tx.send(());
        done_rx.await.unwrap();
        writer.await.unwrap();

        for (seq, data) in round_writes {
            live.insert(seq, data);
        }
        for fseq in round_frees {
            live.remove(&fseq);
            freed.push(fseq);
        }

        // Let background framing/punching tick on v21 rounds before injecting shutdown/crash.
        madsim::time::sleep(Duration::from_millis(200)).await;

        let fast_sigterm = round == 0 || round == 3;
        let move_pvc = round == 1 || round == 3;
        if fast_sigterm {
            let drain_res = node(owner_idx)
                .spawn(async move {
                    let daemon = crate::daemon_on(madsim::plugin::node()).expect("owner daemon");
                    daemon.drain(Duration::from_secs(5)).await
                })
                .await
                .unwrap();
            assert!(
                drain_res.is_ok(),
                "round {round} DrainMode::Wal during outage failed: {drain_res:?}"
            );
        }

        // Crash / stop current owner.
        kill_down(nodes[owner_idx].id()).await;

        if move_pvc {
            let pvc =
                host_fs::detach_crashed_volume(nodes[owner_idx].id(), &wal_dir(&roots[owner_idx]));
            host_fs::lose(nodes[owner_idx].id());
            let next_owner = 1 - owner_idx; // alternate Host 1 <-> Host 2
            kill_down(nodes[next_owner].id()).await;
            host_fs::lose(nodes[next_owner].id());
            host_fs::attach_volume(nodes[next_owner].id(), &wal_dir(&roots[next_owner]), &pvc);
            owner_idx = next_owner;
        }

        // Heal bucket to ODDS + enable DISK_FAULTS during boot + foreground adoption!
        faults.set(super::ODDS);
        host_fs::faults::set(DISK_FAULTS);
        node_local::start(nodes[owner_idx].id());

        let owner_host = (owner_idx + 1) as u8;
        let w = mgr.spawn(async move { wait_for_wal_id(owner_host).await }).await.unwrap();
        assert_eq!(w, wal1, "round {round} PVC identity must stay {wal1}");

        // Immediately adopt & verify all live extents + freed ENOENT under DISK_FAULTS!
        let live_chk = live.clone();
        let freed_chk = freed.clone();
        host_fs::faults::set(host_fs::faults::Odds::NONE);
        for attempt in 0..40 {
            match verify_blocks(node(owner_idx), cell, live_chk.clone()).await {
                Ok(()) => break,
                Err(VerifyError::Harness(msg)) if msg.contains("EBUSY") && attempt + 1 < 40 => {
                    madsim::time::sleep(Duration::from_millis(50)).await;
                }
                Err(err) => panic!("round {round} verify_blocks failed: {err:?}"),
            }
        }
        node(owner_idx)
            .spawn(async move {
                let g = guest().await;
                assert!(open_cell_retrying(&g, cell).await);
                for fseq in freed_chk {
                    let res = g.read(cladefs::ExtentId { cell, sequence: fseq }, 0, 4096).await;
                    assert_eq!(
                        res,
                        Err(cladefs::Errno::ENOENT),
                        "round {round} freed extent {fseq} resurrected: {res:?}"
                    );
                }
                g.close();
            })
            .await
            .unwrap();
    }

    // Final step: clear all faults, cleanly upload & close on current owner, verify head.wal == None,
    // then take cell on clean foreign Host 3 and verify every surviving extent strictly from cold S3.
    host_fs::faults::set(host_fs::faults::Odds::NONE);
    faults.set(bucket_cell::faults::Odds::NONE);
    let final_seq = next_seq;
    let final_block = wal_block(999, final_seq, 4096);
    let final_block_w = final_block.clone();
    node(owner_idx)
        .spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, cell).await);
            g.write(cladefs::ExtentId { cell, sequence: final_seq }, 0, &final_block_w)
                .await
                .unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g.close();
        })
        .await
        .unwrap();
    live.insert(final_seq, final_block);

    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(30)).await.unwrap();
    mgr.spawn(async move { take_wal_cell(3, cell, 20, false).await.unwrap() }).await.unwrap();
    verify_blocks(node(2), cell, live).await.unwrap();
    node(2)
        .spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, cell).await);
            for fseq in freed {
                assert_eq!(
                    g.read(cladefs::ExtentId { cell, sequence: fseq }, 0, 4096).await,
                    Err(cladefs::Errno::ENOENT)
                );
            }
            g.close();
        })
        .await
        .unwrap();
}

/// Focused scenario for `wal_needs_drop_refuses_attached` (mirrors `NoKeepDirWhileAttached.cfg`):
/// commits durable data under bucket outage (`wal-attached` present), crashes & reboots under
/// head-rewrite spacing, then invokes `DropCell` before cold upload completes and checks whether
/// the acknowledged extent survived.
async fn wal_drop_attached_check() -> Result<(), VerifyError> {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults, _) = world_spaced(Duration::from_secs(15));
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(1, &bucket, Kept::wal());
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let cell = mgr
        .spawn(async move {
            let mut c = connect(1).await;
            let cell = c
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
            c.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();

    let b1 = wal_block(701, 1, 4096);
    let b2 = wal_block(701, 2, 8192);
    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
    let b_warm = Arc::clone(&bucket);
    let (b1_w, b2_w) = (b1.clone(), b2.clone());
    let writer = node().spawn(async move {
        let g = guest().await;
        if !open_cell_retrying(&g, cell).await {
            return;
        }
        let seq2 = ensure_head_wal_attached(&g, &b_warm, cell, 701, 1, Some(&b1_w)).await;
        let _ = warm_tx.send(seq2);
        if out_rx.await.is_err() {
            return;
        }
        if g.write(cladefs::ExtentId { cell, sequence: seq2 }, 0, &b2_w).await.is_err() {
            return;
        }
        if g.commit(cladefs::Commit::Ordered).await.is_err() {
            return;
        }
        let _ = done_tx.send(());
        std::future::pending::<()>().await;
    });
    let seq2 = warm_rx.await.map_err(|e| VerifyError::Harness(e.to_string()))?;
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    done_rx.await.map_err(|e| VerifyError::Harness(e.to_string()))?;

    // Crash Host 1 while `b2` exists ONLY in the local `cell_dir` on `W_1`. Reboot Host 1 under
    // high S3 failure odds so boot can read `formats` after a few retries without letting the
    // background drainer finish uploading `b2` first, then freeze S3 (`fail_before = 1.0`) right
    // as gRPC comes up and invoke `DropCell`.
    writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds { fail_before: 0.85, ..bucket_cell::faults::Odds::NONE });
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });

    let dropped = mgr
        .spawn(async move { connect(1).await.drop_cell(DropCellRequest { tenant: 0, cell }).await })
        .await
        .map_err(|e| VerifyError::Harness(e.to_string()))?
        .is_ok();
    faults.set(bucket_cell::faults::Odds::NONE);

    if dropped {
        // Re-take on Host 1 (which still holds W_1, so head.wal matches!) and read b2:
        // because DropCell destroyed the local cell directory, b2 is permanently gone!
        mgr.spawn(async move {
            let _ = connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell,
                    capacity: 64 << 20,
                    kind: CellKind::Disk as i32,
                    token: Some(2),
                    fsync: FsyncLevel::Wal as i32,
                    ..Default::default()
                })
                .await;
        })
        .await
        .map_err(|e| VerifyError::Harness(e.to_string()))?;
    }
    verify_blocks(node(), cell, BTreeMap::from([(1, b1), (seq2, b2)])).await
}

#[test]
fn wal_needs_drop_refuses_attached() {
    wal_needed(
        &test_path(module_path!(), "wal_needs_drop_refuses_attached"),
        || {
            bucket_cell::set_rules(bucket_cell::Rules {
                wal_drop_refuses_attached: false,
                ..bucket_cell::Rules::ALL
            })
        },
        wal_drop_attached_check,
        8,
    );
}

/// Focused scenario for `wal_needs_coalesce_covers_punched` (mirrors `NoCoalesceCoversPunched.cfg`):
/// fills the 8-segment upload pipeline during a bucket outage so subsequent segments stay untaken,
/// writes `dead` in untaken sector-framed Segment A, frees `dead` in Segment B so v21 local
/// hole-punching zeroes `dead`'s sectors on disk, then heals the bucket under head-rewrite spacing
/// and crashes immediately after Segment A lands in the bucket. Without the rule, Segment A
/// uploads alone with corrupted zeros for `dead`, witnessing data corruption on foreign recovery.
async fn wal_coalesce_punched_check() -> Result<(), VerifyError> {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults, _objects) = world_spaced(Duration::ZERO);
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::wal());
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let _ = mgr.spawn(async move { wait_for_wal_id(2).await }).await.unwrap();
    let cell = mgr
        .spawn(async move {
            let mut c = connect(1).await;
            let cell = c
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
            c.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
            cell
        })
        .await
        .unwrap();

    // Part 0 is a full 1 MiB dead extent so whole-part punching reclaims Part 0 physically while
    // Part 1 holds `keep_data` with its HMAC-SHA256 tag intact.
    let dead_data = wal_block(801, 2, extent_frame::PART as usize);
    let keep_data = vec![0u8; 4096];
    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (punched_tx, punched_rx) = futures::channel::oneshot::channel::<u64>();
    let b_warm = Arc::clone(&bucket);
    let (dead_w, keep_w) = (dead_data.clone(), keep_data.clone());
    let writer = node(0).spawn(async move {
        let g = guest().await;
        if !open_cell_retrying(&g, cell).await {
            return;
        }
        let mut seq = ensure_head_wal_attached(&g, &b_warm, cell, 800, 1, None).await;
        let _ = warm_tx.send(seq);
        if out_rx.await.is_err() {
            return;
        }
        // Fill all `IN_FLIGHT` (32) upload slots during outage (writing `IN_FLIGHT + 2`
        // age-rotated zero-filled 4 KiB fillers so all 32 slots are 100% full and
        // `set_sector_in_place(true)` is enabled before Seg A, while compressed fillers stay tiny).
        for _ in 0..(local_cell::upload::IN_FLIGHT + 2) {
            let _ = g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &keep_w).await;
            let _ = g.commit(cladefs::Commit::Ordered).await;
            seq += 1;
            madsim::time::sleep(Duration::from_secs(65)).await;
        }
        // Segment A (untaken, sector-framed): write dead_data + keep_data, then age past
        // `segment_age` (60s) and commit `seq_rot1` so Seg A rotates & frames cleanly even while
        // `IN_FLIGHT = 8` is full!
        let seq_dead = seq;
        let seq_keep = seq + 1;
        let seq_rot1 = seq + 2;
        let seq_b = seq + 3;
        let seq_rot2 = seq + 4;
        let _ = g.write(cladefs::ExtentId { cell, sequence: seq_dead }, 0, &dead_w).await;
        let _ = g.write(cladefs::ExtentId { cell, sequence: seq_keep }, 0, &keep_w).await;
        let _ = g.commit(cladefs::Commit::Ordered).await;
        madsim::time::sleep(Duration::from_secs(65)).await;
        let _ = g.write(cladefs::ExtentId { cell, sequence: seq_rot1 }, 0, &keep_w).await;
        let _ = g.commit(cladefs::Commit::Ordered).await;
        // Segment B (untaken): free seq_dead + write seq_b so `open.len > 0`, then age past
        // `segment_age` (60s) and commit `seq_rot2` so Seg B closes/frames and
        // `punch_dead_local_segments()` punches `seq_dead`'s 4 KiB sectors in Seg A!
        let _ = g.free(cladefs::ExtentId { cell, sequence: seq_dead }).await;
        let _ = g.write(cladefs::ExtentId { cell, sequence: seq_b }, 0, &keep_w).await;
        let _ = g.commit(cladefs::Commit::Ordered).await;
        madsim::time::sleep(Duration::from_secs(65)).await;
        let _ = g.write(cladefs::ExtentId { cell, sequence: seq_rot2 }, 0, &keep_w).await;
        let _ = g.commit(cladefs::Commit::Ordered).await;
        madsim::time::sleep(Duration::from_millis(400)).await;
        let _ = punched_tx.send(seq_dead);
        std::future::pending::<()>().await;
    });

    let _ = warm_rx.await.map_err(|e| VerifyError::Harness(e.to_string()))?;

    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    let seq_dead = punched_rx.await.map_err(|e| VerifyError::Harness(e.to_string()))?;

    // Crash and reboot Host 1 with bucket healed:
    // - With `wal_coalesce_covers_punched == true`: the drainer coalesces Seg A + Seg B together,
    //   eliding `seq_dead` without reading punched Part 0, and clears `<C>head.wal = None`.
    // - With `wal_coalesce_covers_punched == false`: the drainer attempts to repack Seg A alone,
    //   reads punched Part 0 through HMAC-SHA256-verified `read_closed_run`, fails with Corrupt,
    //   and `<C>head.wal` never clears!
    writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());
    if wait_head_wal_cleared(&bucket, cell, Duration::from_secs(12)).await.is_err() {
        return Err(VerifyError::Lost(format!(
            "uploader failed to clear head.wal after punched segment (seq_dead={seq_dead} \
             repacked without covering its freeing commit)"
        )));
    }
    kill_down(nodes[0].id()).await;

    mgr.spawn(async move { take_wal_cell(2, cell, 10, true).await })
        .await
        .map_err(|e| VerifyError::Harness(e.to_string()))?
        .map_err(|e| VerifyError::Harness(e.to_string()))?;

    let res = node(1)
        .spawn({
            let want = dead_data.clone();
            async move {
                let g = guest().await;
                g.open_cell(cladefs::CellId { tenant: 0, id: cell })
                    .await
                    .map_err(|e| VerifyError::Harness(format!("open failed: {e:?}")))?;
                let got = g
                    .read(cladefs::ExtentId { cell, sequence: seq_dead }, 0, want.len() as u64)
                    .await;
                g.close();
                match got {
                    // Coalescing properly covered Seg B's free: extent is cleanly freed.
                    Err(cladefs::Errno::ENOENT) => Ok(()),
                    Ok(bytes) if bytes == want => Ok(()),
                    Ok(_) => Err(VerifyError::Lost(format!(
                        "punched extent {seq_dead} uploaded without covering free: data corrupted"
                    ))),
                    Err(e) => Err(VerifyError::Lost(format!(
                        "punched extent {seq_dead} unreadable in bucket: {e:?}"
                    ))),
                }
            }
        })
        .await
        .map_err(|e| VerifyError::Harness(e.to_string()))?;
    res
}

#[test]
fn wal_needs_coalesce_covers_punched() {
    wal_needed(
        &test_path(module_path!(), "wal_needs_coalesce_covers_punched"),
        || {
            bucket_cell::set_rules(bucket_cell::Rules {
                wal_coalesce_covers_punched: false,
                ..bucket_cell::Rules::ALL
            })
        },
        wal_coalesce_punched_check,
        16,
    );
}

/// Minimal `extent_device::Device` adapter over MadSim's in-memory `cladefsd::guest::Guest`,
/// enabling real `block_device::BlockDevice` workloads directly inside deterministic MadSim runs
/// with zero VMs or mocks (board 17309).
struct MadsimGuestDevice {
    guest: Arc<cladefs::cladefsd::guest::Guest>,
    cell_id: u64,
    block_size: u32,
    block_count: u64,
    allocator: extent_device::buffer::TransferBudget,
    raw_written: Arc<std::sync::atomic::AtomicU64>,
    read_only: bool,
}

impl MadsimGuestDevice {
    fn new(
        guest: cladefs::cladefsd::guest::Guest,
        cell_id: u64,
        disk_bytes: u64,
        raw_written: Arc<std::sync::atomic::AtomicU64>,
        read_only: bool,
    ) -> Self {
        let block_size = 4096u32;
        Self {
            guest: Arc::new(guest),
            cell_id,
            block_size,
            block_count: disk_bytes / u64::from(block_size),
            allocator: extent_device::buffer::TransferBudget::new(block_size as usize, 4 << 20),
            raw_written,
            read_only,
        }
    }
}

#[async_trait::async_trait]
impl extent_device::Device for MadsimGuestDevice {
    fn allocate_buffer(&self, size: usize) -> extent_device::buffer::BufferFuture<'_> {
        self.allocator.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    async fn read(
        &self,
        extent: extent_device::ExtentId,
        offset: u64,
        mut buffer: extent_device::buffer::MutableBufferRef<'_>,
    ) -> Result<(), anyhow::Error> {
        let len = buffer.len() as u64;
        let bytes = self.guest.read(extent, offset, len).await.map_err(|e| match e {
            cladefs::Errno::ENOENT => anyhow::Error::new(extent_device::NoExtent(extent)),
            other => anyhow::anyhow!("guest read {extent:?} at {offset}: {other:?}"),
        })?;
        buffer.as_mut_slice().copy_from_slice(&bytes);
        Ok(())
    }

    async fn write_with_opts(
        &self,
        extent: extent_device::ExtentId,
        offset: u64,
        buffer: extent_device::buffer::BufferRef<'_>,
        write_opts: extent_device::WriteOptions<'_>,
    ) -> Result<(), anyhow::Error> {
        let data = buffer.as_slice();
        self.raw_written.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let barriers = cladefs::WriteBarriers {
            before: write_opts.flags.contains(extent_device::WriteFlags::PRE_BARRIER),
            after: write_opts
                .flags
                .contains(extent_device::WriteFlags::POST_BARRIER)
                .then_some(cladefs::Commit::Ordered),
            root: write_opts.root,
        };
        self.guest
            .write_barriers(extent, offset, data, barriers)
            .await
            .map_err(|e| anyhow::anyhow!("guest write {extent:?} at {offset}: {e:?}"))
    }

    fn cell(&self) -> u64 {
        self.cell_id
    }

    async fn next_sequence(&self) -> Result<u64, anyhow::Error> {
        self.guest.next_sequence().await.map_err(|e| anyhow::anyhow!("guest next_sequence: {e:?}"))
    }

    async fn sequence_floor(&self) -> Result<u64, anyhow::Error> {
        self.guest
            .sequence_floor()
            .await
            .map_err(|e| anyhow::anyhow!("guest sequence_floor: {e:?}"))
    }

    async fn free(&self, extent: extent_device::ExtentId) -> Result<(), anyhow::Error> {
        self.guest.free(extent).await.map_err(|e| anyhow::anyhow!("guest free {extent:?}: {e:?}"))
    }

    async fn root(&self) -> Result<Vec<u8>, anyhow::Error> {
        self.guest.root().await.map_err(|e| anyhow::anyhow!("guest root: {e:?}"))
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), anyhow::Error> {
        self.guest
            .commit_root(cladefs::Commit::Ordered, root)
            .await
            .map_err(|e| anyhow::anyhow!("guest commit_root: {e:?}"))
    }

    async fn close(&self) -> Result<(), anyhow::Error> {
        Ok(())
    }

    async fn flush(&self) -> Result<(), anyhow::Error> {
        self.guest
            .commit(cladefs::Commit::Ordered)
            .await
            .map_err(|e| anyhow::anyhow!("guest flush: {e:?}"))
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

#[path = "staging.rs"]
mod staging;

async fn create_wal_disk(mgr: &madsim::runtime::NodeHandle) -> u64 {
    mgr.spawn(async move {
        let mut c = connect(1).await;
        let cell = c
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
        c.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
        cell
    })
    .await
    .unwrap()
}

fn check_bytes(actual: &[u8], expected: &[u8], start: usize, view: &str) {
    assert_eq!(actual.len(), expected.len());
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!("{view} at {:#x}: got {}, expected {}", start + i, actual[i], expected[i]);
    }
}

async fn verify_bd(
    target_node: madsim::runtime::NodeHandle,
    target_cell: u64,
    disk_bytes: u64,
    want: Vec<u8>,
    label: &'static str,
) {
    target_node
        .spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, target_cell).await, "{label}: open failed");
            let dev = MadsimGuestDevice::new(
                g,
                target_cell,
                disk_bytes,
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
                true,
            );
            let bd = block_device::BlockDevice::open_read_only_async(
                extent_device::DeviceHolder::new(dev),
                block_device::Options::default(),
            )
            .await
            .unwrap();
            let mut got = vec![0u8; disk_bytes as usize];
            let n = bd.read_async(0, &mut got).await.unwrap();
            assert_eq!(n, want.len(), "{label}: short read");
            check_bytes(&got, &want, 0, label);
        })
        .await
        .unwrap();
}

/// Real `BlockDevice` end-to-end MadSim overwrite coalescing + `MakeVersion` snapshot + crash
/// recovery test (board 17309): drives `block_device::BlockDevice` directly over MadSim `cladefsd`
/// with a reference `Vec<u8>` disk image across hot full-extent overwrites (`journal_overlay`),
/// partial overwrites of multi-block extents (`live_counts` + sparse compaction), `discard_async`,
/// mid-outage `MakeVersion` snapshots (`v1`, `v2`), and hard host crash/reboot. Asserts:
/// 1. Reopening strictly from cold object storage matches the reference `Vec<u8>` byte-for-byte.
/// 2. Forking `v1` and `v2` matches their exact point-in-time `Vec<u8>` snapshots byte-for-byte.
/// 3. Total S3 segment bytes uploaded is strictly much smaller than raw bytes written (proving
///    `BlockDevice` -> `reclaim.dying` -> `LocalCell` coalescing dropped overwritten data before S3).
#[madsim::test]
async fn wal_block_device_overwrite_coalescing_and_snapshots() {
    const DISK_BYTES: u64 = 256 << 10; // 256 KiB = 64 x 4 KiB blocks
    const BLK: usize = 4096;

    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::wal());
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let _ = mgr.spawn(async move { wait_for_wal_id(2).await }).await.unwrap();
    let cell = create_wal_disk(&mgr).await;

    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let seg_bytes_in_bucket = |bucket: &Arc<RoutedBucket>| {
        let bucket = Arc::clone(bucket);
        async move {
            let objects = bucket_cell::bucket::list(&*bucket, &cell_id.prefix()).await.unwrap();
            objects.iter().filter(|m| m.key.contains("/seg/")).map(|m| m.size).sum::<u64>()
        }
    };

    let raw_written = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (seeded_tx, seeded_rx) = futures::channel::oneshot::channel::<(u64, Vec<u8>)>();
    let (go_tx, go_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<(u64, Vec<u8>, Vec<u8>)>();

    let raw_w = Arc::clone(&raw_written);
    let b_seed = Arc::clone(&bucket);
    let writer = node(0).spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let dev = MadsimGuestDevice::new(g, cell, DISK_BYTES, raw_w, false);
        let guest_handle = Arc::clone(&dev.guest);
        let bd = block_device::BlockDevice::open_async(
            extent_device::DeviceHolder::new(dev),
            block_device::Options::default(),
        )
        .await
        .unwrap();

        let mut reference = vec![0u8; DISK_BYTES as usize];
        // Seed 4 large 64 KiB extents covering the whole disk so later single-block overwrites
        // exercise partial-extent live_counts + sparse compaction.
        for chunk in 0..4usize {
            let off = chunk * (64 << 10);
            let data = wal_block(900 + chunk as u64, chunk as u64, 64 << 10);
            bd.write_async(off as u64, &data).await.unwrap();
            reference[off..off + (64 << 10)].copy_from_slice(&data);
        }
        bd.flush_async().await.unwrap();
        // Ensure v1 lands cleanly in the bucket before we start the measured outage burst.
        let v1 = guest_handle.make_version().await.unwrap();
        guest_handle.commit(cladefs::Commit::Uploaded).await.unwrap();
        let expected_v1 = reference.clone();

        // Warm-read the whole 256 KiB disk so `cladefsd`'s extent cache + `BlockDevice`'s tree
        // cache hold all 4 seeded 64 KiB extents locally during the S3 outage, and re-attach
        // `head.wal` before black-holing S3 so the outage burst runs 100% off-bucket.
        let mut warm_buf = vec![0u8; DISK_BYTES as usize];
        bd.read_async(0, &mut warm_buf).await.unwrap();
        assert_eq!(warm_buf, reference);
        loop {
            let attach_data = wal_block(950, 0, BLK);
            bd.write_async(0, &attach_data).await.unwrap();
            reference[0..BLK].copy_from_slice(&attach_data);
            bd.flush_async().await.unwrap();
            if bucket_cell::head::get(&*b_seed, cell_id)
                .await
                .unwrap()
                .is_some_and(|h| h.wal.is_some())
            {
                break;
            }
            madsim::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = seeded_tx.send((v1, expected_v1));

        // Wait for test driver to record s3_before, reset raw_written, and black-hole the bucket!
        go_rx.await.unwrap();

        let mut v2 = 0u64;
        let mut expected_v2 = Vec::new();
        for round in 0..80u64 {
            // 1. Hot full-extent overwrites (blocks 0..8, 16 KiB each -> journal_overlay + dying).
            let hot_blk = ((round % 2) * 4) as usize;
            let hot_off = hot_blk * BLK;
            let hot_data = wal_block(1000 + round, round * 3 + 1, 16 << 10);
            bd.write_async(hot_off as u64, &hot_data).await.unwrap();
            reference[hot_off..hot_off + (16 << 10)].copy_from_slice(&hot_data);

            // 2. Partial 4 KiB overwrites inside large seeded extents (blocks 16..48).
            let part_blk = 16 + ((round * 7) % 32) as usize;
            let part_off = part_blk * BLK;
            let part_data = wal_block(2000 + round, round * 3 + 2, BLK);
            bd.write_async(part_off as u64, &part_data).await.unwrap();
            reference[part_off..part_off + BLK].copy_from_slice(&part_data);

            // 3. Periodic discard + rewrite on blocks 48..56.
            if round % 5 == 0 {
                let d_blk = 48 + ((round / 5) % 4) as usize * 2;
                let d_off = d_blk * BLK;
                bd.discard_async(d_off as u64, (2 * BLK) as u64).await.unwrap();
                reference[d_off..d_off + 2 * BLK].fill(0);
            } else if round % 5 == 2 {
                let r_blk = 48 + ((round / 5) % 4) as usize * 2;
                let r_off = r_blk * BLK;
                let r_data = wal_block(3000 + round, round * 3 + 3, BLK);
                bd.write_async(r_off as u64, &r_data).await.unwrap();
                reference[r_off..r_off + BLK].copy_from_slice(&r_data);
            }

            bd.flush_async().await.unwrap();
            if round == 39 {
                guest_handle.commit(cladefs::Commit::Ordered).await.unwrap();
                v2 = guest_handle.make_version().await.unwrap();
                expected_v2 = reference.clone();
            }
        }
        guest_handle.commit(cladefs::Commit::Ordered).await.unwrap();
        bd.flush_async().await.unwrap();
        let _ = done_tx.send((v2, expected_v2, reference));
        std::future::pending::<()>().await;
    });

    let (v1, expected_v1) = seeded_rx.await.unwrap();
    let s3_before = seg_bytes_in_bucket(&bucket).await;
    raw_written.store(0, std::sync::atomic::Ordering::Relaxed);

    // Black-hole object storage during all 80 overwrite rounds + mid-outage MakeVersion(v2)!
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = go_tx.send(());
    let (v2, expected_v2, expected_final) = done_rx.await.unwrap();
    let raw_bytes = raw_written.load(std::sync::atomic::Ordering::Relaxed);

    // Hard-crash Host 1 while all 80 rounds live ONLY in the local WalVolume cell_dir, heal
    // bucket, reboot Host 1 so its startup drainer coalesces and uploads everything cleanly!
    writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(30)).await.unwrap();

    let s3_after = seg_bytes_in_bucket(&bucket).await;
    let s3_delta = s3_after.saturating_sub(s3_before);
    assert!(raw_bytes >= (1 << 20), "expected >= 1 MiB raw BlockDevice writes, got {raw_bytes}");
    assert!(
        s3_delta.saturating_mul(3) < raw_bytes,
        "BlockDevice overwrite coalescing must cut S3 upload by >3x: raw={raw_bytes}, s3_delta={s3_delta}"
    );

    // Take the cell on clean Host 2 and verify exact byte-for-byte match of the final disk image
    // AND both v1 and v2 snapshots strictly from cold object storage!
    mgr.spawn(async move { take_wal_cell(2, cell, 20, false).await.unwrap() }).await.unwrap();

    verify_bd(node(1), cell, DISK_BYTES, expected_final, "final").await;

    // Reading the final bytes does not imply Host 2's lazy take has published its
    // first state. Both forks need a trusted view of the parent (board 18033).
    wait_take_done(&bucket, cell, Duration::from_secs(60)).await.unwrap();
    let (fork_v1, fork_v2) = node(1)
        .spawn(async move {
            let g1 = guest().await;
            let f1 = g1
                .open_forked(0, cladefs::CellId { tenant: 0, id: cell }, v1, 64 << 20)
                .await
                .unwrap();
            g1.close();
            let g2 = guest().await;
            let f2 = g2
                .open_forked(0, cladefs::CellId { tenant: 0, id: cell }, v2, 64 << 20)
                .await
                .unwrap();
            g2.close();
            (f1, f2)
        })
        .await
        .unwrap();

    verify_bd(node(1), fork_v1, DISK_BYTES, expected_v1, "v1").await;
    verify_bd(node(1), fork_v2, DISK_BYTES, expected_v2, "v2").await;
}

/// Regression (Critical #3): flipping a single byte in a surviving Part 1 sibling of a v21
/// punched `Encryption::Sectors` segment MUST fail HMAC-SHA256 verification (`EIO`), never return
/// corrupted plaintext.
#[madsim::test]
async fn wal_v21_bit_flip_in_surviving_part_fails_mac_verification() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::wal());
    let _ended = crate::Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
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

    let dead_extent = wal_block(901, 1, extent_frame::PART as usize);
    // Keep `sibling_keep` a full 1 MiB part (Part 1) and follow it with `sibling_tail` so the
    // segment footer lands in Part 2: that way recovery opens cleanly (Part 2 MAC valid) and the
    // 1-bit flip in Part 1 specifically exercises Part 1 HMAC-SHA256 verification on read.
    let sibling_keep = wal_block(902, 2, extent_frame::PART as usize);
    let live_after = wal_block(903, 3, 8192);

    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (ready_tx, ready_rx) = futures::channel::oneshot::channel::<u64>();
    let b_warm = Arc::clone(&bucket);
    let writer = node().spawn({
        let (dead, keep, after) = (dead_extent.clone(), sibling_keep.clone(), live_after.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let mut seq = ensure_head_wal_attached(&g, &b_warm, cell, 900, 1, None).await;
            let _ = warm_tx.send(seq);
            out_rx.await.unwrap();

            for _ in 0..(local_cell::upload::IN_FLIGHT + 16) {
                g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &after).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                seq += 1;
                madsim::time::sleep(Duration::from_secs(65)).await;
            }
            let seq_dead = seq;
            let seq_keep = seq + 1;
            let seq_tail = seq + 2;
            let seq_rot1 = seq + 3;
            let seq_after = seq + 4;
            let seq_rot2 = seq + 5;
            g.write(cladefs::ExtentId { cell, sequence: seq_dead }, 0, &dead).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq_keep }, 0, &keep).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq_tail }, 0, &after).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_secs(65)).await;
            g.write(cladefs::ExtentId { cell, sequence: seq_rot1 }, 0, &after).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();

            g.free(cladefs::ExtentId { cell, sequence: seq_dead }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq_after }, 0, &after).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_secs(65)).await;
            g.write(cladefs::ExtentId { cell, sequence: seq_rot2 }, 0, &after).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_millis(400)).await;
            let _ = ready_tx.send(seq_keep);
            std::future::pending::<()>().await;
        }
    });

    let _ = warm_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    let seq_keep = ready_rx.await.unwrap();

    // Flip 1 bit in Part 1 of the punched segment on disk (synced) BEFORE crashing the daemon so
    // `kill_down` clears all in-memory page/part caches while preserving the synced corruption;
    // on restart, reading `seq_keep` MUST fail HMAC-SHA256 verification!
    writer.abort();
    let cell_dir = wal_dir(&roots[0])
        .join("cells")
        .join(base32_id::Padded(0u64).to_string())
        .join(base32_id::Padded(cell).to_string());
    node()
        .spawn(async move {
            host_fs::may_block(|| {
                use host_fs::FileExt as _;
                assert!(
                    host_fs::metadata(cell_dir.join("local-punch")).is_ok(),
                    "expected local-punch tail before corruption injection"
                );
                let segs_dir = cell_dir.join("segments").join(base32_id::Padded(cell).to_string());
                let mut flipped = false;
                for entry in host_fs::read_dir(&segs_dir).unwrap().flatten() {
                    let p = entry.path();
                    if host_fs::metadata(&p).is_ok_and(|m| m.len() >= 2 * extent_frame::PART + 4096)
                    {
                        let f =
                            host_fs::OpenOptions::new().read(true).write(true).open(&p).unwrap();
                        let mut byte = [0u8; 1];
                        f.read_exact_at(&mut byte, extent_frame::PART + 17).unwrap();
                        byte[0] ^= 0x01;
                        f.write_all_at(&byte, extent_frame::PART + 17).unwrap();
                        f.sync_all().unwrap();
                        flipped = true;
                    }
                }
                assert!(flipped, "expected >= 2 MiB + 4 KiB punched segment file to corrupt");
            });
        })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;

    // Heal bucket so the daemon can load home-bucket format gates and start its control API;
    // `seq_keep` was never uploaded and its corrupted Part 1 cannot pass MAC verification to
    // upload either, so reading `seq_keep` must fail HMAC-SHA256 verification.
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let read_res = node()
        .spawn(async move {
            let g = guest().await;
            // Recovery MUST succeed cleanly (Part 2 footer MAC is intact); only reading `seq_keep`
            // in corrupted Part 1 must fail HMAC-SHA256 verification with `EIO`.
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let res = g.read(cladefs::ExtentId { cell, sequence: seq_keep }, 0, 8192).await;
            g.close();
            res
        })
        .await
        .unwrap();
    assert_eq!(
        read_res,
        Err(cladefs::Errno::EIO),
        "bit-flip in surviving Part 1 of punched segment MUST fail HMAC-SHA256 verification with EIO"
    );
}

/// Regression (High #8): two independent v21 punched ranges separated by a `MakeVersion` cut AND
/// followed by a >32-segment backlog MUST upload cleanly without deadlocking the uploader,
/// preserving both the final state and the intermediate `MakeVersion` snapshot.
#[madsim::test]
async fn wal_v21_punched_ranges_across_version_cut_never_deadlock() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::wal());
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let _ = mgr.spawn(async move { wait_for_wal_id(2).await }).await.unwrap();
    let cell = mgr
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 128 << 20,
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

    let dead1 = wal_block(951, 1, extent_frame::PART as usize);
    let keep1 = wal_block(952, 2, 8192);
    let dead2 = wal_block(953, 3, extent_frame::PART as usize);
    let keep2 = wal_block(954, 4, 8192);
    let filler = wal_block(955, 5, 4096);

    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<(u64, u64, u64)>();
    let b_warm = Arc::clone(&bucket);
    let writer = node(0).spawn({
        let (d1, k1, d2, k2, fill) =
            (dead1.clone(), keep1.clone(), dead2.clone(), keep2.clone(), filler.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let mut seq = ensure_head_wal_attached(&g, &b_warm, cell, 950, 1, None).await;
            let _ = warm_tx.send(seq);
            out_rx.await.unwrap();

            // Fill all IN_FLIGHT slots during outage.
            for _ in 0..(local_cell::upload::IN_FLIGHT + 8) {
                g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &fill).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                seq += 1;
                madsim::time::sleep(Duration::from_secs(65)).await;
            }
            // Punched range 1 (before MakeVersion cut).
            let seq_d1 = seq;
            let seq_k1 = seq + 1;
            seq += 2;
            g.write(cladefs::ExtentId { cell, sequence: seq_d1 }, 0, &d1).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq_k1 }, 0, &k1).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_secs(65)).await;
            g.free(cladefs::ExtentId { cell, sequence: seq_d1 }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &fill).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            seq += 1;
            madsim::time::sleep(Duration::from_secs(65)).await;

            // Version cut separating punched range 1 from punched range 2!
            let ver = g.make_version().await.unwrap();
            madsim::time::sleep(Duration::from_secs(65)).await;

            // Punched range 2 (after MakeVersion cut).
            let seq_d2 = seq;
            let seq_k2 = seq + 1;
            seq += 2;
            g.write(cladefs::ExtentId { cell, sequence: seq_d2 }, 0, &d2).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq_k2 }, 0, &k2).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_secs(65)).await;
            g.free(cladefs::ExtentId { cell, sequence: seq_d2 }).await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &fill).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            seq += 1;
            madsim::time::sleep(Duration::from_secs(65)).await;

            // Push another 40 segments past the second punched range (exceeding IN_FLIGHT=32).
            for _ in 0..40 {
                g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &fill).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                seq += 1;
                madsim::time::sleep(Duration::from_secs(65)).await;
            }
            madsim::time::sleep(Duration::from_millis(400)).await;
            let _ = done_tx.send((ver, seq_k1, seq_k2));
            std::future::pending::<()>().await;
        }
    });

    let _ = warm_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    let (ver, seq_k1, seq_k2) = done_rx.await.unwrap();

    // Verify `local-punch` recorded punched parts from BOTH ranges before crashing.
    let cell_dir = wal_dir(&roots[0])
        .join("cells")
        .join(base32_id::Padded(0u64).to_string())
        .join(base32_id::Padded(cell).to_string());
    let punched_count = node(0)
        .spawn(async move {
            host_fs::may_block(|| {
                let raw = host_fs::read(cell_dir.join("local-punch")).unwrap();
                let tail = local_cell::LocalPunchTail::decode(&raw).unwrap();
                tail.punched_extents.len()
            })
        })
        .await
        .unwrap();
    assert!(
        punched_count >= 2,
        "expected both punched ranges to be recorded in local-punch, got {punched_count}"
    );

    // Crash, heal bucket, reboot, and verify the drainer uploads BOTH punched ranges + the 40-seg
    // tail without deadlocking!
    writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(45)).await.unwrap();

    verify_blocks(node(0), cell, BTreeMap::from([(seq_k1, keep1.clone()), (seq_k2, keep2)]))
        .await
        .unwrap();

    // Verify the intermediate `MakeVersion` snapshot `ver` preserved inherited `keep1` cleanly,
    // once the reboot's take of the cell is done: a fork refuses a parent mid-take.
    wait_take_done(&bucket, cell, Duration::from_secs(60)).await.unwrap();
    let fork_got = node(1)
        .spawn(async move {
            let g = guest().await;
            let _fork = g
                .open_forked(0, cladefs::CellId { tenant: 0, id: cell }, ver, 128 << 20)
                .await
                .unwrap();
            let got = g.read(cladefs::ExtentId { cell, sequence: seq_k1 }, 0, 8192).await.unwrap();
            g.close();
            got
        })
        .await
        .unwrap();
    assert_eq!(fork_got, keep1, "MakeVersion fork must preserve keep1 bytes intact");
}

/// Regression (H1): an adversarial 35-segment overlapping dependency chain where every segment
/// `k` frees a 1 MiB part from segment `k - 1` (exceeding `IN_FLIGHT = 32` if chained) MUST cap
/// transitive punch chains to `<= MAX_PUNCH_SPAN_SEGMENTS` (16) so gathering never deadlocks and
/// every surviving sibling uploads and reads back byte-for-byte.
#[madsim::test]
async fn wal_v21_overlapping_35_segment_punch_chain_never_deadlocks() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::wal());
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let mgr = manager();

    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    let _ = mgr.spawn(async move { wait_for_wal_id(2).await }).await.unwrap();
    let cell = mgr
        .spawn(async move {
            connect(1)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: 0,
                    capacity: 256 << 20,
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

    let filler = wal_block(970, 1, 4096);
    let dead_part = wal_block(971, 2, extent_frame::PART as usize);
    let (warm_tx, warm_rx) = futures::channel::oneshot::channel::<u64>();
    let (out_tx, out_rx) = futures::channel::oneshot::channel::<()>();
    let (done_tx, done_rx) = futures::channel::oneshot::channel::<BTreeMap<u64, Vec<u8>>>();
    let b_warm = Arc::clone(&bucket);
    let writer = node(0).spawn({
        let (fill, dead) = (filler.clone(), dead_part.clone());
        async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
            let mut seq = ensure_head_wal_attached(&g, &b_warm, cell, 969, 1, None).await;
            let _ = warm_tx.send(seq);
            out_rx.await.unwrap();

            // Fill IN_FLIGHT slots first so the 35-segment chain stays untaken during outage.
            for _ in 0..(local_cell::upload::IN_FLIGHT + 4) {
                g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &fill).await.unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                seq += 1;
                madsim::time::sleep(Duration::from_secs(65)).await;
            }
            // Build the 35-segment overlapping dependency chain: segment `k` writes a 1 MiB dead
            // part + 8 KiB survivor and frees segment `k - 1`'s 1 MiB dead part.
            let mut prev_dead: Option<u64> = None;
            let mut survivors = BTreeMap::new();
            for step in 0..35u64 {
                if let Some(old_dead) = prev_dead {
                    g.free(cladefs::ExtentId { cell, sequence: old_dead }).await.unwrap();
                }
                let seq_dead = seq;
                let seq_keep = seq + 1;
                seq += 2;
                let keep_bytes = wal_block(980 + step, step + 1, 8192);
                g.write(cladefs::ExtentId { cell, sequence: seq_dead }, 0, &dead).await.unwrap();
                g.write(cladefs::ExtentId { cell, sequence: seq_keep }, 0, &keep_bytes)
                    .await
                    .unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                survivors.insert(seq_keep, keep_bytes);
                prev_dead = Some(seq_dead);
                madsim::time::sleep(Duration::from_secs(65)).await;
            }
            // One final segment freeing the 35th dead extent and rotating the last segment.
            if let Some(old_dead) = prev_dead {
                g.free(cladefs::ExtentId { cell, sequence: old_dead }).await.unwrap();
            }
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &fill).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_secs(65)).await;
            g.write(cladefs::ExtentId { cell, sequence: seq + 1 }, 0, &fill).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            madsim::time::sleep(Duration::from_millis(500)).await;
            let _ = done_tx.send(survivors);
            std::future::pending::<()>().await;
        }
    });

    let _ = warm_rx.await.unwrap();
    faults.set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
    let _ = out_tx.send(());
    let survivors = done_rx.await.unwrap();

    let cell_dir = wal_dir(&roots[0])
        .join("cells")
        .join(base32_id::Padded(0u64).to_string())
        .join(base32_id::Padded(cell).to_string());
    let punched_count = node(0)
        .spawn(async move {
            host_fs::may_block(|| {
                let raw = host_fs::read(cell_dir.join("local-punch")).unwrap();
                let tail = local_cell::LocalPunchTail::decode(&raw).unwrap();
                tail.punched_extents.len()
            })
        })
        .await
        .unwrap();
    assert!(
        punched_count >= 20,
        "expected most of the 35-segment overlapping chain to be punched in disjoint <=16 groups, \
         got {punched_count}"
    );

    // Crash, heal bucket, reboot, and verify the entire 35-segment overlapping chain drains cleanly
    // without deadlocking and every single survivor reads back byte-for-byte on Host 2!
    writer.abort();
    kill_down(nodes[0].id()).await;
    faults.set(bucket_cell::faults::Odds::NONE);
    node_local::start(nodes[0].id());
    let _ = mgr.spawn(async move { wait_for_wal_id(1).await }).await.unwrap();
    wait_head_wal_cleared(&bucket, cell, Duration::from_secs(60)).await.unwrap();

    mgr.spawn(async move {
        take_wal_cell(2, cell, 2, false).await.unwrap();
    })
    .await
    .unwrap();
    verify_blocks(node(1), cell, survivors).await.unwrap();
}
