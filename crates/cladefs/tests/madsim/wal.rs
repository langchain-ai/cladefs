// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Deterministic MadSim simulation tests for the distributed Peer WAL (`Fsync::Wal`,
//! `docs/design/peer-wal.md`, `storage` v12 / `bucket layout` v44):
//! - Steady-state fast `fsync` commits replicated to a backup peer without blocking on bucket
//!   object writes.
//! - Zero-pause controlled backup `SIGTERM` drain via make-before-break `B1 -> B2` handoff.
//! - Uncontrolled writer crash + local NVMe loss recovery by a replacement host via remote
//!   `PeerWalCheck` + `PeerWalFenceAndRead` + `PeerWalDrop`.
//! - Uncontrolled backup crash fallback to object storage + swap to a surviving peer, plus
//!   spurious takeover refusal while backup is unreachable.
//! - Orphaned replica self-drain on backup controlled shutdown after writer loss.
//! - Double-node loss refusal (`WalHeld`) until operator `declare-wal-lost`.
//! - Cross-AZ failure-domain preference (`[peers].zone`).
//! - `storage` v12 ratchet gating (refused at v11, ungated after live ratchet to v12).

use super::device::MadsimGuestDevice;
use super::{
    Kept, block_of, connect, daemon_on, format_at_storage, guest, hosts_keeping, kill_down,
    manager, peer, ratchet_live, world,
};
use bucket_cell::faults::Odds;
use bucket_cell::object_bucket::ObjectBucket;
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, DropCellRequest, FsyncLevel, GetStatsRequest, StatCellRequest,
    SyncCellRequest,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

#[path = "staging.rs"]
mod staging;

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

async fn wait_head_wal_peer_cleared(
    bucket: &Arc<ObjectBucket>,
    cell: u64,
    within: Duration,
) -> Result<(), String> {
    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let deadline = madsim::time::Instant::now() + within;
    loop {
        if let Ok(Some(head)) = bucket_cell::head::get(&**bucket, cell_id).await
            && head.wal_peer.is_none()
        {
            return Ok(());
        }
        if madsim::time::Instant::now() >= deadline {
            return Err(format!("cell {cell} head.wal_peer did not clear within {within:?}"));
        }
        madsim::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_attached_peer(
    bucket: &Arc<ObjectBucket>,
    cell: u64,
    within: Duration,
) -> bucket_cell::layout::WalPeer {
    let cell_id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let deadline = madsim::time::Instant::now() + within;
    loop {
        if let Ok(Some(head)) = bucket_cell::head::get(&**bucket, cell_id).await
            && let Some(peer) = head.wal_peer
        {
            return peer;
        }
        assert!(
            madsim::time::Instant::now() < deadline,
            "cell {cell} never attached a Peer WAL backup within {within:?}"
        );
        madsim::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn open_cell_retrying(g: &cladefs::cladefsd::guest::Guest, cell: u64) -> bool {
    for _ in 0..40 {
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
            Err(status)
                if status.code() == tonic::Code::FailedPrecondition
                    && cladefs::cladefsd::control::errno(&status)
                        != Some(cladefs::Errno::EBUSY) =>
            {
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

async fn verify_blocks(
    node: madsim::runtime::NodeHandle,
    cell: u64,
    expected: BTreeMap<u64, Vec<u8>>,
) {
    node.spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await, "open cell {cell} for verification failed");
        for (seq, want) in &expected {
            let ext = cladefs::ExtentId { cell, sequence: *seq };
            let got = g.read(ext, 0, want.len() as u64).await.unwrap_or_else(|e| {
                panic!("cell {cell} read extent {seq} failed: {e:?}");
            });
            check_bytes(&got, want, 0, "verified block");
        }
        g.close();
    })
    .await
    .unwrap();
}

fn host_index_for_addr(addr: &str, count: u8) -> u8 {
    (1..=count)
        .find(|&h| peer(h).to_string() == addr)
        .unwrap_or_else(|| panic!("unknown peer addr {addr}"))
}

#[madsim::test]
async fn peer_wal_steady_state_commits_without_bucket_writes() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peer_wal(2));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();

    let inc2 = mgr
        .spawn(async {
            let _ = connect(1).await;
            let resp = connect(2).await.get_stats(GetStatsRequest::default()).await.unwrap();
            let id = resp.into_inner().wal_id;
            assert!(!id.is_empty(), "peer WAL incarnation must be reported in GetStats");
            id
        })
        .await
        .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let mut expected = BTreeMap::new();

    // Open on Host 1, commit one block to establish `<C>head.wal_peer = Some(Host 2)`, then block
    // object-store writes completely and prove subsequent commits still succeed via Peer WAL.
    let (attached_tx, attached_rx) = futures::channel::oneshot::channel();
    let (unblock_tx, unblock_rx) = futures::channel::oneshot::channel();
    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let s1 = g.next_sequence().await.unwrap();
        let b1 = wal_block(1, s1, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &b1).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        attached_tx.send((s1, b1)).unwrap();

        let mut more = Vec::new();
        unblock_rx.await.unwrap();
        for step in 0..5u64 {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(10 + step, seq, 8192);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            more.push((seq, bytes));
        }
        g.close();
        more
    });

    let (s1, b1) = attached_rx.await.unwrap();
    expected.insert(s1, b1);
    let attached = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    assert_eq!(attached.addr, peer(2).to_string());
    assert_eq!(bucket_cell::layout::format_wal_uuid(attached.incarnation), inc2);

    // StatCell reports Fsync::Wal and the backup peer's incarnation UUID.
    let stat_inc = mgr
        .spawn(async move {
            let resp = connect(1)
                .await
                .stat_cell(StatCellRequest { tenant: 0, cell })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(resp.fsync, FsyncLevel::Wal as i32);
            resp.wal_id
        })
        .await
        .unwrap();
    assert_eq!(stat_inc, inc2);

    // Block all bucket creates while Host 1 writes 5 more commits; Peer WAL must ack all of them.
    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    unblock_tx.send(()).unwrap();
    let more = madsim::time::timeout(Duration::from_secs(15), writer)
        .await
        .expect("Peer WAL commits must not block on bucket writes")
        .unwrap();
    for (seq, bytes) in more {
        expected.insert(seq, bytes);
    }

    // Restore bucket and verify clean close drains the tail and clears `head.wal_peer`.
    faults.set(Odds::NONE);
    wait_head_wal_peer_cleared(&bucket, cell, Duration::from_secs(20)).await.unwrap();
    mgr.spawn(async move { take_wal_cell(2, cell, 10, false).await.unwrap() }).await.unwrap();
    verify_blocks(nodes[1].clone(), cell, expected).await;
}

#[madsim::test]
async fn peer_wal_controlled_backup_drain_zero_pause_handoff() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::peer_wal(3));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        for h in 1..=3 {
            let _ = connect(h).await;
        }
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_writer = stop.clone();
    let (started_tx, started_rx) = futures::channel::oneshot::channel();

    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let mut expected = BTreeMap::new();
        let mut started = Some(started_tx);
        for step in 0..400u64 {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(200 + step, seq, 4096);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            expected.insert(seq, bytes);
            if let Some(tx) = started.take() {
                let _ = tx.send(());
            }
            if stop_writer.load(std::sync::atomic::Ordering::Acquire) && step >= 12 {
                break;
            }
            madsim::time::sleep(Duration::from_millis(25)).await;
        }
        g.close();
        expected
    });

    started_rx.await.unwrap();
    let first_peer = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    let b1 = host_index_for_addr(&first_peer.addr, 3);
    assert!(b1 == 2 || b1 == 3);
    let b2 = if b1 == 2 { 3 } else { 2 };

    // Controlled shutdown (`drain`) of backup B1 while Host 1 commits continuously.
    let b1_node = nodes[(b1 - 1) as usize].id();
    let drained = nodes[(b1 - 1) as usize]
        .spawn(async move {
            let d = daemon_on(b1_node).unwrap();
            d.drain(Duration::from_secs(20)).await
        })
        .await
        .unwrap();
    assert!(drained.is_ok(), "controlled backup drain must succeed cleanly: {drained:?}");

    // Verify Host 1 performed make-before-break handoff to B2 without pausing or failing commits.
    let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
    loop {
        let head =
            bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
                .await
                .unwrap()
                .unwrap();
        if head.wal_peer.as_ref().is_some_and(|p| p.addr == peer(b2).to_string()) {
            break;
        }
        assert!(
            madsim::time::Instant::now() < deadline,
            "writer did not hand off Peer WAL from {b1} to {b2}; head={:?}",
            head.wal_peer
        );
        madsim::time::sleep(Duration::from_millis(50)).await;
    }

    stop.store(true, std::sync::atomic::Ordering::Release);
    let expected = writer.await.unwrap();
    wait_head_wal_peer_cleared(&bucket, cell, Duration::from_secs(20)).await.unwrap();
    mgr.spawn(async move { take_wal_cell(b2, cell, 20, false).await.unwrap() }).await.unwrap();
    verify_blocks(nodes[(b2 - 1) as usize].clone(), cell, expected).await;
}

#[madsim::test]
async fn peer_wal_handoff_mid_segment_crash_recovers_from_replacement_peer() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::peer_wal(3));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        for h in 1..=3 {
            let _ = connect(h).await;
        }
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let handoff_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handoff_done_writer = handoff_done.clone();
    let (started_tx, started_rx) = futures::channel::oneshot::channel();
    let (loop_done_tx, loop_done_rx) = futures::channel::oneshot::channel();
    let (tail_go_tx, tail_go_rx) = futures::channel::oneshot::channel();
    let (tail_done_tx, tail_done_rx) = futures::channel::oneshot::channel();

    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let mut expected = BTreeMap::new();
        let mut started = Some(started_tx);
        // Commit continuously across the B1 -> B2 handoff so mid-segment continuations race the
        // drain and transition cleanly onto a fresh segment on B2 (review #1552 #6510).
        for step in 0..400u64 {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(250 + step, seq, 4096);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            expected.insert(seq, bytes);
            if let Some(tx) = started.take() {
                let _ = tx.send(());
            }
            if handoff_done_writer.load(std::sync::atomic::Ordering::Acquire) && step >= 6 {
                break;
            }
            madsim::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = loop_done_tx.send(());
        tail_go_rx.await.unwrap();
        // Write post-handoff commits while bucket creates are blocked so ONLY B2 holds the tail.
        for idx in 0..4u64 {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(290 + idx, seq, 4096);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            expected.insert(seq, bytes);
        }
        tail_done_tx.send(expected).unwrap();
        std::future::pending::<()>().await;
    });

    started_rx.await.unwrap();
    let first_peer = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    let b1 = host_index_for_addr(&first_peer.addr, 3);
    assert!(b1 == 2 || b1 == 3);
    let b2 = if b1 == 2 { 3 } else { 2 };

    let b1_node = nodes[(b1 - 1) as usize].id();
    let drained = nodes[(b1 - 1) as usize]
        .spawn(async move {
            let d = daemon_on(b1_node).unwrap();
            d.drain(Duration::from_secs(20)).await
        })
        .await
        .unwrap();
    assert!(drained.is_ok(), "controlled backup drain must succeed cleanly: {drained:?}");

    let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
    loop {
        let head =
            bucket_cell::head::get(&*bucket, bucket_cell::layout::CellId { tenant: 0, id: cell })
                .await
                .unwrap()
                .unwrap();
        if head.wal_peer.as_ref().is_some_and(|p| p.addr == peer(b2).to_string()) {
            break;
        }
        assert!(
            madsim::time::Instant::now() < deadline,
            "writer did not hand off Peer WAL from {b1} to {b2}; head={:?}",
            head.wal_peer
        );
        madsim::time::sleep(Duration::from_millis(50)).await;
    }

    handoff_done.store(true, std::sync::atomic::Ordering::Release);
    loop_done_rx.await.unwrap();
    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    tail_go_tx.send(()).unwrap();
    let expected = madsim::time::timeout(Duration::from_secs(15), tail_done_rx)
        .await
        .expect("post-handoff commits on B2 stalled")
        .unwrap();

    // Crash Host 1 + wipe its ephemeral local NVMe while B2 holds the only copy of the tail.
    writer.abort();
    kill_down(nodes[0].id()).await;
    host_fs::lose(nodes[0].id());
    faults.set(Odds::NONE);

    // Take on B2: fence_and_read(B2) + stage_recovered_records must verify every segment header
    // and MAC and recover every acknowledged commit byte-for-byte.
    mgr.spawn(async move { take_wal_cell(b2, cell, 20, false).await.unwrap() }).await.unwrap();
    verify_blocks(nodes[(b2 - 1) as usize].clone(), cell, expected).await;
}

#[madsim::test]
async fn peer_wal_writer_crash_recovers_acked_tail_from_backup_peer() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::peer_wal(3));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        for h in 1..=3 {
            let _ = connect(h).await;
        }
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let (attached_tx, attached_rx) = futures::channel::oneshot::channel();
    let (write_tail_tx, write_tail_rx) = futures::channel::oneshot::channel();
    let (ready_tx, ready_rx) = futures::channel::oneshot::channel();

    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let mut expected = BTreeMap::new();
        let s1 = g.next_sequence().await.unwrap();
        let b1 = wal_block(301, s1, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &b1).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        expected.insert(s1, b1);
        attached_tx.send(()).unwrap();

        write_tail_rx.await.unwrap();
        // Write both small and multi-part (96 KiB) commits while bucket creates are blocked.
        for (idx, len) in [(1u64, 4096usize), (2, 16 * 1024), (3, 96 * 1024), (4, 8192)] {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(310 + idx, seq, len);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            expected.insert(seq, bytes);
        }
        ready_tx.send(expected).unwrap();
        std::future::pending::<()>().await;
    });

    attached_rx.await.unwrap();
    let backup = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    let b1 = host_index_for_addr(&backup.addr, 3);
    // Pick the OTHER surviving host (not B1) as the replacement host so recovery exercises
    // remote gRPC `PeerWalCheck` + `PeerWalFenceAndRead` + `PeerWalDrop`.
    let replacement = if b1 == 2 { 3 } else { 2 };

    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    write_tail_tx.send(()).unwrap();
    let expected = madsim::time::timeout(Duration::from_secs(15), ready_rx)
        .await
        .expect("tail commits stalled")
        .unwrap();

    // Sudden power-loss of Host 1 + complete loss of Host 1's ephemeral local NVMe.
    writer.abort();
    kill_down(nodes[0].id()).await;
    host_fs::lose(nodes[0].id());
    faults.set(Odds::NONE);

    // Replacement host takes the cell, fences + reads B1 over peer gRPC, uploads the recovered
    // tail to cold storage, and serves every acknowledged block byte-for-byte.
    mgr.spawn(async move { take_wal_cell(replacement, cell, 20, false).await.unwrap() })
        .await
        .unwrap();
    verify_blocks(nodes[(replacement - 1) as usize].clone(), cell, expected).await;
}

#[madsim::test]
async fn peer_wal_backup_crash_falls_back_to_bucket_and_swaps_to_new_peer() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::peer_wal(3));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        for h in 1..=3 {
            let _ = connect(h).await;
        }
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let (attached_tx, attached_rx) = futures::channel::oneshot::channel();
    let (continue_tx, continue_rx) = futures::channel::oneshot::channel();

    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let mut expected = BTreeMap::new();
        let s1 = g.next_sequence().await.unwrap();
        let b1 = wal_block(401, s1, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &b1).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        expected.insert(s1, b1);
        attached_tx.send(()).unwrap();

        continue_rx.await.unwrap();
        for step in 0..8u64 {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(410 + step, seq, 4096);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            expected.insert(seq, bytes);
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
        g.close();
        expected
    });

    attached_rx.await.unwrap();
    let first_peer = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    let b1 = host_index_for_addr(&first_peer.addr, 3);
    let b2 = if b1 == 2 { 3 } else { 2 };

    // Kill backup peer B1 while Host 1 is still alive.
    kill_down(nodes[(b1 - 1) as usize].id()).await;

    // A spurious takeover attempt while B1 is unreachable must be refused (FAILED_PRECONDITION)
    // before fencing the live writer on Host 1.
    let err = mgr
        .spawn(async move { take_wal_cell(b2, cell, 15, false).await.unwrap_err() })
        .await
        .unwrap();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "expected WalHeld refusal, got {err}");

    // Host 1 keeps committing: detects B1 crash, falls back to S3, swaps to B2, and finishes cleanly.
    continue_tx.send(()).unwrap();
    let expected = madsim::time::timeout(Duration::from_secs(30), writer)
        .await
        .expect("writer stalled after backup crash")
        .unwrap();
    wait_head_wal_peer_cleared(&bucket, cell, Duration::from_secs(20)).await.unwrap();
    mgr.spawn(async move { take_wal_cell(b2, cell, 20, false).await.unwrap() }).await.unwrap();
    verify_blocks(nodes[(b2 - 1) as usize].clone(), cell, expected).await;
}

#[madsim::test]
async fn peer_wal_orphan_self_drain_on_backup_shutdown() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peer_wal(2));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        let _ = connect(1).await;
        let _ = connect(2).await;
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let (attached_tx, attached_rx) = futures::channel::oneshot::channel();
    let (tail_tx, tail_rx) = futures::channel::oneshot::channel();
    let (done_tx, done_rx) = futures::channel::oneshot::channel();

    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let mut expected = BTreeMap::new();
        let s1 = g.next_sequence().await.unwrap();
        let b1 = wal_block(501, s1, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &b1).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        expected.insert(s1, b1);
        attached_tx.send(()).unwrap();

        tail_rx.await.unwrap();
        for step in 0..3u64 {
            let seq = g.next_sequence().await.unwrap();
            let bytes = wal_block(510 + step, seq, 8192);
            g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &bytes).await.unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            expected.insert(seq, bytes);
        }
        done_tx.send(expected).unwrap();
        std::future::pending::<()>().await;
    });

    attached_rx.await.unwrap();
    let _ = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    tail_tx.send(()).unwrap();
    let expected = done_rx.await.unwrap();

    // Kill Host 1 and wipe its local disk; restore bucket.
    writer.abort();
    kill_down(nodes[0].id()).await;
    host_fs::lose(nodes[0].id());
    faults.set(Odds::NONE);

    // Trigger controlled shutdown on Host 2 (the backup peer): it must orphan-drain the
    // un-uploaded tail to cold storage, clear `<C>head.wal_peer`, and exit cleanly.
    let b1_node = nodes[1].id();
    let drained = nodes[1]
        .spawn(async move {
            let d = daemon_on(b1_node).unwrap();
            d.drain(Duration::from_secs(30)).await
        })
        .await
        .unwrap();
    assert!(drained.is_ok(), "orphan-draining backup shutdown must succeed: {drained:?}");
    wait_head_wal_peer_cleared(&bucket, cell, Duration::from_secs(5)).await.unwrap();

    // Restart Host 1 with empty NVMe and verify every block was saved to cold storage.
    node_local::start(nodes[0].id());
    let restarted0 = madsim::runtime::Handle::current().get_node(nodes[0].id()).unwrap();
    mgr.spawn(async move { take_wal_cell(1, cell, 30, false).await.unwrap() }).await.unwrap();
    verify_blocks(restarted0, cell, expected).await;
}

#[madsim::test]
async fn peer_wal_double_node_loss_requires_declare_wal_lost() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::peer_wal(3));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        for h in 1..=3 {
            let _ = connect(h).await;
        }
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let (baseline_tx, baseline_rx) = futures::channel::oneshot::channel();
    let (tail_tx, tail_rx) = futures::channel::oneshot::channel();
    let (ready_tx, ready_rx) = futures::channel::oneshot::channel();

    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let s1 = g.next_sequence().await.unwrap();
        let b1 = wal_block(601, s1, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &b1).await.unwrap();
        g.commit(cladefs::Commit::Uploaded).await.unwrap();
        // Attach Peer WAL with one commit before blocking cold uploads.
        let s2 = g.next_sequence().await.unwrap();
        let b2 = wal_block(602, s2, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s2 }, 0, &b2).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        baseline_tx.send((s1, b1)).unwrap();

        tail_rx.await.unwrap();
        let s3 = g.next_sequence().await.unwrap();
        let b3 = wal_block(603, s3, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s3 }, 0, &b3).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        ready_tx.send(()).unwrap();
        std::future::pending::<()>().await;
    });

    let (s1, b1) = baseline_rx.await.unwrap();
    let backup = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    let b1_host = host_index_for_addr(&backup.addr, 3);
    let survivor = if b1_host == 2 { 3 } else { 2 };

    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    tail_tx.send(()).unwrap();
    ready_rx.await.unwrap();

    // Simultaneous double-node loss: kill BOTH Host 1 and its backup peer B1.
    writer.abort();
    kill_down(nodes[0].id()).await;
    kill_down(nodes[(b1_host - 1) as usize].id()).await;
    faults.set(Odds::NONE);

    // Surviving host refuses takeover with FAILED_PRECONDITION naming B1's incarnation UUID.
    let err = mgr
        .spawn(async move { take_wal_cell(survivor, cell, 20, false).await.unwrap_err() })
        .await
        .unwrap();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
    let inc_str = bucket_cell::layout::format_wal_uuid(backup.incarnation);
    assert!(
        err.message().contains(&inc_str),
        "refusal must name lost incarnation {inc_str}: {err}"
    );

    // Operator writes `lost-wal-volumes/<incarnation>` via `declare-wal-lost`.
    bucket_cell::wal_loss::declare(&*bucket, backup.incarnation, "simulated double node loss")
        .await
        .unwrap();

    // Now survivor takes cleanly from the last cold commit and reads the baseline intact.
    mgr.spawn(async move { take_wal_cell(survivor, cell, 20, false).await.unwrap() })
        .await
        .unwrap();
    let mut expected = BTreeMap::new();
    expected.insert(s1, b1);
    verify_blocks(nodes[(survivor - 1) as usize].clone(), cell, expected).await;
}

#[madsim::test]
async fn peer_wal_prefers_cross_zone_backup_peer() {
    let _latency = WalLatencyGuard::nvme();
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    // Alternating zones: Host 1 = zone-1, Host 2 = zone-0, Host 3 = zone-1.
    let (nodes, _roots) = hosts_keeping(3, &bucket, Kept::peer_wal(3).with_alternating_zones());
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        for h in 1..=3 {
            let _ = connect(h).await;
        }
    })
    .await
    .unwrap();

    let cell = create_wal_disk(&mgr).await;
    let (done_tx, done_rx) = futures::channel::oneshot::channel();
    let (close_tx, close_rx) = futures::channel::oneshot::channel();
    let writer = nodes[0].spawn(async move {
        let g = guest().await;
        assert!(open_cell_retrying(&g, cell).await);
        let s1 = g.next_sequence().await.unwrap();
        let b1 = wal_block(701, s1, 4096);
        g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &b1).await.unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        done_tx.send(()).unwrap();
        close_rx.await.unwrap();
        g.close();
    });

    done_rx.await.unwrap();
    let attached = wait_for_attached_peer(&bucket, cell, Duration::from_secs(10)).await;
    assert_eq!(
        attached.addr,
        peer(2).to_string(),
        "Host 1 (zone-1) must pick Host 2 (zone-0) over Host 3 (zone-1)"
    );
    close_tx.send(()).unwrap();
    writer.await.unwrap();
}

#[madsim::test]
async fn peer_wal_gated_by_storage_v12_ratchet() {
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    format_at_storage(&bucket, 11).await;
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peer_wal(2));
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = manager();
    mgr.spawn(async {
        let _ = connect(1).await;
        let _ = connect(2).await;
    })
    .await
    .unwrap();

    // At storage v11, creating a cell with FsyncLevel::Wal must be refused as format-gated.
    let err = mgr
        .spawn(async {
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
                .unwrap_err()
        })
        .await
        .unwrap();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");

    // Live ratchet to storage v12 ungates Peer WAL without restarting hosts once the daemon's
    // background gate poller reloads `metadata.json`.
    ratchet_live(&bucket, 12).await;
    let cell = mgr
        .spawn(async {
            let mut c = connect(1).await;
            let deadline = madsim::time::Instant::now() + Duration::from_secs(15);
            loop {
                match c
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
                {
                    Ok(resp) => {
                        let cell = resp.into_inner().cell;
                        c.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
                        break cell;
                    }
                    Err(status)
                        if status.code() == tonic::Code::FailedPrecondition
                            && madsim::time::Instant::now() < deadline =>
                    {
                        madsim::time::sleep(Duration::from_millis(200)).await;
                    }
                    Err(status) => panic!("CreateCell after ratchet to v12 failed: {status}"),
                }
            }
        })
        .await
        .unwrap();
    nodes[0]
        .spawn(async move {
            let g = guest().await;
            assert!(open_cell_retrying(&g, cell).await);
            let s1 = g.next_sequence().await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence: s1 }, 0, &wal_block(801, s1, 4096))
                .await
                .unwrap();
            g.commit(cladefs::Commit::Ordered).await.unwrap();
            g.close();
        })
        .await
        .unwrap();
}
