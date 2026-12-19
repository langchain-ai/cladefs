// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The only stand-ins for guest RAM are the VMM's address space and the
//! userfaultfd installer. Tickets, peer RPCs, retries, read scheduling,
//! completion and bucket CAS operations are the daemon's own.

use super::*;
use bucket_cell::{
    Error,
    cell::Kind,
    faults::Odds,
    head::{
        self, Taking,
        handover::{self, Member},
    },
    layout::{self, CellId, Decision, Fsync},
};
use cladefs::{
    cladefsd::{
        Daemon,
        control::proto::SetPeersRequest,
        post_copy::{Endpoint, Incoming, Progress},
    },
    memory_backend::GuestRegion,
};
use std::sync::atomic::{AtomicBool, Ordering};

const TENANT: u64 = 17;
const PAGE: usize = if cfg!(target_os = "macos") { 16384 } else { 4096 };
const RAM: usize = 129 * PAGE;

fn regions(base: u64) -> Vec<GuestRegion> {
    let region = |start: usize, size, pmem_id| GuestRegion {
        base_host_virt_addr: base + start as u64,
        size,
        offset: start as u64,
        page_size: PAGE,
        guest_phys_addr: Some(start as u64),
        pmem_id,
    };
    // Short final chunks in both RAM regions, then a DAX window which must
    // never be fetched, even when the guest does not fault at all.
    vec![
        region(0, 65 * PAGE, None),
        region(65 * PAGE, RAM - 65 * PAGE, None),
        region(RAM, PAGE, Some("disk".to_owned())),
    ]
}

async fn serving() -> Arc<Daemon> {
    for _ in 0..6000 {
        if let Some(d) = current_daemon().filter(|d| d.serving()) {
            return d;
        }
        madsim::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("post-copy daemon never started")
}

fn image() -> Vec<u8> {
    (0..RAM).map(|i| if i / PAGE % 3 == 0 { 0 } else { (i ^ (i / PAGE)) as u8 }).collect()
}

fn paused(fail_once: bool) -> Endpoint {
    let bytes = image();
    let fail = AtomicBool::new(fail_once);
    Endpoint::new(
        CellId { tenant: TENANT, id: 1 },
        regions(0x200000),
        move |addr, out| {
            if fail.swap(false, Ordering::Relaxed) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let begin = (addr - 0x200000) as usize;
            out.copy_from_slice(&bytes[begin..begin + out.len()]);
            Ok(())
        },
        None,
    )
}

async fn receive(d: &Daemon, ticket: &[u8]) -> Result<Incoming, String> {
    Incoming::bind(d, TENANT, regions(0x500000), (peer(1).to_string(), ticket.to_vec())).await
}

fn receiver(copy: &Incoming) -> Endpoint {
    Endpoint::new(
        CellId { tenant: TENANT, id: 2 },
        regions(0x500000),
        |_, _| panic!("exported incomplete RAM"),
        Some(copy),
    )
}

fn fill(copy: &mut Incoming) {
    while let Some(read) = copy.background() {
        madsim::task::spawn(read);
    }
}

/// One write per demand fault, including one which joins an outstanding read
/// and another ahead of the sweep. Track installation separately from content
/// so skipping a zero page or installing twice also fails.
async fn drain(ticket: Vec<u8>, busy: bool) -> Vec<u8> {
    let daemon = serving().await;
    let mut wrong = regions(0x500000);
    wrong[0].guest_phys_addr = Some(123);
    let peer = peer(1).to_string();
    assert!(Incoming::bind(&daemon, TENANT, wrong, (peer.clone(), ticket.clone())).await.is_err());
    assert!(Incoming::bind(&daemon, TENANT + 1, regions(0), (peer, ticket.clone())).await.is_err());
    let mut copy = receive(&daemon, &ticket).await.unwrap();
    assert!(receive(&daemon, &ticket).await.is_err(), "ticket accepted a second receiver");
    let endpoint = receiver(&copy);
    assert_eq!(daemon.ram_exports().start(&endpoint), Err(cladefs::Errno::EBUSY));
    let waiting = endpoint.clone();
    let key = ticket.clone();
    let done = Arc::new(AtomicBool::new(false));
    let flag = done.clone();
    let wait = madsim::task::spawn(async move {
        waiting.wait(&key).await.unwrap();
        flag.store(true, Ordering::Release);
    });
    let mut dst = vec![0xcc; RAM];
    let mut installed = vec![false; RAM / PAGE];
    let regions = regions(0x500000);
    let mut store = |index: usize, start: u64, data: Vec<u8>| {
        let offset = (regions[index].offset + start) as usize;
        for page in &mut installed[offset / PAGE..(offset + data.len()) / PAGE] {
            assert!(!*page, "late install over an already writable page");
            *page = true;
        }
        dst[offset..offset + data.len()].copy_from_slice(&data);
    };
    fill(&mut copy);
    if busy {
        for (i, addr) in [(0, 0), (1, 63 * PAGE as u64)] {
            let (start, mut bytes) = copy.demand(i, addr).await.unwrap().unwrap();
            bytes[(addr - start) as usize] = 0xad;
            store(i, start, bytes);
            copy.installed(i, start);
            assert!(copy.demand(i, addr).await.unwrap().is_none());
        }
    }
    loop {
        assert!(!done.load(Ordering::Acquire), "source released before drain");
        fill(&mut copy);
        match copy.advance().unwrap() {
            Progress::Ready { index, start, bytes } => {
                store(index, start, bytes);
                copy.installed(index, start);
            }
            Progress::Pending => madsim::time::sleep(Duration::from_millis(1)).await,
            Progress::Done => break,
        }
    }
    wait.await.unwrap();
    assert!(installed.into_iter().all(|p| p));
    assert!(done.load(Ordering::Acquire));
    dst
}

#[madsim::test]
async fn untouched_ram_survives_source_removal_and_peer_churn() {
    let (bucket, gate) = world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let manager = manager();
    for busy in [false, true] {
        let source = madsim::runtime::Handle::current().get_node(nodes[0].id()).unwrap();
        let (endpoint, ticket) = source
            .spawn(async {
                let daemon = serving().await;
                let endpoint = paused(true);
                let ticket = daemon.ram_exports().start(&endpoint).unwrap();
                assert_eq!(daemon.ram_exports().start(&endpoint).unwrap(), ticket);
                (endpoint, ticket)
            })
            .await
            .unwrap();
        nodes[1].spawn(async { drop(serving().await) }).await.unwrap();
        // No object-store read can rescue a missing volatile page.
        if !busy {
            gate.set(Odds { fail_before: 1.0, ..Odds::NONE });
        }
        let transfer = nodes[1].spawn(drain(ticket.clone(), busy));
        // Unscoped SetPeers itself writes the bucket event log. Exercise
        // churn during the busy transfer and a full outage during the idle one.
        if busy {
            manager
                .spawn(async {
                    let mut control = connect(2).await;
                    for addresses in
                        [vec![peer(2).to_string()], vec![peer(1).to_string(), peer(2).to_string()]]
                    {
                        control
                            .set_peers(SetPeersRequest { addresses, ..Default::default() })
                            .await
                            .unwrap();
                    }
                })
                .await
                .unwrap();
        }
        let actual =
            madsim::time::timeout(Duration::from_secs(30), transfer).await.unwrap().unwrap();
        source
            .spawn(async move {
                let daemon = serving().await;
                daemon.ram_exports().end(&endpoint, &ticket).unwrap();
                daemon.ram_exports().end(&endpoint, &ticket).unwrap();
            })
            .await
            .unwrap();
        if busy {
            source
                .spawn(async {
                    serving().await.drain(Duration::from_secs(30)).await.unwrap();
                })
                .await
                .unwrap();
        }
        kill_down(nodes[0].id()).await;
        let mut expected = image();
        if busy {
            expected[0] = 0xad;
            expected[128 * PAGE] = 0xad;
        }
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual.iter().zip(&expected).position(|(a, b)| a != b), None);
        gate.set(Odds::NONE);
        if !busy {
            node_local::start(nodes[0].id());
        }
    }
}

#[madsim::test]
async fn lost_source_cannot_complete_a_partial_copy() {
    let (bucket, _) = world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let key = nodes[0]
        .spawn(async { serving().await.ram_exports().start(&paused(false)).unwrap() })
        .await
        .unwrap();
    let (mut copy, endpoint) = nodes[1]
        .spawn({
            let key = key.clone();
            async move {
                let d = serving().await;
                let mut copy = receive(&d, &key).await.unwrap();
                let (offset, data) = copy.demand(0, 0).await.unwrap().unwrap();
                assert_eq!(data, image()[..data.len()]);
                copy.installed(0, offset);
                let endpoint = receiver(&copy);
                (copy, endpoint)
            }
        })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;
    nodes[1]
        .spawn(async move {
            let failed =
                madsim::time::timeout(Duration::from_secs(15), copy.demand(1, 0)).await.unwrap();
            assert!(failed.is_err(), "lost RAM replaced by local data");
            drop(copy);
            assert_eq!(endpoint.wait(&key).await, Err(cladefs::Errno::EIO));
        })
        .await
        .unwrap();
}

/// Use the same simulated store, network and host lifetime as the daemon
/// workloads. The manager drives the bucket protocol directly until the
/// daemon can stage a persistent VM's tails and make a local peer decision.
async fn group(bucket: &RoutedBucket, base: u64, wal: bool) -> Vec<Member> {
    let source_wal = layout::new_wal_uuid_v7();
    let target_wal = layout::new_wal_uuid_v7();
    let mut members = Vec::new();
    for (offset, kind) in
        [Kind::Disk, Kind::Memory, Kind::Sqlite, Kind::Disk].into_iter().enumerate()
    {
        let id = base + offset as u64;
        let cell = CellId { tenant: TENANT, id };
        let durable = wal && kind != Kind::Memory;
        assert!(bucket_cell::lifecycle::create(bucket, cell, 1).await.unwrap());
        let mut source = head::take(
            bucket,
            cell,
            head::read(bucket, cell).await.unwrap(),
            &Taking {
                holder: id,
                token: 7,
                kind: Some(kind),
                level: Some(if durable { Fsync::Wal } else { Fsync::Ordered }),
                wal: durable.then_some(source_wal),
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        if durable {
            let attached = layout::Head { wal: Some(source_wal), ..source.head.clone() };
            source = head::swap(bucket, cell, &source, attached).await.unwrap();
        }
        members.push(Member {
            cell,
            source,
            holder: id + 1000,
            token: 8,
            wal: durable.then_some(target_wal),
        });
    }
    members
}

async fn check_placement(
    bucket: &RoutedBucket,
    members: &[Member],
    decision: Decision,
    settled: bool,
) {
    for m in members {
        let before = &m.source.head;
        let h = head::get(bucket, m.cell).await.unwrap().unwrap();
        let source =
            bucket_cell::states::count(bucket, m.cell, (before.epoch, before.holder)).await;
        let target = bucket_cell::states::count(bucket, m.cell, (before.epoch + 1, m.holder)).await;
        let moved = decision == Decision::Accept && settled;
        if decision == Decision::Accept {
            assert!(matches!(source, Err(Error::Fenced)), "source can count {}", m.cell);
        } else {
            source.unwrap();
        }
        if moved {
            target.unwrap();
            assert!(matches!(
                head::check_takeable_for(m.cell, &h, before.token, None, false, before.wal, true),
                Err(Error::Stale)
            ));
        } else {
            assert!(matches!(target, Err(Error::Fenced)));
        }
        let expected = if moved {
            (before.epoch + 1, m.holder, m.token, m.wal)
        } else {
            (before.epoch, before.holder, before.token, before.wal)
        };
        assert_eq!((h.epoch, h.holder, h.token, h.wal), expected);
        assert_eq!(h.transfer.is_none(), settled);
        if !settled {
            // Even a forced WAL take at a newer token must respect the reservation.
            let forced = Taking {
                holder: m.holder + 1,
                token: 99,
                force_drop_wal: true,
                ..Taking::default()
            };
            assert!(matches!(
                head::take(bucket, m.cell, head::read(bucket, m.cell).await.unwrap(), &forced)
                    .await,
                Err(Error::Stale)
            ));
        }
    }
}

#[madsim::test]
async fn a_crash_and_a_bucket_outage_cannot_change_the_group_decision() {
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    for node in &nodes {
        node.spawn(async { drop(serving().await) }).await.unwrap();
    }
    for (i, (wal, decision)) in [
        (false, Decision::Accept),
        (true, Decision::Abort),
        (true, Decision::Accept),
        (false, Decision::Abort),
    ]
    .into_iter()
    .enumerate()
    {
        let source = madsim::runtime::Handle::current().get_node(nodes[0].id()).unwrap();
        let members = group(&bucket, 100 + i as u64 * 10, wal).await;
        let first = members[0].cell;
        let id = [1 + i as u8; 16];
        handover::prepare(&*bucket, id, &members).await.unwrap();
        assert!(matches!(handover::recover(&*bucket, first, id).await, Err(Error::Stale)));
        check_placement(&bucket, &members, Decision::Abort, false).await;
        let store = bucket.clone();
        source
            .spawn(async move {
                handover::publish(&*store, first, id, decision).await.unwrap();
            })
            .await
            .unwrap();
        check_placement(&bucket, &members, decision, false).await;
        // Interrupt settlement while bucket operations are retrying. The
        // survivor must read the outcome, even for an abort or lost reply.
        gate.set(Odds { fail_before: 1.0, ..Odds::NONE });
        let store = bucket.clone();
        let recovering = source.spawn(async move { handover::recover(&*store, first, id).await });
        madsim::time::sleep(Duration::from_millis(20)).await;
        kill_down(nodes[0].id()).await;
        assert!(!matches!(recovering.await, Ok(Ok(_))));
        gate.set(ODDS);
        let store = bucket.clone();
        nodes[1]
            .spawn(async move {
                let other =
                    if decision == Decision::Accept { Decision::Abort } else { Decision::Accept };
                assert!(matches!(
                    handover::publish(&*store, first, id, other).await,
                    Err(Error::Stale)
                ));
                handover::publish(&*store, first, id, decision).await.unwrap();
                assert_eq!(handover::recover(&*store, first, id).await.unwrap(), decision);
            })
            .await
            .unwrap();
        gate.set(Odds::NONE);
        check_placement(&bucket, &members, decision, true).await;
        node_local::start(nodes[0].id());
        madsim::runtime::Handle::current()
            .get_node(nodes[0].id())
            .unwrap()
            .spawn(async { drop(serving().await) })
            .await
            .unwrap();
        check_placement(&bucket, &members, decision, true).await;
    }
}

#[madsim::test]
async fn interrupted_preparation_fences_late_requests_before_reuse() {
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts(1, &bucket);
    nodes[0].spawn(async { drop(serving().await) }).await.unwrap();
    for index in 1..4 {
        let members = group(&bucket, 200 + index as u64 * 10, true).await;
        let first = members[0].cell;
        let id = [index as u8; 16];
        // A competing CAS at each possible follower stops the real prepare
        // partway. The untouched suffix still has its original ETags.
        let stop = &members[index];
        head::swap(&*bucket, stop.cell, &stop.source, stop.source.head.clone()).await.unwrap();
        assert!(matches!(handover::prepare(&*bucket, id, &members).await, Err(Error::Fenced)));
        assert!(matches!(
            handover::publish(&*bucket, first, id, Decision::Accept).await,
            Err(Error::Stale)
        ));
        handover::publish(&*bucket, first, id, Decision::Abort).await.unwrap();
        assert_eq!(handover::recover(&*bucket, first, id).await.unwrap(), Decision::Abort);
        check_placement(&bucket, &members, Decision::Abort, true).await;
        let mut retry = Vec::new();
        for m in members {
            // Issue a real reservation with the pre-abort ETag. Repeating
            // the barrier's identical bytes is an idempotent success, even
            // on a stale ETag, and tests no outstanding transfer.
            assert!(matches!(
                handover::prepare(&*bucket, id, std::slice::from_ref(&m)).await,
                Err(Error::Fenced)
            ));
            let source = head::read(&*bucket, m.cell).await.unwrap().into_held().unwrap().unwrap();
            retry.push(Member { source, ..m });
        }
        let next = [index as u8 + 10; 16];
        handover::prepare(&*bucket, next, &retry).await.unwrap();
        assert!(matches!(handover::recover(&*bucket, first, id).await, Err(Error::Stale)));
        handover::publish(&*bucket, first, next, Decision::Accept).await.unwrap();
        handover::recover(&*bucket, first, next).await.unwrap();
        check_placement(&bucket, &retry, Decision::Accept, true).await;
    }
}

/// A retry after losing the receiver cannot steal its binding or let a
/// delayed abort of that attempt revoke the new export.
#[madsim::test]
async fn a_restarted_destination_needs_a_fresh_ticket() {
    let (bucket, _) = world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let (source, key) = nodes[0]
        .spawn(async {
            let source = paused(false);
            let key = serving().await.ram_exports().start(&source).unwrap();
            (source, key)
        })
        .await
        .unwrap();
    let (bound, started) = futures::channel::oneshot::channel();
    let stopped = nodes[1].spawn({
        let key = key.clone();
        async move {
            let daemon = serving().await;
            let mut copy = receive(&daemon, &key).await.unwrap();
            fill(&mut copy);
            let (start, _) = copy.demand(0, 0).await.unwrap().unwrap();
            copy.installed(0, start);
            bound.send(()).unwrap();
            std::future::pending::<()>().await;
            drop(copy);
        }
    });
    started.await.unwrap();
    restart_host(nodes[1].id()).await;
    assert!(stopped.await.is_err());
    let restarted = madsim::runtime::Handle::current().get_node(nodes[1].id()).unwrap();
    restarted
        .spawn({
            let key = key.clone();
            async move {
                let daemon = serving().await;
                assert!(receive(&daemon, &key).await.is_err());
            }
        })
        .await
        .unwrap();
    let fresh = nodes[0]
        .spawn({
            let key = key.clone();
            async move {
                let daemon = serving().await;
                let exports = daemon.ram_exports();
                loop {
                    match exports.end(&source, &key) {
                        Ok(()) => break,
                        Err(cladefs::Errno::EBUSY) => {
                            madsim::time::sleep(Duration::from_millis(1)).await
                        }
                        Err(err) => panic!("revocation failed: {err:?}"),
                    }
                }
                let fresh = exports.start(&source).unwrap();
                assert_ne!(fresh, key);
                assert_eq!(exports.end(&source, &key), Err(cladefs::Errno::ESTALE));
                fresh
            }
        })
        .await
        .unwrap();
    let bytes = restarted
        .spawn(async move {
            let daemon = serving().await;
            assert!(receive(&daemon, &key).await.is_err());
            drain(fresh, false).await
        })
        .await
        .unwrap();
    assert!(bytes == image(), "post-abort retry corrupted RAM");
}

/// Pair the existing ephemeral disk hand-over with RAM post-copy. The disk
/// inherits one immutable extent from a bucket version, then gains local
/// writes both before and after pre-copy starts. Do not read any of them on
/// the destination until the source has disappeared.
#[madsim::test]
async fn a_fork_and_its_local_tail_outlive_the_same_source_as_ram() {
    use cladefs::cladefsd::control::proto::HandOverEphemeralCellRequest;

    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::ephemeral(2));
    let manager = manager();
    let (parent, child) = fork_ephemeral(&nodes[0], &manager).await.unwrap();
    let cell = cladefs::CellId { tenant: 0, id: child };
    let write = |sequence| {
        nodes[0].spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(cell).await.unwrap(), child);
            let extent = cladefs::ExtentId { cell: child, sequence };
            g.write(extent, 0, &block_of(7, sequence)).await.unwrap();
            g.commit(cladefs::Commit::Uploaded).await.unwrap();
            g.close();
        })
    };
    write(1).await.unwrap();
    manager.spawn(async move { migrating(1, 2, child).await.unwrap() }).await.unwrap();
    write(2).await.unwrap();
    let (source, key) = nodes[0]
        .spawn(async {
            let source = paused(false);
            let key = serving().await.ram_exports().start(&source).unwrap();
            (source, key)
        })
        .await
        .unwrap();
    manager
        .spawn(async move {
            calling(1, || async move {
                connect(1)
                    .await
                    .hand_over_ephemeral_cell(HandOverEphemeralCellRequest {
                        tenant: 0,
                        cell: child,
                    })
                    .await
            })
            .await
            .unwrap();
        })
        .await
        .unwrap();
    let bytes = nodes[1].spawn(drain(key.clone(), false)).await.unwrap();
    nodes[0]
        .spawn(async move {
            serving().await.ram_exports().end(&source, &key).unwrap();
        })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;
    assert!(bytes == image(), "cold RAM changed");
    nodes[1]
        .spawn(async move {
            let g = guest().await;
            assert_eq!(g.open_cell(cell).await.unwrap(), child);
            for (id, tag, sequence) in [(parent, 99, 1), (child, 7, 1), (child, 7, 2)] {
                let extent = cladefs::ExtentId { cell: id, sequence };
                let data = g.read(extent, 0, 4096).await.unwrap();
                assert!(data == block_of(tag, sequence), "wrong extent {id}/{sequence}");
            }
            g.close();
        })
        .await
        .unwrap();
}

use cladefs::cladefsd::control::proto::{
    CellHandover, CellKind, FsyncLevel, HandoverCell, QuiesceCellHandoverRequest,
    QuiesceCellHandoverResponse, StartCellHandoverRequest,
};

async fn made_cell(mgr: &madsim::runtime::NodeHandle, kind: CellKind, level: FsyncLevel) -> u64 {
    mgr.spawn(async move {
        let mut client = connect(1).await;
        let made = client
            .create_cell(CreateCellRequest {
                token: Some(10),
                capacity: if kind == CellKind::Sqlite { sqlite::CAPACITY } else { 64 << 20 },
                kind: kind as i32,
                fsync: level as i32,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        client.sync_cell(SyncCellRequest { tenant: 0, cell: made.cell }).await.unwrap();
        made.cell
    })
    .await
    .unwrap()
}

async fn quiesce(cell: u64) -> QuiesceCellHandoverResponse {
    let barrier = connect(1)
        .await
        .quiesce_cell_handover(QuiesceCellHandoverRequest { tenant: 0, cell, source_token: 10 })
        .await
        .unwrap()
        .into_inner();
    assert_ne!(barrier.committed, 0);
    assert_ne!(barrier.writer_epoch, 0);
    barrier
}

async fn paused_writer(
    source: &madsim::runtime::NodeHandle,
    cell: u64,
    durability: cladefs::Commit,
) -> (u64, QuiesceCellHandoverResponse) {
    source
        .spawn(async move {
            let g = guest().await;
            g.open_cell(CellId { tenant: 0, id: cell }).await.unwrap();
            let sequence = g.next_sequence().await.unwrap();
            g.write(cladefs::ExtentId { cell, sequence }, 0, &block_of(77, sequence))
                .await
                .unwrap();
            g.commit(durability).await.unwrap();
            let barrier = quiesce(cell).await;
            g.close();
            (sequence, barrier)
        })
        .await
        .unwrap()
}

#[madsim::test]
async fn a_force_dropped_tail_cannot_be_migrated_back_into_service() {
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept { wal: true, ..Kept::peers(2) });
    let mgr = manager();
    let wal = nodes[1].spawn(async { serving().await.wal_id().unwrap() }).await.unwrap();
    let cell = made_cell(&mgr, CellKind::Disk, FsyncLevel::Wal).await;
    let (_, barrier) = paused_writer(&nodes[0], cell, cladefs::Commit::Ordered).await;
    let id = CellId { tenant: 0, id: cell };
    let before = head::read(&*bucket, id).await.unwrap();
    assert!(before.head().unwrap().unwrap().wal.is_some());
    assert_eq!(before.head().unwrap().unwrap().epoch, barrier.writer_epoch);
    // The placement token alone cannot detect this takeover.
    let forced =
        Taking { holder: 41, token: 10, wal: Some(wal), force_drop_wal: true, ..Taking::default() };
    let after = head::take(&*bucket, id, before, &forced).await.unwrap();
    assert_eq!(after.head.wal, None);
    assert_ne!(after.head.epoch, barrier.writer_epoch);
    let plan = CellHandover {
        source_memory_cell: 0,
        tenant: 0,
        secret: vec![63; 32],
        cells: vec![HandoverCell {
            cell,
            source_token: 10,
            committed: barrier.committed,
            writer_epoch: barrier.writer_epoch,
            target_token: 12,
            target_wal: wal.to_vec(),
            ..Default::default()
        }],
    };
    mgr.spawn(async move {
        let mut client = connect(1).await;
        let result = client
            .start_cell_handover(StartCellHandoverRequest { plan: Some(plan), transfer: vec![] })
            .await;
        assert!(result.unwrap_err().message().contains("ESTALE"));
    })
    .await
    .unwrap();
    let now = head::get(&*bucket, id).await.unwrap().unwrap();
    assert_eq!(now.swaps, after.head.swaps);
    assert!(now.transfer.is_none());
}

// An Ordered writer with every commit uploaded has no WAL attachment to
// fence a stale plan. Neither the token nor the commit changes on takeover.
#[madsim::test]
async fn handover_requires_the_quiesced_writer_even_after_upload() {
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let mgr = manager();
    let cell = made_cell(&mgr, CellKind::Disk, FsyncLevel::Ordered).await;
    let (_, barrier) = paused_writer(&nodes[0], cell, cladefs::Commit::Uploaded).await;
    let id = CellId { tenant: 0, id: cell };
    let plan = CellHandover {
        source_memory_cell: 0,
        tenant: 0,
        secret: vec![58; 32],
        cells: vec![HandoverCell {
            cell,
            source_token: 10,
            committed: barrier.committed,
            writer_epoch: barrier.writer_epoch,
            target_token: 12,
            target_wal: vec![],
            ..Default::default()
        }],
    };
    let mut short = plan.clone();
    short.cells[0].committed = u64::MAX;
    mgr.spawn(async move {
        let err = connect(1)
            .await
            .start_cell_handover(StartCellHandoverRequest { plan: Some(short), transfer: vec![] })
            .await
            .unwrap_err();
        assert!(err.message().contains("need quiesced commit"), "{err}");
    })
    .await
    .unwrap();
    let before = head::read(&*bucket, id).await.unwrap();
    assert_eq!(before.head().unwrap().unwrap().epoch, barrier.writer_epoch);
    let other = Taking { holder: 42, token: 10, ..Taking::default() };
    let after = head::take(&*bucket, id, before, &other).await.unwrap();
    assert_ne!(after.head.epoch, barrier.writer_epoch);
    assert_eq!(after.head.wal, None);
    mgr.spawn(async move {
        let err = connect(1)
            .await
            .start_cell_handover(StartCellHandoverRequest { plan: Some(plan), transfer: vec![] })
            .await
            .unwrap_err();
        assert!(err.message().contains("ESTALE"), "{err}");
    })
    .await
    .unwrap();
    assert_eq!(head::get(&*bucket, id).await.unwrap().unwrap().swaps, after.head.swaps);
}

// The manager owns the inventory. Three VMs share two migration slots.
// The first two completions reuse one slot while the other VM is stalled.
#[madsim::test]
async fn retire_only_after_every_peer_has_ram_and_installed_cells() {
    use cladefs::cladefsd::control::proto::{
        AbortCellHandoverRequest, FinishHostMigrationRequest, FinishVmMigrationRequest,
        ReceiveCellHandoverRequest,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (mut nodes, _roots) = hosts_keeping(2, &bucket, Kept { wal: true, ..Kept::peers(2) });
    let mgr = manager();
    let wal = nodes[1].spawn(async { serving().await.wal_id().unwrap() }).await.unwrap();
    let mut roster = FinishHostMigrationRequest::default();
    let mut completed = Vec::new();
    let mut disks = Vec::new();
    let mut history = None;
    let mut stalled = None;
    for n in 0..=3u8 {
        // Keep one export open without a receiver until the last turn.
        let (memory, transfer) = if n == 3 {
            stalled.take().unwrap()
        } else {
            let memory = u64::MAX - u64::from(n);
            let transfer = nodes[0]
                .spawn(async move {
                    let bytes = image();
                    let vm = Endpoint::new(
                        CellId { tenant: 0, id: memory },
                        regions(0),
                        move |addr, out| {
                            let from = addr as usize;
                            out.copy_from_slice(&bytes[from..from + out.len()]);
                            Ok(())
                        },
                        None,
                    );
                    serving().await.ram_exports().start(&vm).unwrap()
                })
                .await
                .unwrap();
            if n == 0 {
                stalled = Some((memory, transfer));
                continue;
            }
            (memory, transfer)
        };
        let mut plan = CellHandover {
            source_memory_cell: memory,
            tenant: 0,
            secret: vec![n; 32],
            cells: Vec::new(),
        };
        for kind in [CellKind::Disk, CellKind::Sqlite] {
            let level = if n == 1 { FsyncLevel::Wal } else { FsyncLevel::Ordered };
            let cell = made_cell(&mgr, kind, level).await;
            let barrier = if kind == CellKind::Disk {
                let (seq, barrier) = paused_writer(&nodes[0], cell, cladefs::Commit::Ordered).await;
                disks.push((cell, seq));
                barrier
            } else if n == 1 {
                // Carry real SQLite pages, including rollback and truncate,
                // through the same WAL hand-over as the root disk.
                let id = CellId { tenant: 0, id: cell };
                history = Some(id);
                nodes[0]
                    .spawn(async move {
                        madsim::task::spawn_local(async move {
                            let g = sqlite::seed_database(id).await;
                            let committed = quiesce(cell).await;
                            Arc::into_inner(g).unwrap().close();
                            committed
                        })
                        .await
                        .unwrap()
                    })
                    .await
                    .unwrap()
            } else {
                // The other VM also covers an idle, already closed member.
                QuiesceCellHandoverResponse::default()
            };
            plan.cells.push(HandoverCell {
                cell,
                source_token: 10,
                committed: barrier.committed,
                writer_epoch: barrier.writer_epoch,
                target_token: 12,
                target_wal: if n == 1 { wal.to_vec() } else { vec![] },
                ..Default::default()
            });
        }
        plan.cells.sort_by_key(|c| c.cell);
        // Abort a partially staged attempt. A lost abort reply must be
        // retryable, and neither the original token nor the tail may be lost.
        let mut cancelled = plan.clone();
        cancelled.secret.fill(n + 10);
        cancelled.source_memory_cell = 0;
        mgr.spawn(async move {
            let mut source = connect(1).await;
            let mut target = connect(2).await;
            let plan = Some(cancelled);
            let mut digests = source
                .start_cell_handover(StartCellHandoverRequest {
                    plan: plan.clone(),
                    transfer: Vec::new(),
                })
                .await
                .unwrap()
                .into_inner()
                .digests;
            digests.last_mut().unwrap()[0] ^= 1;
            assert!(
                target
                    .receive_cell_handover(ReceiveCellHandoverRequest {
                        plan: plan.clone(),
                        peer: peer(1).to_string(),
                        digests,
                    })
                    .await
                    .is_err()
            );
            let abort = AbortCellHandoverRequest { plan };
            source.abort_cell_handover(abort.clone()).await.unwrap();
            source.abort_cell_handover(abort.clone()).await.unwrap();
            target.abort_cell_handover(abort).await.unwrap();
        })
        .await
        .unwrap();
        let start =
            StartCellHandoverRequest { plan: Some(plan.clone()), transfer: transfer.clone() };
        let digests = mgr
            .spawn(async move {
                let mut source = connect(1).await;
                // Two simultaneous moves under one tenant must not let
                // crossed RAM tickets reserve the other VM's disk group.
                let mut crossed = start.clone();
                crossed.plan.as_mut().unwrap().source_memory_cell ^= 1;
                assert!(source.start_cell_handover(crossed).await.is_err());
                let mut unbound = start.clone();
                unbound.transfer.clear();
                assert!(source.start_cell_handover(unbound).await.is_err());
                let reply = source.start_cell_handover(start.clone()).await.unwrap().into_inner();
                assert_eq!(reply, source.start_cell_handover(start).await.unwrap().into_inner());
                reply.digests
            })
            .await
            .unwrap();
        if n == 1 {
            let disk = CellId { tenant: 0, id: disks[0].0 };
            let head = head::get(&*bucket, disk).await.unwrap().unwrap();
            assert!(
                head.wal.is_some() && head.wal != Some(wal),
                "the test must hand over an attached source WAL"
            );
            // Lose the destination after the durable decision but before
            // the first install. Recovery may only use its own disk.
            nodes[1]
                .spawn(async {
                    use cladefs::cladefsd::migration::{TargetFault, target_fault};
                    target_fault(serving().await.as_ref(), Some(TargetFault::AfterAccept));
                })
                .await
                .unwrap();
            let req = ReceiveCellHandoverRequest {
                plan: Some(plan.clone()),
                peer: peer(1).to_string(),
                digests: digests.clone(),
            };
            mgr.spawn(async move {
                let mut target = connect(2).await;
                let mut wrong = req.clone();
                wrong.digests.last_mut().unwrap()[0] ^= 1;
                assert!(target.receive_cell_handover(wrong).await.is_err());
                let err = target.receive_cell_handover(req).await.unwrap_err();
                assert!(err.message().contains("interrupted after acceptance"), "{err}");
            })
            .await
            .unwrap();
            let first = CellId { tenant: 0, id: plan.cells[0].cell };
            let h = head::get(&*bucket, first).await.unwrap().unwrap();
            assert_eq!(h.transfer.unwrap().decision(), Some(Decision::Accept));
            restart_host(nodes[1].id()).await;
            nodes[1] = madsim::runtime::Handle::current().get_node(nodes[1].id()).unwrap();
            nodes[1]
                .spawn(async {
                    serving().await;
                })
                .await
                .unwrap();
        }
        let key = transfer.clone();
        let (endpoint, receiver) = nodes[1]
            .spawn(async move {
                let d = serving().await;
                let mut copy =
                    Incoming::bind(&d, 0, regions(0), (peer(1).to_string(), key.clone()))
                        .await
                        .unwrap();
                let endpoint = Endpoint::new(
                    CellId { tenant: 0, id: memory },
                    regions(0),
                    |_, _| unreachable!(),
                    Some(&copy),
                );
                let mut data = vec![0xff; RAM];
                loop {
                    fill(&mut copy);
                    match copy.advance().unwrap() {
                        Progress::Ready { index, start, bytes } => {
                            let offset = regions(0)[index].offset as usize + start as usize;
                            data[offset..offset + bytes.len()].copy_from_slice(&bytes);
                            copy.installed(index, start);
                        }
                        Progress::Pending => madsim::time::sleep(Duration::from_millis(1)).await,
                        Progress::Done => break,
                    }
                }
                assert!(data == image());
                let receiver = endpoint.clone().wait(&key).await.unwrap();
                (endpoint, receiver)
            })
            .await
            .unwrap();
        roster.transfers.push(transfer.clone());
        let mut vm = FinishVmMigrationRequest {
            receipt: vec![],
            transfer,
            receiver,
            plan: Some(plan.clone()),
            peer: peer(2).to_string(),
        };
        let early = vm.clone();
        let receipt = mgr
            .spawn(async move {
                let mut source = connect(1).await;
                assert!(
                    source.finish_vm_migration(early).await.is_err(),
                    "RAM alone retired the source"
                );
                let mut target = connect(2).await;
                let mut req = ReceiveCellHandoverRequest {
                    plan: Some(plan.clone()),
                    // The accepted WAL group must install without any
                    // access to the source, including after restart.
                    peer: if n == 1 { "10.0.0.99:7001".into() } else { peer(1).to_string() },
                    digests,
                };
                req.digests[0][0] ^= 1;
                assert!(target.receive_cell_handover(req.clone()).await.is_err());
                req.digests[0][0] ^= 1;
                let installed =
                    target.receive_cell_handover(req.clone()).await.unwrap().into_inner();
                let retry = target.receive_cell_handover(req).await.unwrap().into_inner();
                assert_eq!(installed.receipt, retry.receipt);
                assert_eq!((retry.transferred_bytes, retry.reused_bytes), (0, 0));
                assert!(
                    source
                        .abort_cell_handover(AbortCellHandoverRequest { plan: Some(plan) })
                        .await
                        .is_err()
                );
                installed.receipt
            })
            .await
            .unwrap();
        vm.receipt = receipt;
        let finish = vm.clone();
        let partial = roster.clone();
        mgr.spawn(async move {
            let mut source = connect(1).await;
            let mut wrong = finish.clone();
            wrong.receipt[0] ^= 1;
            assert!(source.finish_vm_migration(wrong).await.is_err());
            let mut wrong = finish.clone();
            wrong.plan.as_mut().unwrap().source_memory_cell ^= 1;
            assert!(source.finish_vm_migration(wrong).await.is_err());
            assert!(source.finish_host_migration(partial.clone()).await.is_err());
            source.finish_vm_migration(finish).await.unwrap();
            if n < 3 {
                assert!(source.finish_host_migration(partial).await.is_err());
            }
        })
        .await
        .unwrap();
        // Once released, that VM can move again. Retry and host sealing
        // cannot depend on its original receiver still being registered.
        drop(endpoint);
        completed.push(vm);
    }
    mgr.spawn(async move {
        let mut source = connect(1).await;
        let mut stale = completed[0].clone();
        stale.receiver = completed[1].receiver.clone();
        assert!(source.finish_vm_migration(stale).await.is_err());
        for vm in completed {
            source.finish_vm_migration(vm).await.unwrap();
        }
        let mut incomplete = roster.clone();
        incomplete.transfers.pop();
        assert!(source.finish_host_migration(incomplete).await.is_err());
        let mut duplicate = roster.clone();
        duplicate.transfers[0] = duplicate.transfers[1].clone();
        assert!(source.finish_host_migration(duplicate).await.is_err());
        let mut stale = roster.clone();
        stale.transfers[0][0] ^= 1;
        assert!(source.finish_host_migration(stale.clone()).await.is_err());
        source.finish_host_migration(roster.clone()).await.unwrap();
        roster.transfers.reverse();
        source.finish_host_migration(roster).await.unwrap();
        assert!(source.finish_host_migration(stale).await.is_err());
    })
    .await
    .unwrap();
    nodes[0]
        .spawn(async { assert!(serving().await.ram_exports().start(&paused(false)).is_err()) })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;
    nodes[1]
        .spawn(async move {
            madsim::task::spawn_local(sqlite::check_migrated_database(history.unwrap()))
                .await
                .unwrap();
            for (cell, sequence) in disks {
                let g = guest().await;
                g.open_cell(CellId { tenant: 0, id: cell }).await.unwrap();
                assert!(
                    g.read(cladefs::ExtentId { cell, sequence }, 0, 4096).await.unwrap()
                        == block_of(77, sequence)
                );
                g.close();
            }
        })
        .await
        .unwrap();
}

// Keep both writers open across the live rounds. The final disk write is
// deliberately absent from the last round. No earlier image may be installed.
#[madsim::test]
async fn live_rounds_reuse_disk_and_sqlite_without_owning_either() {
    use cladefs::cladefsd::control::proto::{
        AllowCellPreCopyRequest, CancelCellPreCopyRequest, PreCopyCellHandoverRequest,
        ReceiveCellHandoverRequest,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept { wal: true, ..Kept::peers(2) });
    let mgr = manager();
    let disk = made_cell(&mgr, CellKind::Disk, FsyncLevel::Wal).await;
    let db = made_cell(&mgr, CellKind::Sqlite, FsyncLevel::Wal).await;
    let wal = nodes[1].spawn(async { serving().await.wal_id().unwrap() }).await.unwrap();
    let db_id = CellId { tenant: 0, id: db };
    let disk_id = CellId { tenant: 0, id: disk };
    let (first, last) = nodes[0]
        .spawn(async move {
            madsim::task::spawn_local(async move {
                let g = guest().await;
                g.open_cell(disk_id).await.unwrap();
                let first = g.next_sequence().await.unwrap();
                g.write(cladefs::ExtentId { cell: disk, sequence: first }, 0, &block_of(28, first))
                    .await
                    .unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                let sqlite = sqlite::seed_database(db_id).await;
                let mut plan = CellHandover {
                    source_memory_cell: 0,
                    tenant: 0,
                    secret: vec![81; 32],
                    cells: [disk, db]
                        .into_iter()
                        .map(|cell| HandoverCell {
                            cell,
                            source_token: 10,
                            target_token: 12,
                            target_wal: wal.to_vec(),
                            ..Default::default()
                        })
                        .collect(),
                };
                plan.cells.sort_by_key(|c| c.cell);
                let mut source = connect(1).await;
                let mut target = connect(2).await;
                let req = PreCopyCellHandoverRequest {
                    plan: Some(plan.clone()),
                    peer: peer(1).to_string(),
                    max_rounds: 2,
                    stop_below_bytes: 0,
                };
                assert!(target.pre_copy_cell_handover(req.clone()).await.is_err());
                source
                    .allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(plan.clone()) })
                    .await
                    .unwrap();
                let mut wrong = req.clone();
                wrong.plan.as_mut().unwrap().secret = vec![55; 32];
                assert!(target.pre_copy_cell_handover(wrong).await.is_err());
                let once = PreCopyCellHandoverRequest { max_rounds: 1, ..req.clone() };
                let initial = target.pre_copy_cell_handover(once).await.unwrap().into_inner();
                assert!(initial.transferred_bytes > 0);
                let cancel = CancelCellPreCopyRequest { plan: Some(plan.clone()) };
                source.cancel_cell_pre_copy(cancel.clone()).await.unwrap();
                target.cancel_cell_pre_copy(cancel).await.unwrap();
                assert!(target.pre_copy_cell_handover(req.clone()).await.is_err());
                sqlite::migration_marker(&sqlite, db_id, true).await;
                source
                    .allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(plan.clone()) })
                    .await
                    .unwrap();
                let warm = target.pre_copy_cell_handover(req.clone()).await.unwrap().into_inner();
                assert_eq!(warm.rounds, 2);
                assert!(warm.transferred_bytes > 0 && warm.reused_bytes > 0, "{warm:?}");
                sqlite::migration_marker(&sqlite, db_id, false).await;
                let last = g.next_sequence().await.unwrap();
                g.write(cladefs::ExtentId { cell: disk, sequence: last }, 0, &block_of(77, last))
                    .await
                    .unwrap();
                g.commit(cladefs::Commit::Ordered).await.unwrap();
                for c in &mut plan.cells {
                    let barrier = quiesce(c.cell).await;
                    c.writer_epoch = barrier.writer_epoch;
                    c.committed = barrier.committed;
                }
                g.close();
                Arc::into_inner(sqlite).unwrap().close();
                let digests = source
                    .start_cell_handover(StartCellHandoverRequest {
                        plan: Some(plan.clone()),
                        transfer: vec![],
                    })
                    .await
                    .unwrap()
                    .into_inner()
                    .digests;
                let installed = target
                    .receive_cell_handover(ReceiveCellHandoverRequest {
                        plan: Some(plan),
                        peer: peer(1).to_string(),
                        digests,
                    })
                    .await
                    .unwrap()
                    .into_inner();
                assert!(installed.reused_bytes > 0 && installed.transferred_bytes > 0);
                assert!(target.pre_copy_cell_handover(req).await.is_err());
                (first, last)
            })
            .await
            .unwrap()
        })
        .await
        .unwrap();
    kill_down(nodes[0].id()).await;
    nodes[1]
        .spawn(async move {
            madsim::task::spawn_local(sqlite::check_migration_marker(db_id)).await.unwrap();
            let g = guest().await;
            g.open_cell(disk_id).await.unwrap();
            for (sequence, tag) in [(first, 28), (last, 77)] {
                assert!(
                    g.read(cladefs::ExtentId { cell: disk, sequence }, 0, 4096).await.unwrap()
                        == block_of(tag, sequence)
                );
            }
            g.close();
        })
        .await
        .unwrap();
}

// Crash between live rounds, then corrupt a reused chunk on the second
// member. The first may be staged but the group must still be undecided.
#[madsim::test]
async fn a_restarted_receiver_rechecks_every_member_before_accepting() {
    use cladefs::cladefsd::control::proto::{
        AllowCellPreCopyRequest, PreCopyCellHandoverRequest, ReceiveCellHandoverRequest,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (mut nodes, roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let mgr = manager();
    let mut plan =
        CellHandover { source_memory_cell: 0, tenant: 0, secret: vec![91; 32], cells: Vec::new() };
    for kind in [CellKind::Disk, CellKind::Sqlite] {
        let cell = made_cell(&mgr, kind, FsyncLevel::Ordered).await;
        plan.cells.push(HandoverCell {
            cell,
            source_token: 10,
            target_token: 12,
            ..Default::default()
        });
    }
    plan.cells.sort_by_key(|c| c.cell);
    let grant = AllowCellPreCopyRequest { plan: Some(plan.clone()) };
    mgr.spawn(async move {
        connect(1).await.allow_cell_pre_copy(grant).await.unwrap();
    })
    .await
    .unwrap();
    let mut cold = None;
    for attempt in 0..2 {
        if attempt == 1 {
            restart_host(nodes[1].id()).await;
            nodes[1] = madsim::runtime::Handle::current().get_node(nodes[1].id()).unwrap();
            nodes[1]
                .spawn(async {
                    serving().await;
                })
                .await
                .unwrap();
        }
        let copy = PreCopyCellHandoverRequest {
            plan: Some(plan.clone()),
            peer: peer(1).to_string(),
            max_rounds: 16,
            stop_below_bytes: u64::MAX,
        };
        let stats = mgr
            .spawn(async move {
                connect(2).await.pre_copy_cell_handover(copy).await.unwrap().into_inner()
            })
            .await
            .unwrap();
        assert_eq!((stats.rounds, stats.reused_bytes), (1, 0));
        assert!(stats.transferred_bytes > 0);
        assert_eq!(*cold.get_or_insert(stats.transferred_bytes), stats.transferred_bytes);
    }
    let tenant = roots[1].join("cells").join(base32_id::Padded(0).to_string());
    let bad = plan.cells[1].cell;
    nodes[1]
        .spawn(async move {
            host_fs::may_block(|| {
                let stages: Vec<_> = host_fs::read_dir(&tenant)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(".staging-"))
                    .collect();
                assert_eq!(stages.len(), 2, "live files from before restart survived");
                for stage in stages {
                    if local_cell::host_cell(&stage).unwrap().id == bad {
                        let store = stage.join(local_cell::DESCRIPTION);
                        let mut bytes = host_fs::read(&store).unwrap();
                        bytes[0] ^= 1;
                        host_fs::write(&store, &bytes).unwrap();
                    } else {
                        // Stale files left by an earlier round must disappear.
                        host_fs::write(stage.join("obsolete"), b"old").unwrap();
                    }
                }
            });
        })
        .await
        .unwrap();
    let first = CellId { tenant: 0, id: plan.cells[0].cell };
    let request = mgr
        .spawn(async move {
            let digests = connect(1)
                .await
                .start_cell_handover(StartCellHandoverRequest {
                    plan: Some(plan.clone()),
                    transfer: vec![],
                })
                .await
                .unwrap()
                .into_inner()
                .digests;
            let req =
                ReceiveCellHandoverRequest { plan: Some(plan), digests, peer: peer(1).to_string() };
            let err = connect(2).await.receive_cell_handover(req.clone()).await.unwrap_err();
            assert!(err.message().contains("staged cell differs from source"), "{err}");
            req
        })
        .await
        .unwrap();
    let h = head::get(&*bucket, first).await.unwrap().unwrap();
    assert_eq!(h.transfer.unwrap().decision(), None);
    let installed = mgr
        .spawn(async move {
            connect(2).await.receive_cell_handover(request).await.unwrap().into_inner()
        })
        .await
        .unwrap();
    assert!(installed.transferred_bytes > 0 && installed.transferred_bytes < cold.unwrap());
    for id in [first.id, bad] {
        let h = head::get(&*bucket, CellId { tenant: 0, id }).await.unwrap().unwrap();
        assert_eq!(h.token, 12);
        assert!(h.transfer.is_none());
    }
}

// Reusing disposable data must meet the same placement and recovery
// conditions as a fresh hand-over, even after a failed directory removal.
#[madsim::test]
async fn a_draining_disk_and_a_deletion_marker_both_prevent_installation() {
    use cladefs::cladefsd::control::proto::{
        AllowCellPreCopyRequest, DiskPlacementMode, PreCopyCellHandoverRequest,
        ReceiveCellHandoverRequest, SetDiskGovernanceRequest,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let mgr = manager();
    let cell = made_cell(&mgr, CellKind::Disk, FsyncLevel::Ordered).await;
    let plan = CellHandover {
        source_memory_cell: 0,
        tenant: 0,
        secret: vec![72; 32],
        cells: vec![HandoverCell {
            cell,
            source_token: 10,
            target_token: 12,
            ..Default::default()
        }],
    };
    let req = mgr
        .spawn(async move {
            let mut src = connect(1).await;
            src.allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(plan.clone()) })
                .await
                .unwrap();
            connect(2)
                .await
                .pre_copy_cell_handover(PreCopyCellHandoverRequest {
                    plan: Some(plan.clone()),
                    peer: peer(1).to_string(),
                    max_rounds: 1,
                    stop_below_bytes: 0,
                })
                .await
                .unwrap();
            let digests = src
                .start_cell_handover(StartCellHandoverRequest {
                    plan: Some(plan.clone()),
                    transfer: vec![],
                })
                .await
                .unwrap()
                .into_inner()
                .digests;
            ReceiveCellHandoverRequest { plan: Some(plan), digests, peer: peer(1).to_string() }
        })
        .await
        .unwrap();
    let tenant = roots[1].join("cells").join(base32_id::Padded(0).to_string());
    nodes[1]
        .spawn(async move {
            host_fs::may_block(|| {
                let stage = host_fs::read_dir(&tenant)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|p| p.file_name().unwrap().to_string_lossy().starts_with(".staging-"))
                    .unwrap();
                let bytes = host_fs::read(stage.join(local_cell::DESCRIPTION)).unwrap();
                host_fs::write(stage.join("store.deleted"), &bytes).unwrap();
            });
        })
        .await
        .unwrap();
    let request = mgr
        .spawn(async move {
            let mut dst = connect(2).await;
            for placement in
                [DiskPlacementMode::DiskPlacementDrain, DiskPlacementMode::DiskPlacementReadWrite]
            {
                dst.set_disk_governance(SetDiskGovernanceRequest {
                    id: "disk-0".into(),
                    placement: Some(placement as i32),
                    ..Default::default()
                })
                .await
                .unwrap();
                let err = dst.receive_cell_handover(req.clone()).await.unwrap_err();
                if placement == DiskPlacementMode::DiskPlacementReadWrite {
                    assert!(err.message().contains("reserved control file"), "{err}");
                } else {
                    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
                }
            }
            req
        })
        .await
        .unwrap();
    let h = head::get(&*bucket, CellId { tenant: 0, id: cell }).await.unwrap().unwrap();
    assert_eq!(h.transfer.unwrap().decision(), None);
    mgr.spawn(async move {
        connect(2).await.receive_cell_handover(request).await.unwrap();
    })
    .await
    .unwrap();
}

#[madsim::test]
async fn cancelling_an_unread_stream_releases_the_writer_and_idle_cleanup_retries() {
    use cladefs::cladefsd::{
        control::proto::{
            AllowCellPreCopyRequest, CancelCellPreCopyRequest, PreCopyCellHandoverRequest,
        },
        migration::stalled_pre_copy,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let mgr = manager();
    let mut plan =
        CellHandover { source_memory_cell: 0, tenant: 0, secret: vec![31; 32], cells: vec![] };
    for kind in [CellKind::Disk, CellKind::Sqlite] {
        let cell = made_cell(&mgr, kind, FsyncLevel::Ordered).await;
        plan.cells.push(HandoverCell {
            cell,
            source_token: 10,
            target_token: 12,
            ..Default::default()
        });
    }
    plan.cells.sort_by_key(|c| c.cell);
    let live = plan.clone();
    mgr.spawn(async move {
        connect(1)
            .await
            .allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(live.clone()) })
            .await
            .unwrap();
        connect(2)
            .await
            .pre_copy_cell_handover(PreCopyCellHandoverRequest {
                plan: Some(live),
                peer: peer(1).to_string(),
                max_rounds: 1,
                stop_below_bytes: 0,
            })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    nodes[0]
        .spawn(async move {
            let d = serving().await;
            let closed = stalled_pre_copy(&d, plan.clone()).await.unwrap();
            assert!(!closed());
            let mut c = connect(1).await;
            madsim::time::timeout(
                Duration::from_secs(10),
                c.cancel_cell_pre_copy(CancelCellPreCopyRequest { plan: Some(plan.clone()) }),
            )
            .await
            .expect("cancel waited for the peer to read")
            .unwrap();
            assert!(closed(), "revoked reader still holds an idle cell");
            assert!(stalled_pre_copy(&d, plan.clone()).await.is_err());
            // An entirely new grant must be able to acquire the same cell.
            c.allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(plan.clone()) })
                .await
                .unwrap();
            drop(stalled_pre_copy(&d, plan).await.unwrap());
        })
        .await
        .unwrap();
    let tenant = roots[1].join("cells").join(base32_id::Padded(0).to_string());
    let stages = nodes[1]
        .spawn(async move {
            host_fs::may_block(|| {
                host_fs::read_dir(&tenant)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(".staging-"))
                    .collect::<Vec<_>>()
            })
        })
        .await
        .unwrap();
    assert_eq!(stages.len(), 2);
    let failed = stages[0].clone();
    let healthy = stages[1].clone();
    host_fs::faults::kill_disk(nodes[1].id(), &failed);
    madsim::time::sleep(Duration::from_secs(400)).await;
    host_fs::faults::revive_disk(nodes[1].id(), &failed);
    nodes[1]
        .spawn(async move {
            assert!(host_fs::aio::exists(&failed).await.unwrap());
            assert!(!host_fs::aio::exists(&healthy).await.unwrap());
            madsim::time::sleep(Duration::from_secs(100)).await;
            assert!(!host_fs::aio::exists(&failed).await.unwrap());
        })
        .await
        .unwrap();
}

// Delay initial disk selection, before scratch exists. Destination-only
// cancellation must stop the whole call even while the source still grants it.
#[madsim::test]
async fn cancel_during_destination_setup_prevents_the_next_round() {
    use cladefs::cladefsd::control::proto::{
        AllowCellPreCopyRequest, CancelCellPreCopyRequest, PreCopyCellHandoverRequest,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let mgr = manager();
    let cell = made_cell(&mgr, CellKind::Disk, FsyncLevel::Ordered).await;
    let plan = CellHandover {
        source_memory_cell: 0,
        tenant: 0,
        secret: vec![73; 32],
        cells: vec![HandoverCell {
            cell,
            source_token: 10,
            target_token: 12,
            ..Default::default()
        }],
    };
    let grant = AllowCellPreCopyRequest { plan: Some(plan.clone()) };
    mgr.spawn(async move {
        connect(1).await.allow_cell_pre_copy(grant).await.unwrap();
        connect(2).await;
    })
    .await
    .unwrap();
    let request = PreCopyCellHandoverRequest {
        plan: Some(plan.clone()),
        peer: peer(1).to_string(),
        max_rounds: 2,
        stop_below_bytes: 0,
    };
    let initial = request.clone();
    let cells = roots[1].join("cells");
    host_fs::faults::stall_disk(nodes[1].id(), &cells);
    let copying = mgr.spawn(async move { connect(2).await.pre_copy_cell_handover(initial).await });
    madsim::time::sleep(Duration::from_secs(2)).await;
    assert!(!copying.is_finished());
    let stopping = mgr.spawn(async move {
        connect(2)
            .await
            .cancel_cell_pre_copy(CancelCellPreCopyRequest { plan: Some(plan) })
            .await
            .unwrap();
    });
    madsim::time::sleep(Duration::from_secs(2)).await;
    host_fs::faults::unstall_disk(nodes[1].id(), &cells);
    stopping.await.unwrap();
    assert!(copying.await.unwrap().is_err(), "cancelled setup ran through cutover");
    let retry = mgr
        .spawn(async move {
            connect(2).await.pre_copy_cell_handover(request).await.unwrap().into_inner()
        })
        .await
        .unwrap();
    assert_eq!(retry.rounds, 2);
    assert!(retry.transferred_bytes > 0 && retry.reused_bytes > 0);
}

// Review #1509 finding #6406: a late, retried, or destination-side abort after
// the source has reopened must not bump the bucket head under the live writer,
// while a source abort before reopen still fences any in-flight prepare.
#[madsim::test]
async fn late_abort_does_not_fence_a_reopened_source_writer() {
    use cladefs::cladefsd::control::proto::{
        AbortCellHandoverRequest, AllowCellPreCopyRequest, PreCopyCellHandoverRequest,
    };
    let (bucket, gate) = world();
    gate.set(Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept { wal: true, ..Kept::peers(2) });
    let mgr = manager();
    let wal = nodes[1].spawn(async { serving().await.wal_id().unwrap() }).await.unwrap();

    // 1. Quiesced WAL cell (writer_epoch != 0).
    let cell_a = made_cell(&mgr, CellKind::Disk, FsyncLevel::Wal).await;
    let id_a = CellId { tenant: 0, id: cell_a };
    let (_, barrier) = paused_writer(&nodes[0], cell_a, cladefs::Commit::Ordered).await;
    let plan_a = CellHandover {
        source_memory_cell: 0,
        tenant: 0,
        secret: vec![81; 32],
        cells: vec![HandoverCell {
            cell: cell_a,
            source_token: 10,
            target_token: 12,
            target_wal: wal.to_vec(),
            committed: barrier.committed,
            writer_epoch: barrier.writer_epoch,
            ..Default::default()
        }],
    };
    let plan_a_prep = plan_a.clone();
    mgr.spawn(async move {
        let mut src = connect(1).await;
        let mut dst = connect(2).await;
        src.allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(plan_a_prep.clone()) })
            .await
            .unwrap();
        dst.pre_copy_cell_handover(PreCopyCellHandoverRequest {
            plan: Some(plan_a_prep.clone()),
            peer: peer(1).to_string(),
            max_rounds: 1,
            stop_below_bytes: 0,
        })
        .await
        .unwrap();
        src.start_cell_handover(StartCellHandoverRequest {
            plan: Some(plan_a_prep.clone()),
            transfer: vec![],
        })
        .await
        .unwrap();
        src.abort_cell_handover(AbortCellHandoverRequest { plan: Some(plan_a_prep) })
            .await
            .unwrap();
    })
    .await
    .unwrap();

    // Before reopen, a source abort on an unreserved head still fences an
    // in-flight prepare by advancing swaps; a destination abort does not.
    let swaps_closed = head::get(&*bucket, id_a).await.unwrap().unwrap().swaps;
    let plan_a_fence = plan_a.clone();
    mgr.spawn(async move {
        connect(1)
            .await
            .abort_cell_handover(AbortCellHandoverRequest { plan: Some(plan_a_fence) })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    let swaps_fenced = head::get(&*bucket, id_a).await.unwrap().unwrap().swaps;
    assert!(swaps_fenced > swaps_closed, "pre-reopen source abort must fence in-flight prepare");
    let plan_a_dst = plan_a.clone();
    mgr.spawn(async move {
        connect(2)
            .await
            .abort_cell_handover(AbortCellHandoverRequest { plan: Some(plan_a_dst) })
            .await
            .unwrap();
    })
    .await
    .unwrap();
    assert_eq!(
        head::get(&*bucket, id_a).await.unwrap().unwrap().swaps,
        swaps_fenced,
        "destination abort must not swap an unreserved head"
    );

    // Reopen on the source and hold the writer live across late aborts from
    // both hosts.
    let (live_tx, live_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let writer_a = nodes[0].spawn(async move {
        let g = guest().await;
        g.open_cell(id_a).await.unwrap();
        let s1 = g.next_sequence().await.unwrap();
        g.write(cladefs::ExtentId { cell: cell_a, sequence: s1 }, 0, &block_of(11, s1))
            .await
            .unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: cell_a }).await.unwrap();
        live_tx.send(()).unwrap();
        done_rx.await.unwrap();
        let s2 = g.next_sequence().await.unwrap();
        g.write(cladefs::ExtentId { cell: cell_a, sequence: s2 }, 0, &block_of(12, s2))
            .await
            .unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: cell_a }).await.unwrap();
        g.close();
    });
    live_rx.await.unwrap();
    let swaps_live_a = head::get(&*bucket, id_a).await.unwrap().unwrap().swaps;
    let plan_a_late = plan_a.clone();
    mgr.spawn(async move {
        let req = AbortCellHandoverRequest { plan: Some(plan_a_late) };
        connect(2).await.abort_cell_handover(req.clone()).await.unwrap();
        connect(1).await.abort_cell_handover(req).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(
        head::get(&*bucket, id_a).await.unwrap().unwrap().swaps,
        swaps_live_a,
        "late abort must not bump head swaps under a reopened writer (writer_epoch != 0)"
    );
    done_tx.send(()).unwrap();
    writer_a.await.unwrap();
    assert!(head::get(&*bucket, id_a).await.unwrap().unwrap().swaps > swaps_live_a);

    // 2. Idle WAL cell (writer_epoch == 0): reopening still keeps the same
    // source token, so late aborts on either host must not fence its WAL detach.
    let cell_b = made_cell(&mgr, CellKind::Disk, FsyncLevel::Wal).await;
    let id_b = CellId { tenant: 0, id: cell_b };
    let plan_b = CellHandover {
        source_memory_cell: 0,
        tenant: 0,
        secret: vec![82; 32],
        cells: vec![HandoverCell {
            cell: cell_b,
            source_token: 10,
            target_token: 12,
            target_wal: wal.to_vec(),
            ..Default::default()
        }],
    };
    let plan_b_prep = plan_b.clone();
    mgr.spawn(async move {
        let mut src = connect(1).await;
        src.start_cell_handover(StartCellHandoverRequest {
            plan: Some(plan_b_prep.clone()),
            transfer: vec![],
        })
        .await
        .unwrap();
        src.abort_cell_handover(AbortCellHandoverRequest { plan: Some(plan_b_prep) })
            .await
            .unwrap();
    })
    .await
    .unwrap();

    let (live_tx, live_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let writer_b = nodes[0].spawn(async move {
        let g = guest().await;
        g.open_cell(id_b).await.unwrap();
        let s1 = g.next_sequence().await.unwrap();
        g.write(cladefs::ExtentId { cell: cell_b, sequence: s1 }, 0, &block_of(21, s1))
            .await
            .unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: cell_b }).await.unwrap();
        live_tx.send(()).unwrap();
        done_rx.await.unwrap();
        let s2 = g.next_sequence().await.unwrap();
        g.write(cladefs::ExtentId { cell: cell_b, sequence: s2 }, 0, &block_of(22, s2))
            .await
            .unwrap();
        g.commit(cladefs::Commit::Ordered).await.unwrap();
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: cell_b }).await.unwrap();
        g.close();
    });
    live_rx.await.unwrap();
    let swaps_live_b = head::get(&*bucket, id_b).await.unwrap().unwrap().swaps;
    mgr.spawn(async move {
        let req = AbortCellHandoverRequest { plan: Some(plan_b) };
        connect(2).await.abort_cell_handover(req.clone()).await.unwrap();
        connect(1).await.abort_cell_handover(req).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(
        head::get(&*bucket, id_b).await.unwrap().unwrap().swaps,
        swaps_live_b,
        "late abort must not bump head swaps under a reopened writer (writer_epoch == 0)"
    );
    done_tx.send(()).unwrap();
    writer_b.await.unwrap();
    let final_b = head::get(&*bucket, id_b).await.unwrap().unwrap();
    assert!(final_b.swaps > swaps_live_b);
    assert_eq!(final_b.wal, None);
}
