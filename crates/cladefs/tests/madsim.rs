// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-685.9 (doc-24): cladefsd under madsim, built with `RUSTFLAGS="--cfg madsim"`: two daemons
//! booted as simulated hosts, each its own node with its own environment, sharing a bucket in
//! memory, their control APIs on the simulated network. A cell made on one, its commits synced, is
//! taken by the other at a later placement's token. TASK-685.5: the bucket's requests ordered and
//! failed, before or after landing, and the bucket out of reach for stretches, as the seed says
//! (`bucket_cell::faults::Seeded`), which the daemons' retries ride out. TASK-685.7: fault
//! profiles, each a family of FoundationDB's (partitions one way, both and shifting, loss, peers
//! changed, drains, frees and the collector, bases forked and deleted, memory and disk pressure),
//! a swarm of them per seed, and a search per rule of the protocol's and the open cells' that the
//! profiles reach, which finds it needed.

#![cfg(madsim)]

#[global_allocator]
static ALLOCATOR: cladefs_core::heap::Bounded = cladefs_core::heap::Bounded;

#[path = "madsim/bench.rs"]
mod bench;
#[path = "common/budgets.rs"]
mod budgets;
#[path = "madsim/cold_base.rs"]
mod cold_base;
#[path = "madsim/device.rs"]
mod device;
#[path = "madsim/gates.rs"]
mod gates;
#[path = "madsim/post_copy.rs"]
mod post_copy;
#[path = "madsim/read_only.rs"]
mod read_only;
#[path = "madsim/reopen.rs"]
mod reopen;
#[path = "madsim/world.rs"]
pub mod sim_world;
#[path = "madsim/sqlite.rs"]
mod sqlite;
#[path = "madsim/wal.rs"]
mod wal;

use bucket_cell::object_bucket::{GCS_REWRITE_EVERY, ObjectBucket};
use cladefs::cladefsd::control::proto::{
    CreateCellRequest, ForkCellRequest, StatCellRequest, SyncCellRequest,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sim_world::*;

/// cladefs: where the simulated GCS serves (doc-34, board 16533): a node of its own.
const GCS_ADDRESS: &str = "10.0.0.102:443";

/// cladefs: the harness's node in a world of GCS buckets ([`attrition`]): the test's own calls of
/// them go over the network as its hosts' do, from a node with an address (the main one has none),
/// which no partition cuts.
const HARNESS_IP: &str = "10.0.0.103";

/// cladefs: what a world of GCS buckets is made of ([`gcs_world`]).
struct GcsWorld {
    bucket: Arc<ObjectBucket>,
    faults: Arc<bucket_cell::faults::Gate>,
    /// The simulated GCS's node.
    node: madsim::task::NodeId,
}

/// cladefs: [`world`], its bucket Cloud Storage's (doc-34, board 16533): the simulated GCS a node
/// of its own, never killed, as a cloud is no host's, serving the cold bucket `cells`, of `layout`;
/// its calls ordered and failed as the seed says by a gate of its own, as [`world`]'s bucket's are.
/// Hosts and harness alike reach it by its `gs://` URL through the production gRPC client, over
/// the simulated network: from the node each call is made on, cut off as it is.
fn gcs_world(layout: bucket_cell::gcs_server::Layout) -> GcsWorld {
    use bucket_cell::gcs_server::GcsServer;
    // Once a process: a determinism check runs the test twice in it.
    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::enable(madsim::runtime::Handle::current().seed());
    drop(bucket_cell::buggify::violations());
    let server = Arc::new(GcsServer::new(&[("cells", layout)]));
    let address: SocketAddr = GCS_ADDRESS.parse().unwrap();
    server.at(address);
    let serving = server.clone();
    let node = madsim::runtime::Handle::current()
        .create_node()
        .name("gcs")
        .ip(address.ip())
        .init(move || serving.serving())
        .build();
    let faults = Arc::new(bucket_cell::faults::Gate::new(madsim::rand::random(), ODDS));
    madsim::task::spawn(faults.clone().schedule(SCHEDULED_EVERY));
    server.gate("cells", faults.clone());
    let bucket = Arc::new(server.reached("cells", ""));
    GcsWorld { bucket, faults, node: node.id() }
}

/// cladefs: cuts `host` off the simulated GCS's node, `cloud`, a while, both ways, as the seed
/// says: its buckets out of reach to it alone (doc-34), through the run's `cuts`. The heal mends it
/// if aborted first.
fn cut_from(
    host: madsim::task::NodeId,
    cloud: madsim::task::NodeId,
    cut: Arc<std::sync::atomic::AtomicBool>,
    cuts: Cuts,
) -> madsim::task::JoinHandle<()> {
    use madsim::rand::Rng as _;
    madsim::task::spawn(async move {
        let after = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..2000));
        madsim::time::sleep(after).await;
        cut.store(true, std::sync::atomic::Ordering::Relaxed);
        let held = cuts.both_ways(host, cloud);
        let mended = Duration::from_millis(madsim::rand::thread_rng().gen_range(100..5000));
        madsim::time::sleep(mended).await;
        drop(held);
    })
}

/// Hosts 1 to `count`, booted, their cell directories under [`ROOTS`]' `hostN`, their cells in
/// `bucket`: their nodes, and their roots.
fn hosts(
    count: u8,
    bucket: &Arc<ObjectBucket>,
) -> (Vec<madsim::runtime::NodeHandle>, Vec<PathBuf>) {
    hosts_keeping(count, bucket, Kept::NONE)
}

/// Hosts as [`hosts`] makes them, keeping what `kept` says.
fn hosts_keeping(
    count: u8,
    bucket: &Arc<ObjectBucket>,
    kept: Kept,
) -> (Vec<madsim::runtime::NodeHandle>, Vec<PathBuf>) {
    World::Seeded.hosts(count, bucket, kept)
}

/// A guest of this host's daemon, once it serves.
async fn guest() -> cladefs::cladefsd::guest::Guest {
    let daemon = loop {
        if let Some(daemon) = current_daemon().filter(|d| d.serving()) {
            break daemon;
        }
        madsim::time::sleep(Duration::from_millis(100)).await;
    };
    cladefs::cladefsd::guest::Guest::connect(&daemon).unwrap()
}

/// The VM manager's node, which calls the hosts' control APIs.
fn manager() -> madsim::runtime::NodeHandle {
    World::Seeded.manager()
}

#[madsim::test]
async fn two_daemons_boot_as_hosts_and_one_takes_the_others_cell() {
    let (bucket, _) = world();
    let (_nodes, _roots) = hosts(2, &bucket);
    let client = manager();
    client
        .spawn(async move {
            let mut one = connect(1).await;
            let made = one
                .create_cell(CreateCellRequest {
                    capacity: 64 << 20,
                    kind: cladefs::cladefsd::control::proto::CellKind::Disk.into(),
                    ..CreateCellRequest::default()
                })
                .await
                .unwrap()
                .into_inner();
            one.sync_cell(SyncCellRequest { tenant: made.tenant, cell: made.cell }).await.unwrap();
            let mut two = connect(2).await;
            let taken = two
                .create_cell(CreateCellRequest {
                    capacity: 64 << 20,
                    token: Some(2),
                    tenant: made.tenant,
                    cell: made.cell,
                    ..CreateCellRequest::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert_eq!((taken.tenant, taken.cell), (made.tenant, made.cell));
            let stat = two.stat_cell(StatCellRequest { tenant: made.tenant, cell: made.cell });
            assert_eq!(stat.await.unwrap().into_inner().capacity, 64 << 20);
        })
        .await
        .unwrap();
}

/// Board 16305 (doc-33, "Cells made off the bucket path"; the spec's `recordBeforeUpload`): a cell
/// made on its host, through its control API or by a VM's opening, opens before its head is
/// created, in its final form, in the background, which its uploads wait for. Its host killed at
/// any moment, before its head lands, as it uploads or after, the collector passing over the
/// bucket meanwhile: the bucket holds nothing of the cell, or its head with whatever else, never
/// its segments without it; and a cell whose head landed another host takes, its recovery finding
/// nothing lost. A cell whose host was killed before its head landed is made by that host's next
/// boot, its making kept on its disk (board 18522), then taken as any.
#[madsim::test]
async fn cells_made_on_their_hosts_reach_the_bucket_head_first() {
    use madsim::rand::Rng as _;
    let (bucket, _) = world();
    let (nodes, _roots) = hosts(2, &bucket);
    let handle = madsim::runtime::Handle::current();
    let collector = collector(&bucket);
    let passes = {
        let bucket = bucket.clone();
        collector.spawn(async move {
            for holder in 1..=u64::MAX {
                let after = madsim::rand::thread_rng().gen_range(50..500);
                madsim::time::sleep(Duration::from_millis(after)).await;
                collect_pass(&bucket, holder).await;
            }
        })
    };
    let manager = manager();
    for round in 0..6u64 {
        let host = handle.get_node(nodes[0].id()).unwrap();
        // Made through the control API, or by a VM's opening, as the seed says.
        let by_control = madsim::rand::thread_rng().gen_bool(0.5);
        let (made, making) = futures::channel::oneshot::channel();
        let writing = host.spawn(async move {
            let guest = guest().await;
            let cell = if by_control {
                let mut daemon = connect(1).await;
                let request = CreateCellRequest {
                    capacity: 64 << 20,
                    kind: cladefs::cladefsd::control::proto::CellKind::Disk.into(),
                    ..CreateCellRequest::default()
                };
                let Ok(made) = daemon.create_cell(request).await else { return };
                let cell = made.into_inner().cell;
                if guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.is_err() {
                    return;
                }
                cell
            } else {
                let Ok(cell) = guest.open_new(0, 64 << 20).await else { return };
                cell
            };
            let _ = made.send(cell);
            for sequence in 1..=4 {
                let extent = cladefs::ExtentId { cell, sequence };
                if guest.write(extent, 0, &block_of(round, sequence)).await.is_err() {
                    return;
                }
                let level = match sequence % 2 {
                    0 => cladefs::Commit::Uploaded,
                    _ => cladefs::Commit::Ordered,
                };
                if guest.commit(level).await.is_err() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        });
        let Ok(cell) = making.await else {
            restart_host(nodes[0].id()).await;
            continue;
        };
        // Killed before its head lands (a BUGGIFY site holds its making), as it uploads, or after.
        let after = madsim::rand::thread_rng().gen_range(0..3000);
        madsim::time::sleep(Duration::from_millis(after)).await;
        restart_host(nodes[0].id()).await;
        drop(writing);
        let id = bucket_cell::layout::CellId { tenant: 0, id: cell };
        let objects = bucket_cell::bucket::list(&*bucket, &id.prefix()).await.unwrap();
        let head = bucket_cell::layout::head(id);
        let headless: Vec<_> = objects.iter().filter(|meta| meta.key != head).collect();
        if !objects.iter().any(|meta| meta.key == head) {
            assert!(
                headless.is_empty(),
                "round {round}: cell {cell}'s objects {headless:?} are in the bucket, its head not"
            );
            // Board 18522: told made before its head landed, its making kept on its host's disk,
            // which that host's next boot resumes: its head lands, no bucket's fault lasting. No seed
            // reaches this yet, its BUGGIFY hold never outlasting the kill's wait (board 18842).
            let until = madsim::time::Instant::now() + Duration::from_secs(60);
            while bucket_cell::head::get(&*bucket, id).await.unwrap().is_none() {
                assert!(
                    madsim::time::Instant::now() < until,
                    "round {round}: cell {cell}, told made, never made by its host's next boot"
                );
                madsim::time::sleep(Duration::from_millis(100)).await;
            }
        }
        // Board 19026: its VM opens it again on its host, restarted. The daemon's own upload of
        // the commits its last run left (its making resumed, or its head made after its last
        // opening closed) is parked, which the opening adopts or displaces: never `EBUSY`, for
        // however long that upload takes. Few seeds here leave that upload under way as the VM
        // opens: the reopen workload's seed 27 does (madsim-seeds), and board 19056 makes one that
        // reaches it every time.
        let host = handle.get_node(nodes[0].id()).unwrap();
        let reopened = host.spawn(async move {
            let guest = guest().await;
            let until = madsim::time::Instant::now() + Duration::from_secs(60);
            loop {
                match guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await {
                    Ok(_) => return Ok(()),
                    Err(cladefs::Errno::EBUSY) => return Err("EBUSY".to_owned()),
                    Err(errno) if madsim::time::Instant::now() >= until => {
                        return Err(format!("{errno:?} for 60 s"));
                    }
                    Err(_) => madsim::time::sleep(Duration::from_millis(100)).await,
                }
            }
        });
        if let Err(why) = reopened.await.unwrap() {
            panic!("round {round}: cell {cell}, opened again on its host restarted: {why}");
        }
        let taken = manager.spawn(try_take(2, cell, round + 2)).await.unwrap();
        if let Err(lost) = taken {
            panic!("round {round}: cell {cell}, its head made: {lost}");
        }
    }
    passes.abort();
}

/// Board 16305 (doc-33 "Cells made off the bucket path"; the spec's `"localFork"`,
/// `recordBeforeUpload` and `forksCheck`): a fork of a version made on its host opens at once on
/// the version's state as the host holds it, its fork's protocol in the background (its head
/// created being made and claimed, its reference, the version read again, the fork made), which
/// its uploads wait for; and its closes, and its next openings, wait for nothing of it. The version
/// dropped at a random moment or not, the host killed at any, the collector passing meanwhile:
/// the bucket holds none of the child's objects but its head while its fork is not made; a child
/// whose fork was made another host takes, reading what it inherits as the version had it.
#[madsim::test]
async fn forks_made_on_their_hosts_reach_the_bucket_made_first() {
    use cladefs::cladefsd::control::proto::{
        CellKind, DropVersionsRequest, MakeVersionRequest, SyncCellRequest,
    };
    use madsim::rand::Rng as _;
    let (bucket, _) = world();
    let (nodes, _roots) = hosts(2, &bucket);
    let handle = madsim::runtime::Handle::current();
    let collector = collector(&bucket);
    let passes = {
        let bucket = bucket.clone();
        collector.spawn(async move {
            for holder in 1..=u64::MAX {
                let after = madsim::rand::thread_rng().gen_range(50..500);
                madsim::time::sleep(Duration::from_millis(after)).await;
                collect_pass(&bucket, holder).await;
            }
        })
    };
    let manager = manager();
    for round in 0..4u64 {
        let host = handle.get_node(nodes[0].id()).unwrap();
        let (made, making) = futures::channel::oneshot::channel();
        let writing = host.spawn(async move {
            let mut daemon = connect(1).await;
            let base = CreateCellRequest {
                capacity: 64 << 20,
                kind: CellKind::Disk.into(),
                ..CreateCellRequest::default()
            };
            let Ok(base) = daemon.create_cell(base).await else { return };
            let base = base.into_inner().cell;
            let writer = guest().await;
            if writer.open_cell(cladefs::CellId { tenant: 0, id: base }).await.is_err() {
                return;
            }
            let extent = cladefs::ExtentId { cell: base, sequence: 1 };
            if writer.write(extent, 0, &block_of(round, 0)).await.is_err()
                || writer.commit(cladefs::Commit::Uploaded).await.is_err()
            {
                return;
            }
            let versioning = MakeVersionRequest { tenant: 0, cell: base, keep_last: 0 };
            let Ok(version) = daemon.make_version(versioning).await else { return };
            let version = version.into_inner().version;
            if daemon.sync_cell(SyncCellRequest { tenant: 0, cell: base }).await.is_err() {
                return;
            }
            let forking = ForkCellRequest { tenant: 0, cell: base, version, ..Default::default() };
            let Ok(child) = daemon.fork_cell(forking).await else { return };
            let child = child.into_inner().cell;
            let _ = made.send((base, child));
            // The version dropped as the fork's protocol runs, before its check or after, or not.
            if madsim::rand::thread_rng().gen_bool(0.5) {
                let after = madsim::rand::thread_rng().gen_range(0..1500);
                madsim::time::sleep(Duration::from_millis(after)).await;
                let dropping =
                    DropVersionsRequest { tenant: 0, cell: base, versions: vec![version] };
                let _ = daemon.drop_versions(dropping).await;
            }
            let forked = guest().await;
            if forked.open_cell(cladefs::CellId { tenant: 0, id: child }).await.is_err() {
                return;
            }
            for sequence in 1..=3 {
                let extent = cladefs::ExtentId { cell: child, sequence };
                if forked.write(extent, 0, &block_of(round, sequence)).await.is_err() {
                    return;
                }
                let level = match sequence % 2 {
                    0 => cladefs::Commit::Uploaded,
                    _ => cladefs::Commit::Ordered,
                };
                if forked.commit(level).await.is_err() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        });
        let Ok((base, child)) = making.await else {
            restart_host(nodes[0].id()).await;
            continue;
        };
        // Killed before its fork is made (BUGGIFY sites hold its protocol), as it uploads, or after.
        let after = madsim::rand::thread_rng().gen_range(0..3000);
        madsim::time::sleep(Duration::from_millis(after)).await;
        restart_host(nodes[0].id()).await;
        drop(writing);
        let id = bucket_cell::layout::CellId { tenant: 0, id: child };
        let objects = bucket_cell::bucket::list(&*bucket, &id.prefix()).await.unwrap();
        let head_key = bucket_cell::layout::head(id);
        // The cell's own objects: not the collector's lease of it, which a pass giving up on a
        // fork never made takes.
        let gc = format!("{}gc/", id.prefix());
        let others: Vec<_> = (objects.iter())
            .filter(|meta| meta.key != head_key && !meta.key.starts_with(&gc))
            .collect();
        let made = match bucket_cell::head::get(&*bucket, id).await.unwrap() {
            None => false,
            Some(head) if head.deleted() => continue,
            Some(head) => head.forking().is_none(),
        };
        if !made {
            assert!(
                others.is_empty(),
                "round {round}: cell {child}'s objects {others:?} are in the bucket, its fork not made"
            );
            continue;
        }
        // Made: another host takes it, and reads what it inherited as the version had it.
        let taken = manager.spawn(try_take(2, child, round + 2)).await.unwrap();
        if let Err(lost) = taken {
            panic!("round {round}: cell {child}, its fork made: {lost}");
        }
        let other = handle.get_node(nodes[1].id()).unwrap();
        let read = other.spawn(async move {
            let reader = guest().await;
            reader.open_cell(cladefs::CellId { tenant: 0, id: child }).await?;
            let inherited = cladefs::ExtentId { cell: base, sequence: 1 };
            reader.read(inherited, 0, 4096).await
        });
        match read.await.unwrap() {
            Ok(read) => assert_eq!(read, block_of(round, 0), "round {round}: cell {child}"),
            Err(errno) => panic!("round {round}: reading cell {child}'s inherited block: {errno}"),
        }
    }
    passes.abort();
}

/// cladefs: board 16307: the control RPCs of a VM's boot, each within its budget
/// (`common/budgets.rs`, 100 ms) in simulated time, at Ordered, on a bucket spacing its writes of
/// one key a second apart as GCS does: what `tests/latency_budget.rs` times of a daemon of the test's
/// process, here in the simulation, where every wait shows in simulated time, whatever the host.
#[madsim::test]
async fn a_boots_control_rpcs_meet_their_budgets_under_gcs_spacing_at_ordered() {
    boot_within_budgets(budgets::Level::Ordered).await;
}

/// cladefs: a boot's RPCs at `level`, on one host of a world whose buckets space their writes of a
/// key as GCS does and fail nothing, BUGGIFY off: a budget times what a boot costs, not what a
/// fault adds. A fork of a shared version, sized, placed and stated; a memory cell made at the
/// boot's token; the fork deleted. The simulation serves no VM's memory: ServeMemory is
/// `tests/latency_budget.rs`'s alone.
async fn boot_within_budgets(level: budgets::Level) {
    use bucket_cell::faults::Odds;
    use cladefs::cladefsd::control::proto::{
        CellKind, DeleteCellRequest, FsyncLevel, MakeVersionRequest, PlaceCellRequest,
        ResizeCellRequest, ShareVersionRequest,
    };
    const TOKEN: u64 = 2;
    const CAPACITY: u64 = 64 << 20;
    // Once a process: a determinism check runs the test twice in it.
    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::disable();
    let objects = Arc::new(object_store::memory::InMemory::new());
    let (bucket, _seeded) = seeded_bucket(objects, Odds::NONE, Duration::ZERO);
    let (_nodes, _roots) = hosts_keeping(1, &bucket, Kept::NONE);
    let booting = async move {
        let mut daemon = connect(1).await;
        let fsync = match level {
            budgets::Level::Ordered => FsyncLevel::Ordered,
        };
        let making = |kind: CellKind, token| CreateCellRequest {
            capacity: CAPACITY,
            kind: kind.into(),
            token,
            fsync: fsync.into(),
            ..CreateCellRequest::default()
        };
        // The base, made long before the boots of its forks: versioned, uploaded, shared.
        let base = daemon.create_cell(making(CellKind::Disk, None)).await.unwrap().into_inner();
        let (tenant, cell) = (base.tenant, base.cell);
        let versioning = MakeVersionRequest { tenant, cell, keep_last: 0 };
        let version = daemon.make_version(versioning).await.unwrap().into_inner().version;
        daemon.sync_cell(SyncCellRequest { tenant, cell }).await.unwrap();
        let sharing = ShareVersionRequest { tenant, cell, version, shared: true };
        daemon.share_version(sharing).await.unwrap();
        madsim::time::sleep(GCS_REWRITE_EVERY + GCS_REWRITE_EVERY / 10).await;

        let mut timings = budgets::Timings::new(budgets::World::Madsim, level);
        macro_rules! timed {
            ($rpc:literal, $call:expr) => {{
                let began = madsim::time::Instant::now();
                let answered = $call.await.unwrap().into_inner();
                timings.took($rpc, began.elapsed());
                answered
            }};
        }
        let forking = ForkCellRequest { tenant, cell, version, ..Default::default() };
        let fork = timed!("ForkCell", daemon.fork_cell(forking));
        let (tenant, cell) = (fork.tenant, fork.cell);
        let resizing = ResizeCellRequest { tenant, cell, capacity: 2 * CAPACITY };
        timed!("ResizeCell", daemon.resize_cell(resizing));
        timed!("PlaceCell", daemon.place_cell(PlaceCellRequest { tenant, cell, token: TOKEN }));
        let stat = timed!("StatCell", daemon.stat_cell(StatCellRequest { tenant, cell }));
        assert_eq!((stat.capacity, stat.placement_token), (2 * CAPACITY, TOKEN));
        timed!("CreateCell", daemon.create_cell(making(CellKind::Memory, Some(TOKEN))));
        timed!("DeleteCell", daemon.delete_cell(DeleteCellRequest { tenant, cell }));
        timings.judge(&["ServeMemory"]);
    };
    manager().spawn(booting).await.unwrap();
}

/// cladefs (board 17463): a version made of an open cell, and its versions listed, local work,
/// answer while the bucket is down, though a change of the cell's head waits it out meanwhile,
/// retried the whole while under the writer's lock of its head: a version shared just before the
/// bucket went down. A version made waited for that lock to read the versions its head named, and
/// hung for as long as the bucket was down (`wal_block_device_overwrite_coalescing_and_snapshots`,
/// behind a state's PUT, its bucket healed only once the version was made).
#[madsim::test]
async fn versions_answer_while_a_head_change_waits_out_the_bucket() {
    use bucket_cell::faults::Odds;
    use cladefs::cladefsd::control::proto::{ListVersionsRequest, ShareVersionRequest};
    // Far more than local work takes, far less than the bucket is down for.
    const LOCAL: Duration = Duration::from_secs(5);
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts(1, &bucket);
    let _ended = Ended(vec![nodes[0].id()]);
    let mgr = manager();
    let (ready_tx, ready_rx) = futures::channel::oneshot::channel::<(u64, u64)>();
    let (go_tx, go_rx) = futures::channel::oneshot::channel::<()>();
    let (made_tx, made_rx) = futures::channel::oneshot::channel();
    // A guest holds the cell open throughout, as a VM does: a version of it made and uploaded, then,
    // the bucket down, another made.
    let _guest = nodes[0].spawn(async move {
        let guest = guest().await;
        let cell = guest.open_new(0, 64 << 20).await.unwrap();
        guest.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &block_of(17463, 1)).await.unwrap();
        guest.commit(cladefs::Commit::Uploaded).await.unwrap();
        let named = guest.make_version().await.unwrap();
        guest.commit(cladefs::Commit::Uploaded).await.unwrap();
        ready_tx.send((cell, named)).unwrap();
        go_rx.await.unwrap();
        guest.write(cladefs::ExtentId { cell, sequence: 2 }, 0, &block_of(17463, 2)).await.unwrap();
        guest.commit(cladefs::Commit::Ordered).await.unwrap();
        let made = madsim::time::timeout(LOCAL, guest.make_version()).await;
        made_tx.send(made.map(Result::unwrap)).unwrap();
        std::future::pending::<()>().await;
    });
    let (cell, named) = ready_rx.await.unwrap();

    faults.set(Odds { fail_before: 1.0, ..Odds::NONE });
    // The head changed to share the version named, which waits until the bucket heals.
    let sharing = mgr.spawn(async move {
        let sharing = ShareVersionRequest { tenant: 0, cell, version: named, shared: true };
        connect(1).await.share_version(sharing).await
    });
    madsim::time::sleep(Duration::from_secs(1)).await;
    go_tx.send(()).unwrap();
    let made = made_rx.await.unwrap().expect("a version made while the bucket is down answers");
    let listed = mgr
        .spawn(async move {
            let listing = ListVersionsRequest { tenant: 0, cell };
            madsim::time::timeout(LOCAL, connect(1).await.list_versions(listing)).await
        })
        .await
        .unwrap()
        .expect("a cell's versions listed while the bucket is down answer")
        .unwrap()
        .into_inner()
        .versions;
    let ids: Vec<_> = listed.iter().map(|version| (version.id, version.uploaded)).collect();
    assert_eq!(ids, [(named, true), (made, false)], "the versions listed: {listed:?}");

    // Healed, the version shared, and the one made named.
    faults.set(Odds::NONE);
    sharing.await.unwrap().unwrap();
    mgr.spawn(async move {
        connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
        let listing = ListVersionsRequest { tenant: 0, cell };
        let listed = connect(1).await.list_versions(listing).await.unwrap().into_inner().versions;
        let ids: Vec<_> = listed.iter().map(|v| (v.id, v.uploaded, v.shared)).collect();
        assert_eq!(ids, [(named, true, true), (made, true, false)], "healed: {listed:?}");
    })
    .await
    .unwrap();
}

/// TASK-685.6: a simulated guest of host 1's writes a block and commits it, uploaded; once it is
/// gone and host 2 has taken its cell, a guest of host 2's reads the block as written: through the
/// daemons' own handling of a VM process's requests, its connection in memory.
#[madsim::test]
async fn a_guests_commit_uploaded_on_one_host_reads_back_on_another() {
    let (bucket, _) = world();
    let (nodes, _roots) = hosts(2, &bucket);
    let block: Vec<u8> = (0..4096u32).map(|at| (at * 7 % 251) as u8).collect();
    let written = block.clone();
    let cell = nodes[0]
        .spawn(async move {
            let guest = guest().await;
            let cell = guest.open_new(0, 64 << 20).await.unwrap();
            let extent = cladefs::ExtentId { cell, sequence: 1 };
            guest.write(extent, 0, &written).await.unwrap();
            guest.commit(cladefs::Commit::Uploaded).await.unwrap();
            guest.close();
            cell
        })
        .await
        .unwrap();
    manager()
        .spawn(async move {
            let mut two = connect(2).await;
            let taking = CreateCellRequest {
                capacity: 64 << 20,
                token: Some(2),
                cell,
                ..CreateCellRequest::default()
            };
            // Its first host's teardown may hold the cell's head a while yet: taken once it lets
            // go.
            loop {
                match two.create_cell(taking.clone()).await {
                    Ok(_) => break,
                    Err(status) => {
                        log::info!("taking the cell: {status:?}");
                        madsim::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        })
        .await
        .unwrap();
    let read = nodes[1]
        .spawn(async move {
            let guest = guest().await;
            assert_eq!(
                guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap(),
                cell
            );
            let extent = cladefs::ExtentId { cell, sequence: 1 };
            guest.read(extent, 0, 4096).await.unwrap()
        })
        .await
        .unwrap();
    assert!(read == block, "host 2 read another block than host 1's guest committed");
}

/// Board 5806: a host's drain waits for its own VM processes' connections and control calls
/// alone: host 2's guest, connected, its cell open, holds host 1's drain up not at all.
#[madsim::test]
async fn a_hosts_drain_waits_for_its_own_work_alone() {
    let (bucket, _) = world();
    let (nodes, _roots) = hosts(2, &bucket);
    let (opened, open) = futures::channel::oneshot::channel();
    let held = nodes[1].spawn(async move {
        let guest = guest().await;
        guest.open_new(0, 64 << 20).await.unwrap();
        opened.send(()).unwrap();
        std::future::pending::<()>().await;
        guest.close();
    });
    open.await.unwrap();
    let drained = nodes[0].spawn(async {
        let daemon = loop {
            if let Some(daemon) = current_daemon().filter(|d| d.serving()) {
                break daemon;
            }
            madsim::time::sleep(Duration::from_millis(100)).await;
        };
        daemon.drain(Duration::from_secs(5)).await
    });
    assert_eq!(drained.await.unwrap(), Ok(()), "host 1's drain waited for host 2's guest");
    held.abort();
}

/// Blocks, by their extents' sequences.
type Blocks = std::collections::BTreeMap<u64, Vec<u8>>;

/// What attrition's writers were told.
#[derive(Default)]
struct Told {
    /// The blocks told uploaded, not freed since.
    uploaded: std::sync::Mutex<Blocks>,
    /// The blocks whose frees were told uploaded: none reads as it was written any more.
    /// cladefs: and those whose writes, never told, a later writer's history holds not
    /// ([`Told::unsure`]).
    freed: std::sync::Mutex<Blocks>,
    /// cladefs: the blocks a writer wrote or freed whose commits were never told done, as its
    /// host died or its commit failed (board 16564): the cell holds each or not, as far as its
    /// commit landed. Noted before the commit, as a writer killed mid-commit says nothing after.
    /// The next writer's guest reads each as it opens the cell, and once that writer is told a
    /// commit of its own, its history is the cell's: what it read is what the cell holds of them
    /// for good, in [`Told::uploaded`] or [`Told::freed`] ([`seen_unsure`]). So a free a crash
    /// lost that takes effect after all, or a write a crash lost that comes back, is found
    /// (local_cell::sim's `crashes_anywhere`, doc-7's case 6).
    unsure: std::sync::Mutex<std::collections::BTreeMap<u64, Unsure>>,
    /// cladefs: the blocks of [`Told::unsure`] settled as not there: each reads as no extent
    /// (`ENOENT`) to the end, no other answer (hotbed review 795).
    absent: std::sync::Mutex<Blocks>,
    /// The rounds whose writers died as they wrote, their hosts killed under them: what
    /// tells a free its writer died committing from one its writer, fenced, was refused
    /// ([`Freeing::Committing`]).
    died: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    /// The cell ID published by round 0's `open_new` before any writes or `told` mutations, so a
    /// writer cancelled after `open_new` succeeded still binds `attrition_of` to that cell instead
    /// of opening a second cell with stale `told` entries (review 1573 #6556).
    opened: std::sync::Mutex<Option<u64>>,
    /// Whether writers make versions, as the seed says, after a commit.
    versioning: bool,
    /// Whether writers free blocks told uploaded, as the seed says, after a commit.
    freeing: bool,
    /// The versions made, each with the blocks told uploaded before it was begun: once a commit
    /// after it was told uploaded, which uploads it too, as a version is told made once committed
    /// at rest, and named in the head once uploaded (doc-20).
    versions: std::sync::Mutex<Vec<(u64, Blocks)>>,
    /// cladefs: what the fork family's steps were told (`workloads::forks`, board 14567).
    forks: Arc<workloads::forks::Forks>,
    /// cladefs: the stale family's episodes (`workloads::stale`, board 14566).
    stale: workloads::stale::Episodes,
    /// Open version readers and read-only SQLite handles pinned during `workloads::cleanup`,
    /// verified byte-for-byte against the fault-free bucket in `cleanup::healed` (review 1430 #6256).
    cleanup: workloads::cleanup::Cleanup,
    /// cladefs: what the run found done that none may ([`violated`]), which fails it once healed.
    found: std::sync::Mutex<Vec<String>>,
    /// cladefs: each extent a writer wrote, and the round whose writer did: a writer mints its
    /// extents' IDs from its epoch's range, past every earlier writer's, so no two rounds' writers
    /// write one (`epoch_sequences`, local_cell::sim's `minted`).
    minted: std::sync::Mutex<std::collections::HashMap<cladefs::ExtentId, u64>>,
    /// cladefs: whether writers commit in bursts, as the seed says, blocks committed ordered and the
    /// burst's last uploaded, all told durable by it alone (board 14565): for the collector's
    /// family, segments holding several blocks, which frees leave sparse, under half live, for writers to relocate out of
    /// (board 14568, `workloads::collector`): a block a commit, uploaded, is a segment of its own,
    /// which a free leaves empty, never sparse.
    bursts: bool,
    /// cladefs: whether writers write a large extent now and then, as the seed says
    /// ([`LARGE_ODDS`]): a block repeated to the cells' `large_extent` ([`large_extent`]), which
    /// the daemon uploads as an object of its own before the segment naming it, so that a pass of
    /// the collector may list it first (local_cell::sim's `taken`). Noted by its first block, which
    /// the checks read back: the object gone, that read fails.
    large: bool,
}

/// cladefs: notes that the run found done what none may, `lost`: to fail it once healed
/// ([`found`]), and, in a search's process, said at once, as the run may not get that far (a cell
/// deleted has no take that succeeds, which panics, finding nothing).
fn violated(told: &Told, lost: String) {
    eprintln!("violated: {lost}");
    if std::env::var_os(SEARCH_SEED).is_some() {
        println!("{LOST}{lost}");
    }
    told.found.lock().unwrap().push(lost);
}

/// cladefs: whether the run, healed, found done what none may: noted by its steps ([`violated`]),
/// or by the code it runs ([`bucket_cell::buggify::violated`]), as FoundationDB's simulation fails a
/// run on any event of severity error.
fn found(told: &Told) -> Result<(), String> {
    let mut found = std::mem::take(&mut *told.found.lock().unwrap());
    found.extend(bucket_cell::buggify::violations());
    match found.is_empty() {
        true => Ok(()),
        false => Err(found.join("; ")),
    }
}

/// cladefs: what a writer did whose commit was never told done ([`Told::unsure`]).
#[derive(Clone, Debug)]
enum Unsure {
    /// A block written, as it was written.
    Written(Vec<u8>),
    /// A block freed, as it was written before, how far its free went, and the round whose
    /// writer freed it.
    Freed(Vec<u8>, Freeing, u64),
}

/// cladefs: how far a free went whose commit was never told ([`Unsure::Freed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Freeing {
    /// The free asked, not answered.
    Asked,
    /// The free done, its commit asked and not answered yet: its writer died as it committed if
    /// its round's did ([`Told::died`]).
    Committing,
    /// The free or its commit refused, its writer alive: fenced, or the bucket out of reach.
    Refused,
}

impl Unsure {
    fn block(&self) -> &[u8] {
        match self {
            Self::Written(block) | Self::Freed(block, ..) => block,
        }
    }
}

/// cladefs: what the cell `cell`, which `guest` opened, holds of the blocks [`Told::unsure`] notes
/// now, each by its sequence: whether it reads as written, none there (`ENOENT`) as not. One read
/// as no write of it wrote is a violation; one whose read fails otherwise says nothing, and stays
/// unsure. What the writer's history holds once it is told a commit ([`settle_unsure`]).
async fn seen_unsure(
    guest: &cladefs::cladefsd::guest::Guest,
    cell: u64,
    told: &Told,
) -> Vec<(u64, Unsure, bool)> {
    let unsure = told.unsure.lock().unwrap().clone();
    let mut seen = Vec::new();
    for (sequence, what) in unsure {
        let extent = cladefs::ExtentId { cell, sequence };
        match guest.read(extent, 0, 4096).await {
            Ok(read) if read == what.block() => seen.push((sequence, what, true)),
            // Read otherwise, which no write of its extent wrote: what no fault may cause, and no
            // say of whether it is there; only none there tells it is not (hotbed reviews 793, 795).
            Ok(_) => violated(
                told,
                format!("block {sequence} of cell {cell} read as no write of it wrote"),
            ),
            // Never landed, or freed: no such extent.
            Err(cladefs::Errno::ENOENT) => seen.push((sequence, what, false)),
            Err(errno) => log::info!("unsure block {sequence} of cell {cell} not read: {errno:?}"),
        }
    }
    seen
}

// The frees done whose commits their writers died making that the next writer's history holds not,
// the blocks still there ([`settle_unsure`], [`Freeing::Committing`]): what a crash lost of frees,
// which the run then checks stay so
// (`crashes_needs_a_free_a_crash_lost`). A count of the process's, which a search's process runs one
// seed of.
static FREES_A_CRASH_LOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: the writer that read `seen` as it opened the cell was told a commit: what it read is
/// what the cell's history holds of those blocks for good, each held in [`Told::uploaded`] or gone
/// in [`Told::freed`], and no longer unsure.
fn settle_unsure(told: &Told, seen: Vec<(u64, Unsure, bool)>) {
    let mut unsure = told.unsure.lock().unwrap();
    for (sequence, what, held) in seen {
        unsure.remove(&sequence);
        if let (true, Unsure::Freed(_, Freeing::Committing, round)) = (held, &what)
            && told.died.lock().unwrap().contains(round)
        {
            FREES_A_CRASH_LOST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let block = what.block().to_vec();
        match held {
            true => drop(told.uploaded.lock().unwrap().insert(sequence, block)),
            false => {
                told.absent.lock().unwrap().insert(sequence, block.clone());
                drop(told.freed.lock().unwrap().insert(sequence, block));
            }
        }
    }
}

/// The block a writer writes at `sequence` of round `round`.
fn block_of(round: u64, sequence: u64) -> Vec<u8> {
    (0..4096u64).map(|at| ((round * 31 + sequence * 7 + at) % 251) as u8).collect()
}

/// cladefs: the odds that a writer of a profile writing large extents ([`Told::large`]) writes one.
const LARGE_ODDS: f64 = 0.2;

/// cladefs: how many bytes make an extent large, as the daemon's cells have it
/// (`local_cell::Options::large_extent`): written whole, it is an object of its own.
fn large_extent() -> usize {
    usize::try_from(local_cell::Options::default().large_extent).unwrap()
}

/// A writer guest's round on its host: opens `existing` if given (taken there already) or makes a
/// new cell, and writes blocks from its cell's next sequence on, each committed uploaded and noted
/// in `told` once the daemon says so, `writes` of them, or until a write or commit fails, as a
/// writer fenced does; and, if `told` says writers do, makes a version after a commit, as the seed
/// says, noted there with what was told uploaded before once a commit after it is told uploaded,
/// and frees a block told uploaded ([`free_one`]). The cell's ID; or the open's `Errno` if it was
/// refused (for an existing cell, a later placement's taking has it refused `ESTALE`).
async fn write_round(
    existing: Option<u64>,
    round: u64,
    writes: u64,
    told: Arc<Told>,
) -> Result<u64, cladefs::Errno> {
    use madsim::rand::Rng as _;
    let guest = guest().await;
    let opened = match existing {
        Some(cell) => guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await,
        None => guest.open_new(0, 64 << 20).await,
    };
    let cell = match opened {
        Ok(cell) => cell,
        Err(errno) => {
            match existing {
                Some(cell) => log::info!(
                    "round {round}: opening cell {cell}: {errno:?}, a later placement's taking"
                ),
                None => log::info!("round {round}: opening a new cell: {errno:?}"),
            }
            return Err(errno);
        }
    };
    if existing.is_none() {
        *told.opened.lock().unwrap() = Some(cell);
    }
    let first = match guest.next_sequence().await {
        Ok(first) => first,
        Err(errno) => {
            log::info!("round {round}: cell {cell}'s next sequence: {errno:?}");
            return Ok(cell);
        }
    };
    // cladefs: what the cell holds of the blocks earlier writers' untold commits left unsure, which
    // this writer's history holds for good once it is told a commit (board 16564).
    let mut seen = Some(seen_unsure(&guest, cell, &told).await);
    // Versions made, which a commit told uploaded after them uploads.
    let mut made = Vec::new();
    // cladefs: the blocks of a burst committed ordered, not yet told durable.
    let mut bursting = Vec::new();
    for sequence in first..first + writes {
        let block = block_of(round, sequence);
        let extent = cladefs::ExtentId { cell, sequence };
        // cladefs: now and then, a large extent, its first block this one (`Told::large`).
        let large = (told.large && madsim::rand::thread_rng().gen_bool(LARGE_ODDS))
            .then(|| block.repeat(large_extent() / block.len()));
        if let Err(errno) = guest.write(extent, 0, large.as_deref().unwrap_or(&block)).await {
            log::info!("round {round}: writing {sequence} of cell {cell}: {errno:?}");
            break;
        }
        if let Some(other) = told.minted.lock().unwrap().insert(extent, round) {
            violated(
                &told,
                format!("extent {sequence} of cell {cell} written by rounds {other} and {round}"),
            );
        }
        // cladefs: in a burst, as the seed says, committed ordered, told durable with the burst's
        // last, uploaded commit (`Told::bursts`).
        let more = told.bursts
            && sequence + 1 < first + writes
            && madsim::rand::thread_rng().gen_bool(0.6);
        let level = if more { cladefs::Commit::Ordered } else { cladefs::Commit::Uploaded };
        told.unsure.lock().unwrap().insert(sequence, Unsure::Written(block.clone()));
        if let Err(errno) = guest.commit(level).await {
            log::info!("round {round}: committing {sequence} of cell {cell} {level:?}: {errno:?}");
            break;
        }
        bursting.push((sequence, block));
        if more {
            continue;
        }
        {
            let mut unsure = told.unsure.lock().unwrap();
            for (sequence, _) in &bursting {
                unsure.remove(sequence);
            }
        }
        told.uploaded.lock().unwrap().extend(bursting.drain(..));
        if let Some(seen) = seen.take() {
            settle_unsure(&told, seen);
        }
        told.versions.lock().unwrap().append(&mut made);
        if told.versioning && madsim::rand::thread_rng().gen_bool(0.3) {
            let before = told.uploaded.lock().unwrap().clone();
            match guest.make_version().await {
                Ok(version) => made.push((version, before)),
                Err(errno) => log::info!("round {round}: a version refused: {errno:?}"),
            }
        }
        if told.freeing
            && madsim::rand::thread_rng().gen_bool(0.3)
            && !free_one(&guest, (cell, round), &told).await
        {
            break;
        }
    }
    // Its last versions uploaded, if its writes went on to the end.
    if !made.is_empty() && guest.commit(cladefs::Commit::Uploaded).await.is_ok() {
        told.versions.lock().unwrap().append(&mut made);
    }
    guest.close();
    Ok(cell)
}

/// Frees one of the blocks `told` says were told uploaded, as the seed picks, in `cell`, and
/// commits uploaded: noted freed once that commit is told uploaded, and unsure from the start, as
/// its free may have taken though the commit was not told ([`Told::unsure`]). Whether both were
/// told done.
async fn free_one(
    guest: &cladefs::cladefsd::guest::Guest,
    (cell, round): (u64, u64),
    told: &Told,
) -> bool {
    use madsim::rand::Rng as _;
    let (sequence, block) = {
        let mut uploaded = told.uploaded.lock().unwrap();
        let Some(&sequence) =
            uploaded.keys().nth(madsim::rand::thread_rng().gen_range(0..uploaded.len().max(1)))
        else {
            return true;
        };
        uploaded.remove_entry(&sequence).unwrap()
    };
    // cladefs: unsure until its commit is told (board 16564, [`Told::unsure`]), noted at each step,
    // as a writer killed in one says nothing after.
    let step = |freeing: Freeing| {
        told.unsure.lock().unwrap().insert(sequence, Unsure::Freed(block.clone(), freeing, round));
    };
    step(Freeing::Asked);
    let extent = cladefs::ExtentId { cell, sequence };
    if guest.free(extent).await.is_err() {
        step(Freeing::Refused);
        return false;
    }
    step(Freeing::Committing);
    if guest.commit(cladefs::Commit::Uploaded).await.is_err() {
        step(Freeing::Refused);
        return false;
    }
    told.unsure.lock().unwrap().remove(&sequence);
    told.freed.lock().unwrap().insert(sequence, block);
    true
}

/// Takes `cell` onto host `host`, at placement `token`, as the VM manager does, dropping any stale
/// local copy first and trying again while the bucket refuses; panicking if it never does.
async fn take(host: u8, cell: u64, token: u64) {
    if let Err(lost) = try_take(host, cell, token).await {
        panic!("{lost}");
    }
}

/// cladefs: what a take's refusal says that is a loss, not a refusal to try again (board 14565):
/// the cell's recovery finding an object it needs gone or corrupt, which local_cell::sim counted as
/// violations.
fn a_loss(message: &str) -> bool {
    ["lost:", "corrupt:", "missing during recovery"].iter().any(|loss| message.contains(loss))
}

/// cladefs: takes `cell` onto host `host`, as [`take`] does, but says what went wrong rather than
/// panic (board 14565): a take refused for a loss ([`a_loss`]), or never succeeding, which a rule
/// search counts as a finding, as a panic it counts as none.
async fn try_take(host: u8, cell: u64, token: u64) -> Result<(), String> {
    use cladefs::cladefsd::control::proto::DropCellRequest;
    let mut daemon = connect(host).await;
    let taking = CreateCellRequest {
        capacity: 64 << 20,
        token: Some(token),
        cell,
        ..CreateCellRequest::default()
    };
    let mut last = String::new();
    for _ in 0..200 {
        match daemon.create_cell(taking.clone()).await {
            Ok(_) => return Ok(()),
            Err(status) if status.code() == tonic::Code::AlreadyExists => {
                // Drop stale local copy from an earlier round on this host before re-taking.
                if let Err(err) = daemon.drop_cell(DropCellRequest { tenant: 0, cell }).await {
                    eprintln!(
                        "host {host} dropping stale cell {cell}: {:?} {}",
                        err.code(),
                        err.message()
                    );
                    last = format!("AlreadyExists (drop_cell: {:?} {})", err.code(), err.message());
                } else {
                    last = "AlreadyExists".to_owned();
                }
                madsim::time::sleep(Duration::from_millis(200)).await;
            }
            Err(status) if a_loss(status.message()) => {
                return Err(format!("host {host} taking cell {cell}: {}", status.message()));
            }
            Err(status) => {
                eprintln!(
                    "host {host} taking cell {cell}: {:?} {}",
                    status.code(),
                    status.message()
                );
                last = status.message().to_owned();
                madsim::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    Err(format!("host {host} never took cell {cell}: {last}"))
}

/// TASK-685.6, doc-24: attrition, FoundationDB's: a writer guest on one of three hosts writes and
/// commits uploaded, its rounds each on the next host, which takes the cell over at a later
/// placement, as the seed says: once the writer is done, or while it writes still, its host then
/// a zombie writer the bucket fences; or once its host was killed, started again after. The
/// bucket's requests fail and stall as the seed says. Then the bucket heals, a last host takes the
/// cell, and every block a writer was told uploaded reads there as it wrote it (doc-12's row: what
/// was Uploaded survives the loss of every host).
#[madsim::test]
async fn uploaded_commits_survive_attrition() {
    survives(Profile::PLAIN).await;
}

/// Multi-daemon attrition with realistic NVMe disk latency and pre-op yields active on every
/// async disk boundary (`host_fs::blocking_async`), exercising task interleavings across disk I/O
/// and slow fsyncs.
#[madsim::test]
async fn uploaded_commits_survive_attrition_with_disk_latency() {
    survives(Profile {
        kept: Kept::peers(3),
        disk_latency: host_fs::faults::Latency::NVME,
        ..Profile::PLAIN
    })
    .await;
}

/// cladefs: doc-34, board 16533: the attrition profile, its cold bucket Cloud Storage's regional
/// bucket over the simulated network, every request a gRPC call of the production client to the
/// simulated GCS, its hosts cut off it at times.
#[madsim::test]
async fn gcs_buckets_keep_what_was_told_over_the_network() {
    survives(Profile::GCS_GRPC).await;
}

/// cladefs: doc-34, board 16533: as [`gcs_buckets_keep_what_was_told_over_the_network`], the cold
/// bucket zonal: its every object appendable, its reads and heads `BidiReadObject`s.
#[madsim::test]
async fn zonal_gcs_buckets_keep_what_was_told() {
    survives(Profile::GCS_GRPC_ZONAL).await;
}

/// cladefs: doc-34, board 16533: the simulated GCS's buckets, regional and zonal, through the
/// production client over the simulated network, faults and all, by calls of the harness's alone:
/// creates, reads, updates, listings and deletes, many at once, every answer as the bucket's
/// semantics say, and a seed's run its seed's alone (the determinism check).
#[madsim::test]
async fn regional_gcs_bucket_calls_answer_over_the_network() {
    gcs_bucket_calls(bucket_cell::gcs_server::Layout::Regional).await;
}

/// cladefs: as [`regional_gcs_bucket_calls_answer_over_the_network`], of a zonal bucket.
#[madsim::test]
async fn zonal_gcs_bucket_calls_answer_over_the_network() {
    gcs_bucket_calls(bucket_cell::gcs_server::Layout::Zonal).await;
}

/// cladefs: the calls of [`regional_gcs_bucket_calls_answer_over_the_network`], to a world of
/// GCS buckets whose cold bucket has `layout`.
async fn gcs_bucket_calls(layout: bucket_cell::gcs_server::Layout) {
    use bucket_cell::bucket::{Bucket as _, PutMode};
    {
        let harness = madsim::runtime::Handle::current()
            .create_node()
            .name(format!("harness {layout:?}"))
            .ip(HARNESS_IP.parse().unwrap())
            .build();
        let called = harness.spawn(async move {
            let world = gcs_world(layout);
            let bucket = world.bucket.clone();
            let keys: Vec<String> = (0..12).map(|n| format!("cells/{n:02}/object")).collect();
            let created = futures::future::join_all(keys.iter().map(|key| {
                let bucket = bucket.clone();
                async move {
                    loop {
                        match bucket.put(key, key.as_bytes().to_vec().into(), PutMode::Create).await
                        {
                            Ok(version) => break Some(version),
                            Err(bucket_cell::bucket::Error::AlreadyExists) => break None,
                            Err(_) => madsim::time::sleep(Duration::from_millis(50)).await,
                        }
                    }
                }
            }))
            .await;
            for (key, version) in keys.iter().zip(created) {
                let read = loop {
                    match bucket.get(key).await {
                        Ok(object) => break object,
                        Err(_) => madsim::time::sleep(Duration::from_millis(50)).await,
                    }
                };
                assert_eq!(read.bytes, key.as_bytes(), "{key}");
                if let Some(version) = version {
                    assert_eq!(read.meta.version, version, "{key}");
                }
            }
        });
        called.await.unwrap();
    }
}

/// cladefs: board 19236: each simulated host owns its own [`ObjectBucket`] client state (`Turns`
/// backoff window, failure counters, ratchet, decoded cache, object-ID allocator), just as real
/// hosts in separate processes do. Cutting one host off GCS so its writes fail repeatedly must not
/// poison another, unpartitioned host's `Turns` throttle or failure counters.
#[madsim::test]
async fn partitioned_host_bucket_failures_do_not_throttle_healthy_host() {
    use bucket_cell::bucket::{Bucket as _, PutMode};
    use bucket_cell::object_bucket::Request;
    let world = gcs_world(bucket_cell::gcs_server::Layout::Zonal);
    world.faults.set(bucket_cell::faults::Odds::NONE);
    // Disable BUGGIFY zombie_hold (up to 8 s per put across ~9 fresh-bucket puts) so the latency
    // bound below isolates cross-host `Turns` throttling instead of random hold rolls.
    bucket_cell::buggify::disable();
    let (nodes, _roots) = hosts(2, &world.bucket);
    let _ended = Ended(nodes.iter().map(|node| node.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let mgr = manager();

    // Wait for both hosts to boot cleanly against the healthy GCS node.
    mgr.spawn(async move {
        let _ = connect(1).await;
        let _ = connect(2).await;
    })
    .await
    .unwrap();

    let h1_node = nodes[0].id();
    let h2_node = nodes[1].id();
    let h1_before = daemon_on(h1_node)
        .expect("host 1 booted")
        .home_bucket()
        .expect("host 1 home bucket")
        .stats()
        .failures(Request::Create);

    // Partition host 2 from GCS and drive 10 failing Create calls on host 2, which pushes host 2's
    // `Turns` window to `limit = 1, failed >= 8` (5 s backoff) and keeps bumping `window.last`.
    let cuts = Cuts::default();
    let _cut = cuts.both_ways(h2_node, world.node);
    let h2_hammer = handle.get_node(h2_node).unwrap().spawn(async move {
        let bucket = current_daemon().expect("host 2 daemon").home_bucket().expect("home bucket");
        for i in 0..10u32 {
            let err = bucket
                .put(&format!("probe/partitioned-{i}"), b"x".as_slice().into(), PutMode::Create)
                .await
                .unwrap_err();
            assert_eq!(err, bucket_cell::bucket::Error::Unavailable);
        }
    });
    h2_hammer.await.unwrap();

    let h1_after = daemon_on(h1_node)
        .expect("host 1 booted")
        .home_bucket()
        .expect("host 1 home bucket")
        .stats()
        .failures(Request::Create);
    assert_eq!(
        h1_after, h1_before,
        "host 2's partitioned Create failures leaked into host 1's ObjectBucket stats/Turns"
    );

    // While host 2 remains partitioned and keeps failing Create calls continuously, host 1 must
    // still create and commit a cell promptly (not wait behind host 2's 5 s `Turns` backoff).
    let h2_keep_failing = handle.get_node(h2_node).unwrap().spawn(async move {
        let bucket = current_daemon().expect("host 2 daemon").home_bucket().expect("home bucket");
        for i in 10..1000u32 {
            let _ = bucket
                .put(&format!("probe/partitioned-{i}"), b"x".as_slice().into(), PutMode::Create)
                .await;
            madsim::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let h1_write = handle.get_node(h1_node).unwrap().spawn(async move {
        let g = guest().await;
        let cell = g.open_new(0, 64 << 20).await.expect("host 1 open_new");
        let seq = g.next_sequence().await.expect("host 1 next_sequence");
        g.write(cladefs::ExtentId { cell, sequence: seq }, 0, &block_of(1, seq))
            .await
            .expect("host 1 write");
        g.commit(cladefs::Commit::Uploaded).await.expect("host 1 commit");
        g.close();
    });
    // Without shared `Turns` backoff or BUGGIFY holds, fresh-bucket setup + open_new + commit
    // takes ~1.5 s (including GCS's 1 s probe rate limit). Under shared `Turns`, host 2's failures
    // stall each of host 1's ~7 Creates by 5 s (>35 s).
    madsim::time::timeout(Duration::from_secs(5), h1_write)
        .await
        .expect("healthy host 1 was stalled by partitioned host 2")
        .unwrap();
    h2_keep_failing.abort();

    // Also verify per-host ObjectBucket handles do not alias the harness's Ratchet.
    let h1_bucket = daemon_on(h1_node).unwrap().home_bucket().unwrap();
    let h2_bucket = daemon_on(h2_node).unwrap().home_bucket().unwrap();
    assert!(
        !std::ptr::eq(
            bucket_cell::Bucket::ratchet(&*h1_bucket),
            bucket_cell::Bucket::ratchet(&*h2_bucket),
        ),
        "host 1 and host 2 must not share one ObjectBucket Ratchet"
    );
}

/// cladefs: board 16307: the attrition profile, the bucket spacing its writes of one key a second
/// apart, as GCS does: every block told uploaded reads back, its writers' and takers' head writes
/// waiting their turns.
#[madsim::test]
async fn uploaded_commits_survive_gcs_write_spacing() {
    survives(Profile::GCS).await;
}

/// TASK-685.7, doc-20: the attrition profile, its writers making versions as they go, as a VM's
/// snapshots do: once the bucket heals, each version, forked, holds every block told uploaded
/// before it was begun.
#[madsim::test]
async fn versions_made_through_attrition_hold_what_came_before() {
    survives(Profile { versions: true, ..Profile::PLAIN }).await;
}

/// TASK-685.7: the attrition profile, its writers freeing blocks told uploaded as they go, versions
/// made among them, the collector passing over the bucket meanwhile and at the end, and writers
/// relocating out of what frees left sparse: every block told uploaded and not freed reads back as written, none
/// freed does, and each version holds what came before it.
#[madsim::test]
async fn frees_and_collection_through_attrition_keep_what_is_live() {
    let profile = Profile { frees: true, versions: true, collector: true, ..Profile::PLAIN };
    survives(profile).await;
}

/// cladefs: board 16564, local_cell::sim's `crashes_anywhere` (doc-7's cases 5 and 6): some seed of
/// [`Profile::COLLECTED`] has a free whose commit a crash lost, which the next writer's history
/// holds not, its block still there ([`Told::unsure`]), and keeps it so, and what is live, to the
/// end ([`workloads::collector::reached`]).
#[test]
fn crashes_needs_a_free_a_crash_lost() {
    let name = test_path(module_path!(), "crashes_needs_a_free_a_crash_lost");
    workloads::collector::reached(&name, Profile::COLLECTED, || {
        FREES_A_CRASH_LOST.load(std::sync::atomic::Ordering::Relaxed)
    });
}

/// TASK-685.7, doc-18: the attrition profile, a base made each round on one host, a version of it
/// forked on another, then the base deleted, as a VM image is deleted under the VMs restored from
/// it, the collector passing meanwhile and at the end: each fork reads the block it inherited.
#[madsim::test]
async fn forks_of_deleted_bases_keep_what_they_inherit() {
    survives(Profile { bases: true, collector: true, ..Profile::PLAIN }).await;
}

/// TASK-685.7: the attrition profile, the hosts peers that are told other peers as they go
/// (SetPeers), each its own list, and a host drained as SIGTERM has it rather than killed, now and
/// then, before it starts again.
#[madsim::test]
async fn uploaded_commits_survive_peer_changes_and_drains() {
    survives(Profile { kept: Kept::peers(3), peers: true, drains: true, ..Profile::PLAIN }).await;
}

/// TASK-685.7: the attrition profile, the hosts' memory and disk limited a while, as the seed
/// says, writes refused past them (ENOMEM, ENOSPC): what was told uploaded reads back once they are
/// lifted.
#[madsim::test]
async fn uploaded_commits_survive_memory_and_disk_pressure() {
    survives(Profile { pressure: true, ..Profile::PLAIN }).await;
}

/// Board 5654: the attrition profile, the hosts' disks failing calls too, as the seed says, each
/// with EIO or ENOSPC before it changes anything: every block told uploaded reads back as written
/// once the bucket and the disks heal.
#[madsim::test]
async fn uploaded_commits_survive_disk_faults() {
    survives(Profile { disk: true, ..Profile::PLAIN }).await;
}

/// TASK-685.7, doc-24: FoundationDB's swarm: each seed its own mix of the profiles' families,
/// drawn as it says ([`Profile::swarm`]), so that a seed tries what no named profile puts
/// together.
#[madsim::test]
async fn swarms_of_faults_keep_what_was_told() {
    survives(Profile::swarm()).await;
}

/// Runs `profile`'s attrition, as [`attrition`] does, and fails on what it lost.
async fn survives(profile: Profile) {
    if let Err(lost) = attrition(profile).await {
        panic!("{lost}");
    }
}

/// How many seeds a search runs at most, unless it says, before it says its rule is not needed.
const SEARCHED: u64 = 2000;

/// TASK-685.6, TASK-685.7: a test that a rule of the protocol is needed: that one
/// of `$seeds` seeds ([`SEARCHED`] unless given) of `$profile`'s attrition, the rule off, loses
/// what a guest was told (FoundationDB's negative tests). Each seed in a process of its own
/// ([`needed`]).
macro_rules! needs {
    ($name:ident, $rule:ident, $profile:expr) => {
        needs!($name, $rule, $profile, SEARCHED);
    };
    ($name:ident, $rule:ident, $profile:expr, $seeds:expr) => {
        // Board 14565: named as a search, which scripts/madsim-seeds.py and scripts/test.sh run
        // once, not at every seed as they run the rest (`_needs_`).
        const _: () = assert!(
            crate::names_a_search(stringify!($name)),
            "a rule search's name holds `_needs_`"
        );
        #[test]
        fn $name() {
            let off = || {
                bucket_cell::set_rules(bucket_cell::Rules {
                    $rule: false,
                    ..bucket_cell::Rules::ALL
                })
            };
            crate::needed(
                &crate::test_path(module_path!(), stringify!($name)),
                off,
                $profile,
                $seeds,
                |_| true,
            );
        }
    };
}

/// cladefs: board 14567: a test that a rule of the protocol keeps the bucket from holding for ever
/// what no pass collects, as [`needs`] has a rule needed: that one of [`SEARCHED`] seeds of
/// `$profile`, the rule off, leaves a reference behind once the last sweeps are done, garbage no
/// pass retires (local_cell::sim's `test_leaks!`). Only that loss counts: another, of a rule left
/// on, finds nothing of this one's.
macro_rules! leaks {
    ($name:ident, $rule:ident, $profile:expr) => {
        const _: () = assert!(
            crate::names_a_search(stringify!($name)),
            "a rule search's name holds `_needs_`"
        );
        #[test]
        fn $name() {
            let off = || {
                bucket_cell::set_rules(bucket_cell::Rules {
                    $rule: false,
                    ..bucket_cell::Rules::ALL
                })
            };
            crate::needed(
                &crate::test_path(module_path!(), stringify!($name)),
                off,
                $profile,
                SEARCHED,
                |lost| lost.contains("left garbage") && lost.contains("/refs/"),
            );
        }
    };
}

/// Whether `name` is a rule search's, holding `_needs_`, as scripts/madsim-seeds.py tells them from
/// the tests it runs at every seed (board 14565): a search named otherwise ran its 2,000 seeds at
/// each.
const fn names_a_search(name: &str) -> bool {
    let (name, needle) = (name.as_bytes(), b"_needs_");
    let mut at = 0;
    while at + needle.len() <= name.len() {
        let mut matched = 0;
        while matched < needle.len() && name[at + matched] == needle[matched] {
            matched += 1;
        }
        if matched == needle.len() {
            return true;
        }
        at += 1;
    }
    false
}

/// The name libtest gives the test `name` of the module `module` (`module_path!()`): its path past
/// the crate's, as `--exact` takes it, so that a search in a workload family's module runs its own
/// test again for each seed (board 14565).
fn test_path(module: &str, name: &str) -> String {
    match module.split_once("::") {
        Some((_, within)) => format!("{within}::{name}"),
        None => name.to_owned(),
    }
}

/// The seed a search's process runs alone, as [`needed`] starts it.
const SEARCH_SEED: &str = "CLADEFS_MADSIM_SEARCH_SEED";

/// What a search's process says on its standard output before what its seed lost, on a line.
const LOST: &str = "cladefs-madsim-search lost: ";

/// How long a search's seed may take, in real time, before its process is killed, as having found
/// nothing: a seed runs in a second or so, but a rule off may have it never end.
const SEARCH_SEED_TIME: Duration = Duration::from_secs(120);

/// Runs `seed` of the search `name` in a process of `binary`'s own: what it said on its standard
/// output; nothing if it ran past `within`, in real time.
fn searched(binary: &Path, name: &str, seed: u64, within: Duration) -> Option<String> {
    use std::io::Read as _;
    let mut child = std::process::Command::new(binary)
        .args(["--exact", name, "--include-ignored", "--nocapture", "--test-threads", "1"])
        .env(SEARCH_SEED, seed.to_string())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let reading = std::thread::spawn(move || {
        let mut said = String::new();
        let _ = stdout.read_to_string(&mut said);
        said
    });
    let deadline = std::time::Instant::now() + within;
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            eprintln!("seed {seed} of {name} ran past {within:?}: killed");
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(reading.join().unwrap())
}

/// The search `name`: runs seeds 1 to `seeds` of `profile`'s attrition, the rules `off` turns off,
/// until one loses what a guest was told, as `finds` says of the loss (cladefs: a leak's search
/// counts its garbage alone, board 14567); failing if none does. Each seed in a process of its own,
/// this test's binary started again for it (`SEARCH_SEED`), as scripts/test.sh runs each seed:
/// what a simulation's hosts held, leaked as their node-local values are, stays in its process
/// (board 2890), which thousands of seeds in one would fill. A seed that panics finds nothing: the
/// search asks for the checker's finding, not for a failure of any kind.
fn needed(name: &str, off: fn(), profile: Profile, seeds: u64, finds: fn(&str) -> bool) {
    if let Ok(seed) = std::env::var(SEARCH_SEED) {
        off();
        let seed = seed.parse().expect("a search's seed is a number");
        let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(attrition(profile))
        }));
        // What the code did that none may, though the run went on to panic after.
        match (bucket_cell::buggify::violations().into_iter().next(), run) {
            (Some(lost), _) | (None, Ok(Err(lost))) => println!("{LOST}{lost}"),
            (None, Ok(Ok(()))) => {}
            (None, Err(panic)) => std::panic::resume_unwind(panic),
        }
        return;
    }
    let binary = std::env::current_exe().unwrap();
    let found = (1..=seeds).find_map(|seed| {
        let said = searched(&binary, name, seed, SEARCH_SEED_TIME)?;
        // Where in its line: libtest's own `test NAME ... ` comes before it there.
        let (_, lost) = said.split_once(LOST)?;
        let lost = lost.lines().next().unwrap_or_default();
        finds(lost).then(|| (seed, lost.to_owned()))
    });
    let (seed, lost) =
        found.unwrap_or_else(|| panic!("no seed of {seeds} of {profile:?} lost what it was told"));
    eprintln!("seed {seed} lost: {lost}");
}

// The searches that find their rule needed within [`SEARCHED`] seeds (2026-11-21, 2000 seeds of
// each rule's profile, each rule of bucket_cell::Rules and of local_cell::Rules that the profiles
// reach, board 2830). The rest of bucket_cell::Rules found none: local_cell::sim's searches find
// each, its steps aimed at the protocol's races with 20,000 seeds, where a full-stack seed reaches
// them seldom. local_cell::Rules' framings, flushes and frees found none either; its writes' rules
// are a writer's racing its own commits, which one simulated guest,
// its requests one at a time, never does: Shuttle's searches find those (tests/shuttle).
//
// Board 14493 (2026-11-27), the bucket's requests ordered by the seed of all waiting, as
// local_cell::sim's are, rather than each delayed up to 50 ms: the same four found
// (head_swap at seed 3, collector_epochs 3, references 1, references_relisted 171), and none of the
// other 19 of bucket_cell::Rules but the fast WAL's in 2,000 seeds each
// (scripts/madsim-rule-searches.sh). What local_cell::sim reaches that this world doesn't is its
// steps, not its bucket's order: stale writers checkpointing late, stale deletes, twin restores,
// versions dropped while forked. A seed here costs 0.3 s (plain) to 0.8 s (collected), against
// local_cell::sim's 0.15 s.
//
// A zombie writer, acknowledging without verifying the taking record via GET, tells blocks
// uploaded after a later taker froze the cell, so those blocks are lost.
needs!(attrition_needs_head_swaps, head_swap, Profile::PLAIN);
// The collector deletes, of a live cell, objects of the head's epoch it may yet name.
needs!(collection_needs_epochs, collector_epochs, Profile::COLLECTED);
// `candidates_first` has no search since a head is one object (doc-27 step 4): its search found
// what a writer made between a pass's reads deleted only through a head's slots, read one by one,
// and a pass reading one head reads it whole. spec_models::bucket's NoCandidatesFirst shows it needed.
// A fork of a version, its base deleted, without a reference its base's passes keep it by.
needs!(forking_needs_references, references, Profile::BASES);
// A pass lists its cell's references with its candidates, missing a fork's made since. Linux's
// alone: none of CI's 2000 macOS seeds finds it since 975a7dc7e (board 6866).
#[cfg(not(target_os = "macos"))]
needs!(forking_needs_references_relisted, references_relisted, Profile::BASES);

/// Board 14493: the search of the rule `CLADEFS_MADSIM_RULE` names (a field of
/// `bucket_cell::Rules`) over `CLADEFS_MADSIM_SEEDS` seeds ([`SEARCHED`] unless said) of the profile
/// `CLADEFS_MADSIM_PROFILE` names (`plain`, `collected`, `bases`, `gcs`, or a workload family's): what measures which of the
/// protocol's rules this world finds, beside its fixed searches, as local_cell::sim's find them all.
#[test]
#[ignore = "measures the search of a rule named in its environment (board 14493)"]
fn search_named_rule() {
    fn var(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|value| !value.is_empty())
    }
    fn off() {
        let name = var("CLADEFS_MADSIM_RULE").expect("CLADEFS_MADSIM_RULE names a rule");
        let mut rules = bucket_cell::Rules::ALL;
        assert!(rules.turn_off(&name), "no rule {name}");
        bucket_cell::set_rules(rules);
    }
    let profile = match var("CLADEFS_MADSIM_PROFILE").as_deref().unwrap_or("plain") {
        "plain" => Profile::PLAIN,
        "collected" => Profile::COLLECTED,
        "bases" => Profile::BASES,
        "gcs" => Profile::GCS,
        "gcs_grpc" => Profile::GCS_GRPC,
        "gcs_grpc_zonal" => Profile::GCS_GRPC_ZONAL,
        "zombies" => workloads::zombies::ZOMBIES,
        "recreated" => workloads::zombies::RECREATED,
        "stale" => workloads::stale::STALE,
        "late" => workloads::stale::LATE,
        "forks" => workloads::forks::FORKS,
        "freed" => workloads::forks::FREED,
        "collector_dies" => workloads::collector::COLLECTOR_DIES,
        "collector_dies_forking" => workloads::collector::COLLECTOR_DIES_FORKING,
        "collector_dies_abandoning" => workloads::collector::COLLECTOR_DIES_ABANDONING,
        "forked_late" => workloads::forks::FORKED_LATE,
        "abandoning" => workloads::forks::ABANDONING,
        "cutting" => workloads::forks::CUTTING,
        other => panic!("no profile {other}"),
    };
    let seeds = var("CLADEFS_MADSIM_SEEDS").map_or(SEARCHED, |seeds| seeds.parse().unwrap());
    needed("search_named_rule", off, profile, seeds, |_| true);
}

/// How a profile cuts its hosts off the network a while, at each round, as the seed says (doc-24,
/// FoundationDB's partitions and swizzle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Net {
    /// Never.
    Whole,
    /// A host cut off both ways: its links' packets lost, either way.
    Cut,
    /// A host's packets lost one way: it hears but is not heard, or is heard but hears not.
    OneWay,
    /// FoundationDB's swizzle: links between the nodes cut one after another, then mended one
    /// after another in another order, the network's shape shifting as it goes.
    Shifting,
}

/// What an attrition run does beside its writers, its kills and the bucket's faults: its fault
/// families (doc-24, TASK-685.7).
#[derive(Clone, Copy, Debug)]
struct Profile {
    /// What its hosts keep.
    kept: Kept,
    /// How its hosts are cut off the network.
    net: Net,
    /// Whether the network loses and delays packets throughout, which TCP's streams stall on as
    /// they are sent again.
    loss: bool,
    /// Whether writers make versions, each forked once the bucket heals, and read there.
    versions: bool,
    /// Whether the hosts' disks fail calls, as the seed says, once the cell is made, until the
    /// bucket heals ([`DISK_FAULTS`], board 5654).
    disk: bool,
    /// Whether the hosts, peers, are told other peers between rounds, each its own list
    /// (SetPeers, TASK-406.2).
    peers: bool,
    /// Whether a host killed is drained first, now and then, as SIGTERM has it (TASK-141.4).
    drains: bool,
    /// Whether writers free blocks told uploaded ([`free_one`]).
    frees: bool,
    /// Whether a base is made each round, a version of it forked on another host, then deleted
    /// ([`base_round`]): each fork read at the end.
    bases: bool,
    /// Whether the collector passes over the bucket meanwhile, and twice once the bucket heals
    /// ([`collect_pass`]).
    collector: bool,
    /// Whether a host's memory and disk are limited a while at each round, as the seed says
    /// ([`press`]).
    pressure: bool,
    /// cladefs: whether a host killed may lose its disk, as the seed says, as a host replaced does
    /// (`host_fs::lose`): what was uploaded survives it.
    lose: bool,
    /// cladefs: the workload families ported from local_cell::sim (AGENTS.md, one simulator; boards
    /// 14565-14568), each in its module of `workloads`: zombie requests landing late and the
    /// takeovers they race (`workloads::zombies`).
    zombies: bool,
    /// Writers and placements cut off running on unaware: late checkpoints, stale deletes, takes
    /// back with old tokens (`workloads::stale`).
    stale: bool,
    /// Versions cut, dropped and forked racing each other: twin restores, forks interrupted, bases
    /// deleted under live forks (`workloads::forks`).
    forks: bool,
    /// The collector killed midway through its passes, and relocations (`workloads::collector`).
    collector_dies: bool,
    /// Writer inline cleanup racing version readers and read-only opens (`workloads::cleanup`).
    cleanup: bool,
    /// cladefs: whether writers write a large extent now and then ([`Told::large`]), an object of
    /// its own uploaded ahead of the segment naming it, which a pass may list first.
    large: bool,
    /// cladefs: whether the bucket spaces its writes of one key as GCS does, a second apart
    /// ([`world_spaced`], board 16307), so that what waits for it shows in simulated time.
    gcs: bool,
    /// cladefs: whether its bucket is Cloud Storage's, of this layout, over the simulated network
    /// ([`gcs_world`], doc-34).
    grpc_gcs: Option<bucket_cell::gcs_server::Layout>,
    /// Simulated per-op disk latency for async disk scopes (`host_fs::blocking_async`).
    disk_latency: host_fs::faults::Latency,
}

impl Profile {
    /// Hosts keeping nothing more, whole, making no versions: the bucket's faults and the kills
    /// alone.
    const PLAIN: Self = Self {
        kept: Kept::NONE,
        net: Net::Whole,
        loss: false,
        versions: false,
        disk: false,
        peers: false,
        drains: false,
        frees: false,
        bases: false,
        collector: false,
        pressure: false,
        lose: false,
        zombies: false,
        stale: false,
        forks: false,
        collector_dies: false,
        cleanup: false,
        large: false,
        gcs: false,
        grpc_gcs: None,
        disk_latency: host_fs::faults::Latency::NONE,
    };

    /// cladefs: the bucket spacing its writes of one key as GCS does (board 16307): every rule of
    /// the protocol holds as its writes wait their turns, the takes' and the writers' alike.
    const GCS: Self = Self { gcs: true, ..Self::PLAIN };

    /// cladefs: the attrition profile, its cold bucket Cloud Storage's regional bucket (doc-34).
    const GCS_GRPC: Self = Self {
        grpc_gcs: Some(bucket_cell::gcs_server::Layout::Regional),
        lose: true,
        ..Self::PLAIN
    };

    /// cladefs: [`Profile::GCS_GRPC`], its cold bucket zonal.
    const GCS_GRPC_ZONAL: Self =
        Self { grpc_gcs: Some(bucket_cell::gcs_server::Layout::Zonal), lose: true, ..Self::PLAIN };

    /// What the collector's rules need: frees leaving objects sparse, which writers relocate out
    /// of, versions it keeps, and passes meanwhile and at the end.
    const COLLECTED: Self = Self { frees: true, versions: true, collector: true, ..Self::PLAIN };

    /// What forks' and references' rules need: bases forked and deleted, collected.
    const BASES: Self = Self { bases: true, collector: true, ..Self::PLAIN };

    /// FoundationDB's swarm (doc-24, its `addFailureInjection`): each family on or off as the
    /// simulation's seed says, its hosts plain or peers, so that each seed runs its own mix.
    /// Families that need peers only with them.
    fn swarm() -> Self {
        use madsim::rand::Rng as _;
        let mut rng = madsim::rand::thread_rng();
        let kept = match rng.gen_range(0..2) {
            0 => Kept::NONE,
            _ => Kept::peers(3),
        };
        let net = match rng.gen_range(0..4) {
            0 => Net::Whole,
            1 => Net::Cut,
            2 => Net::OneWay,
            _ => Net::Shifting,
        };
        let profile = Self {
            kept,
            net,
            loss: rng.gen_bool(0.3),
            versions: rng.gen_bool(0.5),
            disk: rng.gen_bool(0.3),
            peers: kept.peers.is_some() && rng.gen_bool(0.5),
            drains: rng.gen_bool(0.3),
            frees: rng.gen_bool(0.5),
            bases: rng.gen_bool(0.3),
            collector: rng.gen_bool(0.5),
            pressure: rng.gen_bool(0.3),
            lose: rng.gen_bool(0.3),
            zombies: rng.gen_bool(0.3),
            stale: rng.gen_bool(0.3),
            forks: rng.gen_bool(0.3),
            collector_dies: rng.gen_bool(0.3),
            gcs: rng.gen_bool(0.3),
            // New draws go at the end so earlier seeds keep their draws before them.
            large: rng.gen_bool(0.3),
            disk_latency: if rng.gen_bool(0.3) {
                host_fs::faults::Latency::NVME
            } else {
                host_fs::faults::Latency::NONE
            },
            cleanup: rng.gen_bool(0.3),
            grpc_gcs: match rng.gen_range(0..10) {
                0 => Some(bucket_cell::gcs_server::Layout::Regional),
                1 => Some(bucket_cell::gcs_server::Layout::Zonal),
                _ => None,
            },
        };
        eprintln!("swarm: {profile:?}");
        profile
    }
}

/// Reads the blocks of `told`, `extent_cell`'s, in `opened_cell` on this host, which a guest opens,
/// and those of `freed`: those of `told` lost, or read other than they were written, and those of
/// `freed` read as they were written, by their sequences.
async fn lost_in(
    opened_cell: u64,
    extent_cell: u64,
    told: Blocks,
    freed: Blocks,
) -> Result<Vec<u64>, String> {
    let guest = guest().await;
    // cladefs: a cell that does not open lost what it was told (board 14567): said, not a panic.
    if let Err(errno) = guest.open_cell(cladefs::CellId { tenant: 0, id: opened_cell }).await {
        return Err(format!("cell {opened_cell} did not open to be read: {errno:?}"));
    }
    let mut lost = Vec::new();
    for (&sequence, block) in &told {
        let extent = cladefs::ExtentId { cell: extent_cell, sequence };
        if guest.read(extent, 0, 4096).await.as_ref().ok() != Some(block) {
            lost.push(sequence);
        }
    }
    for (&sequence, block) in &freed {
        let extent = cladefs::ExtentId { cell: extent_cell, sequence };
        if guest.read(extent, 0, 4096).await.as_ref().ok() == Some(block) {
            lost.push(sequence);
        }
    }
    guest.close();
    Ok(lost)
}

/// cladefs: of `blocks`, those the cell `cell` answers other than as no extent (`ENOENT`), by
/// their sequences; or why it didn't open ([`Told::absent`]).
async fn there_in(cell: u64, blocks: Blocks) -> Result<Vec<u64>, String> {
    let guest = guest().await;
    if let Err(errno) = guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await {
        return Err(format!("cell {cell} did not open to be read: {errno:?}"));
    }
    let mut there = Vec::new();
    for &sequence in blocks.keys() {
        let extent = cladefs::ExtentId { cell, sequence };
        if !matches!(guest.read(extent, 0, 4096).await, Err(cladefs::Errno::ENOENT)) {
            there.push(sequence);
        }
    }
    guest.close();
    Ok(there)
}

/// Forks version `version` of `cell` on host `host`, as the VM manager does, trying again while
/// the bucket refuses: returns the forked cell's ID.
async fn fork_version(host: u8, cell: u64, version: u64) -> Result<u64, String> {
    let mut daemon = connect(host).await;
    let forking = ForkCellRequest { version, cell, ..ForkCellRequest::default() };
    for _ in 0..200 {
        match daemon.fork_cell(forking.clone()).await {
            Ok(forked) => return Ok(forked.into_inner().cell),
            // cladefs: refused for a loss, as a version gone: what a rule search finds (board
            // 14567), not a panic, which it counts as none.
            Err(status) if a_loss(status.message()) => {
                return Err(format!("host {host} forking version {version}: {}", status.message()));
            }
            Err(status) => {
                eprintln!(
                    "host {host} forking version {version}: {:?} {}",
                    status.code(),
                    status.message()
                );
                madsim::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    Err(format!("host {host} never forked version {version} of cell {cell}"))
}

/// A fork of a base's version, the base deleted since: where it is, and what it inherits.
struct Inherited {
    /// The host its cell is on.
    host: usize,
    /// Its cell ID there.
    cell: u64,
    /// Its base's cell, whose extent it inherits.
    base: u64,
    /// The block that extent holds.
    block: Vec<u8>,
}

/// Bases' round `round` (doc-18, doc-20): on host `source`'s node `node`, a base made, a block
/// committed uploaded, a version made of it, uploaded; that version forked on host `target`; then
/// the base deleted, its version with it but for what the fork inherits, as a VM image is deleted
/// under the VMs restored from it. The fork, if it was told made and synced: the base's deletion
/// may fail, which leaves the base as it was.
async fn base_round(
    round: u64,
    node: madsim::runtime::NodeHandle,
    manager: &madsim::runtime::NodeHandle,
    source: u8,
    (target, target_node, disk_faults): (u8, madsim::task::NodeId, bool),
) -> Result<Option<Inherited>, String> {
    use cladefs::cladefsd::control::proto::DeleteCellRequest;
    let block = block_of(1000 + round, 1);
    let written = block.clone();
    let made = node.spawn(async move {
        let guest = guest().await;
        let cell = guest.open_new(0, 64 << 20).await.ok()?;
        let extent = cladefs::ExtentId { cell, sequence: 1 };
        guest.write(extent, 0, &written).await.ok()?;
        guest.commit(cladefs::Commit::Uploaded).await.ok()?;
        let version = guest.make_version().await.ok()?;
        guest.close();
        Some((cell, version))
    });
    // Its host killed as it made it, by a workload family's step (`workloads`): none made.
    let made = made.await.unwrap_or_else(|killed| {
        log::info!("round {round}: a base's host died as it made it: {killed}");
        None
    });
    let Some((cell, version)) = made else {
        log::info!("round {round}: a base not made");
        return Ok(None);
    };
    let losses = host_fs::losses(target_node);
    let forked = manager.spawn(async move {
        let syncing = || async move {
            connect(source).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await
        };
        calling(source, syncing).await?;
        let child = calling(target, || {
            let request = ForkCellRequest { version, cell, ..Default::default() };
            async move { connect(target).await.fork_cell(request).await }
        })
        .await?
        .into_inner()
        .cell;
        // Its fork made, synced, before the base is deleted: a fork's protocol runs after ForkCell
        // answers, and one whose version goes first gives its child up (doc-33, board 16380),
        // which the forks family's bases race; here, the fork whose reference stands keeps what
        // it inherits.
        let synced = || async move {
            connect(target).await.sync_cell(SyncCellRequest { tenant: 0, cell: child }).await
        };
        if let Err(errno) = sync_fork(target, disk_faults, synced).await {
            return Ok(Err((child, errno)));
        }
        let deleting = || async move {
            connect(source).await.delete_cell(DeleteCellRequest { tenant: 0, cell }).await
        };
        if let Err(errno) = calling(source, deleting).await {
            log::info!("round {round}: base {cell} not deleted: {errno:?}");
        }
        Ok::<_, cladefs::Errno>(Ok(child))
    });
    let child = match forked.await {
        Ok(Ok(Ok(child))) => child,
        // Lost with its host's disk since it was told made (`ENOENT`): as a fork never made. Its
        // base not deleted yet, nothing gives it up: any other refusal, or a loss with its host's
        // disk kept, its daemon started again on it or not, is a finding (hotbed review 710 #4411,
        // review 712 #4414; board 18522: a boot resumes the making).
        Ok(Ok(Err((child, cladefs::Errno::ENOENT)))) if host_fs::losses(target_node) > losses => {
            log::info!("round {round}: base {cell}'s fork {child}, told made, lost with its disk");
            return Ok(None);
        }
        Ok(Ok(Err((child, errno)))) => {
            return Err(format!(
                "round {round}: base {cell}'s fork {child}, told made, synced not: {errno:?}"
            ));
        }
        Ok(Err(errno)) => {
            log::info!("round {round}: base {cell}'s version not forked: {errno:?}");
            return Ok(None);
        }
        // Its node killed by a workload family's step (`workloads`) as it forked.
        Err(killed) => {
            log::info!("round {round}: base {cell}'s fork's node died: {killed}");
            return Ok(None);
        }
    };
    Ok(Some(Inherited { host: usize::from(target) - 1, cell: child, base: cell, block }))
}

/// The collector's node, which passes over the hosts' bucket, `bucket`, as `cladefs-gc` does, under
/// the hosts' KMS: its environment a host's, as far as the bucket goes, which the KMS keeps
/// tenants' KEKs in.
fn collector(bucket: &Arc<ObjectBucket>) -> madsim::runtime::NodeHandle {
    let bucket = bucket.clone();
    node_local::build_node(
        |b| b.name("collector").ip("10.0.0.101".parse().unwrap()),
        move || {
            let bucket = bucket.clone();
            async move {
                // A host's token the daemon's bucket asks for, which no placement of the hosts' is.
                let vars = [
                    ("CLADEFSD_BUCKET", "memory:///cells".to_owned()),
                    ("CLADEFSD_TOKEN", "1000".to_owned()),
                    ("CLADEFS_MASTER_KEY", master_key()),
                ];
                node_local::env::set_vars(vars);
                let daemon = cladefs::cladefsd::Daemon::new();
                daemon.use_bucket(bucket);
                std::future::pending::<()>().await;
            }
        },
    )
}

/// A pass of the collector over `bucket`, as `holder`, which no other pass is: what it did,
/// logged. It holds no key (doc-27).
async fn collect_pass(bucket: &ObjectBucket, holder: u64) {
    let mut collector = bucket_cell::collector::Collector::new();
    match collector.collect(bucket, holder).await {
        Ok(report) => log::info!("collector pass {holder}: {report:?}"),
        Err(err) => log::info!("collector pass {holder}: {err:?}"),
    }
}

/// Limits host `host`'s memory and disk, as the seed says, through `manager`, as a host short of
/// both does (SetMemoryLimit, ShrinkMemory, SetDiskLimit), then lifts the limits a while after:
/// the task that does, which the heal aborts.
fn press(manager: &madsim::runtime::NodeHandle, host: u8) -> madsim::task::JoinHandle<()> {
    use cladefs::cladefsd::control::proto::{
        SetDiskLimitRequest, SetMemoryLimitRequest, ShrinkMemoryRequest,
    };
    use madsim::rand::Rng as _;
    let mut rng = madsim::rand::thread_rng();
    let memory = (2u64 << 20) << rng.gen_range(0..5);
    let disk = 1u64 << rng.gen_range(16..27);
    let lifted = Duration::from_millis(rng.gen_range(0..4000));
    manager.spawn(async move {
        let Ok(mut daemon) = cladefs::cladefsd::control::connect(control(host)).await else {
            return;
        };
        let memory = SetMemoryLimitRequest { tenant: None, bytes: Some(memory) };
        let shrunk = ShrinkMemoryRequest { tenant: None, target_bytes: 0 };
        let pressed = async {
            daemon.set_memory_limit(memory).await?;
            daemon.shrink_memory(shrunk).await?;
            daemon.set_disk_limit(SetDiskLimitRequest { tenant: None, bytes: Some(disk) }).await
        }
        .await;
        log::info!("host {host}: limited: {:?}", pressed.map(drop));
        madsim::time::sleep(lifted).await;
        log::info!("host {host}: limits lifted: {:?}", lift(&mut daemon).await);
    })
}

/// Lifts the limits of the host whose control API `daemon` calls ([`press`]).
async fn lift(
    daemon: &mut cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient<
        tonic::transport::Channel,
    >,
) -> Result<(), tonic::Status> {
    use cladefs::cladefsd::control::proto::{SetDiskLimitRequest, SetMemoryLimitRequest};
    daemon.set_memory_limit(SetMemoryLimitRequest { tenant: None, bytes: None }).await?;
    daemon.set_disk_limit(SetDiskLimitRequest { tenant: None, bytes: None }).await?;
    Ok(())
}

/// Shuffles `items` as the seed says.
fn shuffled<T>(mut items: Vec<T>) -> Vec<T> {
    use madsim::rand::seq::SliceRandom as _;
    items.shuffle(&mut madsim::rand::thread_rng());
    items
}

/// Cuts `nodes` off the network a while as `net` says, as the seed says, through the run's `cuts`:
/// the task that mends it, which the heal aborts, if any.
fn partition(
    net: Net,
    nodes: &[madsim::task::NodeId],
    cuts: &Cuts,
) -> Option<madsim::task::JoinHandle<()>> {
    use madsim::rand::Rng as _;
    let mut rng = madsim::rand::thread_rng();
    let cut = nodes[rng.gen_range(0..nodes.len())];
    let mended = Duration::from_millis(rng.gen_range(0..4000));
    let held = match net {
        Net::Whole => return None,
        Net::Cut => cuts.node(cut),
        Net::OneWay if rng.gen_bool(0.5) => cuts.node_in(cut),
        Net::OneWay => cuts.node_out(cut),
        Net::Shifting => {
            let links: Vec<_> = (nodes.iter())
                .flat_map(|&from| nodes.iter().map(move |&to| (from, to)))
                .filter(|(from, to)| from != to)
                .collect();
            let mut links = shuffled(links);
            links.truncate(rng.gen_range(1..=links.len() / 2));
            let cuts = cuts.clone();
            return Some(madsim::task::spawn(async move {
                let step = || Duration::from_millis(madsim::rand::thread_rng().gen_range(0..500));
                let mut held = Vec::with_capacity(links.len());
                for &(from, to) in &links {
                    madsim::time::sleep(step()).await;
                    held.push(cuts.link(from, to));
                }
                madsim::time::sleep(mended).await;
                for link in shuffled(held) {
                    madsim::time::sleep(step()).await;
                    drop(link);
                }
            }));
        }
    };
    Some(madsim::task::spawn(async move {
        madsim::time::sleep(mended).await;
        drop(held);
    }))
}

/// Has each of hosts 1 to `count` told other peers, each its own list, as the seed says, through
/// `manager` (SetPeers): the tasks that do, which the heal aborts.
fn reshuffle_peers(
    manager: &madsim::runtime::NodeHandle,
    count: u8,
) -> Vec<madsim::task::JoinHandle<()>> {
    use cladefs::cladefsd::control::proto::SetPeersRequest;
    use madsim::rand::Rng as _;
    (1..=count)
        .map(|host| {
            let mut addresses = shuffled((1..=count).map(|of| peer(of).to_string()).collect());
            addresses.truncate(madsim::rand::thread_rng().gen_range(1..=addresses.len()));
            manager.spawn(async move {
                let Ok(mut daemon) = cladefs::cladefsd::control::connect(control(host)).await
                else {
                    return;
                };
                let told = daemon.set_peers(SetPeersRequest {
                    addresses: addresses.clone(),
                    ..SetPeersRequest::default()
                });
                log::info!("host {host}: peers {addresses:?}: {:?}", told.await.map(drop));
            })
        })
        .collect()
}

/// The placement token the attrition's round `round` takes its cell at, and its last take at its
/// rounds' count: above every host's own, which each boots with (`CLADEFSD_TOKEN`).
fn token_of(round: u64) -> u64 {
    round + 10
}

/// cladefs: the hosts of a run, killed as it ends, however it ends, as a host's processes die at
/// once (board 14567): what their daemons had under way, a guest's cell still closing among it, goes
/// as a killed process's does, rather than be dropped by the simulation's end on nodes that live,
/// which an open cell dropped open refuses (`OpenCell`'s drop).
struct Ended(Vec<madsim::task::NodeId>);

impl Drop for Ended {
    fn drop(&mut self) {
        for &node in &self.0 {
            // Kill first (marking killing before `Handle::kill` clears paused tasks, review 698
            // #4339) so `OpenCell`/`Uploader`/`LocalCell` dropped by `forget_daemon` see the node
            // as gone rather than alive, then clear host harness tables for subsequent runs.
            node_local::kill_now(node);
            forget_daemon(node);
            unfence_host(node);
        }
    }
}

/// The attrition profile, as [`uploaded_commits_survive_attrition`] says, as `profile` says: what
/// was lost, if anything.
async fn attrition(profile: Profile) -> Result<(), String> {
    // cladefs: a world of GCS buckets has its harness call them over the network as its hosts
    // do: from a node of its own, with an address, the main node having none (doc-34).
    if profile.grpc_gcs.is_some() {
        let harness = madsim::runtime::Handle::current()
            .create_node()
            .name("harness")
            .ip(HARNESS_IP.parse().unwrap())
            .build();
        return harness.spawn(attrition_of(profile)).await.unwrap();
    }
    attrition_of(profile).await
}

/// [`attrition`], on the node it runs on.
async fn attrition_of(profile: Profile) -> Result<(), String> {
    struct ResetLatency(bool);
    impl Drop for ResetLatency {
        fn drop(&mut self) {
            if self.0 {
                host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
            }
        }
    }
    struct ResetCrashCut;
    impl Drop for ResetCrashCut {
        fn drop(&mut self) {
            host_fs::faults::set_crash_cut(host_fs::faults::CrashCut::NONE);
        }
    }
    let _reset_latency = if profile.disk_latency != host_fs::faults::Latency::NONE {
        host_fs::faults::set_latency(profile.disk_latency);
        ResetLatency(true)
    } else {
        ResetLatency(false)
    };
    let _reset_crash_cut = ResetCrashCut;
    use madsim::rand::Rng as _;
    const ROUNDS: u64 = 5;
    const WRITES: u64 = 6;
    let Profile { kept, net, loss, versions, disk, peers, drains, frees, bases, .. } = profile;
    let (bucket, faults, gcs) = match profile.grpc_gcs {
        Some(layout) => {
            let world = gcs_world(layout);
            (world.bucket.clone(), world.faults.clone(), Some(world))
        }
        None => {
            let spacing = if profile.gcs { GCS_REWRITE_EVERY } else { Duration::ZERO };
            let (bucket, faults, _) = world_spaced(spacing);
            (bucket, faults, None)
        }
    };
    let (nodes, _roots) = hosts_keeping(3, &bucket, kept);
    let _ended = Ended(nodes.iter().map(|node| node.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let bursts = profile.collector_dies;
    let told = Arc::new(Told {
        versioning: versions,
        freeing: frees,
        bursts,
        large: profile.large,
        ..Told::default()
    });
    let manager = manager();
    let mut cell = None;
    // A host's node as it is now: one started again is a node anew, which a handle of the one
    // killed spawns nothing on.
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    // Hosts killed, started again before the next round, a while after, as the seed says.
    let mut killed: Vec<madsim::runtime::NodeHandle> = Vec::new();
    let restart = |killed: Vec<madsim::runtime::NodeHandle>| async move {
        if killed.is_empty() {
            return;
        }
        let after = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..5000));
        madsim::time::sleep(after).await;
        for node in killed {
            node_local::restart(node.id()).await;
        }
    };
    // The collector's passes meanwhile, each its own holder: often, so that passes straddle the
    // writers' commits, as the races its rules close need (`collection_needs_epochs`);
    // a pass compacting nothing is short (doc-27).
    let collector = profile.collector.then(|| collector(&bucket));
    let passes = collector.as_ref().map(|collector| {
        let collector_ratchet = Arc::new(
            formats::Ratchet::from_gates(bucket_cell::Bucket::ratchet(&*bucket).snapshot())
                .expect("valid test bucket ratchet"),
        );
        let bucket = Arc::new(
            bucket.isolated_for_host(collector_ratchet, bucket_cell::bucket::Stopping::default()),
        );
        collector.spawn(async move {
            for holder in 1..=u64::MAX {
                let after = madsim::rand::thread_rng().gen_range(100..1000);
                madsim::time::sleep(Duration::from_millis(after)).await;
                collect_pass(&bucket, holder).await;
            }
        })
    });
    // The tasks that cut, limit or reconfigure hosts a while, which the heal aborts; and the
    // families' kills and starts again, which it waits for.
    let mut meanwhile: Vec<madsim::task::JoinHandle<()>> = Vec::new();
    let restarts = Arc::new(workloads::Restarts::default());
    let sim = madsim::net::NetSim::current();
    if loss {
        let mut rng = madsim::rand::thread_rng();
        let (rate, most) = (rng.gen_range(0.01..0.1), rng.gen_range(10..200));
        sim.update_config(|config| {
            config.packet_loss_rate = rate;
            config.send_latency = Duration::from_millis(1)..Duration::from_millis(most);
        });
    }
    // cladefs: the simulated GCS's node among them, which a shifting partition cuts off too, and
    // the heal mends (doc-34).
    let cloud = gcs.as_ref().map(|world| world.node);
    // cladefs: whether a host was cut off it at all, which alone excuses no write told uploaded.
    let cut_off = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // What the run's windows cut of the network, each counted, so that none mends another's.
    let cuts = Cuts::default();
    let reachable: Vec<_> =
        nodes.iter().map(|node| node.id()).chain([manager.id()]).chain(cloud).collect();
    let mut inherited = Vec::new();
    let mut crash_cut_armed = false;
    for round in 0..ROUNDS {
        restart(std::mem::take(&mut killed)).await;
        // The disks failing once the cell is made: its making is not what the profile tries.
        if disk && cell.is_some() {
            host_fs::faults::set(DISK_FAULTS);
        }
        // Board 17174: explore spontaneous mid-syscall local disk crash cuts (`write ->
        // fdatasync -> rename -> sync_dir`) inside `host_fs::aio` on daemon hosts once the cell
        // exists.
        if !crash_cut_armed && cell.is_some() && bucket_cell::buggify!(0.25) {
            crash_cut_armed = true;
            host_fs::faults::set_crash_cut(host_fs::faults::CrashCut {
                nodes: nodes.iter().map(|node| node.id()).collect(),
                crash_odds: 0.005,
                yield_odds: 0.05,
                max_crashes: 3,
                cooldown: Duration::from_secs(3),
            });
        }
        // As the seed says: hosts cut off the network a while, a host's memory and disk limited,
        // the hosts told other peers.
        if madsim::rand::thread_rng().gen_bool(0.5) {
            let hosts = match net {
                Net::Shifting => &reachable[..],
                _ => &reachable[..nodes.len()],
            };
            meanwhile.extend(partition(net, hosts, &cuts));
        }
        // cladefs: a host cut off the simulated GCS a while: its buckets out of reach to it alone.
        if let Some(cloud) = cloud
            && madsim::rand::thread_rng().gen_bool(0.5)
        {
            let host = nodes[madsim::rand::thread_rng().gen_range(0..nodes.len())].id();
            meanwhile.push(cut_from(host, cloud, cut_off.clone(), cuts.clone()));
        }
        if profile.pressure && madsim::rand::thread_rng().gen_bool(0.5) {
            meanwhile.push(press(&manager, madsim::rand::thread_rng().gen_range(1..=3)));
        }
        if peers && madsim::rand::thread_rng().gen_bool(0.5) {
            meanwhile.extend(reshuffle_peers(&manager, 3));
        }
        let host = (round % 3) as usize;
        if let Some(cell) = cell {
            let taking = async move { try_take(host as u8 + 1, cell, token_of(round)).await };
            manager.spawn(taking).await.unwrap()?;
        }
        if bases {
            let (source, target) = (host, (host + 1) % 3);
            inherited.extend(
                base_round(
                    round,
                    node(source),
                    &manager,
                    source as u8 + 1,
                    (target as u8 + 1, nodes[target].id(), disk && cell.is_some()),
                )
                .await?,
            );
        }
        // The workload families' steps of this round, beside its writer (`workloads`), once a
        // cell is made: aborted with the rest at the heal.
        if let Some(cell) = cell {
            let at = workloads::Round {
                profile: &profile,
                manager: &manager,
                nodes: &nodes,
                bucket: &bucket,
                cell,
                round,
                host,
                told: &told,
                restarts: &restarts,
                cuts: &cuts,
            };
            meanwhile.extend(workloads::during(&at));
        }
        let writing = write_round(cell, round, WRITES, told.clone());
        let mut written = node(host).spawn(writing);
        // As the seed says: the writer done; or the next round taking the cell as it writes; or
        // its host killed as it writes, drained first now and then, started again a while after.
        let wait = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..3000));
        // A writer whose host a family's step or a transient boot failure killed as it wrote
        // ended, as a writer whose host dies does: what it was told uploaded is what counts.
        // Panics always propagate.
        enum RoundEnd {
            Opened(u64),
            Refused(cladefs::Errno),
            Cancelled(String),
        }
        let ended = |done: Result<Result<u64, cladefs::Errno>, madsim::task::JoinError>| match done
        {
            Ok(Ok(opened)) => RoundEnd::Opened(opened),
            Ok(Err(errno)) => RoundEnd::Refused(errno),
            Err(killed) => {
                assert!(killed.is_cancelled(), "round {round}: writer panicked: {killed}");
                log::info!("round {round}: its writer's host died as it wrote: {killed}");
                told.died.lock().unwrap().insert(round);
                RoundEnd::Cancelled(killed.to_string())
            }
        };
        // cladefs: the first round's writer of a run with zombies is waited for: the rounds after
        // may fence every writer before it is told anything (`workloads::zombies::during`), so
        // that what the first is told is what the run checks.
        let waited = match round == 0 && profile.zombies {
            true => Ok((&mut written).await),
            false => madsim::time::timeout(wait, &mut written).await,
        };
        if cell.is_none() {
            let first_done = match waited {
                Ok(done) => done,
                Err(_) => written.await,
            };
            let mut outcome = ended(first_done);
            let deadline = madsim::time::Instant::now() + STARTED_WITHIN;
            loop {
                let retry_reason = match &outcome {
                    RoundEnd::Opened(id) => {
                        cell = Some(*id);
                        break;
                    }
                    // If the cancelled writer already opened a cell before its host died, keep
                    // that cell so `told` entries recorded for it stay bound to the same cell
                    // (review 1573 #6556). Otherwise retry within `STARTED_WITHIN` so a transient
                    // round-0 boot restart (`exit_and_restart` cancelling `write_round` while
                    // waiting in `guest()`) recovers, while a persistent boot failure still fails
                    // hard naming the error (board 19236).
                    RoundEnd::Cancelled(reason) => {
                        if let Some(id) = *told.opened.lock().unwrap() {
                            cell = Some(id);
                            break;
                        }
                        format!("writer cancelled ({reason})")
                    }
                    // Transient round-0 refusals: temporary disk-limit pressure (`ENOSPC`) or a
                    // transient bucket/network/drain outage (`EIO`, `EAGAIN`, `ECONNABORTED`,
                    // `ETIMEDOUT`, `ENOTCONN`; review 1573 #6557). Non-transient refusals (e.g.
                    // `ENOTSUP`, board 16149; `EINVAL`; `EACCES`; `EROFS`) fail immediately.
                    RoundEnd::Refused(errno)
                        if (profile.pressure && *errno == cladefs::Errno::ENOSPC)
                            || matches!(
                                *errno,
                                cladefs::Errno::EIO
                                    | cladefs::Errno::EAGAIN
                                    | cladefs::Errno::ECONNABORTED
                                    | cladefs::Errno::ETIMEDOUT
                                    | cladefs::Errno::ENOTCONN
                            ) =>
                    {
                        format!("open_new refused ({errno:?})")
                    }
                    RoundEnd::Refused(errno) => {
                        panic!(
                            "the first round's writer opened no cell: open_new refused ({errno:?})"
                        );
                    }
                };
                let remaining = deadline.saturating_duration_since(madsim::time::Instant::now());
                if remaining.is_zero() {
                    panic!(
                        "the first round's writer opened no cell within {STARTED_WITHIN:?}: \
                         last failure: {retry_reason}"
                    );
                }
                madsim::time::sleep(Duration::from_millis(500).min(remaining)).await;
                if handle.is_exit(nodes[host].id()) {
                    continue;
                }
                let remaining = deadline.saturating_duration_since(madsim::time::Instant::now());
                if remaining.is_zero() {
                    panic!(
                        "the first round's writer opened no cell within {STARTED_WITHIN:?}: \
                         last failure: {retry_reason}"
                    );
                }
                let retry = node(host).spawn(write_round(None, round, WRITES, told.clone()));
                match madsim::time::timeout(remaining, retry).await {
                    Ok(done) => outcome = ended(done),
                    Err(_) => panic!(
                        "the first round's writer opened no cell within {STARTED_WITHIN:?}: \
                         timed out retrying after {retry_reason}"
                    ),
                }
            }
        } else {
            match waited {
                Ok(done) => {
                    let _ = ended(done);
                }
                Err(_) => {
                    if madsim::rand::thread_rng().gen_bool(0.5) {
                        if drains && madsim::rand::thread_rng().gen_bool(0.5) {
                            let within = Duration::from_secs(10);
                            let drained = node(host).spawn(async move {
                                match current_daemon() {
                                    Some(daemon) => daemon.drain(within).await,
                                    None => Ok(()),
                                }
                            });
                            log::info!("host {}: drained: {:?}", host + 1, drained.await);
                        }
                        let down = node_local::kill(nodes[host].id()).await;
                        told.died.lock().unwrap().insert(round);
                        // cladefs: its disk lost, as the seed says, as a host replaced is: if down
                        // still, not started again as it drained by a family's restart.
                        if profile.lose && madsim::rand::thread_rng().gen_bool(0.5) && down {
                            log::info!("host {}: its disk lost", host + 1);
                            host_fs::lose(nodes[host].id());
                        }
                        killed.push(nodes[host].clone());
                    }
                }
            }
        }
    }
    let cell = cell.unwrap();
    host_fs::faults::set_crash_cut(host_fs::faults::CrashCut::NONE);
    restart(killed).await;
    // Healed: the bucket, the disks and the network whole, every host's limits lifted and its
    // peers all, and the last host takes the cell.
    for task in meanwhile {
        task.abort();
    }
    faults.set(bucket_cell::faults::Odds::NONE);
    host_fs::faults::set(host_fs::faults::Odds::NONE);
    sim.update_config(|config| *config = madsim::net::Config::default());
    // Every node and every link mended: a shifting partition aborted midway leaves links cut,
    // which a node's mending leaves as they are, and its holds end with the heal.
    cuts.mend_all(&reachable);
    // Every host the families killed started again before the last take, none killed after it.
    restarts.settled().await;
    for node in &nodes {
        if handle.is_exit(node.id()) {
            restart_host(node.id()).await;
        }
    }
    let healing = manager.spawn(async move {
        for host in 1..=3 {
            if profile.pressure {
                calling(host, || async move {
                    let mut daemon = connect(host).await;
                    lift(&mut daemon).await
                })
                .await?;
            }
        }
        Ok::<_, cladefs::Errno>(())
    });
    healing.await.unwrap().map_err(|errno| format!("lifting the limits: {errno:?}"))?;
    manager.spawn(async move { try_take(1, cell, token_of(ROUNDS)).await }).await.unwrap()?;
    found(&told)?;
    // The collector's last passes, one after the other.
    if let (Some(collector), Some(passes)) = (&collector, passes) {
        passes.abort();
        let bucket = bucket.clone();
        let last = collector.spawn(async move {
            for holder in [u64::MAX - 1, u64::MAX] {
                collect_pass(&bucket, holder).await;
            }
        });
        last.await.unwrap();
    }
    let uploaded = told.uploaded.lock().unwrap().clone();
    let freed = told.freed.lock().unwrap().clone();
    // Some write told uploaded, unless the network was cut or lossy, or a host cut off the
    // simulated GCS (`cut_from`): then every take may have failed, which is no loss.
    if uploaded.is_empty() {
        let cut = cut_off.load(std::sync::atomic::Ordering::Relaxed);
        assert!(net != Net::Whole || loss || cut, "no write was told uploaded");
        eprintln!("no write was told uploaded: every round's take or open failed, cut off");
    }
    let sequences: Vec<u64> = uploaded.keys().copied().collect();
    let freed_sequences: Vec<u64> = freed.keys().copied().collect();
    let lost =
        again_on(|| node(0), || lost_in(cell, cell, uploaded.clone(), freed.clone())).await?;
    if !lost.is_empty() {
        return Err(format!(
            "blocks told uploaded lost or other, or told freed read back: {lost:?} of \
             {sequences:?}, freed {freed_sequences:?}"
        ));
    }
    // cladefs: the blocks of untold commits settled as not there: no extent, no other answer
    // (board 16564, hotbed review 795).
    let absent = told.absent.lock().unwrap().clone();
    let there = again_on(|| node(0), || there_in(cell, absent.clone())).await?;
    if !there.is_empty() {
        return Err(format!(
            "blocks of commits never told, which a later writer's history holds not, answered \
             other than as none there: {there:?}"
        ));
    }
    // Each version, forked on host 1, holds what was told uploaded before it was begun.
    let made = told.versions.lock().unwrap().clone();
    if versions {
        eprintln!("versions made, each forked and read: {}", made.len());
    }
    for (version, before) in made {
        let fork =
            manager.spawn(async move { fork_version(1, cell, version).await }).await.unwrap()?;
        let sequences: Vec<u64> = before.keys().copied().collect();
        let lost =
            again_on(|| node(0), || lost_in(fork, cell, before.clone(), Blocks::new())).await?;
        if !lost.is_empty() {
            return Err(format!(
                "version {version}'s fork lost blocks told uploaded before it: {lost:?} of \
                 {sequences:?}"
            ));
        }
    }
    // Each fork of a base deleted reads the block it inherited.
    if bases {
        eprintln!("forks of bases deleted, each read: {}", inherited.len());
    }
    for Inherited { host, cell: fork_cell, base, block } in inherited {
        // cladefs: its host's disk perhaps lost since (`Profile::lose`), its placement with it:
        // taken there again first, as a VM manager takes a cell back on a host replaced.
        if profile.lose {
            let taking = try_take(host as u8 + 1, fork_cell, token_of(ROUNDS) + 1);
            manager.spawn(taking).await.unwrap()?;
        }
        let read =
            read_on(|| node(host), fork_cell, cladefs::ExtentId { cell: base, sequence: 1 }).await;
        if read.as_ref().ok() != Some(&block) {
            return Err(format!(
                "the fork {fork_cell} of base {base}, deleted, read its block otherwise: {:?}",
                read.map(|read| read.len())
            ));
        }
    }
    // The workload families' own checks, the buckets, disks and network whole (`workloads`).
    let healed = workloads::Healed {
        profile: &profile,
        manager: &manager,
        nodes: &nodes,
        bucket: &bucket,
        cell,
        told: &told,
    };
    workloads::healed(&healed).await?;
    Ok(())
}

/// TASK-698.5, doc-25: an ephemeral cell forked from a version on one of three hosts, its guest
/// writing and committing in rounds, each commit Local; between rounds, as the seed says, its host
/// killed as it writes, started again after, or the cell migrated live to the next host, that host
/// itself killed before the hand-over now and then, the hand-over refused then and the cell kept
/// where it was. The bucket's requests fail and stall meanwhile. Then the bucket heals, and every
/// block the guest was told committed reads as written where the cell is, one reference to its
/// origin left, its host's alone (doc-12's ephemeral rows).
#[madsim::test]
async fn ephemeral_cells_survive_crashes_and_migrations() {
    if let Err(lost) = ephemeral_attrition(false, false).await {
        panic!("{lost}");
    }
}

/// Ephemeral migrations, aborts, and crashes under `host_fs::faults::Latency::NVME`, exercising
/// per-syscall `host_fs::aio` interleavings and crashes across ephemeral journal writes
/// (`create -> write_all -> sync_all -> rename -> sync_dir`).
#[madsim::test]
async fn ephemeral_cells_survive_crashes_and_migrations_with_disk_latency() {
    struct ResetLatency;
    impl Drop for ResetLatency {
        fn drop(&mut self) {
            host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
        }
    }
    host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
    let _reset = ResetLatency;
    if let Err(lost) = ephemeral_attrition(false, true).await {
        panic!("{lost}");
    }
}

/// Storage v11: on boot, an uncommitted ephemeral `.handover-*` staging directory is dropped,
/// while one whose `<child>head` already committed ownership to this host's incarnation is
/// renamed into place; unrelated directories are untouched.
#[madsim::test]
async fn boot_recovers_abandoned_migration_staging() {
    use host_fs::aio;
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::ephemeral(1));
    let node = nodes[0].id();
    let manager = manager();
    let (_parent, child) = fork_ephemeral(&nodes[0], &manager).await.unwrap();
    let child_id = cladefs::CellId { tenant: 0, id: child };
    let tenant = roots[0].join("cells").join(base32_id::Padded(0).to_string());
    let final_path = tenant.join(base32_id::Padded(child).to_string());
    let committed_stage = tenant.join(format!(".handover-{:032x}-{:016x}", 0x13u128, child));
    let uncommitted_cell = (child ^ 0x5555).max(1);
    let uncommitted_stage =
        tenant.join(format!(".handover-{:032x}-{:016x}", 0x11u128, uncommitted_cell));
    let unrelated = tenant.join("unrelated-dir");
    let (final_c, committed_c, uncommitted_c, unrelated_c) =
        (final_path.clone(), committed_stage.clone(), uncommitted_stage.clone(), unrelated.clone());
    nodes[0]
        .spawn(async move {
            guest().await.close();
            // Copy `store` into an uncommitted `.handover-*` directory for an unowned cell (id 42)
            // and move the owned cell's directory back into `.handover-*` to simulate a target
            // crash after bucket CAS commit before rename.
            aio::create_dir_all_durably(&uncommitted_c).await.unwrap();
            let store_bytes = host_fs::may_block(|| host_fs::read(final_c.join("store"))).unwrap();
            let mut file = aio::File::create(uncommitted_c.join("store")).await.unwrap();
            file.write_all(&store_bytes).await.unwrap();
            file.sync_all().await.unwrap();
            drop(file);
            aio::sync_dir(&uncommitted_c).await.unwrap();
            aio::rename(&final_c, &committed_c).await.unwrap();
            aio::sync_dir(final_c.parent().unwrap()).await.unwrap();
            aio::create_dir_all_durably(unrelated_c.join("parts")).await.unwrap();
        })
        .await
        .unwrap();
    restart_host(node).await;
    madsim::runtime::Handle::current()
        .get_node(node)
        .unwrap()
        .spawn(async move {
            let g = guest().await;
            assert!(aio::exists(unrelated.join("parts")).await.unwrap());
            assert!(
                !aio::exists(&uncommitted_stage).await.unwrap(),
                "orphaned {}",
                uncommitted_stage.display()
            );
            assert!(
                !aio::exists(&committed_stage).await.unwrap(),
                "unrenamed {}",
                committed_stage.display()
            );
            assert!(aio::exists(&final_path).await.unwrap(), "missing {}", final_path.display());
            g.open_cell(child_id).await.unwrap();
            g.close();
        })
        .await
        .unwrap();
}

/// Board 19197: failed or crash-interrupted storage-v11 ephemeral cell creation must retire its
/// bucket `<child>head` rather than leaking a live `ephemeral_owner` head until host decommission.
#[madsim::test]
async fn unmade_ephemeral_cells_retire_heads_on_failure_and_reboot() {
    use bucket_cell::Bucket as _;

    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(1, &bucket, Kept::ephemeral(1));
    let handle = madsim::runtime::Handle::current();
    let host1 = handle.get_node(nodes[0].id()).unwrap();
    let root = roots[0].clone();

    let (inc, staging_cell, canonical_cell, staging_path, canonical_path) = host1
        .spawn({
            let root = root.clone();
            async move {
                let daemon = loop {
                    if let Some(d) = current_daemon().filter(|d| d.serving()) {
                        break d;
                    }
                    madsim::time::sleep(Duration::from_millis(10)).await;
                };
                let inc = cladefs_core::ephemeral_host::incarnation_on(daemon.host());
                let tenant_dir = root.join("cells").join("0000000000000");
                host_fs::aio::create_dir_all(&tenant_dir).await.unwrap();
                let keeping = local_cell::upload::Options::default();

                // 1. Failing `create_cell_dir` (pre-existing path) must roll back `<child>head`
                //    without removing the pre-existing directory.
                let occupied = tenant_dir.join(".occupied-ephemeral-test");
                host_fs::aio::create_dir_all(&occupied).await.unwrap();
                let err = cladefs_core::host_cell::create_ephemeral_unmade_on(
                    daemon.host(),
                    &occupied,
                    8 << 20,
                    0,
                    bucket_cell::cell::Kind::Disk,
                    &keeping,
                )
                .await
                .err()
                .expect("create_ephemeral_unmade_on must fail on an existing directory");
                assert!(
                    err.to_string().contains("creating"),
                    "unexpected error from occupied dir: {err:#}"
                );
                assert!(
                    host_fs::aio::exists(&occupied).await.unwrap(),
                    "pre-existing dir must stay intact"
                );
                host_fs::aio::remove_dir_all(&occupied).await.unwrap();

                // 2. Crash-interrupted `.staging-*` ephemeral cell (UNMADE kept on disk).
                let staging_path = tenant_dir.join(".staging-ephemeral-crash");
                let (staging_local, _, _hold1) =
                    cladefs_core::host_cell::create_ephemeral_unmade_on(
                        daemon.host(),
                        &staging_path,
                        8 << 20,
                        0,
                        bucket_cell::cell::Kind::Disk,
                        &keeping,
                    )
                    .await
                    .unwrap();
                let staging_cell = staging_local.description().cell;
                assert!(staging_local.close().await.is_ok());
                drop(staging_local);

                // 3. Crash-interrupted canonical `cells/<tenant>/<cell>` ephemeral cell (UNMADE
                //    kept on disk, as in an interrupted `fork_ephemeral_in`).
                let canonical_path = tenant_dir.join("00000000crash");
                let (canonical_local, _, _hold2) =
                    cladefs_core::host_cell::create_ephemeral_unmade_on(
                        daemon.host(),
                        &canonical_path,
                        8 << 20,
                        0,
                        bucket_cell::cell::Kind::Disk,
                        &keeping,
                    )
                    .await
                    .unwrap();
                let canonical_cell = canonical_local.description().cell;
                assert!(canonical_local.close().await.is_ok());
                drop(canonical_local);

                (inc, staging_cell, canonical_cell, staging_path, canonical_path)
            }
        })
        .await
        .unwrap();

    // Every head in the bucket other than the two deliberately unmade cells must already be
    // deleted (in particular, the rolled-back head from step 1's `create_cell_dir` failure).
    for meta in bucket.list("tenants/").await.unwrap() {
        if let bucket_cell::layout::Kind::Head { cell } = bucket_cell::layout::kind(&meta.key) {
            let head = bucket_cell::head::get(&*bucket, cell).await.unwrap().unwrap();
            if cell == staging_cell || cell == canonical_cell {
                assert_eq!(head.ephemeral_owner, Some(inc));
                assert!(!head.deleted());
            } else {
                assert!(
                    head.deleted(),
                    "failed ephemeral create leaked live head for {cell}: {head:?}"
                );
            }
        }
    }

    // Crash and reboot host 1: boot recovery must retire BOTH unmade ephemeral heads under the
    // host's persisted incarnation and remove both unmade local directories.
    kill_down(nodes[0].id()).await;
    node_local::start(nodes[0].id());
    handle
        .get_node(nodes[0].id())
        .unwrap()
        .spawn(async move {
            loop {
                if current_daemon().is_some_and(|d| d.serving()) {
                    break;
                }
                madsim::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                !host_fs::aio::exists(&staging_path).await.unwrap(),
                "boot recovery must remove unmade .staging-* ephemeral dir"
            );
            assert!(
                !host_fs::aio::exists(&canonical_path).await.unwrap(),
                "boot recovery must remove unmade canonical ephemeral dir"
            );
        })
        .await
        .unwrap();

    for cell in [staging_cell, canonical_cell] {
        let head = bucket_cell::head::get(&*bucket, cell).await.unwrap().unwrap();
        assert!(
            head.deleted(),
            "boot recovery must retire unmade ephemeral head for {cell}: {head:?}"
        );
        assert_eq!(head.ephemeral_owner, None);
    }
}

/// Board 5654: the ephemeral profile, the hosts' disks failing calls too, as the seed says, once
/// the cell is forked: its host journal, its migrations' staging, notes and markers, its own
/// checkpoints among them.
#[madsim::test]
async fn ephemeral_cells_survive_disk_faults() {
    if let Err(lost) = ephemeral_attrition(true, false).await {
        panic!("{lost}");
    }
}

/// Board 8577: the ephemeral profile, half its migrations ended by AbortMigration rather than
/// handed over, half of those after a hand-over tried once, which may have given the cell up, or
/// handed it over: the cell served where the abort's answer says, its next migration taken.
#[madsim::test]
async fn ephemeral_cells_survive_aborted_migrations() {
    if let Err(lost) = ephemeral_attrition(false, true).await {
        panic!("{lost}");
    }
}

/// Board 14975: an ephemeral disk cell forked on host 1, written across crashes and bucket faults,
/// optionally pre-copied/aborted, promoted into the bucket on host 1 (surviving mid-promotion kill
/// and retry), and then taken on host 2 from the bucket alone: every block told committed on host
/// 1 and the inherited parent block read identically on host 2, and host 1's ephemeral journal
/// note is retired.
#[madsim::test]
async fn ephemeral_promotion_survives_crashes_and_takeover() {
    use cladefs::cladefsd::control::proto::{
        AbortEphemeralPromotionRequest, CellKind, CreateCellRequest,
        PrepareEphemeralPromotionRequest, PromoteEphemeralCellRequest, StatCellRequest,
    };
    use madsim::rand::Rng as _;

    let (bucket, faults) = world();
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::ephemeral(2));
    let handle = madsim::runtime::Handle::current();
    let manager = manager();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();

    let (parent, child) = fork_ephemeral(&node(0), &manager).await.unwrap();
    let child_id = cladefs::CellId { tenant: 0, id: child };

    // Write 4 ephemeral blocks on host 1 and flush them locally (ephemeral cells have no uploader,
    // so Commit::Uploaded completes once flushed to host disk).
    let mut expected: std::collections::BTreeMap<u64, Vec<u8>> = std::collections::BTreeMap::new();
    for seq in 1..=4u64 {
        expected.insert(seq, block_of(1, seq));
    }
    node(0)
        .spawn({
            let expected = expected.clone();
            async move {
                let guest = guest().await;
                let opened = guest.open_cell(child_id).await.unwrap();
                assert_eq!(opened, child);
                for (seq, block) in expected {
                    let extent = cladefs::ExtentId { cell: child, sequence: seq };
                    guest.write(extent, 0, &block).await.unwrap();
                    guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                }
                guest.close();
            }
        })
        .await
        .unwrap();

    // Prepare pre-copy, abort once, then write 2 more ephemeral blocks.
    manager
        .spawn(async move {
            calling(1, || async move {
                connect(1)
                    .await
                    .prepare_ephemeral_promotion(PrepareEphemeralPromotionRequest {
                        tenant: 0,
                        cell: child,
                        token: 1,
                    })
                    .await
            })
            .await
            .unwrap();
            calling(1, || async move {
                connect(1)
                    .await
                    .abort_ephemeral_promotion(AbortEphemeralPromotionRequest {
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
    for seq in 5..=6u64 {
        expected.insert(seq, block_of(2, seq));
    }
    node(0)
        .spawn({
            let extra: Vec<(u64, Vec<u8>)> =
                (5..=6u64).map(|seq| (seq, block_of(2, seq))).collect();
            async move {
                let guest = guest().await;
                let opened = guest.open_cell(child_id).await.unwrap();
                assert_eq!(opened, child);
                for (seq, block) in extra {
                    let extent = cladefs::ExtentId { cell: child, sequence: seq };
                    guest.write(extent, 0, &block).await.unwrap();
                    guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                }
                guest.close();
            }
        })
        .await
        .unwrap();

    // Promote into the bucket, possibly killing host 1 mid-promotion and retrying after restart.
    let kill_mid = madsim::rand::thread_rng().gen_bool(0.5);
    let promoting = manager.spawn(async move {
        let mut client = connect(1).await;
        let call = client.promote_ephemeral_cell(PromoteEphemeralCellRequest {
            tenant: 0,
            cell: child,
            token: 1,
        });
        if kill_mid {
            madsim::time::timeout(Duration::from_secs(10), call).await
        } else {
            Ok(call.await)
        }
    });
    if kill_mid {
        let after = Duration::from_millis(madsim::rand::thread_rng().gen_range(5..80));
        madsim::time::sleep(after).await;
        // Replaced immediately by `node_local::restart` next.
        let _ = node_local::kill(nodes[0].id()).await;
        node_local::restart(nodes[0].id()).await;
    }
    let first = promoting.await.unwrap();
    // Heal bucket faults and retry promotion (must succeed idempotently whether the first RPC
    // failed mid-flight or succeeded with a lost reply; review 231 #1176).
    faults.set(bucket_cell::faults::Odds::NONE);
    if !matches!(first, Ok(Ok(_))) {
        manager
            .spawn(async move {
                calling(1, || async move {
                    connect(1)
                        .await
                        .promote_ephemeral_cell(PromoteEphemeralCellRequest {
                            tenant: 0,
                            cell: child,
                            token: 1,
                        })
                        .await
                })
                .await
                .unwrap();
            })
            .await
            .unwrap();
    }
    // Second call on the already-promoted cell also succeeds idempotently (review 231 #1176).
    manager
        .spawn(async move {
            connect(1)
                .await
                .promote_ephemeral_cell(PromoteEphemeralCellRequest {
                    tenant: 0,
                    cell: child,
                    token: 1,
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();

    // Host 1 reports ephemeral=false and has retired its ephemeral journal note.
    let ephemeral = manager
        .spawn(async move {
            connect(1)
                .await
                .stat_cell(StatCellRequest { tenant: 0, cell: child })
                .await
                .unwrap()
                .into_inner()
                .ephemeral
        })
        .await
        .unwrap();
    assert!(!ephemeral, "promoted cell on host 1 must report ephemeral=false");
    let cells_dir = roots[0].join("ephemeral/cells");
    let has_note = node(0)
        .spawn(async move {
            host_fs::may_block(|| {
                host_fs::read_dir(cells_dir).is_ok_and(|mut found| found.next().is_some())
            })
        })
        .await
        .unwrap();
    assert!(!has_note, "ephemeral journal note on host 1 must be retired");

    // Take the promoted cell on host 2 from the bucket (with fencing token 2) and verify all data.
    manager
        .spawn(async move {
            connect(2)
                .await
                .create_cell(CreateCellRequest {
                    tenant: 0,
                    cell: child,
                    capacity: 1 << 24,
                    kind: CellKind::Disk.into(),
                    token: Some(2),
                    ..Default::default()
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();

    assert!(!expected.is_empty());
    let (inherited, read_back) = node(1)
        .spawn({
            let expected = expected.clone();
            async move {
                let guest = guest().await;
                let opened =
                    guest.open_cell(cladefs::CellId { tenant: 0, id: child }).await.unwrap();
                assert_eq!(opened, child);
                let inherited =
                    guest.read(cladefs::ExtentId { cell: parent, sequence: 1 }, 0, 4096).await;
                let mut got = Vec::new();
                for &seq in expected.keys() {
                    let ext = cladefs::ExtentId { cell: child, sequence: seq };
                    got.push((seq, guest.read(ext, 0, 4096).await));
                }
                guest.close();
                (inherited, got)
            }
        })
        .await
        .unwrap();
    assert_eq!(inherited.ok(), Some(block_of(99, 1)));
    for (seq, block) in read_back {
        assert_eq!(block.ok().as_ref(), expected.get(&seq), "mismatch at sequence {seq}");
    }
}

/// Regression test: promoting an ephemeral cell (both direct `PromoteEphemeralCell` and
/// `PrepareEphemeralPromotion` pre-copy + cutover delta) must seed the host's `PartCache` with
/// every uploaded framed segment so `MakeVersion` -> `SyncCell` -> `DropCell` ->
/// `ForkCell(ephemeral=true)` on the same host reads back all promoted extents from `PartCache`
/// with zero bucket GETs for segment tails or payloads.
#[madsim::test]
async fn ephemeral_promotion_seeds_part_cache_for_subsequent_forks() {
    use bucket_cell::object_bucket::{Request, Upload};
    use bucket_cell::trace::Source;
    use cladefs::cladefsd::control::proto::{
        DropCellRequest, ForkCellRequest, MakeVersionRequest, PrepareEphemeralPromotionRequest,
        PromoteEphemeralCellRequest, SyncCellRequest,
    };

    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) =
        hosts_keeping(1, &bucket, Kept { part_cache: true, ephemeral: true, ..Kept::NONE });
    let _ended = Ended(vec![nodes[0].id()]);
    let handle = madsim::runtime::Handle::current();
    let node = || handle.get_node(nodes[0].id()).unwrap();
    let mgr = manager();

    for use_precopy in [false, true] {
        let (_parent, child) = fork_ephemeral(&node(), &mgr).await.unwrap();
        let daemon = daemon_on(nodes[0].id()).expect("daemon booted");
        let host_bucket = daemon.home_bucket().expect("host home bucket");
        let child_id = cladefs::CellId { tenant: 0, id: child };
        let expected: std::collections::BTreeMap<u64, Vec<u8>> =
            (1..=6u64).map(|seq| (seq, block_of(if use_precopy { 20 } else { 10 }, seq))).collect();

        if use_precopy {
            let (written_tx, written_rx) = tokio::sync::oneshot::channel::<()>();
            let (delta_tx, delta_rx) = tokio::sync::oneshot::channel::<()>();
            let guest_task = node().spawn({
                let expected = expected.clone();
                async move {
                    let guest = guest().await;
                    let opened = guest.open_cell(child_id).await.unwrap();
                    assert_eq!(opened, child);
                    for seq in 1..=4u64 {
                        let ext = cladefs::ExtentId { cell: child, sequence: seq };
                        guest.write(ext, 0, &expected[&seq]).await.unwrap();
                        guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                    }
                    let _ = written_tx.send(());
                    delta_rx.await.unwrap();
                    for seq in 5..=6u64 {
                        let ext = cladefs::ExtentId { cell: child, sequence: seq };
                        guest.write(ext, 0, &expected[&seq]).await.unwrap();
                        guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                    }
                    guest.close();
                }
            });
            written_rx.await.unwrap();

            let segs_before_precopy = host_bucket.stats().uploaded(Upload::Segments);
            mgr.spawn(async move {
                connect(1)
                    .await
                    .prepare_ephemeral_promotion(PrepareEphemeralPromotionRequest {
                        tenant: 0,
                        cell: child,
                        token: 1,
                    })
                    .await
                    .unwrap();
            })
            .await
            .unwrap();

            // Wait for background pre-copy to upload at least one `Continued` segment for 1..=4.
            let deadline = madsim::time::Instant::now() + Duration::from_secs(10);
            while host_bucket.stats().uploaded(Upload::Segments) <= segs_before_precopy {
                assert!(
                    madsim::time::Instant::now() < deadline,
                    "pre-copy never uploaded a segment"
                );
                madsim::time::sleep(Duration::from_millis(50)).await;
            }

            let _ = delta_tx.send(());
            guest_task.await.unwrap();
        } else {
            node()
                .spawn({
                    let expected = expected.clone();
                    async move {
                        let guest = guest().await;
                        let opened = guest.open_cell(child_id).await.unwrap();
                        assert_eq!(opened, child);
                        for (seq, block) in expected {
                            let ext = cladefs::ExtentId { cell: child, sequence: seq };
                            guest.write(ext, 0, &block).await.unwrap();
                            guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                        }
                        guest.close();
                    }
                })
                .await
                .unwrap();
        }

        // Wait briefly if `guest.close()` is still releasing the cell handle on the daemon.
        let promoted = mgr
            .spawn(async move {
                for _ in 0..20 {
                    match connect(1)
                        .await
                        .promote_ephemeral_cell(PromoteEphemeralCellRequest {
                            tenant: 0,
                            cell: child,
                            token: 1,
                        })
                        .await
                    {
                        Ok(resp) => return resp.into_inner(),
                        Err(status)
                            if cladefs::cladefsd::control::errno(&status)
                                == Some(cladefs::Errno::EBUSY) =>
                        {
                            madsim::time::sleep(Duration::from_millis(50)).await;
                        }
                        Err(status) => panic!("PromoteEphemeralCell failed: {status}"),
                    }
                }
                panic!("PromoteEphemeralCell stayed EBUSY");
            })
            .await
            .unwrap();

        let min_segments = if use_precopy { 2 } else { 1 };
        assert!(
            promoted.segments_uploaded >= min_segments,
            "use_precopy={use_precopy}: expected >= {min_segments} uploaded segments, got {}",
            promoted.segments_uploaded
        );

        let grandchild = mgr
            .spawn(async move {
                let mut client = connect(1).await;
                let version = client
                    .make_version(MakeVersionRequest { tenant: 0, cell: child, keep_last: 0 })
                    .await
                    .unwrap()
                    .into_inner()
                    .version;
                client.sync_cell(SyncCellRequest { tenant: 0, cell: child }).await.unwrap();
                client.drop_cell(DropCellRequest { tenant: 0, cell: child }).await.unwrap();
                client
                    .fork_cell(ForkCellRequest {
                        tenant: 0,
                        cell: child,
                        version,
                        persistent: Some(false),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner()
                    .cell
            })
            .await
            .unwrap();

        let fetches_before = cladefs::bucket::memory_on(daemon.host()).fetches();
        let stats_before = host_bucket.stats();

        let read_back = node()
            .spawn({
                let seqs: Vec<u64> = expected.keys().copied().collect();
                async move {
                    let guest = guest().await;
                    let opened = guest
                        .open_cell(cladefs::CellId { tenant: 0, id: grandchild })
                        .await
                        .unwrap();
                    assert_eq!(opened, grandchild);
                    let mut got = Vec::with_capacity(seqs.len());
                    for seq in seqs {
                        let ext = cladefs::ExtentId { cell: child, sequence: seq };
                        let bytes = guest.read(ext, 0, 4096).await.unwrap();
                        got.push((seq, bytes));
                    }
                    guest.close();
                    got
                }
            })
            .await
            .unwrap();

        for (seq, bytes) in read_back {
            assert_eq!(bytes, expected[&seq], "use_precopy={use_precopy}: mismatch at seq {seq}");
        }

        let fetches_after = cladefs::bucket::memory_on(daemon.host()).fetches();
        let stats_after = host_bucket.stats();
        let part_cache_parts = fetches_after.parts(Source::PartCache).count
            - fetches_before.parts(Source::PartCache).count;
        let part_cache_tails =
            fetches_after.tails(Source::PartCache) - fetches_before.tails(Source::PartCache);
        let bucket_parts =
            fetches_after.parts(Source::Bucket).count - fetches_before.parts(Source::Bucket).count;
        let bucket_tails =
            fetches_after.tails(Source::Bucket) - fetches_before.tails(Source::Bucket);
        let bucket_get_ranges =
            stats_after.requests(Request::GetRange) - stats_before.requests(Request::GetRange);

        assert_eq!(
            bucket_parts, 0,
            "use_precopy={use_precopy}: promoted extents must not miss PartCache to bucket \
             (bucket_parts={bucket_parts}, part_cache_parts={part_cache_parts})"
        );
        assert_eq!(
            bucket_tails, 0,
            "use_precopy={use_precopy}: promoted segment tails must not miss PartCache to bucket \
             (bucket_tails={bucket_tails}, part_cache_tails={part_cache_tails})"
        );
        assert_eq!(
            bucket_get_ranges, 0,
            "use_precopy={use_precopy}: expected 0 bucket range GETs on warm readback \
             (got {bucket_get_ranges})"
        );
        assert!(
            part_cache_parts >= min_segments,
            "use_precopy={use_precopy}: expected >= {min_segments} PartCache part hits, got {part_cache_parts}"
        );
        assert!(
            part_cache_tails >= min_segments,
            "use_precopy={use_precopy}: expected >= {min_segments} PartCache tail hits, got {part_cache_tails}"
        );
    }
}

/// The first block of `extent` of `cell`, read by a guest on `host`, as a guest started again does
/// if its host is: a host whose daemon's boot fails, its disk failing as the seed says, is started
/// again, and a guest of it ends with it (board 7050). `host` gives its node anew each try: a
/// node's handle is of the node as it was, which a start again replaces, and a task spawned
/// through the old one is cancelled at once.
async fn read_on(
    host: impl Fn() -> madsim::runtime::NodeHandle,
    cell: u64,
    extent: cladefs::ExtentId,
) -> Result<Vec<u8>, cladefs::Errno> {
    for _ in 0..100 {
        let read = host().spawn(async move {
            let guest = guest().await;
            guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await?;
            let read = guest.read(extent, 0, 4096).await;
            guest.close();
            read
        });
        match read.await {
            Ok(read) => return read,
            Err(ended) if ended.is_cancelled() => {
                log::info!("{:?}: started again, its guest's read with it", host().id());
                madsim::time::sleep(Duration::from_millis(200)).await;
            }
            Err(ended) => panic!("{:?}'s guest's read: {ended}", host().id()),
        }
    }
    panic!("{:?} never read {extent:?}", host().id())
}

/// cladefs: what `work` gives, run on `host`'s node, run again if the node is killed meanwhile and
/// started anew (board 14565): a workload family's kill may land as the run's last checks read, its
/// task cancelled with the node, which is no loss.
async fn again_on<T, F>(host: impl Fn() -> madsim::runtime::NodeHandle, work: impl Fn() -> F) -> T
where
    T: Send + 'static,
    F: std::future::Future<Output = T> + Send + 'static,
{
    for _ in 0..100 {
        match host().spawn(work()).await {
            Ok(done) => return done,
            Err(ended) if ended.is_cancelled() => {
                log::info!("{:?}: started again, its check with it", host().id());
                madsim::time::sleep(Duration::from_millis(200)).await;
            }
            Err(ended) => panic!("{:?}'s check: {ended}", host().id()),
        }
    }
    panic!("{:?} never finished its check", host().id())
}

/// A disk fault can refuse the creation of the fork's first open segment with ENOSPC
/// (board 17985). Like EIO, this fails one operation. Require the very same fork to
/// sync on retry before deleting its base and checking the inherited block.
async fn sync_fork<T, F>(
    host: u8,
    disk_faults: bool,
    sync: impl Fn() -> F,
) -> Result<T, cladefs::Errno>
where
    F: std::future::Future<Output = Result<T, tonic::Status>>,
{
    match calling(host, &sync).await {
        Err(cladefs::Errno::ENOSPC) if disk_faults => calling(host, sync).await,
        result => result,
    }
}

/// Calls `call` on host `host`'s control API until it answers otherwise than the bucket or a peer
/// being out of reach: what it answered.
async fn calling<T, F>(host: u8, call: impl Fn() -> F) -> Result<T, cladefs::Errno>
where
    F: std::future::Future<Output = Result<T, tonic::Status>>,
{
    answering(host, call).await.map_err(|status| {
        cladefs::cladefsd::control::errno(&status).expect("`answering` returns an errno's status")
    })
}

/// What [`calling`] does, its answer the whole status, message and all: one saying an errno other
/// than the bucket or a peer being out of reach (`ENOTCONN`, `EIO`). It asks again for as long as
/// the world may keep a host from answering, [`STARTED_WITHIN`] from the first such refusal: a call
/// that needs a peer, as a hand-over or a migration needs its target, answers `ENOTCONN` while
/// that peer's boots fail and madsim starts it again (board 17902: a hand-over's target whose boot
/// failed on a disk fault outlasted the 20 s a hundred tries had given it).
async fn answering<T, F>(host: u8, call: impl Fn() -> F) -> Result<T, tonic::Status>
where
    F: std::future::Future<Output = Result<T, tonic::Status>>,
{
    let mut refused_since = None;
    loop {
        match call().await {
            Ok(done) => return Ok(done),
            Err(status) => match cladefs::cladefsd::control::errno(&status) {
                Some(errno) if !matches!(errno, cladefs::Errno::ENOTCONN | cladefs::Errno::EIO) => {
                    log::info!("host {host}: answered {errno:?}: {}", status.message());
                    return Err(status);
                }
                errno => {
                    log::info!("host {host}: {errno:?} {}", status.message());
                    let since = *refused_since.get_or_insert_with(madsim::time::Instant::now);
                    if since.elapsed() >= STARTED_WITHIN {
                        panic!("host {host} never answered within {STARTED_WITHIN:?}");
                    }
                    madsim::time::sleep(Duration::from_millis(200)).await;
                }
            },
        }
    }
}

/// cladefs: migrates ephemeral cell `cell` of tenant 0 from host `source` to host `target`, as a
/// manager does: asked again while the source answers `ENOTCONN`, MigrateEphemeralCell's answer
/// for a target that answered none of its prepares (`migration::refusal`: unanswered, worth asking
/// again), as a target still booting, or started again, answers none (board 17462). The
/// migration's ID, or what the source answered else.
async fn migrating(source: u8, target: u8, cell: u64) -> Result<u64, tonic::Status> {
    use cladefs::cladefsd::control::proto::MigrateEphemeralCellRequest;
    let request = MigrateEphemeralCellRequest { tenant: 0, cell, peer: peer(target).to_string() };
    answering(source, || {
        let request = request.clone();
        async move { connect(source).await.migrate_ephemeral_cell(request).await }
    })
    .await
    .map(|migrated| migrated.into_inner().migration)
}

/// An ephemeral cell forked on host 1, `host`, of a version of a base there whose block it
/// inherits (`block_of(99, 1)`), its calls from `manager`: the base's cell, and the ephemeral
/// one's.
async fn fork_ephemeral(
    host: &madsim::runtime::NodeHandle,
    manager: &madsim::runtime::NodeHandle,
) -> Result<(u64, u64), String> {
    let (parent, version) = host
        .spawn(async move {
            let guest = guest().await;
            let cell = guest.open_new(0, 64 << 20).await.unwrap();
            let extent = cladefs::ExtentId { cell, sequence: 1 };
            guest.write(extent, 0, &block_of(99, 1)).await.unwrap();
            guest.commit(cladefs::Commit::Uploaded).await.unwrap();
            let version = guest.make_version().await.unwrap();
            guest.close();
            (cell, version)
        })
        .await
        .unwrap();
    let forked = manager.spawn(async move {
        // The version uploaded first, which a fork of it reads in the bucket. Under seeded bucket
        // faults, `guest.close()` above can still be finishing its close upload past
        // `CLOSING_WAIT` (10 s), so `sync_cell` legitimately answers `EBUSY` until the close ends
        // (board 13812).
        let syncing = || async move {
            connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell: parent }).await
        };
        let mut synced = Err(cladefs::Errno::EBUSY);
        for _ in 0..20 {
            match calling(1, syncing).await {
                Ok(_) => {
                    synced = Ok(());
                    break;
                }
                Err(cladefs::Errno::EBUSY) => {
                    madsim::time::sleep(Duration::from_millis(200)).await;
                }
                Err(err) => {
                    synced = Err(err);
                    break;
                }
            }
        }
        synced.unwrap();
        let stating = || async move {
            connect(1).await.stat_cell(StatCellRequest { tenant: 0, cell: parent }).await
        };
        let stated = calling(1, stating).await.unwrap().into_inner();
        assert_eq!(stated.cell, parent);
        calling(1, || {
            let request = ForkCellRequest {
                version,
                tenant: stated.tenant,
                cell: stated.cell,
                persistent: Some(false),
                ..ForkCellRequest::default()
            };
            async move { connect(1).await.fork_cell(request).await }
        })
        .await
    });
    let child = forked.await.unwrap().map_err(|errno| format!("forking: {errno:?}"))?;
    Ok((parent, child.into_inner().cell))
}

/// Retiring a base and migrating its deleted head leaves the fork's exact checkpoint
/// under its flat key, but no epoch history in the parent's record.
#[madsim::test]
async fn ephemeral_reopens_after_base_retirement() {
    use bucket_cell::{
        Bucket as _, bucket, bucket::PutMode, collector::Collector, layout, layout::Keys as _,
        lifecycle, reader_pin::ReaderPin,
    };
    use cladefs::cladefsd::control::proto::DropCellRequest;

    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(1, &bucket, Kept::ephemeral(1));
    let manager = manager();
    let (parent, child) = fork_ephemeral(&nodes[0], &manager).await.unwrap();
    let base = cladefs::CellId { tenant: 0, id: parent };
    lifecycle::delete(&*bucket, base, 9, u64::MAX).await.unwrap();
    let head = bucket_cell::head::get(&*bucket, base).await.unwrap().unwrap();
    assert!(head.deleted() && head.end > 0);
    // Synthesize the on-disk state of a retired pre-39 base after one-off migration:
    // flat-key segments and checkpoint, deleted layout-41 record with `paths_from = FINAL - 2`
    // and no `opened`/`legacy`/`state` history.
    let at = head.end - 1;
    let epoch = head.epoch_of(at).unwrap();
    let kms = cladefs::bucket::kms_on(daemon_on(nodes[0].id()).unwrap().host()).unwrap();
    let cell_keys = bucket_cell::keys::CellKeys::of(base, &head, kms);
    let ring = bucket_cell::keys::ring(&*bucket, &cell_keys, base, &head, true).await.unwrap();
    let encrypting = ring.encrypting();
    let epoch_prefix = format!("{}e/", base.prefix());
    let epoch_objects = bucket::list(&*bucket, &epoch_prefix).await.unwrap();
    for meta in &epoch_objects {
        if let layout::Kind::Segment { cell, segment, epoch: seg_epoch } = layout::kind(&meta.key)
            && cell == base
        {
            let seg = bucket::get(&*bucket, &meta.key).await.unwrap().unwrap();
            bucket
                .put(
                    &layout::flat::segment(base, segment, seg_epoch),
                    seg.bytes.into(),
                    PutMode::Create,
                )
                .await
                .unwrap();
        }
    }
    let epoch_cp =
        bucket::get(&*bucket, &head.paths.checkpoint(base, at, epoch)).await.unwrap().unwrap();
    let mut state =
        bucket_cell::checkpoint::decode_under(&epoch_cp.bytes, &ring.of(base.id), head.paths)
            .unwrap();
    let to_flat = |key: &str| -> Option<Arc<str>> {
        match layout::kind(key) {
            layout::Kind::Segment { cell, segment, epoch: seg_epoch } if cell == base => {
                Some(Arc::from(layout::flat::segment(base, segment, seg_epoch)))
            }
            _ => None,
        }
    };
    state.extents = state
        .extents
        .into_iter()
        .map(|(ext, mut loc)| {
            if let Some(flat) = to_flat(&loc.key) {
                loc.key = flat;
            }
            (ext, loc)
        })
        .collect();
    state.lengths =
        state.lengths.into_iter().map(|(key, len)| (to_flat(&key).unwrap_or(key), len)).collect();
    let cp_bytes = bucket_cell::checkpoint::encode(&state, encrypting);
    for meta in &epoch_objects {
        bucket.delete(&meta.key).await.unwrap();
    }
    let mut record = layout::Record::of(&head);
    record.paths_from = layout::Head::FINAL - 2;
    record.opened = None;
    record.legacy = None;
    let (_, bytes) = record.encode_for_storage(bucket.ratchet().storage()).unwrap();
    bucket.put(&layout::head(base), bytes.into(), PutMode::Overwrite).await.unwrap();
    // A second writer's checkpoint at the same segment cannot identify the
    // epoch a standing reference pins. Neither candidate may be discarded.
    let exact = layout::flat::checkpoint(base, at, epoch);
    let other = layout::flat::checkpoint(base, at, epoch + 1);
    bucket.put(&exact, cp_bytes.clone().into(), PutMode::Create).await.unwrap();
    bucket.put(&other, cp_bytes.into(), PutMode::Create).await.unwrap();
    let gc = Collector::new();
    let dry = gc.dry_run_cell(&*bucket, base).await.unwrap();
    assert!(dry.doomed.is_empty());
    let explanation = gc.explain_cell(&*bucket, base, None).await.unwrap();
    assert!(explanation.states.is_empty());
    assert!(explanation.objects.iter().any(|object| {
        object.key.as_ref() == Some(&exact)
            && object.fate == bucket_cell::collector::explain::Fate::Retained
    }));
    gc.collect_cell(&*bucket, base, 10).await.unwrap();
    for key in [&exact, &other] {
        assert!(bucket::head(&*bucket, key).await.unwrap().is_some());
    }
    manager
        .spawn(async move {
            connect(1).await.stat_cell(StatCellRequest { tenant: 0, cell: child }).await.unwrap();
        })
        .await
        .unwrap();
    nodes[0]
        .spawn(async move {
            let g = guest().await;
            g.open_cell(cladefs::CellId { tenant: 0, id: child }).await.unwrap();
            assert_eq!(
                g.read(cladefs::ExtentId { cell: parent, sequence: 1 }, 0, 4096).await.unwrap(),
                block_of(99, 1)
            );
            g.close();
        })
        .await
        .unwrap();

    // A reader can pin an earlier segment without any checkpoint of its own.
    let pin = ReaderPin::acquire(&*bucket, base, 0).await.unwrap();
    manager
        .spawn(async move {
            connect(1).await.drop_cell(DropCellRequest { tenant: 0, cell: child }).await.unwrap();
        })
        .await
        .unwrap();
    // Storage v11: dropping an ephemeral cell CASes `<child>head` to `FINAL`; its collector pass
    // retires its permanent `<base>refs/<at>/<child>` reference before `base` is collected.
    gc.collect_cell(&*bucket, cladefs::CellId { tenant: 0, id: child }, 10).await.unwrap();
    let segment = layout::flat::segment(base, 0, head.epoch_of(0).unwrap());
    gc.collect_cell(&*bucket, base, 11).await.unwrap();
    assert!(bucket::head(&*bucket, &segment).await.unwrap().is_some());
    pin.release(&*bucket).await.unwrap();
    gc.collect_cell(&*bucket, base, 12).await.unwrap();
    for key in [&exact, &other, &segment] {
        assert!(bucket::head(&*bucket, key).await.unwrap().is_none(), "{key}");
    }
}

use cladefs::cladefsd::migration::{TargetFault, target_fault};

/// Board 17160. Lose the source before it can retry a durable acceptance. The
/// reaper and boot recovery must each save the staged head from the collector.
#[madsim::test]
async fn accepted_promotion_survives_idle_reaping() {
    recover_staged_promotion(false).await;
}

#[madsim::test]
async fn accepted_promotion_survives_target_restart() {
    recover_staged_promotion(true).await;
}

async fn recover_staged_promotion(restart: bool) {
    use cladefs::cladefsd::control::proto::{
        AbortEphemeralPromotionRequest, HandOverEphemeralCellRequest,
        PrepareEphemeralPromotionRequest, PromoteEphemeralCellRequest,
    };
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::ephemeral(2));
    let manager = manager();
    let (parent, child) = fork_ephemeral(&nodes[0], &manager).await.unwrap();
    let id = cladefs::CellId { tenant: 0, id: child };
    manager
        .spawn(async move {
            let mut client = connect(1).await;
            client
                .prepare_ephemeral_promotion(PrepareEphemeralPromotionRequest {
                    tenant: 0,
                    cell: child,
                    token: 1,
                })
                .await
                .unwrap();
            // Stop pre-copy to permit migration. The staged head survives the abort.
            client
                .abort_ephemeral_promotion(AbortEphemeralPromotionRequest {
                    tenant: 0,
                    cell: child,
                })
                .await
                .unwrap();
            // Host 2 named before anything said it serves: it may be booting still.
            migrating(1, 2, child).await.unwrap();
        })
        .await
        .unwrap();
    let head = bucket_cell::head::get(&*bucket, id).await.unwrap().unwrap();
    let source = head.promoting.unwrap();
    let target = daemon_on(nodes[1].id()).unwrap();
    target_fault(&target, Some(TargetFault::AfterAccept));
    let result = manager
        .spawn(async move {
            connect(1)
                .await
                .hand_over_ephemeral_cell(HandOverEphemeralCellRequest { tenant: 0, cell: child })
                .await
                .map_err(|s| cladefs::cladefsd::control::errno(&s))
        })
        .await
        .unwrap();
    if !restart {
        target_fault(&target, None);
    }
    drop(target);
    assert_eq!(result.unwrap_err(), Some(cladefs::Errno::ENOTCONN));
    kill_down(nodes[0].id()).await;
    if restart {
        restart_host(nodes[1].id()).await;
        // Check boot itself, before the first 75s reaper tick can repair it.
        let boot = madsim::time::Instant::now();
        while !daemon_on(nodes[1].id()).is_some_and(|d| d.serving()) {
            assert!(boot.elapsed() < Duration::from_secs(60), "target did not restart");
            madsim::time::sleep(Duration::from_millis(100)).await;
        }
    } else {
        madsim::time::sleep(Duration::from_secs(310)).await;
    }
    let parent = cladefs::CellId { tenant: 0, id: parent };
    let buckets = [bucket_cell::layout::ephemeral_bucket(parent)].into_iter().collect();
    bucket_cell::lifecycle::decommission(&*bucket, &buckets, source, 100).await.unwrap();
    let mut gc = bucket_cell::collector::Collector::new();
    gc.collect(&*bucket, 1).await.unwrap();
    let staged = bucket_cell::head::get(&*bucket, id).await.unwrap().unwrap();
    let destination = cladefs::ephemeral_host::host_on(daemon_on(nodes[1].id()).unwrap().host())
        .unwrap()
        .incarnation();
    assert_ne!(source, destination);
    assert!(!staged.deleted());
    assert_eq!(staged.promoting, Some(destination));
    manager
        .spawn(async move {
            connect(2)
                .await
                .promote_ephemeral_cell(PromoteEphemeralCellRequest {
                    tenant: 0,
                    cell: child,
                    token: 2,
                })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    madsim::runtime::Handle::current()
        .get_node(nodes[1].id())
        .unwrap()
        .spawn(async move {
            let g = guest().await;
            g.open_cell(id).await.unwrap();
            assert_eq!(
                g.read(cladefs::ExtentId { cell: parent.id, sequence: 1 }, 0, 4096).await.unwrap(),
                block_of(99, 1)
            );
            g.close();
        })
        .await
        .unwrap();
}

/// Board 8577: a target that takes a migration's files and never answers (failpoint
/// `migration::file_unanswered`: its handler wedged, as a stalled disk leaves it, its connection
/// alive) holds neither the source's rounds nor its hand-over. The rounds' request of a kept
/// segment unanswered, HandOverCell answers ENOTCONN once one piece's bound is past
/// (`migration::PIECE_BOUND`, 30 s), not the round's and then its own: the round, stopped, held
/// nothing the hand-over waited for. The cell is given up still, and held no more: the target
/// answering again, AbortMigration has it refused there and served on the source again (EAGAIN, as
/// HandOverCell answers), its blocks reading as written, nothing of it left on the target; then it
/// migrates there whole.
#[madsim::test]
async fn hand_overs_to_wedged_targets_end_within_their_bound() {
    use cladefs::Errno;
    use cladefs::cladefsd::control::errno;
    use cladefs::cladefsd::control::proto::{
        AbortEphemeralMigrationRequest, HandOverEphemeralCellRequest,
    };
    const PIECE_BOUND: Duration = Duration::from_secs(30);
    const BLOCKS: u64 = 4;
    let (bucket, faults) = world();
    faults.set(bucket_cell::faults::Odds::NONE);
    let (nodes, roots) = hosts_keeping(2, &bucket, Kept::ephemeral(2));
    let handle = madsim::runtime::Handle::current();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();
    let manager = manager();
    let (_, child) = fork_ephemeral(&node(0), &manager).await.unwrap();
    let child_id = cladefs::CellId { tenant: 0, id: child };
    // Blocks committed, the last a commit after `segment_age` (60 s), which closes the segment
    // holding them; framed on a thread of its own, it is a kept segment, which the rounds send.
    let (here, files) = node(0)
        .spawn(async move {
            let guest = guest().await;
            let cell = guest.open_cell(child_id).await.unwrap();
            for sequence in 1..=BLOCKS {
                if sequence == BLOCKS {
                    madsim::time::sleep(Duration::from_secs(61)).await;
                }
                let extent = cladefs::ExtentId { cell, sequence };
                guest.write(extent, 0, &block_of(1, sequence)).await.unwrap();
                guest.commit(cladefs::Commit::Uploaded).await.unwrap();
            }
            guest.close();
            let writing =
                host_fs::may_block(|| current_daemon().unwrap().cell_path(child_id)).unwrap();
            let listed = || {
                host_fs::may_block(|| {
                    let mut files = Vec::new();
                    let mut dirs = vec![writing.clone()];
                    while let Some(dir) = dirs.pop() {
                        for entry in host_fs::read_dir(&dir).unwrap() {
                            let entry = entry.unwrap();
                            match entry.metadata().unwrap().is_dir() {
                                true => dirs.push(entry.path()),
                                false => files.push(entry.path()),
                            }
                        }
                    }
                    files
                })
            };
            let segments = writing.join("segments");
            for _ in 0..60 {
                if listed().iter().any(|path| path.starts_with(&segments)) {
                    break;
                }
                madsim::time::sleep(Duration::from_secs(1)).await;
            }
            let files = listed();
            (writing, files)
        })
        .await
        .unwrap();
    let segments = here.join("segments");
    let kept = files.iter().any(|path| path.starts_with(&segments));
    assert!(kept, "no kept segment for the rounds to send: {files:?}");

    let target = daemon_on(nodes[1].id()).unwrap();
    target_fault(&target, Some(TargetFault::FileUnanswered));
    let migrate = move || migrating(1, 2, child);
    manager.spawn(migrate()).await.unwrap().unwrap();
    // The rounds' first request of the kept segment sent, and unanswered.
    madsim::time::sleep(Duration::from_secs(2)).await;
    let hand_over = move || {
        let request = HandOverEphemeralCellRequest { tenant: 0, cell: child };
        async move { connect(1).await.hand_over_ephemeral_cell(request).await.map(drop) }
    };
    let timed = manager.spawn(async move {
        let started = madsim::time::Instant::now();
        let answered = hand_over().await.map_err(|status| errno(&status));
        (answered, started.elapsed())
    });
    let (answered, took) = timed.await.unwrap();
    target_fault(&target, None);
    assert_eq!(answered, Err(Some(Errno::ENOTCONN)));
    // Storage v11 writes the pending Transfer to `<child>head` before calling the target, so
    // `buggify::hold(ZOMBIE_HOLD)` can delay that conditional write by up to `ZOMBIE_HOLD` (8 s)
    // on top of the 30 s `PIECE_BOUND` timeout on the wedged target RPC.
    let bound = PIECE_BOUND + bucket_cell::object_bucket::ZOMBIE_HOLD + Duration::from_secs(5);
    assert!(took >= PIECE_BOUND && took < bound, "{took:?} (bound {bound:?})");
    // Given up still: it opens not.
    let opened =
        node(0).spawn(async move { guest().await.open_cell(child_id).await }).await.unwrap();
    assert_eq!(opened, Err(Errno::EBUSY));

    let aborted = manager.spawn(async move {
        let request = AbortEphemeralMigrationRequest { tenant: 0, cell: child };
        connect(1)
            .await
            .abort_ephemeral_migration(request)
            .await
            .map(drop)
            .map_err(|status| errno(&status))
    });
    assert_eq!(aborted.await.unwrap(), Err(Some(Errno::EAGAIN)), "the cell served here again");
    let read_all = |host: usize| {
        node(host).spawn(async move {
            let guest = guest().await;
            let cell = guest.open_cell(child_id).await.unwrap();
            let mut read = Vec::new();
            for sequence in 1..=BLOCKS {
                let extent = cladefs::ExtentId { cell, sequence };
                read.push(guest.read(extent, 0, 4096).await.unwrap());
            }
            guest.close();
            (cell, read)
        })
    };
    let written: Vec<Vec<u8>> = (1..=BLOCKS).map(|sequence| block_of(1, sequence)).collect();
    assert_eq!(read_all(0).await.unwrap(), (child, written.clone()));
    let target_tenant0 = roots[1].join("cells").join(base32_id::Padded(0).to_string());
    let child_name = base32_id::Padded(child).to_string();
    let left = node(1)
        .spawn(async move {
            host_fs::may_block(|| {
                let Ok(found) = host_fs::read_dir(&target_tenant0) else { return Vec::new() };
                let names =
                    found.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned());
                names.filter(|name| name.contains(&child_name)).collect::<Vec<_>>()
            })
        })
        .await
        .unwrap();
    assert_eq!(left, Vec::<String>::new(), "the cell, or its staging, left on the target");

    manager.spawn(migrate()).await.unwrap().unwrap();
    manager.spawn(hand_over()).await.unwrap().unwrap();
    assert_eq!(read_all(1).await.unwrap(), (child, written));
}

/// The ephemeral attrition profile, as [`ephemeral_cells_survive_crashes_and_migrations`] says,
/// the hosts' disks failing calls once the cell is forked if `disk`, and half its migrations
/// aborted if `aborts` ([`ephemeral_cells_survive_aborted_migrations`]): what was lost, if
/// anything.
async fn ephemeral_attrition(disk: bool, aborts: bool) -> Result<(), String> {
    use cladefs::cladefsd::control::proto::{
        AbortEphemeralMigrationRequest, HandOverEphemeralCellRequest,
    };
    use madsim::rand::Rng as _;
    const ROUNDS: u64 = 6;
    const WRITES: u64 = 5;
    let (bucket, faults, _objects) = world_of_objects();
    let (mut nodes, mut roots) = hosts_keeping(3, &bucket, Kept::ephemeral(3));
    let handle = madsim::runtime::Handle::current();
    let manager = manager();
    let node_ids: Vec<_> = nodes.iter().map(madsim::runtime::NodeHandle::id).collect();
    let node = |host: usize| handle.get_node(node_ids[host]).unwrap();
    let restart = |host: usize| {
        let id = node_ids[host];
        async move {
            let after = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..3000));
            madsim::time::sleep(after).await;
            node_local::restart(id).await;
        }
    };

    let mut host = 0usize;
    let (parent, child) = fork_ephemeral(&node(0), &manager).await?;

    let told = Arc::new(Told::default());
    if disk {
        host_fs::faults::set(DISK_FAULTS);
    }
    // Migrations prepared, and those that moved the cell.
    let (mut tried, mut handed) = (0u32, 0u32);
    for round in 0..ROUNDS {
        let writing = write_round(Some(child), round, WRITES, told.clone());
        let mut written = node(host).spawn(writing);
        let wait = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..2000));
        let done = match madsim::time::timeout(wait, &mut written).await {
            Ok(done) => done,
            Err(_) if madsim::rand::thread_rng().gen_bool(0.5) => {
                // Killed as it writes: what it was told committed is Local, on the disk kept.
                let _ = node_local::kill(nodes[host].id()).await;
                restart(host).await;
                written.await
            }
            Err(_) => written.await,
        };
        // A disk fault can also fail a boot under the writer waiting in guest().
        // In either case keep every acknowledgement in told and surface any panic.
        if let Err(ended) = done {
            assert!(ended.is_cancelled(), "round {round}: writer failed: {ended}");
            log::info!("round {round}: host {} stopped under its writer", host + 1);
        }
        if !madsim::rand::thread_rng().gen_bool(0.6) {
            continue;
        }
        // Migrated live to the next host, that host killed before the hand-over now and then.
        let target = (host + 1) % 3;
        let source = host as u8 + 1;
        let migrated = manager.spawn(migrating(source, source % 3 + 1, child));
        if migrated.await.unwrap().is_err() {
            continue;
        }
        tried += 1;
        madsim::time::sleep(Duration::from_millis(madsim::rand::thread_rng().gen_range(0..1000)))
            .await;
        if madsim::rand::thread_rng().gen_bool(0.3) {
            // Replaced immediately by `restart(target)` next.
            let _ = node_local::kill(nodes[target].id()).await;
            restart(target).await;
        }
        // Board 8577: ended now and then rather than handed over, after a hand-over tried once
        // half the time, which may give the cell up, unanswered, or hand it over. Drawn only when
        // `aborts`, so that the other profiles' seeds draw as they did.
        if aborts && madsim::rand::thread_rng().gen_bool(0.5) {
            let tried = madsim::rand::thread_rng().gen_bool(0.5);
            let ending = manager.spawn(async move {
                let tried = match tried {
                    false => None,
                    true => {
                        let request = HandOverEphemeralCellRequest { tenant: 0, cell: child };
                        let answered =
                            connect(source).await.hand_over_ephemeral_cell(request).await;
                        Some(
                            answered
                                .map(drop)
                                .map_err(|status| cladefs::cladefsd::control::errno(&status)),
                        )
                    }
                };
                let aborted = calling(source, || {
                    let request = AbortEphemeralMigrationRequest { tenant: 0, cell: child };
                    async move { connect(source).await.abort_ephemeral_migration(request).await }
                })
                .await;
                (tried, aborted.map(drop))
            });
            use cladefs::Errno as E;
            let moved = match ending.await.unwrap() {
                // Ended before its hand-over gave the cell up (none tried, the cell open still, or
                // its marker's write failing): served here on.
                (None | Some(Err(Some(E::EIO | E::EBUSY))), Ok(())) => false,
                // Given up, its hand-over unanswered or failing after its marker: the target told
                // to give it up, then refusing it, the cell served here again.
                (Some(Err(Some(E::ENOTCONN | E::EIO))), Err(E::EAGAIN)) => false,
                // Given up, accepted before the abort reached the target: the target's.
                (Some(Err(Some(E::ENOTCONN | E::EIO))), Err(E::EEXIST)) => true,
                // Handed over, or refused, by the hand-over tried: nothing left to end.
                (Some(Ok(())), Err(E::ENOENT)) => true,
                (Some(Err(Some(E::EAGAIN))), Err(E::ENOENT)) => false,
                ended => return Err(format!("round {round}: ending the migration: {ended:?}")),
            };
            if moved {
                handed += 1;
                host = target;
            }
            log::info!("round {round}: the migration aborted, the cell on host {}", host + 1);
            continue;
        }
        let handing = manager.spawn(async move {
            calling(source, || {
                let request = HandOverEphemeralCellRequest { tenant: 0, cell: child };
                async move { connect(source).await.hand_over_ephemeral_cell(request).await }
            })
            .await
        });
        match handing.await.unwrap() {
            Ok(_) => {
                handed += 1;
                host = target;
            }
            Err(cladefs::Errno::EAGAIN) => log::info!("round {round}: the hand-over refused"),
            Err(errno) => return Err(format!("round {round}: handing over: {errno:?}")),
        }
    }

    faults.set(bucket_cell::faults::Odds::NONE);
    host_fs::faults::set(host_fs::faults::Odds::NONE);
    if aborts {
        // A target an abort never reached, down or out of reach as it was sent, gives the
        // migration up once it hears nothing of it for CLADEFSD_MIGRATION_IDLE, five minutes by
        // default, its reaper looking a quarter of that apart (spec_models::ephemeral, `TargetAbort`).
        madsim::time::sleep(Duration::from_secs(300 + 75 + 30)).await;
    }
    // Board 9292: migrated once more, the faults healed, it is handed over: a build whose targets
    // refused every migration (a check refusing every prepare, formats never matching) kept the
    // cell on host 1 throughout, and every round above went on as if refused rightly. No draw of
    // the seed's here, so that the rounds above draw as they did.
    // Board 13812 / 15836 / review 505 #3193 / review 506 #3197: keep `migrate_ephemeral_cell` and
    // `hand_over_ephemeral_cell` separate and inspect the actual `tonic::Status` on prepare so
    // only a confirmed tainted-reference refusal (`ENOTSUP` naming an ambiguous DELETE on that
    // host) skips a candidate target; format/bucket `ENOTSUP` or any hand-over failure still fails
    // immediately. If both existing peers confirmed taint during fault rounds, boot a genuinely
    // fresh 4th host (new disk and fresh `ephemeral-incarnation`, never restarting a tainted host
    // with its old incarnation; board 15942 tracks persisting taint across restarts) so a real
    // post-heal migration + hand-over to a clean incarnation always completes.
    let source = host as u8 + 1;
    let try_final_migration = |candidate: usize| {
        manager.spawn(async move {
            if let Err(refused) = migrating(source, candidate as u8 + 1, child).await {
                let errno = cladefs::cladefsd::control::errno(&refused)
                    .expect("`answering` returns an errno's status");
                let message = refused.message();
                if errno == cladefs::Errno::ENOTSUP
                    && message.contains("ambiguous outcome on this host")
                {
                    return Ok(false);
                }
                return Err(format!("prepare failed: {errno:?} ({message})"));
            }
            calling(source, || {
                let request = HandOverEphemeralCellRequest { tenant: 0, cell: child };
                async move { connect(source).await.hand_over_ephemeral_cell(request).await }
            })
            .await
            .map(|_| true)
            .map_err(|errno| format!("hand-over failed: {errno:?}"))
        })
    };
    let mut final_target = None;
    for offset in [1usize, 2usize] {
        let candidate = (host + offset) % 3;
        match try_final_migration(candidate).await.unwrap() {
            Ok(true) => {
                final_target = Some(candidate);
                break;
            }
            Ok(false) => {
                log::info!(
                    "healed migration from host {source} to host {} confirmed tainted reference \
                     key, trying next peer",
                    candidate + 1
                );
            }
            Err(why) => {
                return Err(format!(
                    "the faults healed, the cell's migration from host {source} to host {} \
                     failed: {why}, {handed} of {tried} hand-overs accepted before",
                    candidate + 1
                ));
            }
        }
    }
    let target = match final_target {
        Some(target) => target,
        None => {
            let fresh = nodes.len();
            let fresh_host = fresh as u8 + 1;
            let fresh_root = Path::new(ROOTS).join(format!("host{fresh_host}"));
            let (root_init, bucket_init) = (fresh_root.clone(), bucket.clone());
            let fresh_node = node_local::build_node(
                |b| b.name(format!("host{fresh_host}")).ip(control(fresh_host).ip()),
                move || {
                    let (root, home) = (root_init.clone(), Home::Shared(bucket_init.clone()));
                    async move { boot(fresh_host, &root, home, Kept::ephemeral(fresh_host)).await }
                },
            );
            nodes.push(fresh_node);
            roots.push(fresh_root);
            handle
                .get_node(nodes[fresh].id())
                .unwrap()
                .spawn(async move {
                    let _ = guest().await;
                })
                .await
                .unwrap();
            match try_final_migration(fresh).await.unwrap() {
                Ok(true) => fresh,
                Ok(false) => {
                    return Err(format!(
                        "fresh host {fresh_host} reported tainted reference key after faults healed"
                    ));
                }
                Err(why) => {
                    return Err(format!(
                        "the faults healed, migration from host {source} to fresh host \
                         {fresh_host} failed: {why}, {handed} of {tried} hand-overs accepted before",
                    ));
                }
            }
        }
    };
    host = target;
    eprintln!("hand-overs accepted: {handed} of {tried}, then the last");
    let expected = told.uploaded.lock().unwrap().clone();
    // Read on its host, again if the host's node starts anew meanwhile, as one whose boot failed on
    // a disk fault does, 1 to 10 s after (board 5721): the read's task goes with it, cancelled.
    let mut read = None;
    for _ in 0..10 {
        let expected = expected.clone();
        let reading = handle.get_node(nodes[host].id()).unwrap().spawn(async move {
            let guest = guest().await;
            let incarnation = cladefs::ephemeral_host::host_on(current_daemon().unwrap().host())
                .unwrap()
                .incarnation();
            let cell = guest.open_cell(cladefs::CellId { tenant: 0, id: child }).await.unwrap();
            let inherited = cladefs::ExtentId { cell: parent, sequence: 1 };
            let inherited = guest.read(inherited, 0, 4096).await;
            let mut read = Vec::new();
            for &sequence in expected.keys() {
                let extent = cladefs::ExtentId { cell, sequence };
                read.push((sequence, guest.read(extent, 0, 4096).await));
            }
            (incarnation, cell, inherited, read)
        });
        match reading.await {
            Ok(done) => {
                read = Some(done);
                break;
            }
            Err(join) if join.is_cancelled() => {
                log::info!("the read's host started anew: reading again");
                madsim::time::sleep(Duration::from_secs(1)).await;
            }
            Err(join) => panic!("the read on host {host} failed: {join}"),
        }
    }
    let read = read.expect("the read's host started anew ten times");
    let (target_incarnation, cell, inherited, read) = read;
    assert_eq!(cell, child, "the cell read is the ephemeral one");
    if inherited.ok() != Some(block_of(99, 1)) {
        return Err("the block the cell inherits read otherwise".to_owned());
    }
    let told = told.uploaded.lock().unwrap().clone();
    assert!(!told.is_empty(), "no write was told committed");
    let lost: Vec<u64> = (read.into_iter())
        .filter(|(sequence, block)| block.as_ref().ok() != told.get(sequence))
        .map(|(sequence, _)| sequence)
        .collect();
    // Storage v11: verify `<child>head` records the final host incarnation as `ephemeral_owner`
    // with no pending transfer, and its permanent clone reference exists under its parent.
    let child_id = cladefs::CellId { tenant: 0, id: child };
    let head = bucket_cell::head::get(&*bucket, child_id)
        .await
        .unwrap()
        .ok_or_else(|| format!("missing bucket head for ephemeral cell {child_id}"))?;
    if head.deleted() || head.transfer.is_some() || head.ephemeral_owner != Some(target_incarnation)
    {
        return Err(format!(
            "unexpected final head for ephemeral cell {child_id}: deleted={} transfer={:?} \
             ephemeral_owner={:?} (expected Some({target_incarnation}))",
            head.deleted(),
            head.transfer,
            head.ephemeral_owner,
        ));
    }
    let origin = head
        .origin()
        .ok_or_else(|| format!("final head for ephemeral cell {child_id} missing origin"))?;
    let ref_key = bucket_cell::layout::reference(origin.parent, origin.at, child_id);
    if bucket_cell::bucket::head(&*bucket, &ref_key).await.unwrap().is_none() {
        return Err(format!(
            "final host {} is missing permanent clone reference {ref_key}",
            host + 1
        ));
    }
    // Only the final host holds the cell's directory on disk.
    for each in 0..nodes.len() {
        let directory = roots[each]
            .join("cells")
            .join(base32_id::Padded(0).to_string())
            .join(base32_id::Padded(child).to_string());
        let checked = async move {
            host_fs::may_block(|| {
                // A lost rename or incomplete drop can leave a partial directory that would block
                // the next migration back, even on a host never picked again (board 18035).
                assert_eq!(
                    host_fs::exists(&directory).unwrap(),
                    each == host,
                    "unexpected placement of {}",
                    directory.display()
                );
            })
        };
        // Its daemon booted first: a host whose boots all failed on disk faults until now, madsim
        // starting it again, finishes boot recovery before we inspect its disk (board 17902).
        manager.spawn(async move { drop(connect(each as u8 + 1).await) }).await.unwrap();
        handle.get_node(nodes[each].id()).unwrap().spawn(checked).await.unwrap();
    }
    if lost.is_empty() {
        Ok(())
    } else {
        Err(format!("blocks told committed, lost or other: {lost:?} of {:?}", told.keys()))
    }
}

/// A missing origin must stop the pass before it deletes even one candidate.
/// None of these keepers has a child head that could prove its liveness.
#[madsim::test]
async fn lost_history_with_standing_references() {
    use bucket_cell::Bucket as _;
    use bucket_cell::{bucket, collector, layout, lifecycle};

    let (_, _, objects) = world_of_objects();
    let own = ObjectBucket::new(objects, "");
    let parent = cladefs::CellId { tenant: 0, id: 1 };
    let child = cladefs::CellId { tenant: 0, id: 2 };
    lifecycle::delete(&own, parent, 1, 1).await.unwrap();
    let segment = layout::flat::segment(parent, 0, 1);
    bucket::create(&own, &segment, vec![1]).await.unwrap();
    for key in [
        layout::reader_pin(parent, 1, 11),
        layout::ephemeral_reference(parent, 1, 12, child),
        layout::hold(parent, 1, 2, 13),
        layout::legacy_hold(parent, 1, 2),
        format!("{}future", layout::origin(parent, 1)),
    ] {
        bucket::create(&own, &key, vec![]).await.unwrap();
        let result = collector::collect_cell(&own, parent, 2).await;
        assert!(matches!(result, Err(bucket_cell::Error::Lost(_))), "{key}: {result:?}");
        assert!(bucket::head(&own, &segment).await.unwrap().is_some());
        own.delete(&key).await.unwrap();
    }
    collector::collect_cell(&own, parent, 3).await.unwrap();
    assert!(bucket::head(&own, &segment).await.unwrap().is_none());
}

/// When an ancestor's origin history is missing, `needing()` must still fail safe if a
/// referencing child is a deleted intermediate clone holding standing references of its own
/// (e.g. grandchildren, ephemeral forks, or pins). Once the deleted intermediate has no standing
/// references left and its own pass has retired its reference, collection may proceed.
#[madsim::test]
async fn lost_history_with_deleted_intermediate() {
    use bucket_cell::Bucket as _;
    use bucket_cell::bucket::PutMode;
    use bucket_cell::record::Made;
    use bucket_cell::{bucket, collector, identity, layout, lifecycle};

    let (_, _, objects) = world_of_objects();
    let own = ObjectBucket::new(objects, "");
    let id = identity::format(&own, &identity::Details::default()).await.unwrap();
    let parent = cladefs::CellId { tenant: 0, id: (u64::from(id.number) << 48) | 1 };
    let intermediate = cladefs::CellId { tenant: 0, id: (u64::from(id.number) << 48) | 2 };
    let grandchild = cladefs::CellId { tenant: 0, id: (u64::from(id.number) << 48) | 3 };

    lifecycle::delete(&own, parent, 1, 1).await.unwrap();
    let segment = layout::flat::segment(parent, 0, 1);
    let checkpoint = layout::flat::checkpoint(parent, 1, 1);
    bucket::create(&own, &segment, vec![1]).await.unwrap();
    bucket::create(&own, &checkpoint, vec![2]).await.unwrap();

    // Deleted intermediate clone whose own prefix still holds standing references.
    let origin = layout::Origin { parent, at: 1, epoch: 1 };
    let mut inter_record = layout::Record::of(&layout::Head::of(Made::Clone(origin), 1));
    inter_record.epoch = layout::Head::FINAL;
    inter_record.token = u64::MAX;
    inter_record.paths_from = 1;
    let storage = own.ratchet().storage();
    let (_, inter_bytes) = inter_record.encode_for_storage(storage).unwrap();
    own.put(&layout::head(intermediate), inter_bytes.into(), PutMode::Create).await.unwrap();

    let parent_ref = layout::reference(parent, 1, intermediate);
    bucket::create(&own, &parent_ref, vec![]).await.unwrap();

    for child_ref in [
        layout::reference(intermediate, 2, grandchild),
        layout::ephemeral_reference(intermediate, 2, 12, grandchild),
        layout::reader_pin(intermediate, 2, 11),
        format!("{}future", layout::origin(intermediate, 2)),
    ] {
        bucket::create(&own, &child_ref, vec![]).await.unwrap();
        let result = collector::collect_cell(&own, parent, 2).await;
        assert!(matches!(result, Err(bucket_cell::Error::Lost(_))), "{child_ref}: {result:?}");
        assert!(bucket::head(&own, &segment).await.unwrap().is_some());
        assert!(bucket::head(&own, &checkpoint).await.unwrap().is_some());
        own.delete(&child_ref).await.unwrap();
    }

    // With no standing references left under the deleted intermediate, the origin is dead, and
    // nothing is lost: the parent's pass reports no loss (board 19163). Nor
    // does it retire the reference itself: a child whose head still names the origin has its
    // reference retired by its own pass alone (board 18894), so the parent's pass leaves its
    // cell whole, deleting nothing, until the intermediate's has run.
    let report = collector::collect_cell(&own, parent, 4).await.unwrap();
    assert_eq!((report.skipped, report.deleted, report.retired), (1, 0, 0), "{report:?}");
    assert!(bucket::head(&own, &parent_ref).await.unwrap().is_some());
    assert!(bucket::head(&own, &segment).await.unwrap().is_some());
    assert!(bucket::head(&own, &checkpoint).await.unwrap().is_some());
    collector::collect_cell(&own, intermediate, 5).await.unwrap();
    assert!(bucket::head(&own, &parent_ref).await.unwrap().is_none());
    // Then collection reclaims the unreferenced data.
    collector::collect_cell(&own, parent, 6).await.unwrap();
    assert!(bucket::head(&own, &segment).await.unwrap().is_none());
    assert!(bucket::head(&own, &checkpoint).await.unwrap().is_none());
}

/// Board 17174: torn mid-syscall local disk crashes injected directly inside `host_fs::aio`
/// (`write -> fdatasync -> rename -> sync_dir`) across WAL volume writes, segment flushes,
/// uploads, cell metadata updates, and part-cache operations recover cleanly without data loss
/// both locally on the crashed host and on cross-host bucket takeover.
#[madsim::test]
async fn mid_syscall_aio_crash_cut_recovers_cleanly() {
    struct ResetCrashCut;
    impl Drop for ResetCrashCut {
        fn drop(&mut self) {
            host_fs::faults::set_crash_cut(host_fs::faults::CrashCut::NONE);
        }
    }
    let _reset = ResetCrashCut;

    let (bucket, faults) = world();
    let (nodes, _roots) = hosts_keeping(2, &bucket, Kept::peers(2));
    let _ended = Ended(nodes.iter().map(|node| node.id()).collect());
    let handle = madsim::runtime::Handle::current();
    let manager = manager();
    let node = |host: usize| handle.get_node(nodes[host].id()).unwrap();

    // Create the cell on host 1 and commit a baseline block before arming mid-syscall crashes.
    let baseline = block_of(0, 1);
    let cell = node(0)
        .spawn({
            let baseline = baseline.clone();
            async move {
                let guest = guest().await;
                let cell = guest.open_new(0, 64 << 20).await.unwrap();
                let ext = cladefs::ExtentId { cell, sequence: 1 };
                guest.write(ext, 0, &baseline).await.unwrap();
                guest.commit(cladefs::Commit::Uploaded).await.unwrap();
                guest.close();
                cell
            }
        })
        .await
        .unwrap();

    let acked: Arc<std::sync::Mutex<Blocks>> = Arc::new(std::sync::Mutex::new(Blocks::new()));
    acked.lock().unwrap().insert(1, baseline);

    // Arm deterministic mid-syscall crash cuts on host 1 only.
    host_fs::faults::set_crash_cut(host_fs::faults::CrashCut {
        nodes: vec![nodes[0].id()],
        crash_odds: 0.2,
        yield_odds: 0.25,
        max_crashes: 4,
        cooldown: Duration::from_millis(200),
    });

    // Write and commit across multiple rounds on host 1, exercising both `Commit::Local` (local
    // WAL volume durability) and `Commit::Uploaded` (segment upload + cell metadata), recovering
    // host 1 after every torn mid-syscall kill.
    for round in 1..=8u64 {
        if handle.is_exit(nodes[0].id()) {
            node_local::restart(nodes[0].id()).await;
        }
        // Wait until host 1's daemon control API is up after any crash-cut reboot.
        let _ = manager.spawn(async move { connect(1).await }).await.unwrap();
        let acked_round = Arc::clone(&acked);
        let res = node(0)
            .spawn(async move {
                let guest = guest().await;
                let opened = match guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await {
                    Ok(opened) => opened,
                    Err(_) => return,
                };
                assert_eq!(opened, cell);
                for step in 1..=6u64 {
                    let seq = (round - 1) * 6 + step + 1;
                    let block = block_of(round, seq);
                    let ext = cladefs::ExtentId { cell, sequence: seq };
                    if guest.write(ext, 0, &block).await.is_err() {
                        break;
                    }
                    // Alternate `Commit::Ordered` followed by `Commit::Uploaded` so mid-syscall
                    // crash cuts land across both in-flight local writes and durable uploads.
                    if step % 2 == 1 {
                        if guest.commit(cladefs::Commit::Ordered).await.is_err() {
                            break;
                        }
                    } else if guest.commit(cladefs::Commit::Uploaded).await.is_ok() {
                        let prev_seq = seq - 1;
                        let mut guard = acked_round.lock().unwrap();
                        guard.insert(prev_seq, block_of(round, prev_seq));
                        guard.insert(seq, block);
                    } else {
                        break;
                    }
                }
                guest.close();
            })
            .await;
        if let Err(killed) = res {
            log::info!("mid-syscall crash cut killed host 1 in round {round}: {killed}");
        }
        madsim::time::sleep(Duration::from_millis(250)).await;
    }

    let hits = host_fs::faults::crash_cut_hits();
    assert!(hits > 0, "expected at least one mid-syscall host_fs::aio crash cut to fire");

    // Disarm faults, ensure host 1 is booted, and verify every locally or bucket-acknowledged
    // block reads back intact on host 1 first.
    host_fs::faults::set_crash_cut(host_fs::faults::CrashCut::NONE);
    faults.set(bucket_cell::faults::Odds::NONE);
    if handle.is_exit(nodes[0].id()) {
        node_local::restart(nodes[0].id()).await;
    }
    let _ = manager.spawn(async move { connect(1).await }).await.unwrap();

    let expected = acked.lock().unwrap().clone();
    assert!(expected.len() >= 2, "expected committed blocks beyond baseline: {}", expected.len());
    let local_lost = again_on(|| node(0), || lost_in(cell, cell, expected.clone(), Blocks::new()))
        .await
        .unwrap();
    assert!(
        local_lost.is_empty(),
        "host 1 lost acknowledged blocks after {hits} mid-syscall crashes: {local_lost:?}"
    );

    // Sync host 1 to the bucket, then take over on host 2 from the bucket alone and verify every
    // acknowledged block matches byte-for-byte.
    manager
        .spawn(async move {
            calling(1, || async move {
                connect(1).await.sync_cell(SyncCellRequest { tenant: 0, cell }).await
            })
            .await
            .unwrap();
            try_take(2, cell, token_of(1)).await.unwrap();
        })
        .await
        .unwrap();
    let remote_lost = again_on(|| node(1), || lost_in(cell, cell, expected.clone(), Blocks::new()))
        .await
        .unwrap();
    assert!(
        remote_lost.is_empty(),
        "host 2 lost acknowledged blocks after takeover following {hits} mid-syscall crashes: \
         {remote_lost:?}"
    );

    let violations = bucket_cell::buggify::violations();
    bucket_cell::buggify::disable();
    assert!(
        violations.is_empty(),
        "mid-syscall crash cut recorded protocol violations: {violations:?}"
    );
}

// cladefs: the workload families ported from local_cell::sim, one module each (AGENTS.md, one
// simulator; boards 14565-14568). Last in the file, so that the macros above are theirs too.
#[path = "madsim/workloads/mod.rs"]
mod workloads;

/// cladefs: operator retirement of every ephemeral-host incarnation with references in `bucket`
/// except those in `live`, the incarnations hosts still running hold: each one's references are of
/// a host lost for good with its disk, as a host replaced is, so an operator decommissions it
/// (`DecommissionHost`).
async fn retire_readers_but(
    bucket: &ObjectBucket,
    live: &std::collections::BTreeSet<u64>,
) -> Result<(), String> {
    use bucket_cell::lifecycle;
    let members =
        bucket_cell::lifecycle::ephemeral_buckets(bucket).await.map_err(|e| e.to_string())?;
    let lost = lifecycle::ephemeral_hosts(bucket, &members).await.map_err(|e| e.to_string())?;
    for (inc, host) in lost {
        if host.references == 0 || live.contains(&inc) {
            continue;
        }
        let done = lifecycle::decommission(bucket, &members, inc, usize::MAX)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(done.left, 0);
    }
    Ok(())
}

/// Regression guard for `tools/bazel/patches/tokio-madsim-determinism.patch` (board 19180,
/// board 19220): `tokio::sync::watch` uses an 8-shard `BigNotify` that upstream indexes via
/// `tokio::runtime::context::thread_rng_n(8)` (Tokio's OS-seeded thread-local `FastRand`).
/// Runs the same seed twice in-process and compares the exact wakeup and completion trace so
/// plain `bazel test --config=madsim //crates/cladefs:madsim_test` fails loudly without needing
/// `MADSIM_TEST_CHECK_DETERMINISM=1` if a `tokio` upgrade ever drops the `#[cfg(madsim)]` patch.
#[test]
fn tokio_watch_multi_waiter_wakeup_is_deterministic() {
    use madsim::rand::Rng as _;
    let run_once = |seed: u64| -> Vec<(u64, u64)> {
        let rt = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
        rt.block_on(async {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            let trace = Arc::new(std::sync::Mutex::new(Vec::with_capacity(16)));
            let mut handles = Vec::with_capacity(16);
            for id in 0..16u64 {
                let mut rx = tx.subscribe();
                let trace = Arc::clone(&trace);
                handles.push(madsim::task::spawn(async move {
                    rx.wait_for(|v| *v).await.unwrap();
                    let draw = madsim::rand::thread_rng().gen_range(1..=100);
                    trace.lock().unwrap().push((id, draw));
                    madsim::time::sleep(Duration::from_micros(draw + id)).await;
                }));
            }
            // Let all 16 waiters register on `BigNotify` before broadcasting.
            madsim::time::sleep(Duration::from_millis(1)).await;
            tx.send_replace(true);
            for handle in handles {
                handle.await.unwrap();
            }
            let trace = trace.lock().unwrap().clone();
            assert_eq!(trace.len(), 16);
            trace
        })
    };
    for seed in 1..=5u64 {
        let first = run_once(seed);
        let second = run_once(seed);
        assert_eq!(
            first, second,
            "tokio::sync::watch wakeup trace diverged on seed {seed} across in-process replays"
        );
    }
}
