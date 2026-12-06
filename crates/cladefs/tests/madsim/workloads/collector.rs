// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: The collector killed midway through its passes (board 14568), ported from
//! local_cell::sim's `collect` and `stop_collector` steps and its `collectors`, `collected` and
//! `recovering` profiles. Each round has a collector of its own, a node that passes over the hosts'
//! bucket, a pass over one cell or a sweep over every cell, one after another, as the seed says;
//! killed, as the seed says, at any moment of a pass, its tasks dropped with their requests in
//! flight, as a collector's process dies. The collectors of rounds overlap when one is not killed
//! before the next begins, and with the profile's own (`Profile::collector`): a pass that takes a
//! cell fences the one before it, which deletes nothing more. Once healed, sweeps run until they
//! do nothing, and nothing is left that no live cell needs, nor gone that one does.
//!
//! local_cell::sim's `relocate`, a writer's relocation round (doc-27), is cladefsd's own here: its
//! uploader runs one after each checkpoint, which a BUGGIFY site makes after any segment rather
//! than every 64 (`Options::checkpoint_every`), and the rounds copy out of what frees left sparse
//! ([`relocations_needs_a_round_that_relocates`]). Not ported, as the madsim world has no way to
//! ask for it: the bucket's clock stepped by a `tick` (it is madsim's own, which moves as the
//! simulation sleeps).

use super::{Healed, Round};
use crate::{Blocks, Profile, SEARCHED};
use bucket_cell::collector::Collector;
use bucket_cell::layout::CellId;
use bucket_cell::object_bucket::RoutedBucket;
use cladefs::cladefsd::control::proto::SyncCellRequest;
use futures::StreamExt as _;
use madsim::rand::Rng as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

/// The holders of this family's passes begin here, above the attrition's own collector's (counting
/// from 1, and `u64::MAX - 1` and `u64::MAX` at the end) and `collect_until_quiet`'s (`1 << 40`):
/// each pass's differs from every other's, as a pass's must.
const HOLDERS: u64 = 2 << 40;

/// The last octet of the address of the node that makes the last sweeps once healed: the nodes of
/// the rounds' collectors have that of their round, from 1.
const HEALED_AT: u8 = 250;

/// The collector's node at `10.0.1.NUMBER`, which passes over `bucket` as `cladefs-gc` does, under
/// the hosts' KMS: its environment a host's, as far as the bucket goes ([`crate::collector`]'s, at
/// an address of its own, which each of this family's collectors needs).
pub(super) fn collector_node(
    bucket: &Arc<RoutedBucket>,
    number: u8,
) -> madsim::runtime::NodeHandle {
    let bucket = bucket.clone();
    node_local::build_node(
        |b| b.name(format!("collector {number}")).ip(IpAddr::V4(Ipv4Addr::new(10, 0, 1, number))),
        move || {
            let bucket = bucket.clone();
            async move {
                // A host's token the daemon's bucket asks for, which no placement of the hosts' is.
                // And the hosts' KMS master key, which their tenants' KEKs are under ([`crate::master_key`]).
                let vars = [
                    ("CLADEFSD_BUCKET", "memory:///cells".to_owned()),
                    ("CLADEFSD_TOKEN", "1000".to_owned()),
                    ("CLADEFS_MASTER_KEY", crate::master_key()),
                ];
                node_local::env::set_vars(vars);
                let daemon = cladefs::cladefsd::Daemon::new();
                daemon.use_bucket(bucket);
                std::future::pending::<()>().await;
            }
        },
    )
}

/// A cell for a pass over one cell: one the bucket lists, as the seed picks, or `own`, the
/// round's, which the listing may not have yet, or fail to reach.
async fn some_cell(bucket: &RoutedBucket, own: CellId) -> CellId {
    let mut cells = vec![own];
    let mut listed = std::pin::pin!(bucket_cell::cell::listed(bucket));
    while let Some(found) = listed.next().await {
        match found {
            Ok(cell) => cells.push(cell),
            Err(refused) => {
                log::info!("collector: listing the cells: {refused}");
                break;
            }
        }
    }
    let at = madsim::rand::thread_rng().gen_range(0..cells.len());
    cells[at]
}

/// The passes of one round's collector, one after another until its node is killed, or the heal
/// aborts it: each, as often as `one_cell` says, over one cell alone, else a sweep over every cell,
/// after a pause as the seed says, as a holder of its own (`HOLDERS`, `round`, `pass`). A pass that
/// fails, as the bucket's faults fail its requests, or leaves its cell to another, says so in the
/// log alone: the next one decides anew.
async fn passes(
    bucket: Arc<RoutedBucket>,
    fast: Option<Arc<crate::FastBuckets>>,
    cell: u64,
    round: u64,
    one_cell: f64,
) {
    let fast_buckets = fast.as_ref().map(|f| f.named_buckets()).unwrap_or_default();
    for pass in 0..=u64::MAX {
        let pause = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..300));
        madsim::time::sleep(pause).await;
        let holder = HOLDERS | (round << 20) | pass;
        let mut collector =
            Collector::new().fast_buckets(fast_buckets.clone()).exclusive_fast_buckets(true);
        if madsim::rand::thread_rng().gen_bool(one_cell) {
            let of = some_cell(&bucket, CellId { tenant: 0, id: cell }).await;
            let report = collector.collect_cell(&*bucket, of, holder).await;
            log::info!("collector {round}'s pass {pass} over {of:?}: {report:?}");
        } else {
            let report = collector.collect(&*bucket, holder).await;
            log::info!("collector {round}'s sweep {pass}: {report:?}");
        }
    }
}

/// What the collector killed midway does beside a round's writer: a collector of the round's own
/// (`passes`), on a node of its own, over one cell as often as the seed says; killed, as it says,
/// after a time drawn from 1 ms to 4 s by its power of two, so that some die in the first of a
/// pass's requests and some after many passes. The tasks that begin it and kill it, which the heal
/// aborts: one not killed passes until then, beside the next round's.
pub(crate) fn during(round: &Round<'_>) -> Vec<madsim::task::JoinHandle<()>> {
    let number = u8::try_from(round.round + 1)
        .ok()
        .filter(|&number| number < HEALED_AT)
        .expect("a round numbered below the last sweeps' node's address");
    let (one_cell, kills, dies_after) = {
        let mut rng = madsim::rand::thread_rng();
        let dies_after = Duration::from_micros(1u64 << rng.gen_range(10..22u32));
        (rng.gen_range(0.0..=1.0), rng.gen_bool(0.7), dies_after)
    };
    let node = collector_node(round.bucket, number);
    let id = node.id();
    let passing = node.spawn(passes(
        round.bucket.clone(),
        round.fast.cloned(),
        round.cell,
        round.round,
        one_cell,
    ));
    let mut tasks = vec![passing];
    if kills {
        let n = round.round;
        tasks.push(madsim::task::spawn(async move {
            madsim::time::sleep(dies_after).await;
            node_local::kill(id).await;
            log::info!("round {n}: its collector killed after {dies_after:?}");
        }));
    }
    tasks
}

/// What the collector killed midway checks once healed: sweeps of a collector of its own, one
/// after another until two in a row delete nothing, which finish what the killed passes left;
/// then, with every commit of the cell's host's uploaded, nothing left that no live cell needs
/// (`bucket_cell::testing::uncollected`: the space a pass frees, not only what it keeps, is
/// checked); and every block told uploaded and not freed reads as written, every one freed reads
/// not, and each version, forked, holds what came before it, as attrition's own check had it
/// before these sweeps. The leftover check is not made where zombie requests land late by design
/// (`Profile::zombies`, `Profile::stale`): what lands after the last sweeps is garbage no sweep
/// could have found.
pub(crate) async fn healed(healed: &Healed<'_>) -> Result<(), String> {
    let cell = healed.cell;
    // Fence and stop any non-owner hosts (`nodes[1..]`) before the final sweeps when checking zero
    // leftover garbage: earlier rounds that finished on fast WAL or timed out without killing their
    // host can leave stale old-epoch cold uploaders sleeping on their upload interval, and a
    // delayed `restart_on_panic_matching` timer could otherwise reboot a non-owner mid-sweep,
    // writing an unreferenced segment right before `uncollected` checks (board 16324, review 696
    // #4333).
    if !(healed.profile.zombies || healed.profile.stale) {
        for node in healed.nodes.iter().skip(1) {
            crate::fence_host(node.id()).await;
        }
    }
    // Nothing of the cell's host's in flight: what its uploader had behind, in the bucket.
    let synced = healed.manager.spawn(async move {
        crate::calling(1, || async move {
            let syncing = SyncCellRequest { tenant: 0, cell };
            crate::connect(1).await.sync_cell(syncing).await
        })
        .await
    });
    synced
        .await
        .unwrap()
        .map(drop)
        .map_err(|errno| format!("syncing cell {cell} before the last sweeps: {errno:?}"))?;
    let node = collector_node(healed.bucket, HEALED_AT);
    let bucket = healed.bucket.clone();
    let fast_buckets = healed.fast.map(|f| f.named_buckets()).unwrap_or_default();
    let sweeping = async move {
        if fast_buckets.is_empty() {
            bucket_cell::testing::collect_until_quiet(&*bucket).await.map(drop)
        } else {
            sweep_until_quiet(&bucket, fast_buckets).await
        }
    };
    node.spawn(sweeping)
        .await
        .unwrap()
        .map_err(|error| format!("the last sweeps of the collector, the bucket whole: {error}"))?;
    if !(healed.profile.zombies || healed.profile.stale) {
        let bucket = healed.bucket.clone();
        let left = node.spawn(async move { bucket_cell::testing::uncollected(&*bucket).await });
        let left = left.await.unwrap();
        if !left.is_empty() {
            return Err(format!("the collector's last sweeps left garbage: {left:?}"));
        }
        if let Some(fast) = healed.fast {
            check_no_deleted_fast_wal(&healed.bucket, fast).await?;
        }
    }
    // cladefs: the cell's head a taking record of layout 39, its progress per-epoch states (doc-33,
    // board 16342): what the sweeps went over.
    let bucket = healed.bucket.clone();
    let reading =
        async move { bucket_cell::head::get(&*bucket, CellId { tenant: 0, id: cell }).await };
    let head = node.spawn(reading).await.unwrap();
    let format = head.map_err(|error| format!("reading cell {cell}'s head: {error}"))?;
    let format = format.map(|head| head.format);
    if format != Some(bucket_cell::layout::FORMAT.current) {
        return Err(format!("cell {cell}'s head is of layout {format:?}, not the current"));
    }
    // Read again, on the cell's host, as it is now: what the sweeps just made were not the last
    // the attrition's own checks saw.
    let handle = madsim::runtime::Handle::current();
    let host = || handle.get_node(healed.nodes[0].id()).unwrap();
    let uploaded = healed.told.uploaded.lock().unwrap().clone();
    let freed = healed.told.freed.lock().unwrap().clone();
    let sequences: Vec<u64> = uploaded.keys().copied().collect();
    let reading = || crate::lost_in(cell, cell, uploaded.clone(), freed.clone());
    let lost = crate::again_on(host, reading).await?;
    if !lost.is_empty() {
        return Err(format!(
            "after the collector's last sweeps, blocks told uploaded lost or other, or told freed \
             read back: {lost:?} of {sequences:?}"
        ));
    }
    if healed.profile.versions {
        let made = healed.told.versions.lock().unwrap().clone();
        for (version, before) in made {
            let forking = crate::fork_version(1, cell, version);
            let fork = healed.manager.spawn(forking).await.unwrap()?;
            let sequences: Vec<u64> = before.keys().copied().collect();
            let reading = || crate::lost_in(fork, cell, before.clone(), Blocks::new());
            let lost = crate::again_on(host, reading).await?;
            if !lost.is_empty() {
                return Err(format!(
                    "after the collector's last sweeps, version {version}'s fork lost blocks told \
                     uploaded before it: {lost:?} of {sequences:?}"
                ));
            }
        }
    }
    Ok(())
}

/// The collector killed midway: the profile of the collector's rules (`COLLECTED`: frees leaving
/// objects sparse, versions kept, passes meanwhile and at the end), and a collector of each round
/// killed at a moment of its pass, as the seed says, passes over one cell and sweeps overlapping
/// (local_cell::sim's `collectors`, `collected` and `recovering`).
pub(crate) const COLLECTOR_DIES: Profile = Profile { collector_dies: true, ..Profile::COLLECTED };

/// cladefs: the collector killed midway, restores of versions made and interrupted beside it
/// (`workloads::forks`): a record being made of a version dropped is given up on
/// (`collector_abandons`).
pub(crate) const COLLECTOR_DIES_FORKING: Profile = Profile { forks: true, ..COLLECTOR_DIES };

/// cladefs: [`COLLECTOR_DIES_FORKING`], hosts losing their disks as they are killed, which
/// `workloads::forks` reads as forks abandoned as their records are made, their versions dropped
/// (`Mix::Abandoning`): what such a fork wrote is the collector's alone, and the last sweeps leave
/// none of it, a reference whose record never landed among it (`clones_record_first`,
/// `retirements_marked`, board 14567).
pub(crate) const COLLECTOR_DIES_ABANDONING: Profile =
    Profile { lose: true, ..COLLECTOR_DIES_FORKING };

/// cladefs: the collector killed midway, a fast WAL cell taken over by hosts of either zone, their
/// disks lost at times: the collector keeps the large extents of the epoch the active fast WAL is
/// of, past a take's bump of the head's (`protect_wal_epoch`). No frees or versions, as
/// `Profile::FAST_WAL` has none.
pub(crate) const COLLECTOR_DIES_FAST_WAL: Profile =
    Profile { collector_dies: true, collector: true, ..Profile::FAST_WAL };

/// Runs production [`bucket_cell::sweep::Sweep`] configured with `fast_buckets` until two
/// consecutive sweeps delete and retire nothing (board 14460, review 483 #3041, #3049).
async fn sweep_until_quiet(
    bucket: &Arc<RoutedBucket>,
    fast_buckets: Vec<(String, Arc<bucket_cell::any_bucket::AnyBucket>)>,
) -> Result<(), bucket_cell::Error> {
    use bucket_cell::sweep::{Limits, Mode, Sweep};
    let sweep = Sweep { mode: Mode::Delete, at_once: 4, lease: 0, slowest: 0, spawned: true };
    let limits = Limits { fast_buckets, exclusive_fast_buckets: true, ..Limits::default() };
    let own = bucket.own();
    let mut quiet = 0usize;
    for _ in 0..32 {
        let swept = sweep.run_limited(bucket, Some(&own), None, &limits, |_| {}).await;
        if !swept.complete() {
            return Err(bucket_cell::Error::Read(format!(
                "production sweep incomplete: {swept:?}"
            )));
        }
        if swept.report.deleted == 0 && swept.report.retired == 0 && swept.report.removed == 0 {
            quiet += 1;
            if quiet >= 2 {
                return Ok(());
            }
        } else {
            quiet = 0;
        }
    }
    Err(bucket_cell::Error::Read("production sweep did not quiesce".to_owned()))
}

/// Checks that no fast WAL bucket still holds `Kind::Wal` objects of any deleted or absent cell,
/// nor any `Kind::SharedWal` objects whose `(host_incarnation, stream_epoch)` is no longer named
/// by any live cell's cold head (board 14460, board 16165, review 483 #3049, review 624 #3940),
/// but the fences the sweep keeps: a v2 stream's 24-byte `CFTX`, and a v3 stream's fenced tail
/// ([`kept_v3_fence`], board 16490).
async fn check_no_deleted_fast_wal(
    cold: &RoutedBucket,
    fast: &crate::FastBuckets,
) -> Result<(), String> {
    use futures::StreamExt as _;
    let mut live_shared: std::collections::BTreeSet<(u64, u64)> = std::collections::BTreeSet::new();
    let mut cold_cells = std::pin::pin!(bucket_cell::cell::listed(&*cold));
    while let Some(cell) = cold_cells.next().await {
        let cell = cell.map_err(|err| format!("listing cold cells: {err}"))?;
        if let Some(head) = bucket_cell::head::get(cold, cell)
            .await
            .map_err(|err| format!("reading cold head of {cell}: {err}"))?
            && !head.deleted()
            && let Some(shared) =
                head.fast_wal.as_ref().and_then(|fw| fw.active.as_ref()).and_then(|a| a.shared)
        {
            live_shared.insert((shared.host_incarnation, shared.stream_epoch));
        }
    }
    for (url, bucket) in fast.named_buckets() {
        let listed = bucket_cell::bucket::list(&*bucket, "")
            .await
            .map_err(|err| format!("listing fast bucket {url}: {err}"))?;
        // Of each host incarnation's shared streams, the newest listed, and of each stream, its
        // highest segment.
        let mut newest: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
        let mut tails: std::collections::BTreeMap<(u64, u64), u64> =
            std::collections::BTreeMap::new();
        for meta in &listed {
            if let bucket_cell::layout::Kind::SharedWal {
                host_incarnation,
                stream_epoch,
                segment,
            } = bucket_cell::layout::kind(&meta.key)
            {
                let at = newest.entry(host_incarnation).or_default();
                *at = (*at).max(stream_epoch);
                let tail = tails.entry((host_incarnation, stream_epoch)).or_default();
                *tail = (*tail).max(segment);
            }
        }
        for meta in listed {
            match bucket_cell::layout::kind(&meta.key) {
                bucket_cell::layout::Kind::Wal { cell, .. } => {
                    let live = bucket_cell::head::get(cold, cell)
                        .await
                        .map_err(|err| format!("reading cold head of {cell}: {err}"))?
                        .is_some_and(|head| !head.deleted());
                    if !live {
                        return Err(format!(
                            "fast bucket {url} still holds {} of deleted cell {cell}",
                            meta.key
                        ));
                    }
                }
                bucket_cell::layout::Kind::SharedWal {
                    host_incarnation,
                    stream_epoch,
                    segment,
                } => {
                    let stream = (host_incarnation, stream_epoch);
                    // A v3 stream's fenced tail, its host's newest stream's, the barrier the sweep
                    // keeps (board 16490).
                    if !live_shared.contains(&stream)
                        && newest.get(&host_incarnation) == Some(&stream_epoch)
                        && tails.get(&stream) == Some(&segment)
                        && kept_v3_fence(&bucket, &meta).await?
                    {
                        continue;
                    }
                    if !live_shared.contains(&stream) {
                        // A 24-byte `CFTX` empty fence MUST be retained to block late offset-0
                        // writer appends (review 649 `#4056`); any data segment or `CFTT` rolled
                        // tombstone on a dead fenced stream must be reclaimed.
                        let is_cftx = if meta.size == 24 {
                            bucket_cell::bucket::get(&*bucket, &meta.key)
                                .await
                                .map_err(|err| format!("reading {}: {err}", meta.key))?
                                .is_some_and(|obj| {
                                    obj.bytes.len() == 24 && &obj.bytes[..4] == b"CFTX"
                                })
                        } else {
                            false
                        };
                        if !is_cftx {
                            return Err(format!(
                                "fast bucket {url} still holds unreclaimed shared WAL {} \
                                 (size={}, incarnation={host_incarnation}, stream={stream_epoch})",
                                meta.key, meta.size
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// cladefs: whether `meta`, of a v3 shared stream (`CFWAL003`, board 16490), is a fence the sweep
/// keeps as its stream's barrier: a 48-byte v3 `CFTX`, or a segment ending in a 44-byte `CFWX`
/// record. Its framing unchecked: the oracle's question is only what the sweep left.
async fn kept_v3_fence(
    bucket: &bucket_cell::any_bucket::AnyBucket,
    meta: &bucket_cell::bucket::Meta,
) -> Result<bool, String> {
    let Some(obj) = bucket_cell::bucket::get(bucket, &meta.key)
        .await
        .map_err(|err| format!("reading {}: {err}", meta.key))?
    else {
        return Ok(false);
    };
    let bytes = &obj.bytes;
    let cftx = bytes.len() == 48 && bytes.starts_with(b"CFTX") && bytes[4..8] == 3u32.to_le_bytes();
    let fenced = bytes.starts_with(b"CFWAL003")
        && bytes.len() >= 56 + 44
        && &bytes[bytes.len() - 44..bytes.len() - 40] == b"CFWX";
    Ok(cftx || fenced)
}

/// cladefs: board 14460, review 483 #3041/#3049: deleting a fast WAL cell written across zones by
/// real `cladefsd` daemons and running production [`bucket_cell::sweep::Sweep`] configured with
/// the zonal fast buckets reclaims every `<cell>wal/` object across all zones and leaves no cold
/// garbage behind.
#[madsim::test]
async fn deleted_fast_wal_cells_leave_no_wal_objects_after_production_sweep() {
    let (bucket, faults) = crate::world();
    let fast = crate::fast_buckets();
    let (nodes, _roots) = crate::hosts_keeping(3, &bucket, crate::Kept::NONE, Some(fast.clone()));
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let manager = crate::manager();
    let told = Arc::new(crate::Told::default());
    faults.set(bucket_cell::faults::Odds::NONE);
    for f in &fast.faults {
        f.set(bucket_cell::faults::Odds::NONE);
    }

    let cell = manager.spawn(crate::make_fast_wal_cell(1)).await.unwrap();
    // Write on host 1 (zone 0), then take over on host 2 (zone 1) and write again so fast WAL
    // objects exist in BOTH zones before deletion (review 484 #3061).
    let handle = madsim::runtime::Handle::current();
    let node0 = handle.get_node(nodes[0].id()).unwrap();
    let node1 = handle.get_node(nodes[1].id()).unwrap();
    let wrote0 = node0.spawn(crate::write_round(Some(cell), 0, 4, told.clone())).await.unwrap();
    assert_eq!(wrote0, Some(cell), "zone 0 write_round must succeed");
    manager
        .spawn(async move { crate::try_take(2, cell, crate::token_of(1)).await })
        .await
        .unwrap()
        .unwrap();
    let wrote1 = node1.spawn(crate::write_round(Some(cell), 1, 4, told.clone())).await.unwrap();
    assert_eq!(wrote1, Some(cell), "zone 1 write_round must succeed");

    // Stop host daemons so no writer appends after deletion, then delete the cell.
    for node in &nodes {
        node_local::kill(node.id()).await;
    }
    let cid = CellId { tenant: 0, id: cell };
    let named = fast.named_buckets();
    assert!(named.len() >= 2, "expected at least 2 fast WAL zones");
    for (url, fast_bucket) in &named {
        let zone_wal = bucket_cell::bucket::list(&**fast_bucket, "")
            .await
            .unwrap()
            .into_iter()
            .filter(|meta| {
                matches!(
                    bucket_cell::layout::kind(&meta.key),
                    bucket_cell::layout::Kind::Wal { cell: of, .. } if of == cid
                ) || matches!(
                    bucket_cell::layout::kind(&meta.key),
                    bucket_cell::layout::Kind::SharedWal { .. }
                )
            })
            .count();
        assert!(zone_wal > 0, "expected fast WAL objects for cell {cid} in {url} before deletion");
    }
    assert!(
        bucket_cell::lifecycle::delete_existing(&*bucket, cid, 99, u64::MAX).await.unwrap(),
        "expected fast WAL cell to be live before deletion"
    );

    // First run an unconfigured production Sweep (no fast_buckets): it must retain the final
    // head so fast WAL objects are never orphaned (review 483 #3041).
    let gc_node = collector_node(&bucket, HEALED_AT);
    let unconfigured_bucket = bucket.clone();
    gc_node
        .spawn(async move {
            use bucket_cell::sweep::{Limits, Mode, Sweep};
            let sweep =
                Sweep { mode: Mode::Delete, at_once: 4, lease: 0, slowest: 0, spawned: true };
            let own = unconfigured_bucket.own();
            let swept = sweep
                .run_limited(&unconfigured_bucket, Some(&own), None, &Limits::default(), |_| {})
                .await;
            assert!(swept.complete(), "unconfigured sweep failed: {swept:?}");
        })
        .await
        .unwrap();
    assert!(
        bucket_cell::head::get(&*bucket, cid).await.unwrap().is_some(),
        "unconfigured production sweep must retain final head naming an unconfigured fast bucket"
    );

    // Now run production Sweep with the zonal fast buckets configured.
    let sweep_bucket = bucket.clone();
    let fast_buckets = fast.named_buckets();
    gc_node
        .spawn(async move { sweep_until_quiet(&sweep_bucket, fast_buckets).await })
        .await
        .unwrap()
        .unwrap();

    check_no_deleted_fast_wal(&bucket, &fast).await.unwrap();
    assert!(
        bucket_cell::head::get(&*bucket, cid).await.unwrap().is_none(),
        "configured production sweep must remove final head once fast WAL is reclaimed"
    );
    let left = gc_node
        .spawn({
            let bucket = bucket.clone();
            async move { bucket_cell::testing::uncollected(&*bucket).await }
        })
        .await
        .unwrap();
    assert!(left.is_empty(), "production sweep left cold garbage: {left:?}");
}

/// Board 16165 / review 624 `#3940`: restarting a daemon with host-shared fast WAL cells gives it
/// a new random `host_incarnation`; once the reopened cells activate on the new incarnation,
/// production `Sweep` deletes every `hosts/<old_incarnation>/wal/...` object while keeping the
/// live incarnation's stream intact: of a bucket at `storage` 5, fast WAL v2.
#[madsim::test]
async fn shared_fast_wal_restart_sweeps_old_incarnation_streams() {
    restart_sweeps_old_incarnation_streams(5).await;
}

/// Board 16490: [`shared_fast_wal_restart_sweeps_old_incarnation_streams`] of a bucket at
/// `storage` 6, fast WAL v3, whose records the collector cannot write: the old incarnation's
/// superseded streams go whole, its newest loses the segments before its fenced tail, which stays
/// as it was, and nothing is written into any of them.
#[madsim::test]
async fn shared_fast_wal_v3_restart_sweeps_old_incarnation_streams() {
    restart_sweeps_old_incarnation_streams(6).await;
}

/// The restart and sweep of the tests above, of a bucket at `storage`.
async fn restart_sweeps_old_incarnation_streams(storage: u32) {
    let (bucket, faults) = crate::world();
    let gates = formats::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    bucket_cell::gates::spread(gates, &*bucket).await.unwrap();
    let fast = crate::fast_buckets();
    let (nodes, _roots) = crate::hosts_keeping(2, &bucket, crate::Kept::NONE, Some(fast.clone()));
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let manager = crate::manager();
    let told = Arc::new(crate::Told::default());
    faults.set(bucket_cell::faults::Odds::NONE);
    for f in &fast.faults {
        f.set(bucket_cell::faults::Odds::NONE);
    }

    let cell = manager.spawn(crate::make_fast_wal_cell(1)).await.unwrap();
    let handle = madsim::runtime::Handle::current();
    let node0 = handle.get_node(nodes[0].id()).unwrap();
    assert_eq!(
        node0.spawn(crate::write_round(Some(cell), 0, 4, told.clone())).await.unwrap(),
        Some(cell)
    );

    let cid = CellId { tenant: 0, id: cell };
    let head_before = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    let old_inc = head_before
        .fast_wal
        .as_ref()
        .and_then(|fw| fw.active.as_ref())
        .and_then(|a| a.shared)
        .expect("cell must run on host-shared fast WAL (storage v5 or later)")
        .host_incarnation;

    // Kill and restart host 1 -> boots with a fresh random `host_incarnation`, reopens cell.
    crate::restart_host(nodes[0].id()).await;
    manager
        .spawn(async move { crate::try_take(1, cell, crate::token_of(1)).await })
        .await
        .unwrap()
        .unwrap();
    let node0_after = handle.get_node(nodes[0].id()).unwrap();
    assert_eq!(
        node0_after.spawn(crate::write_round(Some(cell), 1, 4, told.clone())).await.unwrap(),
        Some(cell)
    );
    let head_after = bucket_cell::head::get(&*bucket, cid).await.unwrap().unwrap();
    let new_inc = head_after
        .fast_wal
        .as_ref()
        .and_then(|fw| fw.active.as_ref())
        .and_then(|a| a.shared)
        .expect("reopened cell must run on new host-shared incarnation")
        .host_incarnation;
    assert_ne!(old_inc, new_inc, "restarted daemon must mint a new host_incarnation");

    // The old incarnation's shared WAL objects, by key, and its streams' newest and tails.
    let old_objects = || async {
        let mut found = std::collections::BTreeMap::new();
        for (_, fb) in fast.named_buckets() {
            for meta in
                bucket_cell::bucket::list(&*fb, bucket_cell::layout::SHARED_WAL_HOSTS_PREFIX)
                    .await
                    .unwrap()
            {
                if let bucket_cell::layout::Kind::SharedWal { host_incarnation, .. } =
                    bucket_cell::layout::kind(&meta.key)
                    && host_incarnation == old_inc
                {
                    let obj = bucket_cell::bucket::get(&*fb, &meta.key).await.unwrap().unwrap();
                    found.insert(meta.key.clone(), obj.bytes.to_vec());
                }
            }
        }
        found
    };
    let before = old_objects().await;
    let v3 = |bytes: &[u8]| {
        bytes.starts_with(b"CFWAL003") || (bytes.len() == 48 && bytes[4..8] == 3u32.to_le_bytes())
    };
    assert!(!before.is_empty(), "old incarnation {old_inc} wrote no shared WAL");
    assert!(
        before.values().all(|bytes| v3(bytes) == (storage >= 6)),
        "storage {storage}'s streams are of fast WAL {}",
        if storage >= 6 { "v3" } else { "v2" }
    );

    // Run production Sweep with exclusive fast buckets: of v2, the old incarnation's fenced stream
    // MUST be compacted down to a 24-byte `CFTX` fence (with all data reclaimed and late offset-0
    // appends still blocked, `#4056`); of v3, its superseded streams deleted and its newest down
    // to its fenced tail, untouched (board 16490); the new incarnation's stream intact.
    let gc_node = collector_node(&bucket, HEALED_AT);
    let sweep_bucket = bucket.clone();
    let fast_buckets = fast.named_buckets();
    gc_node
        .spawn(async move { sweep_until_quiet(&sweep_bucket, fast_buckets).await })
        .await
        .unwrap()
        .unwrap();

    check_no_deleted_fast_wal(&bucket, &fast).await.unwrap();
    let after = old_objects().await;
    let mut new_present = 0usize;
    for (_, fb) in fast.named_buckets() {
        for meta in bucket_cell::bucket::list(&*fb, bucket_cell::layout::SHARED_WAL_HOSTS_PREFIX)
            .await
            .unwrap()
        {
            if let bucket_cell::layout::Kind::SharedWal { host_incarnation, .. } =
                bucket_cell::layout::kind(&meta.key)
                && host_incarnation == new_inc
            {
                new_present += 1;
            }
        }
    }
    assert!(new_present > 0, "live incarnation {new_inc} shared WAL objects must be preserved");
    let mut by_stream: std::collections::BTreeMap<u64, Vec<&[u8]>> =
        std::collections::BTreeMap::new();
    for (key, bytes) in &after {
        if let bucket_cell::layout::Kind::SharedWal { stream_epoch, .. } =
            bucket_cell::layout::kind(key)
        {
            by_stream.entry(stream_epoch).or_default().push(bytes);
        }
    }
    for (stream_epoch, left) in &by_stream {
        assert!(
            left.len() <= 1,
            "at most one fence may remain per retired stream ({old_inc}, {stream_epoch}): {}",
            left.len()
        );
    }
    if storage >= 6 {
        // What stays is the newest stream's fenced tail, as it was: nothing written into v3.
        let newest = before.keys().filter_map(|key| match bucket_cell::layout::kind(key) {
            bucket_cell::layout::Kind::SharedWal { stream_epoch, .. } => Some(stream_epoch),
            _ => None,
        });
        let newest = newest.max();
        // The newest old stream's tail, a fence before the sweep (the reopening take's), stays:
        // its host's barrier (TLA+: `sweepKeepsFence`, `sweepSupersededWhole`).
        let fenced_tail = before
            .iter()
            .filter(|(key, _)| {
                matches!(bucket_cell::layout::kind(key),
                    bucket_cell::layout::Kind::SharedWal { stream_epoch, .. }
                        if Some(stream_epoch) == newest)
            })
            .max_by_key(|(key, _)| match bucket_cell::layout::kind(key) {
                bucket_cell::layout::Kind::SharedWal { segment, .. } => segment,
                _ => 0,
            })
            .filter(|(_, bytes)| {
                (bytes.len() == 48 && bytes.starts_with(b"CFTX"))
                    || (bytes.len() >= 100 && &bytes[bytes.len() - 44..bytes.len() - 40] == b"CFWX")
            });
        if let Some((key, _)) = fenced_tail {
            assert!(after.contains_key(key), "the newest old stream's fenced tail {key} must stay");
        }
        for (key, bytes) in &after {
            assert_eq!(before.get(key), Some(bytes), "{key} must stay as it was");
            assert!(
                matches!(bucket_cell::layout::kind(key),
                    bucket_cell::layout::Kind::SharedWal { stream_epoch, .. }
                        if Some(stream_epoch) == newest),
                "only the newest old stream's fence may stay: {key}"
            );
        }
        assert!(
            before.len() < 2 || after.len() < before.len(),
            "the sweep reclaimed none of the old incarnation's {} objects",
            before.len()
        );
    } else {
        for (key, bytes) in &after {
            assert!(
                bytes.len() == 24 && &bytes[..4] == b"CFTX",
                "old incarnation {old_inc} shared WAL data must be reclaimed: {key}"
            );
        }
    }
}

/// cladefs: doc-24, board 14568: the attrition profile, its writers freeing blocks and making
/// versions as they go, a collector of each round passing over the bucket, one cell or every cell,
/// killed midway as the seed says, the collectors of rounds racing each other and the profile's own
/// and fencing each other: every block told uploaded and not freed reads back as written, none
/// freed does, each version holds what came before it, and once healed the sweeps leave no
/// garbage.
#[madsim::test]
async fn collectors_killed_midway_keep_what_is_live() {
    crate::survives(COLLECTOR_DIES).await;
}

/// cladefs: board 14568: [`collectors_killed_midway_keep_what_is_live`], a fast WAL cell taken
/// over across zones, hosts losing their disks: what the collector deletes of a cell's objects,
/// killed midway or not, is no large extent the fast WAL names.
#[madsim::test]
async fn collectors_killed_midway_keep_what_the_fast_wal_names() {
    crate::survives(COLLECTOR_DIES_FAST_WAL).await;
}

// The collector deletes, of a live cell, objects of the head's epoch it may yet name (also
// `collection_needs_epochs`, over plain passes): with passes killed midway too.
needs!(dying_collectors_needs_epochs, collector_epochs, COLLECTOR_DIES);
// `candidates_first` has no search, as `collection_needs_epochs`' comment says: specs/bucket's
// NoCandidatesFirst shows it needed.
// A pass of the collector gives up on the restores of versions dropped, which a pass killed midway
// leaves for the next. Depends on `workloads::forks` making restores that a version's drop
// interrupts; not measured yet.
needs!(dying_collectors_needs_abandoning_restores, collector_abandons, COLLECTOR_DIES_FORKING);
/// cladefs: board 14567: [`COLLECTOR_DIES_FORKING`]: versions forked, dropped as they are, hosts
/// killed as they fork, beside collectors killed midway: what every fork told made holds reads
/// back, and the last sweeps leave nothing no live cell needs, no reference of a fork gone among
/// it.
#[madsim::test]
async fn collectors_killed_midway_leave_no_forks_behind() {
    crate::survives(COLLECTOR_DIES_FORKING).await;
}

/// cladefs: board 14567: [`COLLECTOR_DIES_ABANDONING`]: forks abandoned as their records are made,
/// their hosts' disks lost, their versions dropped: the last sweeps leave nothing of them.
#[madsim::test]
async fn collectors_killed_midway_leave_no_abandoned_forks_behind() {
    crate::survives(COLLECTOR_DIES_ABANDONING).await;
}

// A clone's record written before its reference (local_cell::sim's
// `forgotten_restores_need_clones_record_first`, TASK-395.10): written first, a reference whose
// record never landed, its fork abandoned, stays for ever, garbage no pass retires.
leaks!(abandoned_forks_needs_clones_record_first, clones_record_first, COLLECTOR_DIES_ABANDONING);
// A reference a pass retired marked so (local_cell::sim's `restores_need_retirements_marked`,
// TASK-395.13): a slow host's, written after its retirement, stays for ever unmarked, no pass of
// its child's cell looking at it again.
leaks!(dying_collectors_needs_retirements_marked, retirements_marked, COLLECTOR_DIES_FORKING);
// The collector keeps the large extents of the fast WAL's active epoch past a take's bump of the
// head's, until the taker flushes. Not measured yet (local_cell::sim's search needed zombie
// creates held to find it).
needs!(dying_collectors_needs_the_wal_epoch, protect_wal_epoch, COLLECTOR_DIES_FAST_WAL);

/// What a seed's process of a reaching search ([`reached`]) says on its standard output before how
/// many times it reached its case, on a line.
const REACHED: &str = "cladefs-madsim-collector reached: ";

/// cladefs: the search at `name`, its test's path (`crate::test_path`), that some seed of `profile`
/// reaches its case, `count` times it did
/// since its process began, and keeps what is live: were none to reach it, the profile's tests
/// would check nothing of it and pass. A seed that loses what it was told fails it, as does one
/// that runs past its time, every rule on: a run that never ends. Each seed a process of its own,
/// as the rules' searches' are ([`crate::searched`]), and run once, as they are (`_needs_`).
pub(crate) fn reached(name: &str, profile: Profile, count: fn() -> u64) {
    if let Ok(seed) = std::env::var(crate::SEARCH_SEED) {
        let seed = seed.parse().expect("a search's seed is a number");
        let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
        match runtime.block_on(crate::attrition(profile)) {
            Ok(()) => println!("{REACHED}{}", count()),
            Err(lost) => println!("{}{lost}", crate::LOST),
        }
        return;
    }
    let binary = std::env::current_exe().unwrap();
    for seed in 1..=SEARCHED {
        let said = crate::searched(&binary, &name, seed, crate::SEARCH_SEED_TIME)
            .unwrap_or_else(|| panic!("seed {seed} ran past {:?}", crate::SEARCH_SEED_TIME));
        if let Some((_, lost)) = said.split_once(crate::LOST) {
            panic!("seed {seed}: {}", lost.lines().next().unwrap_or_default());
        }
        let times: u64 = said
            .split_once(REACHED)
            .and_then(|(_, line)| line.lines().next()?.trim().parse().ok())
            .unwrap_or_else(|| panic!("seed {seed} said nothing of what it reached: {said}"));
        if times > 0 {
            eprintln!("seed {seed} reached it {times} times");
            return;
        }
    }
    panic!("no seed of {SEARCHED} of {profile:?} reached what {name} searches for");
}

/// cladefs: board 14568, from local_cell::sim's `relocations_keep_what_recoveries_need`: some seed
/// of [`COLLECTOR_DIES`] relocates, its writers' rounds (doc-27) copying out of what frees left
/// sparse while collectors die midway and committing the moves, durably
/// (`local_cell::relocations_committed`), and keeps what is live, as
/// [`collectors_killed_midway_keep_what_is_live`] checks ([`reached`]). Its writers commit in
/// bursts, segments of several blocks, which frees leave sparse (`Told::bursts`); seed 371 is the
/// first that relocates (2026-12-06).
#[test]
fn relocations_needs_a_round_that_relocates() {
    reached(
        &crate::test_path(module_path!(), "relocations_needs_a_round_that_relocates"),
        COLLECTOR_DIES,
        local_cell::relocations_committed,
    );
}

/// cladefs: board 14567, from local_cell::sim's `passes_over_cells_being_made` (`fresh_cells`,
/// TASK-395.4): some seed of [`COLLECTOR_DIES_FORKING`] has a pass of the collector's, holding its
/// cell's lease, read the cell's head as a fork's child being made, live
/// (`bucket_cell::collector::forking_passes`, hotbed review 775), and keeps what is live, as
/// [`collectors_killed_midway_leave_no_forks_behind`] checks ([`reached`]).
#[test]
fn one_cell_passes_needs_one_over_a_cell_being_made() {
    reached(
        &crate::test_path(module_path!(), "one_cell_passes_needs_one_over_a_cell_being_made"),
        COLLECTOR_DIES_FORKING,
        bucket_cell::collector::forking_passes,
    );
}
