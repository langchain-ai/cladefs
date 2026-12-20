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
use bucket_cell::object_bucket::ObjectBucket;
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
    bucket: &Arc<ObjectBucket>,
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
async fn some_cell(bucket: &ObjectBucket, own: CellId) -> CellId {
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
async fn passes(bucket: Arc<ObjectBucket>, cell: u64, round: u64, one_cell: f64) {
    for pass in 0..=u64::MAX {
        let pause = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..300));
        madsim::time::sleep(pause).await;
        let holder = HOLDERS | (round << 20) | pass;
        let mut collector = Collector::new();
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
    let collector_ratchet = Arc::new(
        formats::Ratchet::from_gates(bucket_cell::Bucket::ratchet(&**round.bucket).snapshot())
            .expect("valid test bucket ratchet"),
    );
    let collector_bucket = Arc::new(
        round.bucket.isolated_for_host(collector_ratchet, bucket_cell::bucket::Stopping::default()),
    );
    let passing = node.spawn(passes(collector_bucket, round.cell, round.round, one_cell));
    let mut tasks = vec![passing];
    if kills {
        let n = round.round;
        tasks.push(madsim::task::spawn(async move {
            madsim::time::sleep(dies_after).await;
            // Collector nodes never call `exit_and_restart` and lose no disk after kill.
            let _ = node_local::kill(id).await;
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
    // leftover garbage: earlier rounds that timed out without killing their host can leave stale
    // old-epoch cold uploaders sleeping on their upload interval, and a delayed
    // `restart_on_panic_matching` timer could otherwise reboot a non-owner mid-sweep,
    // writing an unreferenced segment right before `uncollected` checks (board 16324, review 696
    // #4333).
    let quiesced = !(healed.profile.zombies || healed.profile.stale);
    if quiesced {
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
    if quiesced {
        // Drain and fence host 1 before the final sweeps so background local-fork protocol tasks
        // (`madsim::fork_version` / `workloads::forks` unborn cells on host 1, board 16305) finish
        // writing their version checkpoints, references, and heads before `collect_until_quiet` and
        // cannot land a new version checkpoint between `collect_until_quiet` and `uncollected`
        // (board 16729).
        let handle = madsim::runtime::Handle::current();
        let owner = handle.get_node(healed.nodes[0].id()).unwrap();
        let drained = owner
            .spawn(async move {
                match crate::current_daemon() {
                    Some(daemon) => daemon.drain(Duration::from_secs(60)).await,
                    None => Ok(()),
                }
            })
            .await
            .unwrap();
        if let Err(left) = drained {
            return Err(format!("draining host 1 before the last sweeps left work: {left}"));
        }
        crate::fence_host(healed.nodes[0].id()).await;
    }
    let node = collector_node(healed.bucket, HEALED_AT);
    let bucket = healed.bucket.clone();
    if quiesced {
        // Every host is now fenced; any remaining `ReaderPin` was orphaned by a host crash
        // during attrition or a fault-window open retry and is reaped by the collector once
        // `PIN_STALE` elapses (`reader_pin.rs`). Advance the simulated clock past `PIN_STALE`
        // only when such an orphaned pin exists so `collect_until_quiet` reaps it cleanly.
        let check = bucket.clone();
        let has_orphaned_pin = node
            .spawn(async move {
                bucket_cell::bucket::list(&*check, "")
                    .await
                    .map(|metas| {
                        metas.iter().any(|m| {
                            matches!(
                                bucket_cell::layout::kind(&m.key),
                                bucket_cell::layout::Kind::ReaderPin { .. }
                            )
                        })
                    })
                    .map_err(|err| format!("listing bucket for orphaned reader pins: {err}"))
            })
            .await
            .unwrap()?;
        if has_orphaned_pin {
            madsim::time::sleep(Duration::from_millis(bucket_cell::reader_pin::PIN_STALE + 1))
                .await;
        }
    }
    let sweeping =
        async move { bucket_cell::testing::collect_until_quiet(&*bucket).await.map(drop) };
    let swept = node.spawn(sweeping).await.unwrap();
    let left = if quiesced && swept.is_ok() {
        let bucket = healed.bucket.clone();
        Some(
            node.spawn(async move { bucket_cell::testing::uncollected(&*bucket).await })
                .await
                .unwrap(),
        )
    } else {
        None
    };
    if quiesced {
        crate::unfence_host(healed.nodes[0].id());
        node_local::start(healed.nodes[0].id());
    }
    swept
        .map_err(|error| format!("the last sweeps of the collector, the bucket whole: {error}"))?;
    if let Some(left) = left
        && !left.is_empty()
    {
        return Err(format!("the collector's last sweeps left garbage: {left:?}"));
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

// The collector deletes, of a live cell, objects of the head's epoch it may yet name (also
// `collection_needs_epochs`, over plain passes): with passes killed midway too.
needs!(dying_collectors_needs_epochs, collector_epochs, COLLECTOR_DIES);
// `candidates_first` has no search, as `collection_needs_epochs`' comment says: spec_models::bucket's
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
