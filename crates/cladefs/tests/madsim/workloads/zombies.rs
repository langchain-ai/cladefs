// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: Zombie requests landing late, by BUGGIFY, and the takeovers they race (board 14565),
//! local_cell::sim's `open` (a takeover), `hold` and profiles `takeovers`, `recreated`,
//! `fast_wal_takeovers` and `fast_wal_zombies`, ported.
//!
//! A zombie is a writer taken over whose requests are in flight still: its create of a segment, its
//! swap of the head, its append to a fast WAL segment, which land after its successor's take, fence
//! or sweep. Three things make one here. The bucket holds a write a long while now and then before
//! it goes out (`bucket_cell::object_bucket`'s BUGGIFY sites, which local_cell::sim's `hold` made by
//! parking a taken-over writer's creates until a delete at their key: a segment's create has a site
//! of its own, held often); beside each round's writer, other hosts take its cell at the same
//! placement, at times the seed draws, most of them soon after the round begins, some of them again
//! ([`during`]), rather than only the next round's host once the writer has had its time, as the
//! attrition has it; and, of a fast WAL cell, a rival's host dies as it takes (its successor's
//! recovery stopped midway), and the fast buckets, and the cold one, go out of reach for stretches,
//! so that writers degrade and takes stall between their swap of the head and their flush
//! ([`degraded`]). What a zombie's request lands on is what the attrition's own check reads: every
//! block told uploaded, or told durable by a fast WAL, reads back once healed.

use super::{Healed, Round};
use crate::{Profile, SEARCHED, control, shuffled, token_of};
use bucket_cell::faults::{Odds, Seeded};
use cladefs::cladefsd::control::proto::{CreateCellRequest, DropCellRequest};
use madsim::rand::Rng as _;
use std::sync::Arc;
use std::time::Duration;

/// cladefs: the odds that a round has the cell taken by rivals of its writer's host.
const RIVALED: f64 = 0.85;

/// cladefs: the latest after a round's take that a rival takes the cell, a writer's first writes to
/// its done, as the attrition waits for it (up to 3 s) before the next round's take. Drawn by its
/// powers of two ([`soon`]), so that most rivals come within the writer's first requests.
const RIVAL_WITHIN: Duration = Duration::from_millis(2500);

/// cladefs: how often a rival tries to take the cell, a host's copy of an earlier round dropped
/// first, or the bucket refusing, before it gives up: a rival's take failing is no zombie, not a
/// loss.
const RIVAL_TRIES: usize = 5;

/// cladefs: the odds that a rival, having taken the cell, takes it again a while after, up to three
/// takes in all: each bumps the head's epoch again, past the writer's and the rival's own, whose
/// requests are in flight still (local_cell::sim's many `takeover` steps in a row).
const RIVAL_AGAIN: f64 = 0.3;

/// cladefs: the odds, of a fast WAL cell's round, that a rival's host dies as it takes the cell
/// (`wal_kept_on_take`, `wal_activates_after_flush`: a take stopped after its swap of the head,
/// before its flush), losing its disk now and then, and is started again a while after.
const CRASHED: f64 = 0.35;

/// cladefs: the odds, of a fast WAL cell's round, that its fast buckets go out of reach, or fail,
/// for a stretch ([`degraded`]).
const DEGRADED: f64 = 0.6;

/// cladefs: the odds that the cold bucket is troubled with them, its uploads and acknowledgements
/// behind and takes' flushes failing.
const COLD_TOO: f64 = 0.3;

/// cladefs: how a bucket fails in a stretch of trouble ([`degraded`]): a quarter of its requests
/// fail before or after they land, a quarter go out of reach, for a second and a half each, as a
/// zone's link does, long enough that a writer's append gives up on the fast bucket (degrades) and
/// a take's fence or flush fails midway.
const TROUBLED: Odds = Odds {
    fail_before: 0.25,
    fail_after: 0.25,
    out_of_reach: 0.25,
    out_for: Duration::from_millis(1500),
};

/// cladefs: a time up to just under `most`, drawn by its powers of two, as the seed says, so that
/// short ones are as likely as long ones: a rival in a writer's first request or in its last.
fn soon(most: Duration) -> Duration {
    let most = u64::try_from(most.as_millis()).unwrap().max(1);
    let scale = 1u64 << madsim::rand::thread_rng().gen_range(0..=most.ilog2());
    Duration::from_millis(madsim::rand::thread_rng().gen_range(0..=scale))
}

/// cladefs: what it does beside a round's writer: as the seed says, one or both of the other hosts
/// take the cell at the round's own placement ([`rivals`]), each after a time the seed draws, the
/// writer's host then a zombie whose requests, held by BUGGIFY or in flight, land past the take,
/// fence and sweep; and, of a fast WAL cell, its buckets troubled ([`degraded`]).
pub(crate) fn during(round: &Round<'_>) -> Vec<madsim::task::JoinHandle<()>> {
    // None in the first round, rivals nor troubles, so that its writer's commits are told durable
    // and the run checks something: the rest may fence every writer before it is told anything.
    if round.round == 0 {
        return Vec::new();
    }
    let mut tasks = rivals(round);
    if let Some(fast) = round.fast {
        tasks.extend(degraded(round, fast));
    }
    tasks
}

/// cladefs: the rivals of the round's writer: none, or one or both of the other hosts, taking its
/// cell as the seed says, one of them, of a fast WAL cell, killed as it does.
fn rivals(round: &Round<'_>) -> Vec<madsim::task::JoinHandle<()>> {
    if !madsim::rand::thread_rng().gen_bool(RIVALED) {
        return Vec::new();
    }
    let others: Vec<usize> =
        shuffled((0..round.nodes.len()).filter(|&host| host != round.host).collect());
    let rivals = madsim::rand::thread_rng().gen_range(1..=others.len());
    let token = token_of(round.round);
    others
        .into_iter()
        .take(rivals)
        .map(|host| {
            let after = soon(RIVAL_WITHIN);
            let takes = match madsim::rand::thread_rng().gen_bool(RIVAL_AGAIN) {
                true => madsim::rand::thread_rng().gen_range(2..=3),
                false => 1,
            };
            if round.profile.fast_wal && madsim::rand::thread_rng().gen_bool(CRASHED) {
                crash(round, host, after + soon(Duration::from_millis(800)));
            }
            round.manager.spawn(rival_take(host as u8 + 1, round.cell, token, after, takes))
        })
        .collect()
}

/// cladefs: host `host` (0-based) killed `after` a while, as its process dies, mid-take if `after`
/// falls in a rival's: its disk lost now and then, as the seed says, and started again up to two
/// seconds after. The task is its own, which the heal doesn't abort: one aborted between a kill
/// and its start leaves the host down for good (as `workloads::forks`' kills).
fn crash(round: &Round<'_>, host: usize, after: Duration) {
    let id = round.nodes[host].id();
    let loses = round.profile.lose && madsim::rand::thread_rng().gen_bool(0.5);
    let down = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..2000));
    drop(madsim::task::spawn(async move {
        madsim::time::sleep(after).await;
        // Its disk lost only if down still: not if another's restart started it as it drained.
        if node_local::kill(id).await && loses {
            log::info!("host {}: its disk lost, as it took a cell", host + 1);
            host_fs::lose(id);
        }
        madsim::time::sleep(down).await;
        node_local::restart(id).await;
    }));
}

/// cladefs: a stretch of trouble for a fast WAL cell's buckets, as the seed says: after a time, one
/// or both zones' fast buckets (and the cold one now and then) fail and go out of reach
/// ([`TROUBLED`]) for up to four seconds, then fail as every round's do again. A writer whose
/// append fails then degrades, its commits waiting for the cold bucket's head (`wal_contiguous`); a
/// take whose fence, flush or swap fails midway leaves a head naming what it left
/// (`wal_kept_on_take`, `wal_activates_after_flush`), and is stretched past the collector's passes
/// (`protect_wal_epoch`) and the uploads of large extents (`wal_after_large`). The heal aborts it
/// and sets every bucket whole.
fn degraded(round: &Round<'_>, fast: &crate::FastBuckets) -> Option<madsim::task::JoinHandle<()>> {
    if !madsim::rand::thread_rng().gen_bool(DEGRADED) {
        return None;
    }
    let mut troubled: Vec<Arc<Seeded>> = Vec::new();
    for faults in &fast.faults {
        if madsim::rand::thread_rng().gen_bool(0.5) {
            troubled.push(faults.clone());
        }
    }
    if troubled.is_empty() {
        let zone = madsim::rand::thread_rng().gen_range(0..fast.faults.len());
        troubled.push(fast.faults[zone].clone());
    }
    if madsim::rand::thread_rng().gen_bool(COLD_TOO) {
        troubled.push(round.faults.clone());
    }
    let after = soon(RIVAL_WITHIN);
    let stretch = Duration::from_millis(madsim::rand::thread_rng().gen_range(300..=4000));
    let round = round.round;
    Some(madsim::task::spawn(async move {
        madsim::time::sleep(after).await;
        log::info!("round {round}: {} buckets troubled for {stretch:?}", troubled.len());
        for faults in &troubled {
            faults.set(TROUBLED);
        }
        madsim::time::sleep(stretch).await;
        for faults in &troubled {
            faults.set(crate::ODDS);
        }
    }))
}

/// cladefs: host `host`'s daemon takes `cell` at placement `token`, as the VM manager asks of it,
/// `after` a while, `takes` times in all, the later ones a while after the one before: dropping its
/// copy of an earlier round first if it has one, and trying again a few times while the bucket
/// refuses. A refusal is logged and is not a failure: a placement cut off, or a bucket out of
/// reach, takes nothing, and the round's writer is no zombie then.
async fn rival_take(host: u8, cell: u64, token: u64, after: Duration, takes: usize) {
    madsim::time::sleep(after).await;
    // The control API of a host killed answers not: no rival there.
    let mut daemon = match cladefs::cladefsd::control::connect(control(host)).await {
        Ok(daemon) => daemon,
        Err(err) => return log::info!("host {host}: no rival take of cell {cell}: {err:?}"),
    };
    let taking = CreateCellRequest {
        capacity: 64 << 20,
        token: Some(token),
        cell,
        ..CreateCellRequest::default()
    };
    for taken in 0..takes {
        if taken > 0 {
            madsim::time::sleep(soon(RIVAL_WITHIN)).await;
        }
        let mut done = false;
        for _ in 0..RIVAL_TRIES {
            match daemon.create_cell(taking.clone()).await {
                Ok(_) => {
                    log::info!("host {host}: a rival took cell {cell} at token {token}");
                    done = true;
                    break;
                }
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    if let Err(err) = daemon.drop_cell(DropCellRequest { tenant: 0, cell }).await {
                        log::info!("host {host}: dropping cell {cell} for a rival: {err:?}");
                    }
                }
                Err(status) => {
                    log::info!("host {host}: a rival's take of cell {cell}: {status:?}");
                }
            }
            madsim::time::sleep(Duration::from_millis(200)).await;
        }
        if !done {
            return log::info!("host {host}: a rival took no cell {cell} at token {token}");
        }
    }
}

/// cladefs: what it checks once healed: nothing of its own. A zombie's request landing late is a
/// loss only if it takes a block told uploaded (or told durable) away or overwrites it, which the
/// attrition's check of every block read back finds.
pub(crate) async fn healed(_healed: &Healed<'_>) -> Result<(), String> {
    Ok(())
}

/// cladefs: the attrition, zombies in it: rivals taking the cell beside each round's writer, the
/// bucket holding writes now and then (BUGGIFY) so that a zombie's land late. (local_cell::sim's
/// `takeovers`.)
pub(crate) const ZOMBIES: Profile = Profile { zombies: true, ..Profile::PLAIN };

/// cladefs: [`ZOMBIES`] with frees, versions and the collector's passes, which delete what a
/// zombie's late create recreates: a segment a pass deleted, created again holding other extents
/// than readers look for there. (local_cell::sim's `recreated`.)
pub(crate) const RECREATED: Profile = Profile { zombies: true, ..Profile::COLLECTED };

/// cladefs: [`ZOMBIES`] of a fast WAL cell, hosts killed losing their disks at times: takes of
/// either zone fence and recover the fast WAL while a zombie's create or append is in flight, or
/// held, past the fence, the roll and the sweep, a rival's host dying as it takes, the fast
/// buckets failing and out of reach for stretches. (local_cell::sim's `fast_wal_takeovers` and
/// `fast_wal_zombies`.)
pub(crate) const FAST_ZOMBIES: Profile =
    Profile { zombies: true, fast_wal: true, lose: true, ..Profile::PLAIN };

/// cladefs: [`FAST_ZOMBIES`] with the collector's passes, often, over the cold bucket: one that
/// falls between a take's swap of the head, bumping its epoch, and its flush deletes the large
/// extents the fast WAL names of the epoch before (`protect_wal_epoch`).
pub(crate) const FAST_COLLECTED: Profile = Profile { collector: true, ..FAST_ZOMBIES };

/// cladefs: board 14565: the attrition with rivals taking the cell as its writers write, and writes
/// held: every block told uploaded reads back once healed. (local_cell::sim's
/// `takeovers_while_uploading`.)
#[madsim::test]
async fn uploaded_commits_survive_zombie_writers() {
    crate::survives(ZOMBIES).await;
}

/// cladefs: [`RECREATED`]: zombies' late creates over the collector's passes, every block told
/// uploaded and not freed reads back as written. (local_cell::sim's
/// `stale_creates_landing_past_deletions` and `takeovers_racing_collection`.)
#[madsim::test]
async fn zombie_creates_landing_past_collection_keep_what_is_live() {
    crate::survives(RECREATED).await;
}

/// cladefs: [`FAST_ZOMBIES`]: every block told durable by a fast WAL reads back once healed, though
/// its writers were taken over with their appends in flight or held, their takers' hosts dying
/// midway, and their buckets troubled. (local_cell::sim's
/// `fast_wal_takeovers_fence_writers_in_flight` and `fast_wal_zombies_land_on_tombstones`.)
#[madsim::test]
async fn fast_wal_commits_survive_zombie_writers() {
    crate::survives(FAST_ZOMBIES).await;
}

/// cladefs: [`FAST_COLLECTED`]: every block told durable by a fast WAL reads back once healed,
/// the collector passing over the cold bucket as its cell's takes stall.
#[madsim::test]
async fn fast_wal_commits_survive_zombie_writers_and_collection() {
    crate::survives(FAST_COLLECTED).await;
}

// The rule searches local_cell::sim had of these profiles, each rule turned off until a seed loses
// what a guest was told.
//
// A writer acknowledging what it uploaded by swapping the head, with the condition that it is its own
// taking still (TASK-407): written whatever is there, a writer taken over writes it over its
// successor's, whose blocks told uploaded the head then names not.
needs!(takeovers_needs_head_swaps, head_swap, ZOMBIES);
// Keys naming their writers' epochs (TASK-407): two writers' segments of one number at one key, a
// zombie's, held by the segment creates' own BUGGIFY site, landing before its successor's.
needs!(takeovers_needs_epoch_keys, epoch_keys, ZOMBIES);
// Extents minted after a takeover, numbered past the epoch's (case 10): rivals taking again and
// again, so that writers of many epochs mint past each other's.
needs!(takeovers_needs_epoch_sequences, epoch_sequences, ZOMBIES);
// The collector keeping what a live cell's head may yet name (TASK-407): deleted, a writer's swap
// names what is gone, a zombie's late create recreating it with other extents (TASK-79.18).
needs!(recreated_collection_needs_epochs, collector_epochs, RECREATED);

// specs/fast-wal's rules, each turned off: some seed loses a commit told durable, finds a large
// extent missing, or a take that never ends.
needs!(fast_wal_takes_needs_fences, wal_fences, FAST_ZOMBIES);
needs!(fast_wal_appends_needs_offsets, wal_offset_checked, FAST_ZOMBIES);
needs!(fast_wal_rolls_needs_their_markers, wal_rolls_before_next, FAST_ZOMBIES);
needs!(fast_wal_takes_needs_to_follow_rolls, wal_fence_follows_roll, FAST_ZOMBIES);
// A take's swap of the head naming no fast WAL, the take stopped before its flush (its host dying,
// its buckets out of reach): the next take finds none to fence and recover.
needs!(fast_wal_takes_needs_the_old_wal_named, wal_kept_on_take, FAST_ZOMBIES);
needs!(fast_wal_takes_needs_to_flush_first, wal_activates_after_flush, FAST_ZOMBIES);
// A batch appended before its large extents landed in the cold bucket, a take recovering it between
// (a stretch of the cold bucket's trouble holding the uploads).
needs!(fast_wal_batches_needs_their_large_extents, wal_after_large, FAST_ZOMBIES);
// The collector's passes over a take stalled between its swap and its flush.
needs!(fast_wal_collectors_needs_the_wal_epoch, protect_wal_epoch, FAST_COLLECTED);
// Of local_cell::sim's `fast_wals()`, without takeovers' hold: the fast WAL's own attrition. Its
// segments' room for fences is the fast buckets' part limit, a BUGGIFY site of
// `bucket_cell::object_bucket` as S3 Express's MaxParts is, in a fifth of the seeds.
needs!(fast_wal_segments_needs_room_for_fences, wal_rolls_before_limit, Profile::FAST_WAL);
needs!(fast_wal_reclaims_needs_acknowledgements, wal_reclaims_after_ack, Profile::FAST_WAL);
needs!(fast_wal_reclaims_needs_tombstones, wal_rolled_tombstones, Profile::FAST_WAL);
// A writer's append failing, dropped, and a later batch's durability covering it: its fast bucket
// out of reach for a stretch ([`degraded`]), the commits of the batches after it in flight (a
// write that stages many commits before one waits, which `write_round` needs to make).
needs!(fast_wal_degraded_writers_needs_contiguous_batches, wal_contiguous, FAST_ZOMBIES);
// `wal_sweep_tombstones` (SweepDeletesFence) is `fast_wal::tests::sweeps_need_tombstones`'s in
// local_cell::sim: its case tests per-cell `sweep_superseded`, so run it on per-cell v1 WAL.
const FAST_ZOMBIES_PER_CELL: Profile = Profile { fast_wal_per_cell: true, ..FAST_ZOMBIES };
needs!(fast_wal_sweeps_needs_tombstones, wal_sweep_tombstones, FAST_ZOMBIES_PER_CELL);

/// Opens `cell` on the current simulated host while the cold bucket is reachable, THEN pauses
/// `cold_faults` so all `writes` commits stay strictly in-flight in the fast WAL (never uploaded
/// to the cold bucket), and finally restores `cold_faults` to `Odds::NONE`.
/// Writes `writes` 4 KiB commits while the cold bucket fails all requests, leaving `cold_faults`
/// paused on return so callers can assert cold absence and crash the host BEFORE cold catches up
/// (review 649 `#4071`).
async fn write_while_cold_paused(
    cell: u64,
    round: u64,
    writes: u64,
    cold_faults: Arc<Seeded>,
    told: Arc<crate::Told>,
) {
    let guest = crate::guest().await;
    guest.open_cell(cladefs::CellId { tenant: 0, id: cell }).await.unwrap();
    let first = guest.next_sequence().await.unwrap();
    cold_faults.set(Odds {
        fail_before: 1.0,
        fail_after: 0.0,
        out_of_reach: 0.0,
        out_for: Duration::ZERO,
    });
    for sequence in first..first + writes {
        let block = crate::block_of(round, sequence);
        let extent = cladefs::ExtentId { cell, sequence };
        guest.write(extent, 0, &block).await.unwrap();
        guest.commit(cladefs::Commit::Uploaded).await.unwrap();
        told.uploaded.lock().unwrap().insert(sequence, block);
    }
    guest.close();
}

/// Review 624 `#3946` & review 649 `#4071`: exercises a live in-flight `storage v4 -> v5` ratchet
/// upgrade across multiple hosts with unuploaded v4 per-cell fast WAL commits (asserted absent
/// from cold at host death), host crash + cross-zone takeover recovery onto v5 host-shared
/// streams, and subsequent v5 shared commits (also asserted absent from cold at host death)
/// surviving another crash.
#[madsim::test]
async fn shared_fast_wal_v4_to_v5_upgrade_survives_takeovers_and_outages() {
    use bucket_cell::layout::CellId;
    use formats::{Gates, Ratchet};

    // Start a cold bucket ratcheted at storage v4 (per-cell v1 fast WAL).
    let objects = Arc::new(object_store::memory::InMemory::new());
    let cold_inspect = Arc::new(bucket_cell::object_bucket::ObjectBucket::new(objects.clone(), ""));
    let seeded = Arc::new(Seeded::new(objects.clone(), madsim::rand::random(), Odds::NONE));
    madsim::task::spawn(seeded.clone().schedule(Duration::from_micros(200)));
    let backend = bucket_cell::faults::SeededBackend(seeded.clone());
    let ratchet = Arc::new(
        Ratchet::from_gates(Gates {
            storage: 4,
            removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
        })
        .unwrap(),
    );
    let cold_inner = bucket_cell::object_bucket::ObjectBucket::new(Arc::new(backend), "")
        .with_ratchet(ratchet.clone());
    let bucket = Arc::new(cold_inner.unrouted());
    let v4_gates = Gates { storage: 4, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    bucket_cell::gates::spread(v4_gates, &*bucket).await.unwrap();

    let fast = crate::fast_buckets();
    for f in &fast.faults {
        f.set(Odds::NONE);
    }
    let (nodes, _roots) = crate::hosts_keeping(3, &bucket, crate::Kept::NONE, Some(fast.clone()));
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let manager = crate::manager();
    let told = Arc::new(crate::Told::default());
    let handle = madsim::runtime::Handle::current();

    // Helper inspecting cold storage directly (without healing `seeded` faults) to verify how
    // many acknowledged sequences are currently missing from cold storage (`#4071`).
    let missing_in_cold = |cid: CellId, seqs: Vec<u64>| {
        let cold_inspect = cold_inspect.clone();
        async move {
            let recovered =
                bucket_cell::recovery::recover(&*cold_inspect, cid, None).await.unwrap();
            seqs.into_iter()
                .filter(|seq| {
                    !recovered
                        .state
                        .extents
                        .contains_key(&cladefs::ExtentId { cell: cid.id, sequence: *seq })
                })
                .count()
        }
    };

    // Phase 1 (v4): write 4 commits on host 2 while cold bucket is paused (`fail_before = 1.0`).
    let cell = manager.spawn(crate::make_fast_wal_cell(2)).await.unwrap();
    let cid = CellId { tenant: 0, id: cell };
    let node1 = handle.get_node(nodes[1].id()).unwrap();
    node1.spawn(write_while_cold_paused(cell, 0, 4, seeded.clone(), told.clone())).await.unwrap();

    // Inspect cold directly while `seeded` is STILL paused: must be on v4 per-cell fast WAL AND
    // missing acknowledged v4 extents from cold storage at the moment host 2 dies!
    let head_v4 = bucket_cell::head::get(&*cold_inspect, cid).await.unwrap().unwrap();
    assert!(
        head_v4
            .fast_wal
            .as_ref()
            .and_then(|fw| fw.active.as_ref())
            .and_then(|a| a.shared)
            .is_none(),
        "storage=4 must keep cell on per-cell v1 fast WAL"
    );
    // Advance the bucket's storage ratchet from v4 -> v5 WHILE host 2's v4 writer is STILL ALIVE
    // (writing the gate via `cold_inspect` so host 2's faulted cold path remains paused, `#4153`),
    // then confirm acknowledged v4 commits are still absent from cold before killing host 2!
    let next_gates = Gates { storage: 5, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    bucket_cell::gates::ratchet(&*cold_inspect, Some(5), None).await.unwrap();
    ratchet.advance(next_gates).unwrap();
    let v4_seqs: Vec<u64> = told.uploaded.lock().unwrap().keys().copied().collect();
    assert!(
        missing_in_cold(cid, v4_seqs).await > 0,
        "v4 phase must leave acknowledged commits absent from cold after live ratchet and before host 2 dies"
    );

    // Kill host 2 and lose its disk BEFORE healing cold storage!
    assert!(node_local::kill(nodes[1].id()).await);
    host_fs::lose(nodes[1].id());
    seeded.set(Odds::NONE);

    // Host 1 takes over: MUST recover all v4 per-cell WAL commits AND activate on a v5 shared
    // stream!
    manager
        .spawn(async move { crate::try_take(1, cell, crate::token_of(1)).await })
        .await
        .unwrap()
        .unwrap();
    let head_v5 = bucket_cell::head::get(&*cold_inspect, cid).await.unwrap().unwrap();
    assert!(
        head_v5
            .fast_wal
            .as_ref()
            .and_then(|fw| fw.active.as_ref())
            .and_then(|a| a.shared)
            .is_some(),
        "post-ratchet takeover at storage=5 must activate on host-shared v5 fast WAL"
    );
    // Verify phase 1 (v4 WAL) recovery on host 1 before proceeding to phase 2.
    let node0 = handle.get_node(nodes[0].id()).unwrap();
    let expected_v4 = told.uploaded.lock().unwrap().clone();
    let lost_v4 = node0
        .spawn(crate::lost_in(cell, cell, expected_v4, std::collections::BTreeMap::new()))
        .await
        .unwrap()
        .unwrap();
    assert!(lost_v4.is_empty(), "v4 WAL recovery lost durable blocks: {lost_v4:?}");

    // Phase 2 (v5): restart host 2 (even -> inline 4 KiB commits) to take over on v5, write 4
    // more commits under v5 shared fast WAL with cold paused, assert cold absence BEFORE killing
    // host 2, then heal cold, take over on host 3, and verify EVERY v4 + v5 commit reads back!
    crate::restart_host(nodes[1].id()).await;
    manager
        .spawn(async move { crate::try_take(2, cell, crate::token_of(2)).await })
        .await
        .unwrap()
        .unwrap();
    let v4_count = told.uploaded.lock().unwrap().len();
    let node1_v5 = handle.get_node(nodes[1].id()).unwrap();
    node1_v5
        .spawn(write_while_cold_paused(cell, 1, 4, seeded.clone(), told.clone()))
        .await
        .unwrap();
    let all_seqs: Vec<u64> = told.uploaded.lock().unwrap().keys().copied().collect();
    assert!(all_seqs.len() > v4_count);
    assert!(
        missing_in_cold(cid, all_seqs).await > 0,
        "v5 phase must leave acknowledged shared-WAL commits absent from cold before host 2 dies"
    );
    assert!(node_local::kill(nodes[1].id()).await);
    host_fs::lose(nodes[1].id());
    seeded.set(Odds::NONE);

    manager
        .spawn(async move { crate::try_take(3, cell, crate::token_of(3)).await })
        .await
        .unwrap()
        .unwrap();
    let node2 = handle.get_node(nodes[2].id()).unwrap();
    let expected = told.uploaded.lock().unwrap().clone();
    let lost = node2
        .spawn(crate::lost_in(cell, cell, expected, std::collections::BTreeMap::new()))
        .await
        .unwrap()
        .unwrap();
    assert!(lost.is_empty(), "v4->v5 live upgrade lost durable blocks: {lost:?}");
}

struct ResetRulesOnDrop;
impl Drop for ResetRulesOnDrop {
    fn drop(&mut self) {
        bucket_cell::set_rules(bucket_cell::Rules::ALL);
    }
}

/// Board 16171: turning off `wal_shared_reclaim_all_cells` lets a rolled shared segment be
/// reclaimed as soon as cell A acks, wiping cell B's unacknowledged commits and losing data on
/// host crash + takeover.
#[madsim::test]
async fn shared_fast_wal_reclaim_needs_all_cells_acked() {
    let _reset = ResetRulesOnDrop;
    bucket_cell::set_rules(bucket_cell::Rules {
        wal_shared_reclaim_all_cells: false,
        ..bucket_cell::Rules::ALL
    });
    // Use clean fault-free stores (no random BUGGIFY fast-bucket hiccups urging cell B's cold
    // uploader prematurely) so the test deterministically isolates `wal_shared_reclaim_all_cells`.
    let cold_objs = Arc::new(object_store::memory::InMemory::new());
    let cold_seeded = Arc::new(Seeded::new(cold_objs, madsim::rand::random(), Odds::NONE));
    madsim::task::spawn(cold_seeded.clone().schedule(Duration::from_micros(200)));
    let bucket = Arc::new(
        bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(bucket_cell::faults::SeededBackend(cold_seeded)),
            "",
        )
        .unrouted(),
    );
    let fast = crate::fast_buckets();
    for f in &fast.faults {
        f.set(Odds::NONE);
    }
    let (nodes, _roots) = crate::hosts_keeping(2, &bucket, crate::Kept::NONE, Some(fast.clone()));
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let manager = crate::manager();
    let handle = madsim::runtime::Handle::current();

    // Use host 2 (even -> 4 KiB commits stay inline in fast WAL even when cold bucket is paused).
    let cell_a = manager.spawn(crate::make_fast_wal_cell(2)).await.unwrap();
    let cell_b = manager.spawn(crate::make_fast_wal_cell(2)).await.unwrap();
    let told_a = Arc::new(crate::Told::default());
    let told_b = Arc::new(crate::Told::default());

    let node1 = handle.get_node(nodes[1].id()).unwrap();
    let tb = told_b.clone();
    let ta = told_a.clone();
    // Write 2 commits on cell B and 4 commits on cell A without closing `gb` (so cell B's cold
    // uploader stays idle until its periodic interval), putting BOTH cells into seg 0 and rolling
    // seg 0 (`FAST_APPENDS = 3`) onto seg 1.
    let keep_guests = node1
        .spawn(async move {
            let ga = crate::guest().await;
            ga.open_cell(cladefs::CellId { tenant: 0, id: cell_a }).await.unwrap();
            let gb = crate::guest().await;
            gb.open_cell(cladefs::CellId { tenant: 0, id: cell_b }).await.unwrap();
            // Let any initial reopen-driven stream rotation & reactivation settle before writing
            // so both cells start cleanly on the same active stream with idle cold uploaders.
            madsim::time::sleep(Duration::from_millis(50)).await;
            let first_a = ga.next_sequence().await.unwrap();
            let first_b = gb.next_sequence().await.unwrap();
            for sequence in first_b..first_b + 2 {
                let block = crate::block_of(0, sequence);
                gb.write(cladefs::ExtentId { cell: cell_b, sequence }, 0, &block).await.unwrap();
                gb.commit(cladefs::Commit::Uploaded).await.unwrap();
                tb.uploaded.lock().unwrap().insert(sequence, block);
            }
            for sequence in first_a..first_a + 4 {
                let block = crate::block_of(0, sequence);
                ga.write(cladefs::ExtentId { cell: cell_a, sequence }, 0, &block).await.unwrap();
                ga.commit(cladefs::Commit::Uploaded).await.unwrap();
                ta.uploaded.lock().unwrap().insert(sequence, block);
            }
            // Keep BOTH `ga` and `gb` open across `sync_cell(cell_a)` so `sync_cell` flushes the
            // already-open cell A in place instead of reopening it and rotating the shared stream.
            (ga, gb)
        })
        .await
        .unwrap();
    // Sync ONLY cell A to cold -> with `wal_shared_reclaim_all_cells = false`, seg 0 is reclaimed
    // immediately after cell A acks while cell B's commits are still only in seg 0!
    manager
        .spawn(async move {
            let mut two = crate::connect(2).await;
            two.sync_cell(cladefs::cladefsd::control::proto::SyncCellRequest {
                tenant: 0,
                cell: cell_a,
            })
            .await
            .unwrap();
        })
        .await
        .unwrap();
    madsim::time::sleep(Duration::from_millis(25)).await;

    // Kill host 2 (losing disk) before cell B's periodic cold upload runs, then take over cell B
    // on host 1: MUST observe lost blocks (proving `wal_shared_reclaim_all_cells` is needed)!
    assert!(node_local::kill(nodes[1].id()).await);
    host_fs::lose(nodes[1].id());
    drop(keep_guests);
    manager
        .spawn(async move { crate::try_take(1, cell_b, crate::token_of(1)).await })
        .await
        .unwrap()
        .unwrap();
    let node0 = handle.get_node(nodes[0].id()).unwrap();
    let expected_b = told_b.uploaded.lock().unwrap().clone();
    let lost = node0
        .spawn(crate::lost_in(cell_b, cell_b, expected_b, std::collections::BTreeMap::new()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !lost.is_empty(),
        "turning off wal_shared_reclaim_all_cells must lose cell B's unacked commits when seg 0 reclaims on cell A's ack"
    );
}

/// Board 16171: turning off `wal_shared_degrade_on_fence` lets surviving cell B keep appending to
/// stream 2 after cell A's takeover fences stream 1 without updating cell B's cold head first,
/// losing cell B's stream-2 commits on crash + takeover.
#[madsim::test]
async fn shared_fast_wal_fence_needs_degrade_before_new_stream() {
    let _reset = ResetRulesOnDrop;
    bucket_cell::set_rules(bucket_cell::Rules {
        wal_shared_degrade_on_fence: false,
        ..bucket_cell::Rules::ALL
    });
    let (bucket, faults) = crate::world();
    let fast = crate::fast_buckets();
    for f in &fast.faults {
        f.set(Odds::NONE);
    }
    faults.set(Odds::NONE);
    let (nodes, _roots) = crate::hosts_keeping(2, &bucket, crate::Kept::NONE, Some(fast.clone()));
    let _ended = crate::Ended(nodes.iter().map(|node| node.id()).collect());
    let manager = crate::manager();
    let handle = madsim::runtime::Handle::current();

    // Use host 2 (even -> 4 KiB commits stay inline in fast WAL even when cold bucket is paused).
    let cell_a = manager.spawn(crate::make_fast_wal_cell(2)).await.unwrap();
    let cell_b = manager.spawn(crate::make_fast_wal_cell(2)).await.unwrap();
    let told_a = Arc::new(crate::Told::default());
    let told_b = Arc::new(crate::Told::default());

    let node1 = handle.get_node(nodes[1].id()).unwrap();
    // Write 1 commit each on cell A and cell B (both stay in seg 0) and keep `gb` open so cell B
    // stays registered on host 2 when host 1 takes over cell A and fences seg 0!
    let keep_gb = node1
        .spawn({
            let ta = told_a.clone();
            let tb = told_b.clone();
            async move {
                let ga = crate::guest().await;
                ga.open_cell(cladefs::CellId { tenant: 0, id: cell_a }).await.unwrap();
                let gb = crate::guest().await;
                gb.open_cell(cladefs::CellId { tenant: 0, id: cell_b }).await.unwrap();
                let seq_a = ga.next_sequence().await.unwrap();
                let blk_a = crate::block_of(0, seq_a);
                ga.write(cladefs::ExtentId { cell: cell_a, sequence: seq_a }, 0, &blk_a)
                    .await
                    .unwrap();
                ga.commit(cladefs::Commit::Uploaded).await.unwrap();
                ta.uploaded.lock().unwrap().insert(seq_a, blk_a);
                let seq_b = gb.next_sequence().await.unwrap();
                let blk_b = crate::block_of(0, seq_b);
                gb.write(cladefs::ExtentId { cell: cell_b, sequence: seq_b }, 0, &blk_b)
                    .await
                    .unwrap();
                gb.commit(cladefs::Commit::Uploaded).await.unwrap();
                tb.uploaded.lock().unwrap().insert(seq_b, blk_b);
                ga.close();
                gb
            }
        })
        .await
        .unwrap();

    // Take over cell A on host 1 -> fences host 2's stream 1!
    manager
        .spawn(async move { crate::try_take(1, cell_a, crate::token_of(1)).await })
        .await
        .unwrap()
        .unwrap();

    // Pause cold bucket and write 3 more commits on cell B via the open handle `keep_gb`:
    // with `wal_shared_degrade_on_fence = false`, host 2 rotates to stream 2 and appends cell B's
    // new commits there while cell B's cold head still points to stream 1!
    let f_pause = faults.clone();
    let tb2 = told_b.clone();
    node1
        .spawn(async move {
            let first = keep_gb.next_sequence().await.unwrap();
            f_pause.set(Odds {
                fail_before: 1.0,
                fail_after: 0.0,
                out_of_reach: 0.0,
                out_for: Duration::ZERO,
            });
            for sequence in first..first + 3 {
                let block = crate::block_of(1, sequence);
                let extent = cladefs::ExtentId { cell: cell_b, sequence };
                keep_gb.write(extent, 0, &block).await.unwrap();
                keep_gb.commit(cladefs::Commit::Uploaded).await.unwrap();
                tb2.uploaded.lock().unwrap().insert(sequence, block);
            }
            keep_gb
        })
        .await
        .unwrap();

    // Kill host 2 (losing disk) while cold bucket is still paused, then heal cold bucket and take
    // over cell B on host 1: host 1 reads stream 1 and misses the stream-2 commits, proving
    // `wal_shared_degrade_on_fence` is needed!
    assert!(node_local::kill(nodes[1].id()).await);
    host_fs::lose(nodes[1].id());
    faults.set(Odds::NONE);
    manager
        .spawn(async move { crate::try_take(1, cell_b, crate::token_of(2)).await })
        .await
        .unwrap()
        .unwrap();
    let node0 = handle.get_node(nodes[0].id()).unwrap();
    let expected_b = told_b.uploaded.lock().unwrap().clone();
    let lost = node0
        .spawn(crate::lost_in(cell_b, cell_b, expected_b, std::collections::BTreeMap::new()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !lost.is_empty(),
        "turning off wal_shared_degrade_on_fence must lose stream-2 commits whose cold head still names stream 1"
    );
}
