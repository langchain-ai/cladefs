// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: Zombie requests landing late, by BUGGIFY, and the takeovers they race (board 14565),
//! local_cell::sim's `open` (a takeover), `hold` and profiles `takeovers` and `recreated`, ported.
//!
//! A zombie is a writer taken over whose requests are in flight still: its create of a segment or
//! its swap of the head, which land after its successor's take or sweep. The bucket holds a write
//! a long while now and then before it goes out (`bucket_cell::object_bucket`'s BUGGIFY sites,
//! which local_cell::sim's `hold` made by parking a taken-over writer's creates until a delete at
//! their key: a segment's create has a site of its own, held often); beside each round's writer,
//! other hosts take its cell at the same placement, at times the seed draws, most of them soon
//! after the round begins, some of them again ([`during`]), rather than only the next round's host
//! once the writer has had its time, as the attrition has it. What a zombie's request lands on is
//! what the attrition's own check reads: every block told uploaded reads back once healed.

use super::{Healed, Round};
use crate::{Profile, SEARCHED, control, shuffled, token_of};
use cladefs::cladefsd::control::proto::{CreateCellRequest, DropCellRequest};
use madsim::rand::Rng as _;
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

/// cladefs: a time up to just under `most`, drawn by its powers of two, as the seed says, so that
/// short ones are as likely as long ones: a rival in a writer's first request or in its last.
fn soon(most: Duration) -> Duration {
    let most = u64::try_from(most.as_millis()).unwrap().max(1);
    let scale = 1u64 << madsim::rand::thread_rng().gen_range(0..=most.ilog2());
    Duration::from_millis(madsim::rand::thread_rng().gen_range(0..=scale))
}

/// cladefs: what it does beside a round's writer: as the seed says, one or both of the other hosts
/// take the cell at the round's own placement ([`rivals`]), each after a time the seed draws, the
/// writer's host then a zombie whose requests, held by BUGGIFY or in flight, land past the take
/// and sweep.
pub(crate) fn during(round: &Round<'_>) -> Vec<madsim::task::JoinHandle<()>> {
    // None in the first round, so that its writer's commits are told durable and the run checks
    // something: the rest may fence every writer before it is told anything.
    if round.round == 0 {
        return Vec::new();
    }
    rivals(round)
}

/// cladefs: the rivals of the round's writer: none, or one or both of the other hosts, taking its
/// cell as the seed says.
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
            round.manager.spawn(rival_take(host as u8 + 1, round.cell, token, after, takes))
        })
        .collect()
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
/// than readers look for there; and large extents now and then (`Profile::large`), objects of
/// their own uploaded ahead of their segments, which a pass lists between the two, of a writer
/// live or taken over. (local_cell::sim's `recreated` and `taken`.)
pub(crate) const RECREATED: Profile = Profile { zombies: true, large: true, ..Profile::COLLECTED };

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

/// cladefs: from local_cell::sim's `takeovers_racing_collection` (board 16603): some seed of
/// [`RECREATED`] has a pass of the collector's, holding its cell's lease, list an extent's own
/// object without the segment its key says names it, uploaded before it
/// (`bucket_cell::collector::extents_before_segments_passed`, hotbed review 874), and keeps what is
/// live, as [`zombie_creates_landing_past_collection_keep_what_is_live`] checks
/// ([`super::collector::reached`]).
#[test]
fn takeovers_racing_collection_needs_a_pass_over_an_extent_before_its_segment() {
    super::collector::reached(
        &crate::test_path(
            module_path!(),
            "takeovers_racing_collection_needs_a_pass_over_an_extent_before_its_segment",
        ),
        RECREATED,
        bucket_cell::collector::extents_before_segments_passed,
    );
}
