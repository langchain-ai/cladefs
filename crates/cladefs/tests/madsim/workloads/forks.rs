// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: versions cut, dropped and forked racing each other (board 14567), ported from
//! local_cell::sim's `version`, `drop_version`, `restore_version`, `unfork` and `delete_base` steps
//! (profiles `forks`, `deleted_bases`, `restores`, `versions`, `children`). The writers cut the
//! versions (`Profile::versions`, as `version` did); beside them each round, through the VM
//! manager's control calls to real daemons, versions are forked on other hosts (`restore_version`),
//! two hosts fork one version at once, a version is dropped while it is forked
//! (`drop_version`), a host is killed as it forks, which its start finishes or deletes (`unfork`),
//! and a base whose forks live is deleted, as they are made (`delete_base`). Once healed, every
//! fork told made reads what its version held, and every fork of a base deleted what it inherited.
//!
//! Beyond those, for the rule searches (below) that the writers' own versions and one fork at a time
//! never reach, the family's profiles draw other steps ([`Mix`]): a cell of the family's own cut into
//! versions in a burst, a takeover of it racing the uploads that name them ([`Plan::cut`]); versions
//! dropped alone and forked long after, once the collector passed ([`Plan::drop_alone`],
//! [`Plan::late`]); and a fork's host killed as it records its fork, losing its disk, so that no start
//! finishes or deletes the fork ([`Plan::abandoned`]), its version dropped meanwhile. Once healed,
//! sweeps of the collector settle ([`settled`]) and each version of the family's own cells is checked.
//!
//! Not ported: `twins`, two hosts' forks to one child ID, one refused (`IdTaken`): the control API
//! mints a fork's ID, a guest naming none (`ForkCellRequest` has no child ID field), so that two
//! daemons' forks never race for one.

use super::{Healed, Round};
use crate::{
    Blocks, Profile, SEARCHED, Told, block_of, control, guest, shuffled, survives, token_of,
};
use cladefs::Errno;
use cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient;
use cladefs::cladefsd::control::proto::{
    CreateCellRequest, DeleteCellRequest, DropCellRequest, DropVersionsRequest, ForkCellRequest,
    SyncCellRequest,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A host's control API's client.
type Client = CladefsdClient<tonic::transport::Channel>;

/// The versions-cut-and-forked profile: the writers making versions, a base made, forked and
/// deleted each round by the attrition itself ([`Profile::bases`]), and this family's steps beside
/// each round's writer, the collector passing meanwhile and at the end.
pub(crate) const FORKS: Profile =
    Profile { forks: true, versions: true, bases: true, collector: true, ..Profile::PLAIN };

/// [`FORKS`], the writers freeing blocks too, which they relocate out of, and checkpoint past
/// their versions: what `versions_kept` needs. (`versions_carried` and `versions_acked` are
/// searched in [`CUTTING`]'s cells: the attrition's own check of the writers' versions panics at a
/// version it cannot fork, which is no finding.)
pub(crate) const FREED: Profile = Profile { frees: true, ..FORKS };

/// [`FREED`], no base made and deleted by the attrition itself, which [`Mix::of`] reads as: versions
/// dropped alone ([`Plan::drop_alone`]), and forked long after ([`Plan::late`]), once the collector
/// passed and deleted the extents the blocks freed since left it; and dropped as they are forked
/// ([`Plan::dropped`]), the forks' records held back by BUGGIFY past the collector's passes: so that
/// a fork that is not refused for its version dropped (`forks_check_versions`) reads what is gone.
pub(crate) const FORKED_LATE: Profile = Profile { bases: false, ..FREED };

/// [`FREED`], hosts losing their disks as they are killed ([`Profile::lose`], which [`Mix::of`] reads
/// as: forks whose hosts are killed as they record them, and lose their disks, so that no start finishes
/// or deletes them, their versions dropped meanwhile ([`Plan::abandoned`])): a record left being made of a
/// version dropped, the collector's passes to give up on it (`forks_pending`, `collector_abandons`).
/// The forks' reads are not made, as a profile losing disks has them not ([`healed`]).
pub(crate) const ABANDONING: Profile = Profile { lose: true, ..FREED };

/// The collector passing, the writers cutting no versions: the family cuts its own, in cells of its
/// own, which a takeover races ([`Plan::cut`]; what [`Mix::of`] reads a profile without versions as).
/// The writers cut none, so that the attrition's own check forks none: a version lost is this
/// family's finding, as an error, which the attrition's check, which panics at a fork refused, would
/// make no finding of (`versions_carried`, `versions_acked`).
pub(crate) const CUTTING: Profile = Profile { forks: true, collector: true, ..Profile::PLAIN };

/// cladefs: the family's profile (board 14567): versions cut by the writers, forked on other
/// hosts, two forks of one at once, dropped as they are forked, hosts killed as they fork, and
/// bases deleted under forks being made, the collector passing meanwhile: every fork told made
/// reads what its version held, those of deleted bases what they inherited.
#[madsim::test]
async fn versions_cut_dropped_and_forked_keep_what_they_hold() {
    survives(FORKS).await;
}

/// cladefs: [`FORKS`], the writers freeing blocks as well ([`FREED`]).
#[madsim::test]
async fn versions_forked_among_frees_keep_what_they_hold() {
    survives(FREED).await;
}

/// cladefs: [`FORKED_LATE`]: versions dropped alone, forked long after, the collector passing between:
/// every fork told made reads what its version held, a version dropped being refused.
#[madsim::test]
async fn versions_dropped_alone_refuse_late_forks() {
    survives(FORKED_LATE).await;
}

/// cladefs: [`ABANDONING`]: forks of versions dropped, their hosts killed as they record them and
/// losing their disks: the collector's last sweeps settle, given up on what never was made.
#[madsim::test]
async fn forks_whose_hosts_died_are_given_up_on() {
    survives(ABANDONING).await;
}

/// cladefs: [`CUTTING`]: cells of the family's own cut into versions in bursts, taken over as their
/// uploads name them: every version told uploaded, and every version a head names, forks and reads what
/// came before it.
#[madsim::test]
async fn versions_cut_in_bursts_survive_takeovers() {
    survives(CUTTING).await;
}

// The rule searches this family's steps reach (old local_cell::sim's `restores`, `deleted_bases`
// and `versions` profiles' searches).
//
// A fork of a version reads its cell's head after it creates its own record: a version dropped
// first fails it. Measured over versions dropped alone and forked after the collector passed: with
// the rule off, the fork is made of what it deleted since the version was dropped, its extents among
// it (the writers' frees leave them garbage), and reads it not. Found at seed 208 (2026-12-06,
// board 14567), though none of 2,000 did on 2026-11-28.
needs!(forking_needs_versions_read_after_records, forks_check_versions, FORKED_LATE);
// A fork's record says it is being made until that read found the version named, so that what
// never was made holds up no pass. A fork whose host died after its record, before its reference,
// and lost its disk, its version dropped, holds nothing; a record that says it is made is recovered
// by the next pass, and the state it names, no reference keeping it, is gone: a pass that fails, for
// good.
needs!(forking_needs_records_saying_they_are_made, forks_pending, ABANDONING);
// The collector gives up on the forks being made of versions dropped, as that pass finds one.
needs!(collection_needs_abandoning_forks, collector_abandons, ABANDONING);
// A base's cell's pass, the base deleted, keeps what its forks inherited by their references...
needs!(deleted_bases_needs_references, references, FORKS);
// ...and its state at their origins whole, what recovering it reads too.
needs!(deleted_bases_needs_origins_kept, origins_kept, FORKS);
// A pass lists its cell's references with its candidates, missing a fork's made since. Linux's
// alone, as `forking_needs_references_relisted`.
#[cfg(not(target_os = "macos"))]
needs!(forking_needs_references_relisted_here, references_relisted, FORKS);
// A pass keeps, for each version a live cell's head names, the cell's whole state at it.
needs!(versions_needs_their_states_kept, versions_kept, FREED);
// A takeover's swap of a cell's head names the versions it named: cells of the family's own, versions
// told uploaded, taken over, name none with the rule off (the attrition's own cell does the same,
// but its check panics at a version it cannot fork, which finds nothing: see `CUTTING`).
needs!(versions_needs_takeovers_to_carry_them, versions_carried, CUTTING);
// A writer's head names a version only with the segment cutting it: versions cut in a burst of local
// commits, one segment's acknowledgement naming those of later segments, a takeover or a fork
// between that and theirs finding the head naming a version at a segment it does not hold.
needs!(versions_needs_naming_with_their_segments, versions_acked, CUTTING);
// No search of `clones_refer_first` nor `references_held`: local_cell::sim found neither
// (`clones_refer_first` by collector::tests' direct test, both by spec_models::bucket's mutations).
// `clones_record_first` and `retirements_marked` leave garbage, not losses: the collector family's
// last sweeps find it (`workloads::collector::abandoned_forks_needs_clones_record_first`,
// `dying_collectors_needs_retirements_marked`, board 14567).

/// A fork told made of a version of the writers' cell, or of a cell of the family's own: what its
/// version held, which it reads.
struct Made {
    /// The host (0-based) its cell is on.
    host: usize,
    /// Its cell ID there.
    child: u64,
    /// The cell whose version it was forked from.
    cell: u64,
    /// The version.
    version: u64,
    /// The blocks told uploaded before the version was begun.
    held: Blocks,
    /// Whether it may not open, and why it may be excused ([`Settling::excused`]).
    settling: Settling,
}

/// A fork of a version of a base this family made, the base deleted as it was forked: what it
/// inherits.
struct Heir {
    /// The host (0-based) its cell is on.
    host: usize,
    /// Its cell ID there.
    child: u64,
    /// Its base's cell, whose extent it inherits.
    base: u64,
    /// The version of the base it was forked from.
    version: u64,
    /// The block that extent holds.
    block: Vec<u8>,
    /// Whether it may not open, and why it may be excused ([`Settling::excused`]).
    settling: Settling,
}

/// What a fork step knows of a fork told made, as a fork is made on its host and told made before
/// its protocol (its head made, its reference, its version read again) runs in the background
/// (doc-33 "Cells made off the bucket path", board 16305): lost with its host's disk if the disk is
/// lost before that is done, as the Ordered level allows; never with its host's daemon alone,
/// killed or drained, whose next boot resumes its making from its directory (board 18522); given
/// up if its version goes first. A SyncCell of it that succeeds waits for its protocol, after which
/// it is as any cell told made, and opens (board 16380).
struct Settling {
    /// Whether a SyncCell of it, asked of its host once it was told made, succeeded.
    synced: bool,
    /// How many times its host's disk was lost as it was asked for ([`host_fs::losses`]).
    losses: u64,
}

impl Settling {
    /// What a fork step knows of `child`, forked on host `host` (1-based), whose disk was lost
    /// `losses` times as the fork was asked for ([`host_fs::losses`]): synced, if it can be.
    async fn of(host: u8, losses: u64, child: u64) -> Self {
        Self { synced: synced(host, child).await, losses }
    }

    /// Why the fork `child` on host `host` (0-based) of `version` of `cell`, told made, which did not
    /// open, `errno`, may be excused, as its head and its host say: never if it was synced, nor if
    /// its head is made and live (its protocol done: it opens, whatever its host went through); if
    /// `cell`'s head names `version` no more (given up, its version gone first: its head ended, or
    /// being made still, its giving up not landed, or none); if its host was started again since it
    /// was forked on a disk of its own anew (lost with its host's disk before its protocol was
    /// done). Never otherwise: a host started again on its disk resumes the making it kept (board
    /// 18522), and an opening there finishes a fork whose head is there being made, its version
    /// named (board 17659). Otherwise, why not.
    async fn excused(
        &self,
        (healed, node): (&Healed<'_>, &madsim::runtime::NodeHandle),
        (host, child): (usize, u64),
        (cell, version): (u64, u64),
        errno: Errno,
    ) -> Result<String, String> {
        let fork = format!("the fork {child} of version {version} of cell {cell}, told made");
        if self.synced {
            return Err(format!("{fork} and synced, did not open: {errno:?}"));
        }
        let node_id = healed.nodes[host].id();
        // Its host's disk lost since it was told made: a host started again on its own disk
        // resumes its making (board 18522), and is excused nothing.
        let disk_lost = host_fs::losses(node_id) > self.losses;
        let bucket = healed.bucket.clone();
        let heads = node.spawn(async move {
            let id = |id| bucket_cell::layout::CellId { tenant: 0, id };
            let child = bucket_cell::head::get(&*bucket, id(child)).await?;
            // Read the parent trusted (doc-33, board 16711): untrusted `head::get` on a mid-take
            // parent can surface a late, uncounted state of the fenced epoch.
            let parent = bucket_cell::states::trusted_waiting(&*bucket, id(cell)).await?;
            Ok::<_, bucket_cell::Error>((child, parent))
        });
        let (child_head, parent) = heads
            .await
            .unwrap()
            .map_err(|err| format!("{fork}: its heads, the bucket whole: {err}"))?;
        let named =
            parent.is_some_and(|parent| !parent.deleted() && parent.version(version).is_some());
        match child_head {
            // Made, live: it opens, whatever its host went through.
            Some(head) if !head.deleted() && head.forking().is_none() => {
                Err(format!("{fork}, its head live, did not open: {errno:?}"))
            }
            // Given up, its version gone: with its head ended, or before its head was created
            // (the version found gone before the child's head was).
            _ if !named => Ok(format!("{fork}, given up, its version gone: {errno:?}")),
            // Lost with its host's disk: its directory, which keeps its making and its commits,
            // gone with it, as the Ordered level allows.
            _ if disk_lost => Ok(format!("{fork}, lost with its host's disk: {errno:?}")),
            // Being made still, its version named: its making kept in its directory, its head
            // there, which its host keeps across a start; its next boot resumes it, and an opening
            // there finishes it, whatever ended its maker (boards 17659, 18522). Stranded
            // otherwise, for good: no pass gives up a fork whose version is named.
            Some(head) if !head.deleted() && head.epoch != 0 => Err(format!(
                "{fork}, its head being made, its version named, did not open ({errno:?}): \
                 stranded"
            )),
            Some(_) => Err(format!(
                "{fork}, did not open ({errno:?}), given up though its version is named"
            )),
            None => {
                Err(format!("{fork}, did not open ({errno:?}), its host living: no head of it"))
            }
        }
    }
}

/// Syncs `child` on host `host` (1-based), as a VM manager does that wants it in the bucket:
/// whether it was told synced.
async fn synced(host: u8, child: u64) -> bool {
    let syncing = ask(host, move |mut daemon| async move {
        daemon.sync_cell(SyncCellRequest { tenant: 0, cell: child }).await.map(drop)
    });
    match syncing.await {
        Ok(()) => true,
        Err(errno) => {
            log::info!("host {host}: syncing the fork {child}: {errno:?}");
            false
        }
    }
}

/// cladefs: a chain of three generations ([`Plan::generations`], board 14567): a base, its child
/// on another host, which freed one of the blocks it inherited and wrote one of its own, and was
/// deleted, its grandchild on a third living on; and the base, which freed another after the fork.
struct Generation {
    /// The base, and the host (0-based) it is on.
    base: (usize, u64),
    /// The grandchild, and the host it is on.
    grandchild: (usize, u64),
    /// The child, and the block it wrote, by its sequence.
    child: (u64, Blocks),
    /// Whether the child's deletion, once the grandchild's fork was made, was told done: a chain
    /// whose middle is gone, which the family's runs must reach (hotbed review 767).
    middle_deleted: bool,
    /// The base's blocks freed by none, which both read.
    kept: Blocks,
    /// The block the child freed before its version: the grandchild reads it not; the base does.
    freed_by_child: Blocks,
    /// The block the base freed after the fork: the base reads it not; the grandchild does.
    freed_by_base: Blocks,
}

/// A version cut in a cell of the family's own ([`Plan::cut`]).
struct Cut {
    /// Its cell.
    cell: u64,
    /// The version.
    version: u64,
    /// The blocks written, and committed locally, before it was cut: what a fork of it holds.
    held: Blocks,
    /// Whether a commit told uploaded came after it, which names it in its cell's head: it is told
    /// made then, and every takeover after carries it.
    uploaded: bool,
}

/// What a run's fork steps were told, kept in its [`Told`] (`Told::forks`).
#[derive(Default)]
pub(crate) struct Forks {
    /// The forks of versions told made.
    made: Mutex<Vec<Made>>,
    /// The children of two forks of one version, made at once on two hosts, both told made.
    pairs: Mutex<Vec<(u64, u64)>>,
    /// The forks of bases, told made, the bases deleted as they were forked.
    heirs: Mutex<Vec<Heir>>,
    /// The versions cut in cells of the family's own, each cell made by [`Plan::cut`].
    cuts: Mutex<Vec<Cut>>,
    /// The chains of generations made, their middle ones deleted ([`Plan::generations`]).
    generations: Mutex<Vec<Generation>>,
    /// The versions of the writers' cell dropped, as `(cell, version, held)`, forked since or not.
    dropped: Mutex<Vec<(u64, u64, Blocks)>>,
}

/// How many times a call is tried while its host or the bucket is out of reach.
const ASKED: u32 = 25;

/// How long a call waits to try again.
const AGAIN: Duration = Duration::from_millis(200);

/// Calls `call` on host `host`'s control API until it answers otherwise than the bucket or a peer
/// being out of reach, as [`crate::calling`] does, but giving up after [`ASKED`] tries rather than
/// panicking: these calls run in tasks beside the round's, whose failing is no loss. What it
/// answered; `None` if it never did.
async fn ask<T, F>(host: u8, call: impl Fn(Client) -> F) -> Result<T, Option<Errno>>
where
    F: std::future::Future<Output = Result<T, tonic::Status>>,
{
    // A host started again answers once its daemon boots, which may take as long as the madsim
    // world gives any (`crate::STARTED_WITHIN`): its refusals meanwhile count against that, not
    // against the calls' tries.
    let booting = madsim::time::Instant::now();
    let mut tries = 0;
    while tries < ASKED {
        let daemon = match cladefs::cladefsd::control::connect(control(host)).await {
            Ok(daemon) => daemon,
            Err(err) if booting.elapsed() < crate::STARTED_WITHIN => {
                log::info!("host {host}'s control API: {err:?}");
                madsim::time::sleep(AGAIN).await;
                continue;
            }
            Err(err) => {
                log::info!("host {host}'s control API, past its boot: {err:?}");
                break;
            }
        };
        tries += 1;
        match call(daemon).await {
            Ok(done) => return Ok(done),
            Err(status) => match cladefs::cladefsd::control::errno(&status) {
                Some(errno) if !matches!(errno, Errno::ENOTCONN | Errno::EIO) => {
                    return Err(Some(errno));
                }
                errno => {
                    log::info!("host {host}: {errno:?} {}", status.message());
                    madsim::time::sleep(AGAIN).await;
                }
            },
        }
    }
    log::info!("host {host} never answered");
    Err(None)
}

/// Forks `version` of `cell` on host `host` (1-based), as the VM manager does: the child's ID.
async fn fork(host: u8, cell: u64, version: u64) -> Result<u64, Option<Errno>> {
    let request = ForkCellRequest { version, cell, ..ForkCellRequest::default() };
    ask(host, move |mut daemon| {
        let request = request.clone();
        async move { daemon.fork_cell(request).await.map(|forked| forked.into_inner().cell) }
    })
    .await
}

/// Takes `cell` onto host `host` (1-based) at placement `token`, as the VM manager does, dropping
/// the host's copy of an earlier take first, and trying again while the bucket refuses, a few times:
/// whether it took it. A take that fails is no loss: the cell was not taken.
async fn take_over(host: u8, cell: u64, token: u64) -> bool {
    let taking = CreateCellRequest {
        capacity: 64 << 20,
        token: Some(token),
        cell,
        ..CreateCellRequest::default()
    };
    for _ in 0..ASKED {
        match cladefs::cladefsd::control::connect(control(host)).await {
            Err(err) => log::info!("host {host}'s control API: {err:?}"),
            Ok(mut daemon) => match daemon.create_cell(taking.clone()).await {
                Ok(_) => return true,
                Err(status) if status.code() == tonic::Code::AlreadyExists => {
                    if let Err(err) = daemon.drop_cell(DropCellRequest { tenant: 0, cell }).await {
                        log::info!("host {host}: dropping cell {cell} for a take: {err:?}");
                    }
                }
                Err(status) => log::info!("host {host}: taking cell {cell}: {status:?}"),
            },
        }
        madsim::time::sleep(AGAIN).await;
    }
    log::info!("host {host} took no cell {cell} at token {token}");
    false
}

/// One of the versions `told` says were made and uploaded, as the seed says, with what it holds,
/// and no longer one `told` says was made: the attrition's own last check forks every version in it,
/// which a version about to be dropped is not to be. None if no writer made one yet.
fn take(told: &Told) -> Option<(u64, Blocks)> {
    use madsim::rand::Rng as _;
    let mut versions = told.versions.lock().unwrap();
    if versions.is_empty() {
        return None;
    }
    let at = madsim::rand::thread_rng().gen_range(0..versions.len());
    Some(versions.remove(at))
}

/// What a round's fork step does.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// A version forked on another host (`restore_version`).
    Restore,
    /// One version forked on two other hosts at once (`restore_version`, "as many hosts do at
    /// once").
    Pair,
    /// A version dropped through the writer's host as it is forked on another (`drop_version`
    /// racing `restore_version`).
    Dropped,
    /// A version forked on another host, which is killed as it forks, and started again: its
    /// fork finished, or deleted, by its start (`unfork`).
    Killed,
    /// A base made on the writer's host, forked on two others as it is deleted (`delete_base`).
    Base,
    /// A version dropped through the writer's host, and forked by none now: [`Step::Late`]'s.
    DropAlone,
    /// A version dropped by an earlier step forked on another host, the collector having passed
    /// since: refused, as a version no head names is (`forks_check_versions`).
    Late,
    /// A cell of the family's own, cut into versions in a burst on one host, taken over by another
    /// as its uploads name them (`version`, `takeover`).
    Cut,
    /// A version dropped as it is forked on another host, which is killed as it forks, loses its
    /// disk, and is started again: the fork, its record perhaps made and its reference not, is
    /// nobody's but the collector's (`forgotten_restores`).
    Abandoned,
    /// A base forked, its child freeing what it inherited and forked in turn, then deleted, the
    /// base freeing after the fork (local_cell::sim's `forks_and_frees`).
    Generations,
}

/// What a profile's rounds draw their fork steps from, as its fields say (the family's profiles
/// differ in fields the family reads by their meaning, as each says: [`FORKED_LATE`], [`ABANDONING`],
/// [`CUTTING`]; the swarm's mixes get the one of their fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mix {
    /// [`FORKS`] and [`FREED`]: the writers' versions forked, dropped and killed, bases deleted.
    Whole,
    /// [`FORKED_LATE`]: versions dropped alone, and forked long after.
    Late,
    /// [`ABANDONING`]: forks whose hosts died and lost their disks as they recorded them.
    Abandoning,
    /// [`CUTTING`]: cells of the family's own cut into versions.
    Cutting,
}

impl Mix {
    /// The mix `profile` asks for: hosts losing their disks, else the writers cutting no versions,
    /// else no base made by the attrition itself.
    fn of(profile: &Profile) -> Self {
        match (profile.lose, profile.versions, profile.bases) {
            (true, ..) => Self::Abandoning,
            (false, false, _) => Self::Cutting,
            (false, true, false) => Self::Late,
            (false, true, true) => Self::Whole,
        }
    }

    /// The steps a round draws from, some of them more often than others.
    fn steps(self) -> &'static [Step] {
        match self {
            Self::Whole => &[
                Step::Restore,
                Step::Pair,
                Step::Dropped,
                Step::Killed,
                Step::Base,
                Step::Generations,
            ],
            // Versions dropped as they are forked too, the forks' records held back by BUGGIFY past
            // the collector's passes (`bucket_cell::lifecycle::fork_version_keyed`).
            Self::Late => &[
                Step::DropAlone,
                Step::DropAlone,
                Step::Late,
                Step::Late,
                Step::Dropped,
                Step::Dropped,
                Step::Restore,
                Step::Killed,
            ],
            Self::Abandoning => &[
                Step::Abandoned,
                Step::Abandoned,
                Step::Abandoned,
                Step::DropAlone,
                Step::Late,
                Step::Restore,
                Step::Killed,
            ],
            Self::Cutting => {
                &[Step::Cut, Step::Cut, Step::Cut, Step::Restore, Step::Pair, Step::Killed]
            }
        }
    }
}

/// One of a round's fork steps, with what the seed drew for it.
struct Plan {
    /// The cell the writers write.
    cell: u64,
    /// The round.
    round: u64,
    /// The host (0-based) whose writer writes this round.
    writer: usize,
    /// The hosts' nodes, as first made.
    nodes: Vec<madsim::task::NodeId>,
    /// The hosts (0-based) it forks to, other than the writer's, in the order the seed gave.
    targets: Vec<usize>,
    /// What the writers were told.
    told: Arc<Told>,
    /// What the steps are told.
    forks: Arc<Forks>,
    /// How long after the step begins its host is killed, or its base deleted.
    after: Duration,
    /// Where its host's kill and start again run, which the heal waits for.
    restarts: Arc<super::Restarts>,
}

impl Plan {
    /// Does `step`.
    async fn run(self, step: Step) {
        match step {
            Step::Restore => self.restore().await,
            Step::Pair => self.pair().await,
            Step::Dropped => self.dropped().await,
            Step::Killed => self.killed().await,
            Step::Base => self.base().await,
            Step::DropAlone => self.drop_alone().await,
            Step::Late => self.late().await,
            Step::Cut => self.cut().await,
            Step::Abandoned => self.abandoned().await,
            Step::Generations => self.generations().await,
        }
    }

    /// Forks `version` of `cell`, which held `held`, on host `target` (0-based), noting the fork if
    /// it was told made.
    async fn fork(
        &self,
        target: usize,
        cell: u64,
        version: u64,
        held: &Blocks,
    ) -> Result<u64, Option<Errno>> {
        let losses = host_fs::losses(self.nodes[target]);
        let made = fork(target as u8 + 1, cell, version).await;
        match &made {
            &Ok(child) => {
                let held = held.clone();
                let settling = Settling::of(target as u8 + 1, losses, child).await;
                let fork = Made { host: target, child, cell, version, held, settling };
                self.forks.made.lock().unwrap().push(fork);
            }
            Err(errno) => log::info!(
                "round {}: version {version} not forked on host {}: {errno:?}",
                self.round,
                target + 1
            ),
        }
        made
    }

    /// One of the versions the writers were told made and uploaded, or cut in a cell of the family's
    /// own, as the seed says: its cell, itself, and what it holds; none if there is none yet.
    fn pick(&self) -> Option<(u64, u64, Blocks)> {
        use madsim::rand::Rng as _;
        let told = self.told.versions.lock().unwrap();
        let cuts = self.forks.cuts.lock().unwrap();
        let total = told.len() + cuts.len();
        if total == 0 {
            return None;
        }
        let at = madsim::rand::thread_rng().gen_range(0..total);
        Some(match told.get(at) {
            Some((version, held)) => (self.cell, *version, held.clone()),
            None => {
                let cut = &cuts[at - told.len()];
                (cut.cell, cut.version, cut.held.clone())
            }
        })
    }

    /// Drops `version` of the writers' cell through the writer's host; or, once a later round took
    /// the cell elsewhere, its copy there stale or fenced, or gone, through the host that holds it
    /// now, as a VM manager asks the host it placed the cell on: the last host's refusal if none
    /// dropped it.
    async fn drop_version(&self, version: u64) -> Result<(), Option<Errno>> {
        let cell = self.cell;
        let hosts = self.nodes.len();
        let mut dropped = Err(None);
        for host in (0..hosts).map(|at| (self.writer + at) % hosts) {
            dropped = ask(host as u8 + 1, move |mut daemon| async move {
                let dropping = DropVersionsRequest { versions: vec![version], tenant: 0, cell };
                daemon.drop_versions(dropping).await.map(drop)
            })
            .await;
            if dropped.is_ok() {
                break;
            }
        }
        dropped
    }

    /// A version forked on another host.
    async fn restore(&self) {
        let Some((cell, version, held)) = self.pick() else { return };
        let _ = self.fork(self.targets[0], cell, version, &held).await;
    }

    /// A version forked on two hosts at once: each told made gets a child of its own.
    async fn pair(&self) {
        let Some((cell, version, held)) = self.pick() else { return };
        let (one, other) = (self.targets[0], self.targets[1]);
        let (one, other) = futures::join!(
            self.fork(one, cell, version, &held),
            self.fork(other, cell, version, &held)
        );
        if let (Ok(one), Ok(other)) = (one, other) {
            self.forks.pairs.lock().unwrap().push((one, other));
        }
    }

    /// A version dropped through the writer's host while it is forked on another: a fork told
    /// made of it holds what it held, whether the drop came before or after the fork read the
    /// head, or is given up, its protocol's check finding the version dropped ([`healed`]).
    async fn dropped(&self) {
        let Some((version, held)) = take(&self.told) else { return };
        self.forks.dropped.lock().unwrap().push((self.cell, version, held.clone()));
        let dropping = self.drop_version(version);
        let forking = self.fork(self.targets[0], self.cell, version, &held);
        let (forked, dropped) = futures::join!(forking, dropping);
        log::info!(
            "round {}: version {version} dropped as it was forked: {dropped:?}, {forked:?}",
            self.round
        );
    }

    /// A version dropped through the writer's host, and forked by no step now. The writers go on
    /// freeing the blocks it held, and the collector's passes delete what only it kept: a fork of it
    /// made after ([`Plan::late`]) finds that gone, unless its head's read refuses it.
    async fn drop_alone(&self) {
        let Some((version, held)) = take(&self.told) else { return };
        self.forks.dropped.lock().unwrap().push((self.cell, version, held));
        let dropped = self.drop_version(version).await;
        log::info!("round {}: version {version} dropped: {dropped:?}", self.round);
    }

    /// A version an earlier step dropped, forked on another host. Refused, for the version is named
    /// no more, or given up once its protocol's check finds so ([`healed`]); one that is made, told
    /// made, holds what the version did, which the check reads.
    async fn late(&self) {
        use madsim::rand::Rng as _;
        let dropped = {
            let dropped = self.forks.dropped.lock().unwrap();
            if dropped.is_empty() {
                return;
            }
            dropped[madsim::rand::thread_rng().gen_range(0..dropped.len())].clone()
        };
        let (cell, version, held) = dropped;
        let _ = self.fork(self.targets[0], cell, version, &held).await;
    }

    /// A version forked on another host, killed as it forks, and started again a while after: the
    /// fork is finished or deleted by its host's start, and the fork asked for again, answered
    /// once the host is back up. The restart is the run's ([`super::Restarts`]), which the heal
    /// waits for.
    async fn killed(&self) {
        let Some((cell, version, held)) = self.pick() else { return };
        let (target, after) = (self.targets[0], self.after);
        let id = self.nodes[target];
        self.restarts.spawn(async move {
            madsim::time::sleep(after).await;
            node_local::restart(id).await;
        });
        let _ = self.fork(target, cell, version, &held).await;
    }

    /// A version dropped through the writer's host while it is forked on another, whose host is
    /// killed a little after the fork begins, anywhere in its few requests (1 ms to 260 ms, by the
    /// seed's power of two), loses its disk, as a host replaced does, and is started again: no
    /// directory of its own remembers the fork, so no start finishes or deletes it. If it was killed
    /// after its record and before its reference, the record is all there is of it, the version
    /// dropped and nothing keeping what it names: the collector's alone to give up on
    /// (`forks_pending`, `collector_abandons`). The fork asked for again, answered once the host is up,
    /// is another fork, with a child of its own.
    async fn abandoned(&self) {
        use madsim::rand::Rng as _;
        let Some((version, held)) = take(&self.told) else { return };
        self.forks.dropped.lock().unwrap().push((self.cell, version, held.clone()));
        let (target, id) = (self.targets[0], self.nodes[self.targets[0]]);
        let (dies, back, drops) = {
            let mut rng = madsim::rand::thread_rng();
            let dies = Duration::from_micros(1u64 << rng.gen_range(10..19u32));
            (dies, Duration::from_millis(rng.gen_range(200..1500)), rng.gen_range(0..300))
        };
        self.restarts.spawn(async move {
            madsim::time::sleep(dies).await;
            // Its disk lost only if down still: another step's restart may have started it again as
            // its tasks drained (board 16186, seed 63).
            match node_local::kill(id).await {
                true => {
                    host_fs::lose(id);
                    log::info!("host {}: killed as it forked, its disk lost", target + 1);
                }
                false => {
                    log::info!("host {}: killed as it forked, started again since", target + 1)
                }
            }
            madsim::time::sleep(back).await;
            node_local::restart(id).await;
        });
        let dropping = async {
            madsim::time::sleep(Duration::from_millis(drops)).await;
            self.drop_version(version).await
        };
        let forking = self.fork(target, self.cell, version, &held);
        let (forked, dropped) = futures::join!(forking, dropping);
        log::info!(
            "round {}: version {version} dropped as its fork's host died: {dropped:?}, {forked:?}",
            self.round
        );
    }

    /// A cell of the family's own, made on a host other than the writer's, written and cut into
    /// versions in a burst ([`burst`]) while another host takes it over, a time after, as the seed
    /// says, by a power of two from 1 ms to 2 s: before the first version is named in the cell's head,
    /// between one segment's acknowledgement and another's, or once all are, so that the takeover
    /// must carry them (`versions_carried`, `versions_acked`). The versions are checked once healed
    /// ([`settled`]).
    async fn cut(&self) {
        use madsim::rand::Rng as _;
        let (source, taker) = (self.targets[0], self.targets[1]);
        let (made, cell) = futures::channel::oneshot::channel();
        let node = madsim::runtime::Handle::current().get_node(self.nodes[source]).unwrap();
        let cutting = node.spawn(burst(self.round, self.forks.clone(), made));
        let token = token_of(self.round) + 100;
        let after = Duration::from_micros(1u64 << madsim::rand::thread_rng().gen_range(10..21u32));
        let taking = async move {
            let Ok(cell) = cell.await else { return };
            madsim::time::sleep(after).await;
            let took = take_over(taker as u8 + 1, cell, token).await;
            log::info!("host {}: took cell {cell} at {token}: {took}", taker + 1);
        };
        let (cut, ()) = futures::join!(cutting, taking);
        if let Err(ended) = cut {
            log::info!("round {}: host {}'s burst ended: {ended}", self.round, source + 1);
        }
    }

    /// A base made on the writer's host, a block committed uploaded, a version made of it,
    /// uploaded; that version forked on two other hosts as the base is deleted, as a VM image is
    /// deleted under the VMs restored from it. Each fork told made is noted: it inherits the
    /// block, whether the delete came before or after its fork's record.
    async fn base(&self) {
        let source = self.writer;
        let block = block_of(3000 + self.round, 1);
        let written = block.clone();
        let node = madsim::runtime::Handle::current().get_node(self.nodes[source]).unwrap();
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
        let Ok(Some((base, version))) = made.await else {
            log::info!("round {}: a base not made", self.round);
            return;
        };
        let syncing = ask(source as u8 + 1, move |mut daemon| async move {
            daemon.sync_cell(SyncCellRequest { tenant: 0, cell: base }).await.map(drop)
        });
        if let Err(errno) = syncing.await {
            log::info!("round {}: base {base} not synced: {errno:?}", self.round);
            return;
        }
        let after = self.after.min(Duration::from_millis(100));
        let deleting = async move {
            madsim::time::sleep(after).await;
            ask(source as u8 + 1, move |mut daemon| async move {
                daemon.delete_cell(DeleteCellRequest { tenant: 0, cell: base }).await.map(drop)
            })
            .await
        };
        let (one, other) = (self.targets[0], self.targets[1]);
        // Each told made synced at once, as its base is deleted: whether its protocol was done
        // first decides whether it is given up ([`Settling`]).
        let nodes = &self.nodes;
        let forking = |host: usize| async move {
            let losses = host_fs::losses(nodes[host]);
            let child = fork(host as u8 + 1, base, version).await?;
            let settling = Settling::of(host as u8 + 1, losses, child).await;
            Ok::<_, Option<Errno>>((child, settling))
        };
        let (one_forked, other_forked, deleted) =
            futures::join!(forking(one), forking(other), deleting);
        log::info!("round {}: base {base} deleted as it was forked: {deleted:?}", self.round);
        for (host, forked) in [(one, one_forked), (other, other_forked)] {
            match forked {
                Ok((child, settling)) => {
                    let heir = Heir { host, child, base, version, block: block.clone(), settling };
                    self.forks.heirs.lock().unwrap().push(heir);
                }
                Err(errno) => log::info!(
                    "round {}: base {base}'s version not forked on host {}: {errno:?}",
                    self.round,
                    host + 1
                ),
            }
        }
    }
}

impl Plan {
    /// cladefs: board 14567, local_cell::sim's `forks_and_frees` (doc-7's cases 1 and 2): a base
    /// made on the writer's host, three blocks committed uploaded, a version cut; forked on another
    /// host, whose child frees one block it inherited, writes one of its own, commits uploaded and
    /// cuts a version; the base freeing another block meanwhile; the child's version forked on a
    /// third host, and the child deleted once that fork is made. A chain made whole is noted: its
    /// grandchild reads
    /// what the base held but what the child freed, and the child's own block, its middle gone; the
    /// base reads what it held but what it freed.
    async fn generations(&self) {
        let (source, one, other) = (self.writer, self.targets[0], self.targets[1]);
        let node = |host: usize| madsim::runtime::Handle::current().get_node(self.nodes[host]);
        let blocks: Blocks =
            (1..=3).map(|sequence| (sequence, block_of(5000 + self.round, sequence))).collect();
        let written = blocks.clone();
        let made = node(source).unwrap().spawn(async move {
            let guest = guest().await;
            let cell = guest.open_new(0, 64 << 20).await.ok()?;
            for (&sequence, block) in &written {
                guest.write(cladefs::ExtentId { cell, sequence }, 0, block).await.ok()?;
            }
            guest.commit(cladefs::Commit::Uploaded).await.ok()?;
            let version = guest.make_version().await.ok()?;
            guest.close();
            Some((cell, version))
        });
        let Ok(Some((base, version))) = made.await else {
            return log::info!("round {}: generations: no base made", self.round);
        };
        let synced = ask(source as u8 + 1, move |mut daemon| async move {
            daemon.sync_cell(SyncCellRequest { tenant: 0, cell: base }).await.map(drop)
        });
        if let Err(errno) = synced.await {
            return log::info!(
                "round {}: generations: base {base} not synced: {errno:?}",
                self.round
            );
        }
        let child = match fork(one as u8 + 1, base, version).await {
            Ok(child) => child,
            Err(errno) => {
                return log::info!(
                    "round {}: generations: base {base} not forked: {errno:?}",
                    self.round
                );
            }
        };
        // The child frees block 1, which it inherited, and writes one of its own; the base frees
        // block 2 meanwhile.
        let own = block_of(5500 + self.round, 1);
        let wrote = own.clone();
        let childs = node(one).unwrap().spawn(async move {
            let guest = guest().await;
            guest.open_cell(cladefs::CellId { tenant: 0, id: child }).await.ok()?;
            guest.free(cladefs::ExtentId { cell: base, sequence: 1 }).await.ok()?;
            let sequence = guest.next_sequence().await.ok()?;
            guest.write(cladefs::ExtentId { cell: child, sequence }, 0, &wrote).await.ok()?;
            guest.commit(cladefs::Commit::Uploaded).await.ok()?;
            let version = guest.make_version().await.ok()?;
            guest.close();
            Some((sequence, version))
        });
        let bases = node(source).unwrap().spawn(async move {
            let guest = guest().await;
            guest.open_cell(cladefs::CellId { tenant: 0, id: base }).await.ok()?;
            guest.free(cladefs::ExtentId { cell: base, sequence: 2 }).await.ok()?;
            guest.commit(cladefs::Commit::Uploaded).await.ok()?;
            guest.close();
            Some(())
        });
        let (childs, bases) = futures::join!(childs, bases);
        let (Ok(Some((sequence, child_version))), Ok(Some(()))) = (childs, bases) else {
            return log::info!(
                "round {}: generations: child {child} or base {base} not freed",
                self.round
            );
        };
        let synced = ask(one as u8 + 1, move |mut daemon| async move {
            daemon.sync_cell(SyncCellRequest { tenant: 0, cell: child }).await.map(drop)
        });
        if let Err(errno) = synced.await {
            return log::info!(
                "round {}: generations: child {child} not synced: {errno:?}",
                self.round
            );
        }
        // The child's version forked on a third host, the fork made before the child goes: since
        // doc-33 a ForkCell returns before its fork is made, which its protocol makes in the
        // background and gives up if its version's cell is deleted first (a child then read-only,
        // `EROFS`). Made once its uploads are (its sync), a grandchild must outlive its parent's
        // deletion (board 16688).
        let grandchild = match fork(other as u8 + 1, child, child_version).await {
            Ok(grandchild) => grandchild,
            Err(errno) => {
                return log::info!(
                    "round {}: generations: child {child} not forked: {errno:?}",
                    self.round
                );
            }
        };
        let made = ask(other as u8 + 1, move |mut daemon| async move {
            daemon.sync_cell(SyncCellRequest { tenant: 0, cell: grandchild }).await.map(drop)
        });
        if let Err(errno) = made.await {
            return log::info!(
                "round {}: generations: grandchild {grandchild} not made: {errno:?}",
                self.round
            );
        }
        let deleted = ask(one as u8 + 1, move |mut daemon| async move {
            daemon.delete_cell(DeleteCellRequest { tenant: 0, cell: child }).await.map(drop)
        })
        .await;
        log::info!("round {}: generations: child {child} deleted: {deleted:?}", self.round);
        let only = |sequence: u64| Blocks::from([(sequence, blocks[&sequence].clone())]);
        self.forks.generations.lock().unwrap().push(Generation {
            base: (source, base),
            grandchild: (other, grandchild),
            child: (child, Blocks::from([(sequence, own)])),
            middle_deleted: deleted.is_ok(),
            kept: only(3),
            freed_by_child: only(1),
            freed_by_base: only(2),
        });
    }
}

/// On this host, a cell of the family's own made and cut into versions in a burst, as a VM's
/// snapshots are: a few blocks, each written and committed locally, not waiting for the bucket, one or
/// two versions cut after each, back to back, so that several segments are cut before the uploader
/// acknowledges the first, a pause between, as the seed says, and now and then a commit told
/// uploaded, which names the versions cut so far in the cell's head. Each version is noted as it is
/// cut, told made once a commit told uploaded came after it. Its cell's ID is sent as soon as it is
/// made, for a takeover to race the rest. The guest stays open a while after, as a VM's does.
async fn burst(round: u64, forks: Arc<Forks>, made: futures::channel::oneshot::Sender<u64>) {
    use madsim::rand::Rng as _;
    let guest = guest().await;
    let Ok(cell) = guest.open_new(0, 64 << 20).await else { return };
    let _ = made.send(cell);
    let Ok(first) = guest.next_sequence().await else { return };
    let blocks = madsim::rand::thread_rng().gen_range(2..=5u64);
    let mut held = Blocks::new();
    // The versions this burst cut, by their places in `forks.cuts`.
    let mut cut: Vec<usize> = Vec::new();
    for sequence in first..first + blocks {
        let block = block_of(4000 + round, sequence);
        let extent = cladefs::ExtentId { cell, sequence };
        if guest.write(extent, 0, &block).await.is_err() {
            break;
        }
        if guest.commit(cladefs::Commit::Ordered).await.is_err() {
            break;
        }
        held.insert(sequence, block);
        let versions = madsim::rand::thread_rng().gen_range(1..=2);
        for _ in 0..versions {
            match guest.make_version().await {
                Ok(version) => {
                    let mut cuts = forks.cuts.lock().unwrap();
                    cuts.push(Cut { cell, version, held: held.clone(), uploaded: false });
                    cut.push(cuts.len() - 1);
                }
                Err(errno) => log::info!("round {round}: a version refused: {errno:?}"),
            }
        }
        if madsim::rand::thread_rng().gen_bool(0.3) {
            uploaded(&guest, &forks, &cut).await;
        }
        let pause = Duration::from_millis(madsim::rand::thread_rng().gen_range(0..200));
        madsim::time::sleep(pause).await;
    }
    if madsim::rand::thread_rng().gen_bool(0.5) {
        uploaded(&guest, &forks, &cut).await;
    }
    let lingers = Duration::from_micros(1u64 << madsim::rand::thread_rng().gen_range(10..21u32));
    madsim::time::sleep(lingers).await;
    guest.close();
}

/// Commits `guest`'s cell told uploaded, and notes the versions `cut` names, those cut before it
/// began, told made if it was told done.
async fn uploaded(guest: &cladefs::cladefsd::guest::Guest, forks: &Forks, cut: &[usize]) {
    if guest.commit(cladefs::Commit::Uploaded).await.is_err() {
        return;
    }
    let mut cuts = forks.cuts.lock().unwrap();
    for &at in cut {
        if let Some(cut) = cuts.get_mut(at) {
            cut.uploaded = true;
        }
    }
}

/// What this family does beside a round's writer: one or two steps (up to three, of a profile
/// losing disks), as the seed says, each some time into the round, in tasks the heal aborts.
pub(crate) fn during(round: &Round<'_>) -> Vec<madsim::task::JoinHandle<()>> {
    use madsim::rand::Rng as _;
    assert!(round.nodes.len() >= 3, "fork steps fork to two hosts other than the writer's");
    let forks = round.told.forks.clone();
    let nodes: Vec<_> = round.nodes.iter().map(|node| node.id()).collect();
    let (mix, mut rng) = (Mix::of(round.profile), madsim::rand::thread_rng());
    let steps = mix.steps();
    let most = if mix == Mix::Abandoning { 3 } else { 2 };
    (0..rng.gen_range(1..=most))
        .map(|_| {
            let step = steps[rng.gen_range(0..steps.len())];
            let begun = Duration::from_millis(rng.gen_range(0..2500));
            let after = Duration::from_millis(rng.gen_range(0..300));
            let others: Vec<usize> = (0..nodes.len()).filter(|&host| host != round.host).collect();
            let plan = Plan {
                cell: round.cell,
                round: round.round,
                writer: round.host,
                nodes: nodes.clone(),
                targets: shuffled(others),
                told: round.told.clone(),
                forks: forks.clone(),
                after,
                restarts: round.restarts.clone(),
            };
            round.manager.spawn(async move {
                madsim::time::sleep(begun).await;
                plan.run(step).await;
            })
        })
        .collect()
}

/// The blocks `held` of `extent_cell`'s extents that the cell `opened`, which a guest on this host
/// opens, reads other than as written, by their sequences; or why it didn't open.
async fn read_blocks(opened: u64, extent_cell: u64, held: Blocks) -> Result<Vec<u64>, Errno> {
    let guest = guest().await;
    guest.open_cell(cladefs::CellId { tenant: 0, id: opened }).await?;
    let mut lost = Vec::new();
    for (&sequence, block) in &held {
        let extent = cladefs::ExtentId { cell: extent_cell, sequence };
        if guest.read(extent, 0, 4096).await.as_ref().ok() != Some(block) {
            lost.push(sequence);
        }
    }
    guest.close();
    Ok(lost)
}

/// How many times a read on a host is tried again, its node started anew meanwhile.
const READS: u32 = 100;

/// As [`read_blocks`], on host `host`'s node (0-based), again if the node is started anew
/// meanwhile, as one whose boot failed on a disk fault is (board 5721): its guest's task goes with
/// it, cancelled.
async fn read_on_host(
    nodes: &[madsim::runtime::NodeHandle],
    host: usize,
    opened: u64,
    extent_cell: u64,
    held: &Blocks,
) -> Result<Vec<u64>, Errno> {
    let handle = madsim::runtime::Handle::current();
    for _ in 0..READS {
        let held = held.clone();
        let node = handle.get_node(nodes[host].id()).unwrap();
        match node.spawn(read_blocks(opened, extent_cell, held)).await {
            Ok(read) => return read,
            Err(ended) if ended.is_cancelled() => {
                log::info!("host {}: started again, its guest's read with it", host + 1);
                madsim::time::sleep(AGAIN).await;
            }
            Err(ended) => panic!("host {}'s guest's read: {ended}", host + 1),
        }
    }
    panic!("host {} never read cell {opened}", host + 1)
}

/// cladefs: what a chain of generations reads once healed ([`Generation`]): its grandchild, the
/// base's blocks but the one its deleted child freed, and the child's own; the base, its blocks
/// but the one it freed after the fork.
async fn generation_reads(
    nodes: &[madsim::runtime::NodeHandle],
    generation: &Generation,
) -> Result<(), String> {
    let Generation { base, grandchild, child, kept, freed_by_child, freed_by_base, .. } =
        generation;
    let (base_host, base) = *base;
    let (grandchild_host, grandchild) = *grandchild;
    let (child, own) = child;
    let reads = |host: usize, cell: u64, of: u64, blocks: &Blocks| {
        let blocks = blocks.clone();
        async move {
            read_on_host(nodes, host, cell, of, &blocks).await.map_err(|errno| {
                format!("cell {cell}, of the generations of base {base}, did not open: {errno:?}")
            })
        }
    };
    let whole = |cell: u64, what: &str, lost: Vec<u64>| match lost.is_empty() {
        true => Ok(()),
        false => Err(format!(
            "cell {cell}, of the generations of base {base} (child {child} deleted), lost {what}: \
             {lost:?}"
        )),
    };
    let gone = |cell: u64, what: &str, blocks: &Blocks, lost: Vec<u64>| match lost.len()
        == blocks.len()
    {
        true => Ok(()),
        false => Err(format!(
            "cell {cell}, of the generations of base {base} (child {child} deleted), read {what} \
             as written: {:?}",
            blocks.keys().filter(|sequence| !lost.contains(sequence)).collect::<Vec<_>>()
        )),
    };
    let base_held: Blocks =
        kept.iter().chain(freed_by_child).map(|(&s, b)| (s, b.clone())).collect();
    whole(grandchild, "the base's blocks", reads(grandchild_host, grandchild, base, kept).await?)?;
    whole(
        grandchild,
        "a block the base freed after",
        reads(grandchild_host, grandchild, base, freed_by_base).await?,
    )?;
    whole(
        grandchild,
        "its deleted parent's own block",
        reads(grandchild_host, grandchild, *child, own).await?,
    )?;
    let freed = reads(grandchild_host, grandchild, base, freed_by_child).await?;
    gone(grandchild, "a block its parent freed", freed_by_child, freed)?;
    whole(base, "its blocks", reads(base_host, base, base, &base_held).await?)?;
    let freed = reads(base_host, base, base, freed_by_base).await?;
    gone(base, "a block it freed", freed_by_base, freed)
}

/// The ephemeral-cell incarnations the hosts running hold: the references an operator retiring
/// the hosts lost for good leaves alone.
async fn live_incarnations(healed: &Healed<'_>) -> Result<std::collections::BTreeSet<u64>, String> {
    use cladefs::cladefsd::control::proto::GetStatsRequest;
    let mut live = std::collections::BTreeSet::new();
    for index in 0..healed.nodes.len() {
        let host = index as u8 + 1;
        let stating = healed.manager.spawn(async move {
            let asking = GetStatsRequest { leave_out_vms: true, ..GetStatsRequest::default() };
            crate::calling(
                host,
                || async move { crate::connect(host).await.get_stats(asking).await },
            )
            .await
        });
        let stats =
            stating.await.unwrap().map_err(|errno| format!("host {host}'s stats: {errno:?}"))?;
        live.extend(Some(stats.into_inner().incarnation).filter(|&incarnation| incarnation != 0));
    }
    Ok(live)
}

/// What this family checks of the buckets whole again, beyond the forks' reads, when its profile asks
/// for more than the writers' own versions ([`Mix`]):
///
/// - sweeps of the collector, one after another until two in a row delete nothing, which fail as a
///   pass fails: a record of a fork that never was made, which nothing gave up on, names what is
///   gone, and no pass recovers it (`forks_pending`, `collector_abandons`);
/// - each version cut in a cell of the family's own ([`Plan::cut`]): one told made, by a commit told
///   uploaded after it, is named in its cell's head, which every takeover carries
///   (`versions_carried`); and one the head names, told or not, forks and reads what was written
///   before it, as a head names a version only at a segment it holds (`versions_acked`).
async fn settled(healed: &Healed<'_>, forks: &Forks) -> Result<(), String> {
    // A collector's node of its own, numbered past the collector family's rounds' (`collector_node`).
    let node = super::collector::collector_node(healed.bucket, 200);
    // Settle every live `cuts` cell onto host 1 before `collect_until_quiet` and version checks.
    let cut_cells: std::collections::BTreeSet<u64> =
        forks.cuts.lock().unwrap().iter().map(|cut| cut.cell).collect();
    for cell in cut_cells {
        settle_cut_cell(healed, &node, cell).await?;
    }
    if healed.profile.collector {
        // Hosts lost with their disks, as hosts replaced are, retired as an operator does for
        // their ephemeral cells.
        if healed.profile.lose {
            let live = live_incarnations(healed).await?;
            let bucket = healed.bucket.clone();
            let retiring = async move { crate::retire_readers_but(&bucket, &live).await };
            node.spawn(retiring).await.unwrap()?;
        }
        // Any `ReaderPin` orphaned by a host crash during attrition is reaped once `PIN_STALE`
        // elapses (live `PinKeeper`s on surviving hosts keep refreshing theirs).
        let check = healed.bucket.clone();
        let has_reader_pin = node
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
        if has_reader_pin {
            madsim::time::sleep(std::time::Duration::from_millis(
                bucket_cell::reader_pin::PIN_STALE + 1,
            ))
            .await;
        }
        let bucket = healed.bucket.clone();
        let sweeping = async move { bucket_cell::testing::collect_until_quiet(&*bucket).await };
        node.spawn(sweeping).await.unwrap().map(drop).map_err(|error| {
            format!("the last sweeps of the collector, the bucket whole, failed: {error}")
        })?;
    }
    let cuts = std::mem::take(&mut *forks.cuts.lock().unwrap());
    check_cuts(healed, &node, cuts).await
}

/// Takes `cell` onto host 1 if it has a live bucket head, at a fencing token above every
/// `Plan::cut` takeover (`token_of(round) + 100`, boards 16711, 16817): finishes any abandoned
/// `mid_take()` cell (doc-33 "No open swap") and fences lingering `Plan::cut` burst writers and
/// in-flight `CreateCell` takeovers.
async fn settle_cut_cell(
    healed: &Healed<'_>,
    node: &madsim::runtime::NodeHandle,
    cell: u64,
) -> Result<(), String> {
    let bucket = healed.bucket.clone();
    let id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let head = node
        .spawn(async move { bucket_cell::head::get(&*bucket, id).await })
        .await
        .unwrap()
        .map_err(|error| format!("cell {cell}'s head, the bucket whole: {error}"))?;
    if let Some(head) = head
        && !head.deleted()
    {
        let token = head.token.max(token_of(100) + 100).saturating_add(1);
        healed
            .manager
            .spawn(crate::try_take(1, cell, token))
            .await
            .unwrap()
            .map_err(|err| format!("cut cell {cell} was not settled: {err}"))?;
    }
    Ok(())
}

/// Reads `cell`'s head trusted (doc-33, board 16711): untrusted `head::get` on a mid-take cell can
/// join the taker's record with a late, uncounted state of the fenced epoch naming a version that
/// the taker's freeze never carried, causing `ForkCell` (`states::read_trusted`) to answer
/// `ENOENT`. If `trusted_waiting` gives up with `Error::Raced` (e.g. a cell whose head was absent
/// during the initial settle loop later entered an abandoned `mid_take()`), settle it on host 1
/// and re-read trusted.
async fn trusted_cut_head(
    healed: &Healed<'_>,
    node: &madsim::runtime::NodeHandle,
    cell: u64,
) -> Result<Option<bucket_cell::layout::Head>, String> {
    let id = bucket_cell::layout::CellId { tenant: 0, id: cell };
    let read_once = || {
        let bucket = healed.bucket.clone();
        node.spawn(async move { bucket_cell::states::trusted_waiting(&*bucket, id).await })
    };
    match read_once().await.unwrap() {
        Ok(head) => Ok(head),
        Err(bucket_cell::Error::Raced) => {
            settle_cut_cell(healed, node, cell).await?;
            read_once()
                .await
                .unwrap()
                .map_err(|error| format!("cell {cell}'s trusted head, after settle: {error}"))
        }
        Err(error) => Err(format!("cell {cell}'s head, the bucket whole: {error}")),
    }
}

async fn check_cuts(
    healed: &Healed<'_>,
    node: &madsim::runtime::NodeHandle,
    cuts: Vec<Cut>,
) -> Result<(), String> {
    eprintln!("versions cut in the family's own cells, each checked: {}", cuts.len());
    for Cut { cell, version, held, uploaded } in cuts {
        let head = trusted_cut_head(healed, node, cell).await?;
        let named = head.is_some_and(|head| !head.deleted() && head.version(version).is_some());
        if !named {
            if uploaded {
                return Err(format!(
                    "version {version} of cell {cell}, told made by a commit told uploaded after \
                     it, is named by its cell's head no more"
                ));
            }
            continue;
        }
        // From the VM manager's node, as every call of the hosts' control APIs: the simulation's
        // own node is on no network.
        let forking = healed.manager.spawn(fork(1, cell, version));
        let child = forking.await.unwrap().map_err(|errno| {
            format!(
                "version {version} of cell {cell}, which its head names, was not forked: {errno:?}"
            )
        })?;
        match read_on_host(healed.nodes, 0, child, cell, &held).await {
            Ok(lost) if lost.is_empty() => {}
            Ok(lost) => {
                return Err(format!(
                    "the fork {child} of version {version} of cell {cell}, which its head names, \
                     lost blocks written before it: {lost:?} of {:?}",
                    held.keys().collect::<Vec<_>>()
                ));
            }
            Err(errno) => {
                return Err(format!(
                    "the fork {child} of version {version} of cell {cell}, which its head names, \
                     did not open: {errno:?}"
                ));
            }
        }
    }
    Ok(())
}

/// What this family checks once healed, the collector's last passes done: two forks of one version
/// made at once have cells of their own; the collector's sweeps settle and the family's own versions
/// are as their heads name them ([`settled`], where the profile asks for more than [`FORKS`]'s steps);
/// every fork told made reads what its version held, even one whose version was dropped as it was
/// forked; every fork of a base deleted reads the block it inherited. A host whose disk was lost holds
/// no fork told made (a fork is the host's own until uploaded), so that profiles losing disks check
/// the first, and the sweeps and versions, only.
///
/// A fork is made on its host and told made before its protocol runs (doc-33 "Cells made off the
/// bucket path", board 16305): one that does not open is excused only as [`Settling::excused`] says,
/// lost with its host started again before its protocol was done, or given up, its version gone
/// first (board 16380); one synced, or that opens, reads what its version held, as before.
pub(crate) async fn healed(healed: &Healed<'_>) -> Result<(), String> {
    let forks = healed.told.forks.clone();
    for &(one, other) in forks.pairs.lock().unwrap().iter() {
        if one == other {
            return Err(format!("two forks of one version, at once, were both cell {one}"));
        }
    }
    if Mix::of(healed.profile) != Mix::Whole {
        settled(healed, &forks).await?;
    }
    if healed.profile.lose {
        eprintln!("host disks lost: the forks of versions and of bases are not read");
        return Ok(());
    }
    let made = std::mem::take(&mut *forks.made.lock().unwrap());
    let heirs = std::mem::take(&mut *forks.heirs.lock().unwrap());
    eprintln!(
        "forks of versions told made, each read: {}; forks of bases deleted: {}",
        made.len(),
        heirs.len()
    );
    // The heads of the forks that did not open are read from a node of its own.
    let reading = super::collector::collector_node(healed.bucket, 201);
    for Made { host, child, cell, version, held, settling } in &made {
        let sequences: Vec<u64> = held.keys().copied().collect();
        match read_on_host(healed.nodes, *host, *child, *cell, held).await {
            Ok(lost) if lost.is_empty() => {}
            Ok(lost) => {
                return Err(format!(
                    "the fork {child} of version {version} of cell {cell} lost blocks told \
                     uploaded before it: {lost:?} of {sequences:?}"
                ));
            }
            Err(errno) => {
                let at = (healed, &reading);
                let why = settling.excused(at, (*host, *child), (*cell, *version), errno).await?;
                eprintln!("{why}");
            }
        }
    }
    let generations = std::mem::take(&mut *forks.generations.lock().unwrap());
    let middles = generations.iter().filter(|generation| generation.middle_deleted).count();
    eprintln!(
        "chains of generations made: {}, their middles deleted: {middles}",
        generations.len()
    );
    for generation in &generations {
        generation_reads(healed.nodes, generation).await?;
    }
    for Heir { host, child, base, version, block, settling } in &heirs {
        let held = Blocks::from([(1, block.clone())]);
        match read_on_host(healed.nodes, *host, *child, *base, &held).await {
            Ok(lost) if lost.is_empty() => {}
            Ok(_) => {
                return Err(format!(
                    "the fork {child} of base {base}, deleted as it was forked, read its block \
                     otherwise"
                ));
            }
            Err(errno) => {
                let at = (healed, &reading);
                let why = settling.excused(at, (*host, *child), (*base, *version), errno).await?;
                eprintln!("{why}");
            }
        }
    }
    Ok(())
}

/// Regression test for board 16711: a cell in `mid_take()` can carry a late, uncounted state of
/// the fenced epoch naming a version that the taker's freeze never carried. Untrusted `head::get`
/// surfaces that uncounted version while `ForkCell` (`states::read_trusted`) waits for the taker's
/// first state and returns `ENOENT`. Both `settled()`/`check_cuts()` and `Settling::excused()` must
/// decide version presence from trusted heads, and `settled()` must fence live (non-mid-take)
/// `cut_cells` against lingering `Plan::cut` takers as well as settle abandoned `mid_take()` cells.
#[madsim::test]
async fn settled_and_excused_read_trusted_heads_across_mid_take_uncounted_states() {
    use bucket_cell::Bucket as _;
    use bucket_cell::faults::Odds;
    use bucket_cell::head::Taking;
    use bucket_cell::layout::{CellId, EpochState, Version};

    let (bucket, faults) = crate::world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = crate::hosts(1, &bucket);
    let _ended = crate::Ended(nodes.iter().map(|n| n.id()).collect());
    let mgr = crate::manager();
    let probe = super::collector::collector_node(&bucket, 202);
    let told = Arc::new(Told::default());
    let profile = Profile { collector: false, ..CUTTING };

    // Helper: create a cell on host 1, write one uploaded block, cut one uploaded version, close,
    // and sync + drop it from host 1 so no background uploader races synthetic state writes.
    let make_cell_with_version = |tag: u64| {
        let block = block_of(tag, 1);
        let written = block.clone();
        let node = nodes[0].clone();
        let mgr = mgr.clone();
        async move {
            let (cell, version) = node
                .spawn(async move {
                    let g = guest().await;
                    let cell = g.open_new(0, 64 << 20).await.unwrap();
                    g.write(cladefs::ExtentId { cell, sequence: 1 }, 0, &written).await.unwrap();
                    g.commit(cladefs::Commit::Uploaded).await.unwrap();
                    let version = g.make_version().await.unwrap();
                    g.commit(cladefs::Commit::Uploaded).await.unwrap();
                    g.close();
                    (cell, version)
                })
                .await
                .unwrap();
            mgr.spawn(async move {
                let mut daemon = crate::connect(1).await;
                daemon.sync_cell(SyncCellRequest { tenant: 0, cell }).await.unwrap();
                daemon.drop_cell(DropCellRequest { tenant: 0, cell }).await.unwrap();
            })
            .await
            .unwrap();
            (cell, version, Blocks::from([(1, block)]))
        }
    };

    // Helper: claim the next epoch (leaving the cell mid-take) and write a late uncounted state of
    // the fenced epoch naming `phantom_version`, returning the taker's EpochState (without the
    // phantom version) ready to publish once the test wants the take to complete.
    let enter_mid_take_with_late_uncounted_version =
        |cell: u64, token: u64, holder: u64, phantom_version: u64| {
            let bucket = bucket.clone();
            let probe = probe.clone();
            async move {
                probe
                    .spawn(async move {
                        let id = CellId { tenant: 0, id: cell };
                        let read = bucket_cell::head::read(&*bucket, id).await.unwrap();
                        let prev = read.head().unwrap().expect("live head");
                        let prev_epoch = prev.epoch;
                        let (_, prev_n) = prev.state.expect("settled epoch state");
                        let taking = Taking { holder, token, ..Taking::default() };
                        let held = bucket_cell::head::take(&*bucket, id, read, &taking)
                            .await
                            .unwrap()
                            .head;
                        assert_eq!(held.epoch, prev_epoch + 1);
                        let storage = bucket.ratchet().storage();

                        // Write a late, uncounted state of `prev_epoch` naming `phantom_version`.
                        let mut late_head = prev.clone();
                        let at = prev.versions[0].at;
                        late_head.versions.push(Version {
                            id: phantom_version,
                            at,
                            epoch: prev_epoch,
                            shared: false,
                        });
                        let late_state = EpochState::of(&late_head, prev_epoch, prev_n + 1);
                        let (_, bytes) = late_state.encode_for_storage(storage).unwrap();
                        let late_key = bucket_cell::layout::state(id, prev_epoch, prev_n + 1);
                        bucket_cell::bucket::create(&*bucket, &late_key, bytes).await.unwrap();

                        // Confirm untrusted `head::get` now observes `mid_take()` + `phantom_version`.
                        let untrusted =
                            bucket_cell::head::get(&*bucket, id).await.unwrap().unwrap();
                        assert!(untrusted.mid_take(), "cell must be mid_take()");
                        assert!(!untrusted.trusted(), "mid_take head must be untrusted");
                        assert!(
                            untrusted.version(phantom_version).is_some(),
                            "untrusted head::get should see the late uncounted version"
                        );

                        // Prepare the taker's true first state (froze `prev` before the late state).
                        let taker_state = EpochState::of(&prev, held.epoch, 0);
                        let (_, taker_bytes) = taker_state.encode_for_storage(storage).unwrap();
                        let taker_key = bucket_cell::layout::state(id, held.epoch, 0);
                        (taker_key, taker_bytes)
                    })
                    .await
                    .unwrap()
            }
        };

    // 1. `check_cuts()` against a mid-take cell with a late uncounted version whose taker finishes
    //    without carrying it (exact seed 20261220000716 mechanism).
    let (cell1, v_real, held1) = make_cell_with_version(4001).await;
    let v_uncounted = v_real ^ 0x55aa_55aa_55aa_55aa;
    let (taker_key, taker_bytes) = enter_mid_take_with_late_uncounted_version(
        cell1,
        token_of(1) + 100,
        0xfeed_0002,
        v_uncounted,
    )
    .await;
    let finish_take = {
        let bucket = bucket.clone();
        probe.spawn(async move {
            madsim::time::sleep(Duration::from_millis(50)).await;
            bucket_cell::bucket::create(&*bucket, &taker_key, taker_bytes).await.unwrap();
        })
    };
    let healed = Healed {
        profile: &profile,
        manager: &mgr,
        nodes: &nodes,
        bucket: &bucket,
        cell: cell1,
        told: &told,
    };
    let cuts = vec![
        Cut { cell: cell1, version: v_uncounted, held: held1.clone(), uploaded: false },
        Cut { cell: cell1, version: v_real, held: held1.clone(), uploaded: true },
    ];
    let checked = check_cuts(&healed, &probe, cuts).await;
    finish_take.await.unwrap();
    checked.expect("check_cuts must use trusted heads and skip uncounted mid-take versions");

    // 2. `Settling::excused()` against a mid-take parent with a late uncounted version (kin bug).
    let v_uncounted_2 = v_real ^ 0xa55a_a55a_a55a_a55a;
    let (taker_key_2, taker_bytes_2) = enter_mid_take_with_late_uncounted_version(
        cell1,
        token_of(2) + 100,
        0xfeed_0003,
        v_uncounted_2,
    )
    .await;
    let finish_take_2 = {
        let bucket = bucket.clone();
        probe.spawn(async move {
            madsim::time::sleep(Duration::from_millis(50)).await;
            bucket_cell::bucket::create(&*bucket, &taker_key_2, taker_bytes_2).await.unwrap();
        })
    };
    let excused = Settling { synced: false, losses: 0 }
        .excused((&healed, &probe), (0, cell1 + 10_000), (cell1, v_uncounted_2), Errno::ENOENT)
        .await;
    finish_take_2.await.unwrap();
    excused
        .expect("Settling::excused must read parent head trusted before refusing a given-up fork");

    // 3. `settled()` fences live (non-mid-take) `cut_cells` past all `Plan::cut` tokens AND
    //    settles abandoned `mid_take()` cells.
    let (cell2, v2_real, held2) = make_cell_with_version(4002).await;
    let (cell3, v3_real, held3) = make_cell_with_version(4003).await;
    let _abandoned = enter_mid_take_with_late_uncounted_version(
        cell3,
        token_of(1) + 100,
        0xfeed_0004,
        v3_real ^ 0x1234_5678,
    )
    .await;
    let forks = Forks::default();
    {
        let mut cuts = forks.cuts.lock().unwrap();
        cuts.push(Cut { cell: cell2, version: v2_real, held: held2, uploaded: true });
        cuts.push(Cut { cell: cell3, version: v3_real, held: held3, uploaded: true });
    }
    settled(&healed, &forks)
        .await
        .expect("settled must settle both live and abandoned mid-take cut cells");
    let cell2_head = {
        let bucket = bucket.clone();
        probe
            .spawn(async move {
                bucket_cell::states::trusted_waiting(&*bucket, CellId { tenant: 0, id: cell2 })
                    .await
                    .unwrap()
                    .unwrap()
            })
            .await
            .unwrap()
    };
    assert!(
        cell2_head.token > token_of(100) + 100,
        "settled() must fence live cut cells past Plan::cut tokens (got token={})",
        cell2_head.token
    );

    // 4. `check_cuts()` directly against an abandoned `mid_take()` cell (e.g. a cell whose head
    //    was absent during the initial settle loop and later left mid-take): `trusted_cut_head`
    //    settles on `Error::Raced` and verifies the carried version.
    let (cell4, v4_real, held4) = make_cell_with_version(4004).await;
    let _abandoned4 = enter_mid_take_with_late_uncounted_version(
        cell4,
        token_of(1) + 100,
        0xfeed_0005,
        v4_real ^ 0x8765_4321,
    )
    .await;
    check_cuts(
        &healed,
        &probe,
        vec![Cut { cell: cell4, version: v4_real, held: held4, uploaded: true }],
    )
    .await
    .expect("check_cuts must settle an abandoned mid-take cell on Error::Raced");
}
