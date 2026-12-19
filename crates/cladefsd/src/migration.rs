// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: live migration of an ephemeral cell from this host, the source, to another, the target
//! (backlog doc-25, TASK-698.4; spec_models::ephemeral). An ephemeral cell is files: its local checkpoint,
//! its kept segments, which never change once kept but for holes given back, and the rest, its raw
//! segments after the local checkpoint, their logs, its description and its write-ahead log's
//! start. A migration moves them, its rules as the spec names them:
//!
//! 1. **Prepare** (`MigrateCell`): the source notes the cell's next epoch, durably, then asks the
//!    target, again with the same migration while its answer is lost (board 5734). The target
//!    checks what the prepare names, untrusted, once, before anything ([`target::Prepare`]): the
//!    source's formats its own (board 8455), the bucket its own (board 8443), and the cell's path a
//!    new name in its directory of migrated cells (board 8447). It notes the cell in its journal
//!    and writes its own reference to the cell's origin before it takes anything
//!    (`targetRefersFirst`), and answers its incarnation and a token new to this
//!    take of the migration. Taking an older migration of the cell, by its epoch, never accepted,
//!    it gives that one up first (`supersedes`): the cell's writer, preparing this one, pursues it
//!    no more; a prepare older than the migration it takes, arriving late, it refuses (board
//!    5732). A source whose prepare went unanswered aborts that migration by its ID
//!    (`SourceLoses`).
//! 2. **Rounds**, while the guest runs: the kept segments not sent yet, each whole, sparse; and
//!    word that the migration goes on, as a target gives up one it hears nothing of for
//!    `CLADEFSD_MIGRATION_IDLE` (board 5734; `TargetAbort`).
//! 3. **Hand-over** (`HandOverCell`), once nothing has the cell open here, its VM process gone: the
//!    source gives the cell up first, durably, a marker in its cell refusing every opening from
//!    then on (`sourceGivesUpFirst`); then it sends the rest, the holes its kept segments gave back
//!    since they were sent among it; then it asks the target to take the cell over, naming the
//!    incarnation and token its prepare's answer gave (`boundToPrepare`), and every file and its
//!    length, and the CRC of each but the kept segments'. The target takes it only holding them
//!    all so (`openAtNamed`), and the cell they make opening as the one prepared, of its own
//!    format (board 8455), remembering the migration accepted (`remembersAccepted`); refusing,
//!    it drops what it took and its reference, and never takes that migration after
//!    (`refuseFinal`). Another incarnation of the target's, which knows nothing of it, answers
//!    neither.
//! 4. Accepted, the source notes so in the cell's journal entry, durably, then removes its cell,
//!    tells the target it may forget it accepted the migration, and retires its own reference
//!    and the entry (`sourceRetiresLast`), so that asking again, or the daemon starting again,
//!    finishes them (board 5730); refused, it removes its marker, durably, and serves the cell
//!    again. Not answered, the marker stays, the cell unopened here, and asking again, after a
//!    restart too, sends again what the target lacks and asks it again, naming every file as
//!    before; the target answers as it did.
//!
//! 5. **Abort** (`AbortMigration`, board 8577): a migration whose hand-over has not begun ends at
//!    the source's word, as one whose prepare went unanswered does (`SourceLoses`): its rounds
//!    stopped, its target told to give it up by its ID, and the cell free to migrate again, to
//!    another target too, its guest running on. Its hand-over begun, the cell given up, its end is
//!    the target's to say: told to give the migration up, then asked to take the cell over as
//!    `HandOverCell` asks, a target that gave it up refuses, and the cell is served here again;
//!    one that accepted before says so again, and the cell is let go of here.
//!
//! The target serves one request of a cell's migrations at a time, each run to its end however
//! its asker goes, its bucket calls bounded (board 5732). The source bounds each of its requests
//! (board 8577): a target whose handler is wedged (a stalled disk, a lock) answers the HTTP/2
//! layer's pings, its connection alive, and a request with no deadline waited on it for ever.

use crate::Daemon;
use crate::control::status as control_errno;
use crate::peers::proto::{
    FileDigest, MigrateAbortRequest, MigrateFileRequest, MigrateHandOverRequest,
    MigratePrepareRequest, MigratePrepareResponse, MigrateReleaseRequest, MigrateRenewRequest,
    Range,
};
use bucket_cell::layout::Origin;
use cladefs_core::cell_dir::Marker;
use cladefs_core::ephemeral_host::{self, Entry, Migrating, staging};
use cladefs_core::{CellId, Errno};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tonic::Status;

#[doc(hidden)]
pub mod fuzz_hooks {
    use super::target;
    use crate::peers;
    use crate::peers::proto::{Formats, MigrateFileRequest, Range};
    use std::path::{Path, PathBuf};

    pub fn within(staged: &Path, path: &str) -> Option<PathBuf> {
        target::within(staged, path)
    }

    pub fn cell_path_in_roots(roots: &[PathBuf], to: &str) -> Option<PathBuf> {
        target::cell_path_in_roots(roots, to)
    }

    pub fn max_file_len(path: &str) -> u64 {
        target::max_file_len(path)
    }

    pub fn is_segment(relative: &str) -> bool {
        super::is_segment(relative)
    }

    pub fn gaps(data: &[(u64, u64)], len: u64) -> Vec<Range> {
        super::gaps(data, len)
    }

    pub fn validate_file_request(staged: &Path, request: &MigrateFileRequest) -> Result<bool, ()> {
        target::validate_file_request(staged, request).map(|dir| dir.is_some()).map_err(|_| ())
    }

    pub fn check_site(site: &str) -> Result<(), String> {
        peers::check_site(site)
    }

    pub fn check_migration_formats(migration: u64, theirs: Option<Formats>) -> Result<(), ()> {
        peers::check_migration_formats(migration, theirs).map_err(|_| ())
    }
}

/// The marker of a cell given up to a migration, in its directory ([`Marker`]).
pub(crate) const MARKER: &str = "migrating";

/// Where the marker is staged as it is written ([`write_durably`]), which a failure or a crash may
/// leave, as no part of the cell.
const MARKER_STAGED: &str = "migrating.new";

/// How much of a file one streamed `MigrateFile` chunk carries at most (1 MiB, matching
/// `bucket_cell::direct`'s thread-local bounce buffer and pipelining 4 chunks inside
/// `PEER_H2_STREAM_WINDOW`; hotbed question 710).
pub(super) const PIECE: usize = 1 << 20;

/// Number of [`PIECE`] chunks buffered between source disk reads and HTTP/2 writes on a
/// `MigrateFile` client stream.
const STREAM_PREFETCH: usize = 4;

/// Bounds the number of hole punches a peer can request in one piece (board 10559).
const HOLES_MOST: usize = 4096;

/// How long a round of the source waits for the next.
const ROUND: Duration = Duration::from_millis(500);

/// How often a source's rounds tell its target the migration goes on: well within any
/// `CLADEFSD_MIGRATION_IDLE` (board 5734).
const RENEW: Duration = Duration::from_secs(1);

/// How long a target keeps a migration it hears nothing of, unless `CLADEFSD_MIGRATION_IDLE` says
/// otherwise (board 5734): a source down this long finds its hand-over refused, and serves again.
pub(super) const IDLE: Duration = Duration::from_secs(300);

/// How long a target's call to the bucket, serving a migration's request, waits at most: past it,
/// the request fails, what it noted undone (board 5732).
const BUCKET_BOUND: Duration = Duration::from_secs(30);

/// How long a source waits for each try of its prepare, the target's bucket calls within.
const PREPARE_BOUND: Duration = Duration::from_secs(45);

/// How often a source tries its prepare, its answer lost, before it gives the migration up.
const PREPARE_TRIES: u32 = 3;

/// How long a source waits for its target to take each piece of a file (`MigrateFile`), at most
/// [`PIECE`] bytes, and a directory or a file's holes alone (board 8577): the target admits what
/// the piece adds to its disk and writes it bypassing its page cache, a loaded disk's second or
/// two at worst. Past it the round fails, its file sent again whole at the next; a hand-over's
/// last files failing so, it answers `ENOTCONN`, to be asked again. The source's bounds are
/// hotbed question 520.
const PIECE_BOUND: Duration = Duration::from_secs(30);

/// How long a source waits for its target's answer to a hand-over (`MigrateHandOver`, board 8577):
/// the target reads every file but the kept segments whole for its CRC (the raw segments past the
/// local checkpoint, their logs, a few hundred MiB at most: seconds of a disk's reading), opens the
/// cell staged, syncs every file and directory of it (thousands of fsyncs at a few milliseconds
/// each on a loaded disk: tens of seconds), renames it into place, and writes its reference in its
/// bucket within [`BUCKET_BOUND`]. Past it, the hand-over answers `ENOTCONN`, the cell given up
/// still: the target runs the request to its end however its asker goes, and asked again it
/// answers as it did, so a bound too short costs a retry, never the cell.
const HAND_OVER_BOUND: Duration = Duration::from_secs(120);

/// How long a source waits for its target's answer to a renewal (`MigrateRenew`), which reads its
/// journal and writes nothing: past it, the renewal is said and sent again at the next round, well
/// within any `CLADEFSD_MIGRATION_IDLE`.
const RENEW_BOUND: Duration = Duration::from_secs(5);

/// How long a source waits for its target to give a migration up (`MigrateAbort`): as long as a
/// prepare, the target retiring its reference within [`BUCKET_BOUND`].
const ABORT_BOUND: Duration = PREPARE_BOUND;

/// How long a source waits for a best-effort cleanup `MigrateAbort` once the daemon is draining
/// (board 15769): `spec_models::ephemeral` (`SourceLoses` / `TargetAbort`) guarantees safety if the abort
/// goes undelivered, so drain must never wedge on a stuck or partitioned peer for [`ABORT_BOUND`].
const DRAIN_ABORT_BOUND: Duration = Duration::from_millis(250);

/// Status returned by control migration RPCs interrupted by daemon drain (board 15769).
fn draining_status() -> Status {
    Status::unavailable("draining")
}

/// Sends `MigrateAbort` for `migration` to `client`, respecting daemon drain (board 15769): waits
/// up to [`ABORT_BOUND`] while serving, or at most [`DRAIN_ABORT_BOUND`] once `daemon` drains
/// (`spec_models::ephemeral` `SourceLoses` / `TargetAbort` makes undelivered aborts safe).
async fn abort_respecting_drain(
    daemon: &Daemon,
    client: &mut crate::peers::Client,
    migration: u64,
) -> Result<(), Status> {
    let abort = MigrateAbortRequest { migration };
    if crate::drain::draining(daemon) {
        return within(DRAIN_ABORT_BOUND, client.migrate_abort(abort)).await.map(drop);
    }
    let mut call = std::pin::pin!(within(ABORT_BOUND, client.migrate_abort(abort)));
    tokio::select! {
        biased;
        answered = &mut call => answered.map(drop),
        () = crate::drain::started(daemon) => {
            match tokio::time::timeout(DRAIN_ABORT_BOUND, &mut call).await {
                Ok(answered) => answered.map(drop),
                Err(_) => Err(Status::deadline_exceeded(format!(
                    "no answer within {DRAIN_ABORT_BOUND:?} while draining"
                ))),
            }
        }
    }
}

/// A migration from this host under way: its target, its prepare's answer, what of each kept
/// segment it sent, its length and the bytes it took of the disk then, and its rounds.
///
/// One sender at a time: its rounds, until [`stop`](Self::stop) ends them, then its hand-over
/// alone, which holds the cell. `sent` is locked only between requests, never across one (board
/// 8577): a round waiting on its target held it across its sends, and the hand-over, the cell held
/// alone and its guest paused, waited on the round for as long.
struct Outgoing {
    migration: u64,
    peer: String,
    incarnation: u64,
    token: u64,
    client: crate::peers::Client,
    /// Pins the shared HTTP/2 channel in `daemon.peer_channels` while this migration is live.
    _channel: crate::peers::PeerChannel,
    sent: Mutex<HashMap<String, (u64, u64)>>,
    rounds: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Outgoing {
    fn new(
        Marker { migration, peer, incarnation, token }: Marker,
        (client, _channel): (crate::peers::Client, crate::peers::PeerChannel),
    ) -> Self {
        let (sent, rounds) = (Mutex::default(), Mutex::default());
        Outgoing { migration, peer, incarnation, token, client, _channel, sent, rounds }
    }

    /// The migration a cell's marker names, asked again with nothing known sent and no rounds, as
    /// after a restart.
    fn resumed(daemon: &Daemon, marker: Marker) -> Result<Self, Errno> {
        let client = client(daemon, &marker.peer)?;
        Ok(Self::new(marker, client))
    }

    fn marker(&self) -> Marker {
        let (migration, peer) = (self.migration, self.peer.clone());
        Marker { migration, peer, incarnation: self.incarnation, token: self.token }
    }

    /// Ends its rounds, if they run, once their task is gone: a request of theirs cancelled, its
    /// file unnoted in `sent`, which the next sender sends again whole.
    async fn stop(&self) {
        let rounds = self.rounds.lock().unwrap().take();
        let Some(rounds) = rounds else { return };
        rounds.abort();
        match rounds.await {
            Ok(()) => {}
            Err(ended) if ended.is_cancelled() => {}
            Err(ended) => log::error!("cladefsd: migration {:x}'s rounds: {ended}", self.migration),
        }
    }

    /// Tells its target to give it up (`MigrateAbort`), within [`ABORT_BOUND`] while serving or
    /// [`DRAIN_ABORT_BOUND`] once `daemon` drains (board 15769).
    async fn abort(&self, daemon: &Daemon) -> Result<(), Status> {
        let mut client = self.client.clone();
        abort_respecting_drain(daemon, &mut client, self.migration).await
    }
}

/// A migration from this host of a cell, in [`OUTGOING`].
enum Underway {
    /// Being prepared ([`Reserved`]).
    Preparing,
    /// Under way, its rounds sending kept segments while the guest runs: [`abort`] ends it.
    Moving(Arc<Outgoing>),
    /// Its hand-over begun ([`hand_over`]): its rounds stopped, its cell given up or about to be,
    /// its end its target's answer.
    Handing(Arc<Outgoing>),
    /// Being deleted or dropped ([`DeleteGuard`], board 5376): no migration may start until done.
    Deleting,
}

/// Result of an incoming migration hand-over returned by [`wait_hand_over_on`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HandedOver {
    pub migration: u64,
    pub cell: CellId,
}

/// Terminal outcome of an incoming migration into a destination path on this target daemon.
#[derive(Clone, Debug)]
enum IncomingOutcome {
    Accepted(HandedOver),
    Failed { errno: Errno, reason: String },
}

/// Maximum number of recent terminal incoming-migration outcomes kept in memory per daemon.
const INCOMING_OUTCOMES_CAP: usize = 4096;

/// Target-side incoming migration tracking for `WaitHandOver`: active migrations by cell ID,
/// latest incoming migration ID per cell (preventing historical retries from replacing a newer
/// migration's cell-wide outcome, review 353 #2079), and bounded recent terminal outcomes by cell
/// ID and by migration ID.
#[derive(Default)]
struct IncomingEvents {
    active: HashMap<CellId, u64>,
    latest: HashMap<CellId, (tokio::time::Instant, u64)>,
    outcomes: HashMap<CellId, (tokio::time::Instant, IncomingOutcome)>,
    outcomes_by_id: HashMap<u64, (CellId, tokio::time::Instant, IncomingOutcome)>,
}

impl IncomingEvents {
    fn trim_cap(&mut self) {
        while self.outcomes.len() > INCOMING_OUTCOMES_CAP {
            let Some(oldest) =
                self.outcomes.iter().min_by_key(|(_, (at, _))| *at).map(|(cell, _)| *cell)
            else {
                break;
            };
            self.outcomes.remove(&oldest);
        }
        while self.latest.len() > INCOMING_OUTCOMES_CAP {
            let Some(oldest) = self
                .latest
                .iter()
                .filter(|(cell, _)| {
                    !self.active.contains_key(cell) && !self.outcomes.contains_key(cell)
                })
                .min_by_key(|(_, (at, _))| *at)
                .map(|(cell, _)| *cell)
            else {
                break;
            };
            self.latest.remove(&oldest);
        }
        while self.outcomes_by_id.len() > INCOMING_OUTCOMES_CAP {
            let Some(oldest) =
                self.outcomes_by_id.iter().min_by_key(|(_, (_, at, _))| *at).map(|(id, _)| *id)
            else {
                break;
            };
            self.outcomes_by_id.remove(&oldest);
        }
    }

    fn note_preparing(&mut self, migration: u64, cell: CellId) {
        let now = tokio::time::Instant::now();
        self.active.insert(cell, migration);
        self.latest.insert(cell, (now, migration));
        self.outcomes.remove(&cell);
        self.trim_cap();
    }

    fn note_accepted(
        &mut self,
        migration: u64,
        cell: CellId,
        update_cell_outcome: bool,
        from_receiving: bool,
    ) {
        let was_active = self.active.get(&cell).is_some_and(|&m| m == migration);
        if was_active {
            self.active.remove(&cell);
        }
        let now = tokio::time::Instant::now();
        let outcome = IncomingOutcome::Accepted(HandedOver { migration, cell });
        // Only publish a cell-wide `WaitEphemeralHandOver(cell, 0)` acceptance when this exact
        // migration is actively running, is still explicitly recorded as `latest[cell]`, or was
        // proved current by a `Receiving { id: migration }` journal entry on disk. When `latest`
        // expired or was absent after restart and `entry.migrating` is already `None`, record by
        // migration ID alone so `WaitEphemeralHandOver(cell, 0)` falls back to `migration: 0` for
        // a present cell rather than misattributing it to a historical retry (review 354 #2086).
        let is_explicitly_current = was_active
            || from_receiving
            || self.latest.get(&cell).is_some_and(|&(_, latest)| latest == migration);
        if update_cell_outcome && !self.active.contains_key(&cell) && is_explicitly_current {
            self.latest.insert(cell, (now, migration));
            self.outcomes.insert(cell, (now, outcome.clone()));
        }
        self.outcomes_by_id.insert(migration, (cell, now, outcome));
        self.trim_cap();
    }

    fn note_failed(&mut self, cell: CellId, migration: u64, errno: Errno, reason: String) {
        let was_active = self.active.get(&cell).is_some_and(|&m| m == migration);
        if was_active {
            self.active.remove(&cell);
        }
        let now = tokio::time::Instant::now();
        let outcome = IncomingOutcome::Failed { errno, reason };
        let is_current = self.latest.get(&cell).is_none_or(|&(_, latest)| latest == migration);
        if !self.active.contains_key(&cell) && is_current {
            self.latest.insert(cell, (now, migration));
            self.outcomes.insert(cell, (now, outcome.clone()));
        }
        self.outcomes_by_id.insert(migration, (cell, now, outcome));
        self.trim_cap();
    }

    fn note_superseded(&mut self, cell: CellId, older: u64) {
        if self.active.get(&cell).is_some_and(|&m| m == older) {
            self.active.remove(&cell);
        }
        let now = tokio::time::Instant::now();
        let outcome = IncomingOutcome::Failed {
            errno: Errno::EAGAIN,
            reason: format!("migration {older:x} superseded by newer migration"),
        };
        self.outcomes_by_id.insert(older, (cell, now, outcome));
        self.trim_cap();
    }

    fn prune(&mut self, ttl: Duration) {
        self.outcomes.retain(|_, (at, _)| at.elapsed() < ttl);
        self.latest.retain(|cell, (at, _)| {
            self.active.contains_key(cell) || self.outcomes.contains_key(cell) || at.elapsed() < ttl
        });
        self.outcomes_by_id.retain(|_, (_, at, _)| at.elapsed() < ttl);
    }
}

/// Heartbeat state of one incoming migration under [`State::heard`] (board 5734, board 11653,
/// review 330 #1955).
enum Heard {
    /// Active migration last heard at `at`, stamped with monotonic `prep_seq` `seq`.
    Active { seq: u64, at: tokio::time::Instant },
    /// Committed to refusal/retirement (reaper, abort, or supersede): `renew` must immediately
    /// return `NOT_FOUND` even while `refuse` awaits bucket retirement.
    Retiring,
}

/// Per-target fault injection. Process-wide failpoints would affect
/// unrelated simulations running in parallel in the same test binary.
#[cfg(madsim)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetFault {
    AfterAccept,
    NotingTaken,
    FileUnanswered,
}

#[cfg(madsim)]
pub fn target_fault(daemon: &Daemon, fault: Option<TargetFault>) {
    *daemon.migrations.fault.lock().unwrap() = fault;
}

/// Per-daemon migration state: outgoing ephemeral migrations from this host and incoming ephemeral
/// migrations being taken here (Wave 4C.5, board 10774).
pub(super) struct State {
    pre_copy: handover::PreCopy,
    #[cfg(madsim)]
    fault: Mutex<Option<TargetFault>>,
    /// The migrations from this host, by their cells' canonical paths (`cells::cell_dir_key`).
    outgoing: Mutex<BTreeMap<PathBuf, Underway>>,
    /// The cells migrations are taking here, each held by the request of its migrations being
    /// served (`target::Taking`).
    taking: Mutex<HashMap<CellId, Arc<tokio::sync::Mutex<()>>>>,
    /// Monotonic sequence stamped whenever a migration is inserted into `prepared`, `staging`, or
    /// `heard`, so `reap_idle` captures a cutoff before snapshotting active migrations and never
    /// prunes entries prepared concurrently (board 11653).
    prep_seq: AtomicU64,
    /// When each migration being taken here was last heard of, by its ID, paired with its
    /// `prep_seq` stamp (board 5734, board 11653, review 330 #1955).
    heard: Mutex<HashMap<u64, Heard>>,
    /// The migrations this daemon, since it started, prepared to take, paired with their
    /// `prep_seq` stamp (board 5721, board 11653): what a migration staged before is written but
    /// not synced, which its host's restart may have lost part of, so that a migration being taken
    /// does not outlive its daemon (spec_models::ephemeral: `Crash` makes a cell being received none),
    /// whether or not its start, giving it up, could retire its entry.
    prepared: Mutex<BTreeMap<u64, u64>>,
    /// cladefs: the staging directories of the migrations being taken here, each open, paired with
    /// its `prep_seq` stamp, its files counted in its footprint as they are written, so that the
    /// disk governor admits what a peer stages (board 8451, board 11653). Like `prepared` and
    /// `heard`, of migrations being taken alone: each goes as its migration does.
    staging: Mutex<HashMap<u64, (u64, local_cell::HostDir)>>,
    /// Active incoming migrations and recent terminal outcomes for `WaitHandOver`.
    incoming: Mutex<IncomingEvents>,
    /// Generation counter bumped on every `incoming` state transition to wake `WaitHandOver`.
    incoming_gen: tokio::sync::watch::Sender<u64>,
    /// Accepted `(migration, child)` pairs whose live cell directory has already been verified on
    /// disk and finalized (`migrating = None`) during this daemon run (review 402 #2456), so
    /// retried `finish_accepted` calls after an RPC timeout do not re-scan every live byte from
    /// scratch while still re-checking the journal entry, description, and outgoing `MARKER`.
    /// Cleared on `release`, departure, promotion, or refusal.
    verified_accepted: Mutex<HashSet<(u64, CellId)>>,
    /// Ephemeral children whose bucket reference retirement (`host.retire`) is still running in
    /// the background after `BUCKET_BOUND` expired on the RPC caller (board 15836, review 467
    /// #2965). Blocks any replacement migration from reusing the reference key or touching the
    /// child's journal entry until the in-flight bucket DELETE finishes.
    retiring_children: Mutex<HashSet<CellId>>,
    /// Force either side of the retirement reply to run first (boards 15836, 17891).
    #[cfg(test)]
    before_retire_reply: tokio::sync::Mutex<()>,
    #[cfg(test)]
    after_retire_reply: tokio::sync::Mutex<()>,
    /// `(child, origin.parent, origin.at, bucket)` bucket reference keys (matching
    /// `layout::ephemeral_reference`, which omits `origin.epoch`) for which an earlier `retire`
    /// failed ambiguously or was interrupted by daemon drain, so this daemon refuses to reuse that
    /// bucket reference key on any subsequent `Prepare` regardless of `origin.epoch` (board 15836).
    tainted_refs: Mutex<HashSet<(CellId, CellId, u64, String)>>,
}

impl State {
    pub(super) fn new() -> Self {
        let (incoming_gen, _) = tokio::sync::watch::channel(0u64);
        Self {
            #[cfg(madsim)]
            fault: Mutex::new(None),
            pre_copy: handover::PreCopy::default(),
            outgoing: Mutex::new(BTreeMap::new()),
            taking: Mutex::new(HashMap::new()),
            prep_seq: AtomicU64::new(0),
            heard: Mutex::new(HashMap::new()),
            prepared: Mutex::new(BTreeMap::new()),
            staging: Mutex::new(HashMap::new()),
            incoming: Mutex::new(IncomingEvents::default()),
            incoming_gen,
            verified_accepted: Mutex::new(HashSet::new()),
            retiring_children: Mutex::new(HashSet::new()),
            #[cfg(test)]
            before_retire_reply: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            after_retire_reply: tokio::sync::Mutex::new(()),
            tainted_refs: Mutex::new(HashSet::new()),
        }
    }

    fn is_retiring(&self, child: CellId) -> bool {
        self.retiring_children.lock().unwrap().contains(&child)
    }

    fn is_ref_tainted(&self, child: CellId, origin: Origin, bucket: &str) -> bool {
        self.tainted_refs.lock().unwrap().contains(&(
            child,
            origin.parent,
            origin.at,
            bucket.to_owned(),
        ))
    }

    fn note_verified_accepted(&self, migration: u64, child: CellId) {
        self.verified_accepted.lock().unwrap().insert((migration, child));
    }

    fn is_verified_accepted(&self, migration: u64, child: CellId) -> bool {
        self.verified_accepted.lock().unwrap().contains(&(migration, child))
    }

    fn clear_verified_accepted(&self, migration: u64, child: CellId) {
        self.verified_accepted.lock().unwrap().remove(&(migration, child));
    }

    fn bump_incoming(&self) {
        self.incoming_gen.send_modify(|g| *g = g.wrapping_add(1));
    }

    fn note_incoming_preparing(&self, migration: u64, cell: CellId) {
        self.incoming.lock().unwrap().note_preparing(migration, cell);
        self.bump_incoming();
    }

    fn note_incoming_accepted(
        &self,
        migration: u64,
        cell: CellId,
        update_cell_outcome: bool,
        from_receiving: bool,
    ) {
        self.incoming.lock().unwrap().note_accepted(
            migration,
            cell,
            update_cell_outcome,
            from_receiving,
        );
        self.bump_incoming();
    }

    fn note_incoming_failed(&self, cell: CellId, migration: u64, errno: Errno, reason: String) {
        self.incoming.lock().unwrap().note_failed(cell, migration, errno, reason);
        self.bump_incoming();
    }

    fn note_incoming_superseded(&self, cell: CellId, older: u64) {
        self.incoming.lock().unwrap().note_superseded(cell, older);
        self.bump_incoming();
    }
}

/// cladefs: what migrations did since the daemon started, for its metrics (board 8565): as a source,
/// those prepared at their targets, those whose prepare failed, aborted, their rounds, the bytes they
/// sent, their hand-overs accepted and refused, and those their targets gave up; as a target, the
/// bytes taken, and the migrations given up, aborted by their sources or idle.
#[derive(Default)]
pub(super) struct Counts {
    pub prepared: AtomicU64,
    pub aborted: AtomicU64,
    pub rounds: AtomicU64,
    pub sent_bytes: AtomicU64,
    pub accepted: AtomicU64,
    pub refused: AtomicU64,
    pub given_up: AtomicU64,
    pub taken_bytes: AtomicU64,
    pub taken_given_up: AtomicU64,
}

/// cladefs: [`Counts`]' of the daemon.
// The process's counts, every simulated host's together, as a process's metrics are.
pub(super) static COUNTS: Counts = Counts {
    prepared: AtomicU64::new(0),
    aborted: AtomicU64::new(0),
    rounds: AtomicU64::new(0),
    sent_bytes: AtomicU64::new(0),
    accepted: AtomicU64::new(0),
    refused: AtomicU64::new(0),
    given_up: AtomicU64::new(0),
    taken_bytes: AtomicU64::new(0),
    taken_given_up: AtomicU64::new(0),
};

/// cladefs: counts `n` more in `count` ([`COUNTS`]).
fn count(count: &AtomicU64, n: u64) {
    count.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
}

/// cladefs: the migrations under way on `daemon`, for the daemon's metrics (board 8565): from this
/// host, being prepared and moving (rounds, then their hand-overs); and to it, being taken.
pub(super) fn under_way_on(daemon: &Daemon) -> (usize, usize, usize) {
    let outgoing = daemon.migrations.outgoing.lock().unwrap();
    let preparing = outgoing.values().filter(|under| matches!(under, Underway::Preparing)).count();
    let moving = outgoing
        .values()
        .filter(|under| matches!(under, Underway::Moving(_) | Underway::Handing(_)))
        .count();
    (preparing, moving, target::being_taken(daemon))
}

/// The path of a cell whose migration is being prepared, held in `daemon.migrations.outgoing` from
/// before the prepare is asked, so that two migrations of one cell at once never both prepare
/// (board 5732): let go unless the migration begins.
struct Reserved {
    daemon: Arc<Daemon>,
    path: PathBuf,
}

impl Reserved {
    /// The path of the cell at `path` reserved: `EBUSY` if a migration of it is under way.
    fn new(daemon: &Arc<Daemon>, path: &Path) -> Result<Self, Errno> {
        let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
        if outgoing.contains_key(path) {
            return Err(Errno::EBUSY);
        }
        outgoing.insert(path.to_owned(), Underway::Preparing);
        Ok(Reserved { daemon: Arc::clone(daemon), path: path.to_owned() })
    }

    /// The migration under way, `outgoing`: the cell's from now on.
    fn begin(self, outgoing: Arc<Outgoing>) {
        self.daemon
            .migrations
            .outgoing
            .lock()
            .unwrap()
            .insert(self.path.clone(), Underway::Moving(outgoing));
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let mut outgoing = self.daemon.migrations.outgoing.lock().unwrap();
        if let Some(Underway::Preparing) = outgoing.get(&self.path) {
            outgoing.remove(&self.path);
        }
    }
}

/// Holds a cell's canonical path in `daemon.migrations.outgoing` while `DeleteCell` or `DropCell`
/// removes it (board 5376): refuses deletion with `EBUSY` if any migration of the cell is
/// preparing, moving, or handing over, and blocks any new `MigrateCell` until deletion finishes.
pub(super) type DeleteGuard = crate::cells::PathSlot<Deleting>;

/// Only this module can construct a reservation for this registry.
pub(super) struct Deleting(());

pub(super) fn guard_delete(daemon: &Arc<Daemon>, path: &Path) -> Result<DeleteGuard, Errno> {
    let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
    if outgoing.contains_key(path) {
        return Err(Errno::EBUSY);
    }
    outgoing.insert(path.to_owned(), Underway::Deleting);
    Ok(DeleteGuard::new(daemon, path, Deleting(())))
}

impl crate::cells::DeleteReservation for Deleting {
    fn release_delete(&self, daemon: &Daemon, path: &Path) {
        let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
        if let Some(Underway::Deleting) = outgoing.get(path) {
            outgoing.remove(path);
        }
    }
}

/// The status of `errno`, for a peer.
fn status(what: impl std::fmt::Display, err: impl std::fmt::Display) -> Status {
    Status::internal(format!("{what}: {err:#}"))
}

/// What `call`, a request of a peer's, answers within `bound`: `DEADLINE_EXCEEDED` past it, the
/// request dropped (board 8577).
async fn within<T>(
    bound: Duration,
    call: impl std::future::Future<Output = Result<tonic::Response<T>, Status>>,
) -> Result<T, Status> {
    match tokio::time::timeout(bound, call).await {
        Ok(answered) => answered.map(tonic::Response::into_inner),
        // Unanswered within its bound: a failure, as the request's own are.
        Err(_) => Err(Status::deadline_exceeded(format!("no answer within {bound:?}"))),
    }
}

/// A pooled client and channel handle for the peer at `address` (board 11713, board 11659).
fn client(
    daemon: &Daemon,
    address: &str,
) -> Result<(crate::peers::Client, crate::peers::PeerChannel), Errno> {
    crate::peers::client_on(daemon, address).map_err(|err| {
        log::warn!("cladefsd: migrating to {address}: {err}");
        Errno::EINVAL
    })
}

/// How long this host, a target, keeps a migration it hears nothing of: `[peers].migration_idle_secs`
/// seconds, five minutes by default (board 5734).
pub(super) fn idle_on(daemon: &Daemon) -> Duration {
    daemon.migration_idle.get().copied().unwrap_or(IDLE)
}

/// Refusal status when a control migration RPC is called on a bucket-backed cell.
fn bucket_backed_refusal(rpc: &str) -> Status {
    crate::control::saying(
        Errno::ENOTSUP,
        format!(
            "{rpc} serves ephemeral cells only; move bucket-backed cells through the bucket: \
             SyncCell on source, CreateCell + PlaceCell on target, PUT /snapshot/load, then \
             DropCell on source"
        ),
    )
}

/// Begins the live migration of an ephemeral cell at `path` to the daemon whose peer address is
/// `peer` (`MigrateCell`, doc-25, TASK-698.4, hotbed question 547): the target picks its own
/// managed JBOD disk (`to` empty), refers to the cell's origin first, then rounds stream kept
/// segments until hand-over. Returns the migration's ID. Refuses bucket-backed cells with
/// `ENOTSUP`.
pub(super) async fn migrate_on(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    peer: String,
) -> Result<u64, Status> {
    if crate::drain::draining(daemon) {
        return Err(draining_status());
    }
    let to = String::new();
    let path = crate::cells::cell_dir_key(&path);
    // Reserve the outgoing migration slot *before* checking `daemon.promotions.is_busy` (board
    // 15005, review 236 finding 1222): `prepare_on` / `promote_on` hold `migration::guard_delete`
    // across inserting their promotion slot, so checking `is_busy` after `Reserved::new` closes
    // the TOCTOU window where both could be admitted concurrently.
    let reserved = Reserved::new(daemon, &path).map_err(control_errno)?;
    if daemon.promotions.is_busy(&path) {
        return Err(control_errno(Errno::EBUSY));
    }
    // Given up to a migration or mid-promotion already: refuse concurrently.
    if crate::cells::exists(&path.join(MARKER)).await.map_err(control_errno)?
        || crate::cells::exists(&path.join(local_cell::PROMOTING_MARKER))
            .await
            .map_err(control_errno)?
    {
        return Err(control_errno(Errno::EBUSY));
    }
    let read = path.clone();
    let local = Arc::clone(daemon.host.local());
    let (cell, parent) = crate::cells::blocking(move || {
        if local_cell::unmade_host_on(&local, &read)
            .map_err(|err| crate::cells::stat_failed(&read, err))?
        {
            return Err(Errno::ENOENT);
        }
        let ephemeral = local_cell::host_ephemeral(&read).map_err(|_| Errno::ENOENT)?;
        if !ephemeral {
            return Err(Errno::ENOTSUP);
        }
        let cell = local_cell::host_cell(&read).map_err(|_| Errno::ENOENT)?;
        let checkpoint =
            local_cell::host_local_checkpoint_on(&local, &read).map_err(|_| Errno::ENOENT)?;
        let Some(parent) = checkpoint.ok_or(Errno::EINVAL)?.parent() else {
            return Err(Errno::EINVAL);
        };
        let origin = Origin { parent: parent.cell, at: parent.at, epoch: parent.epoch };
        Ok((cell, origin))
    })
    .await
    .map_err(|errno| match errno {
        Errno::ENOTSUP => bucket_backed_refusal("MigrateEphemeralCell"),
        other => control_errno(other),
    })?;
    if crate::drain::draining(daemon) {
        return Err(draining_status());
    }
    let migration = node_local::sim_random_u64().unwrap_or_else(rand::random) | 1;
    let (mut client, channel) = client(daemon, &peer).map_err(control_errno)?;
    let host = ephemeral_host::host_on(&daemon.host).map_err(control_errno)?;
    let entry = {
        // Serialize journal epoch bump against `target::finish_accepted` and `target::release`
        // (review 355 #2095, review 356 #2104), without wedging drain on a held lock (board 15769).
        let Some(_taking) = target::taking_unless_draining(daemon, cell).await else {
            return Err(draining_status());
        };
        let entry = host
            .entry(cell)
            .await
            .map_err(|err| {
                log::warn!("cladefsd: the journal: {err:#}");
                control_errno(Errno::EIO)
            })?
            .ok_or_else(|| control_errno(Errno::ENOENT))?;
        // Taken here by a migration not yet accepted, or handed over and being let go of.
        if entry.migrating.is_some() {
            return Err(control_errno(Errno::EBUSY));
        }
        // The cell's next epoch, noted before any target hears of it: newer than every
        // migration of the cell before, this host's restarted too.
        let entry = Entry { epoch: entry.epoch + 1, ..entry };
        host.note(&entry).await.map_err(|err| {
            log::warn!("cladefsd: noting {}'s epoch: {err:#}", entry.child);
            control_errno(Errno::EIO)
        })?;
        entry
    };
    if crate::drain::draining(daemon) {
        return Err(draining_status());
    }
    let prepare = MigratePrepareRequest {
        migration,
        tenant: cell.tenant,
        cell: cell.id,
        parent_tenant: parent.parent.tenant,
        parent_cell: parent.parent.id,
        at: parent.at,
        parent_epoch: parent.epoch,
        bucket: entry.bucket.clone(),
        to,
        epoch: entry.epoch,
        #[allow(deprecated)]
        formats: String::new(),
        versions: Some(crate::peers::formats_for_host(&daemon.host)),
        #[allow(deprecated)]
        bucket_backed: false,
        site: crate::peers::site_on(daemon).to_owned(),
        streaming_migrate_file: true,
    };
    let MigratePrepareResponse {
        incarnation,
        token,
        site: target_site,
        streaming_migrate_file: target_streaming_migrate_file,
    } = match prepare_retrying(daemon, &mut client, prepare).await {
        PrepareOutcome::Prepared(prepared) => prepared,
        PrepareOutcome::Draining { attempted } => {
            log::info!("cladefsd: migration {migration:x} to {peer} interrupted by daemon drain");
            if attempted {
                if let Err(err) = abort_respecting_drain(daemon, &mut client, migration).await {
                    log::info!("cladefsd: aborting migration {migration:x} at {peer}: {err}");
                }
                count(&COUNTS.aborted, 1);
            }
            return Err(draining_status());
        }
        PrepareOutcome::Refused(refused) => {
            log::warn!("cladefsd: preparing migration {migration:x} at {peer}: {refused}");
            // Prepared there or not, its answer lost: aborted by ID, as this host pursues it
            // no more. Not delivered, the target gives it up as it starts, idle, or at the
            // cell's next prepare there (spec_models::ephemeral, `SourceLoses`, `TargetAbort`,
            // `supersedes`).
            if let Err(err) = abort_respecting_drain(daemon, &mut client, migration).await {
                log::info!("cladefsd: aborting migration {migration:x} at {peer}: {err}");
            }
            count(&COUNTS.aborted, 1);
            if crate::drain::draining(daemon) {
                return Err(draining_status());
            }
            let errno = refusal(&refused);
            let message = if refused.message().is_empty() {
                format!("{errno:?}")
            } else {
                refused.message().chars().take(512).collect()
            };
            return Err(crate::control::saying(errno, message));
        }
    };
    let our_site = crate::peers::site_on(daemon);
    if !our_site.is_empty() && target_site != our_site {
        // Older targets ignore `MigratePrepareRequest.site` and return an empty `site` field;
        // abort before transferring any cell data (review 517 finding 3317).
        log::warn!(
            "cladefsd: migration {migration:x} to {peer}: target did not confirm matching peer site; aborting"
        );
        if let Err(err) = abort_respecting_drain(daemon, &mut client, migration).await {
            log::info!("cladefsd: aborting migration {migration:x} at {peer}: {err}");
        }
        count(&COUNTS.aborted, 1);
        return Err(Status::failed_precondition(
            "migration target did not confirm matching peer site (older daemon or foreign site)",
        ));
    }
    if !target_streaming_migrate_file {
        // Older unary-MigrateFile targets ignore extra frames on a client-streaming call and
        // zero-extend the file to its declared length (review 868 #5097): abort before transferring
        // any cell data.
        log::warn!(
            "cladefsd: migration {migration:x} to {peer}: target does not confirm streaming \
             MigrateFile support; aborting"
        );
        if let Err(err) = abort_respecting_drain(daemon, &mut client, migration).await {
            log::info!("cladefsd: aborting migration {migration:x} at {peer}: {err}");
        }
        count(&COUNTS.aborted, 1);
        return Err(Status::failed_precondition(
            "migration target does not support streaming MigrateFile (older daemon)",
        ));
    }
    if crate::drain::draining(daemon) {
        log::info!(
            "cladefsd: migration {migration:x} to {peer} prepared after drain started; aborting"
        );
        if let Err(err) = abort_respecting_drain(daemon, &mut client, migration).await {
            log::info!("cladefsd: aborting migration {migration:x} at {peer}: {err}");
        }
        count(&COUNTS.aborted, 1);
        return Err(draining_status());
    }
    count(&COUNTS.prepared, 1);
    let marker = Marker { migration, peer, incarnation, token };
    let outgoing = Arc::new(Outgoing::new(marker, (client, channel)));
    // Its rounds' task noted before the migration is the cell's, with nothing awaited between: a
    // hand-over or an abort finding it stops them.
    start_rounds(daemon, &outgoing, path.clone()).map_err(control_errno)?;
    reserved.begin(outgoing);
    Ok(migration)
}

/// Starts the rounds of `outgoing`, the migration of the cell at `path`, noting their task in it.
/// Exits promptly once `daemon` begins draining (board 15860).
fn start_rounds(
    daemon: &Arc<Daemon>,
    outgoing: &Arc<Outgoing>,
    path: PathBuf,
) -> Result<(), Errno> {
    let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host).map_err(|_| Errno::EIO)?;
    let moving = outgoing.clone();
    let drain_daemon = Arc::clone(daemon);
    let rounds = runtime.spawn(async move {
        let mut renewed = tokio::time::Instant::now();
        loop {
            if crate::drain::draining(&drain_daemon) {
                break;
            }
            // Failed, a request of it unanswered within its bound among them: what it did not
            // send, sent at the next (board 8577).
            let round_res = tokio::select! {
                biased;
                () = crate::drain::started(&drain_daemon) => break,
                res = round(&moving, &path) => res,
            };
            if let Err(err) = round_res {
                log::warn!("cladefsd: migration {:x}'s round: {err}", moving.migration);
            }
            count(&COUNTS.rounds, 1);
            if renewed.elapsed() >= RENEW {
                let keep_going = tokio::select! {
                    biased;
                    () = crate::drain::started(&drain_daemon) => break,
                    ok = renew(&moving) => ok,
                };
                if !keep_going {
                    break;
                }
                renewed = tokio::time::Instant::now();
            }
            tokio::select! {
                biased;
                () = crate::drain::started(&drain_daemon) => break,
                () = tokio::time::sleep(ROUND) => {}
            }
        }
    });
    *outgoing.rounds.lock().unwrap() = Some(rounds);
    Ok(())
}

/// Outcome of [`prepare_retrying`].
enum PrepareOutcome {
    Prepared(MigratePrepareResponse),
    Refused(Status),
    /// Stopped because the daemon began draining; `attempted` is true if at least one
    /// `MigratePrepare` request was issued to the peer.
    Draining {
        attempted: bool,
    },
}

/// Asks a target to prepare a migration, `prepare`, again with the same migration while its answer
/// is lost, [`PREPARE_TRIES`] times at most (board 5734): the target's answer, the last failure,
/// or early exit if `daemon` begins draining (board 15769).
async fn prepare_retrying(
    daemon: &Daemon,
    client: &mut crate::peers::Client,
    prepare: MigratePrepareRequest,
) -> PrepareOutcome {
    if crate::drain::draining(daemon) {
        return PrepareOutcome::Draining { attempted: false };
    }
    let mut tries = 0;
    loop {
        if crate::drain::draining(daemon) {
            return PrepareOutcome::Draining { attempted: tries > 0 };
        }
        tries += 1;
        // Unanswered within its bound: a failure, tried again below as the others are.
        let answered = tokio::select! {
            biased;
            () = crate::drain::started(daemon) => {
                return PrepareOutcome::Draining { attempted: true };
            }
            answered = within(PREPARE_BOUND, client.migrate_prepare(prepare.clone())) => answered,
        };
        match answered {
            Ok(prepared) => return PrepareOutcome::Prepared(prepared),
            Err(lost) if tries < PREPARE_TRIES && unanswered(&lost) => {
                log::info!("cladefsd: migration {:x}'s prepare, again: {lost}", prepare.migration);
                tokio::select! {
                    biased;
                    () = crate::drain::started(daemon) => {
                        return PrepareOutcome::Draining { attempted: true };
                    }
                    () = tokio::time::sleep(ROUND * tries) => {}
                }
            }
            Err(failed) => return PrepareOutcome::Refused(failed),
        }
    }
}

/// The errno `MigrateCell` answers for its prepare's failure, `status`: `ENOTSUP` if the target
/// takes no such migration (`FAILED_PRECONDITION`: its formats, its bucket, or no directory of
/// migrated cells, board 8455), `EINVAL` if the prepare named what means nothing there
/// (`INVALID_ARGUMENT`: a path not in that directory, board 8447), `EEXIST` if the destination
/// already exists (`ALREADY_EXISTS`, board 11530); `ENOTCONN` else, unanswered or refused for now,
/// worth asking again.
fn refusal(status: &Status) -> Errno {
    match status.code() {
        tonic::Code::FailedPrecondition => Errno::ENOTSUP,
        tonic::Code::InvalidArgument => Errno::EINVAL,
        tonic::Code::AlreadyExists => Errno::EEXIST,
        _ => Errno::ENOTCONN,
    }
}

/// Whether `status` says a request went unanswered, rather than refused: worth asking again.
fn unanswered(status: &Status) -> bool {
    use tonic::Code;
    matches!(
        status.code(),
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Unknown
    )
}

/// Whether `relative` is a finalized segment file under `segments/` (staged via `framing-`,
/// written back, and atomically renamed; immutable except for punched holes, pre-copied in
/// migration rounds; board 6905, board 11530). Standalone `extents/` are NOT pre-copied because
/// `LocalCell::seal_own` / `write_own` write them through `local_cell::pages` without `framing-`
/// staging; they are sent and CRC-checked at hand-over after close.
fn is_segment(relative: &str) -> bool {
    relative.starts_with("segments/")
        && !relative.rsplit('/').next().unwrap_or_default().starts_with("framing-")
}

/// A round of `outgoing`: the finalized segments of the cell at `path` not sent yet, each whole.
async fn round(outgoing: &Outgoing, path: &Path) -> Result<(), Status> {
    let listed = files(path).await.map_err(|err| status("listing", err))?;
    for (relative, len) in listed {
        if !is_segment(&relative) || outgoing.sent.lock().unwrap().contains_key(&relative) {
            continue;
        }
        let allocated = send(outgoing, path, &relative, len).await?;
        outgoing.sent.lock().unwrap().insert(relative, (len, allocated));
    }
    Ok(())
}

/// Tells `outgoing`'s target the migration goes on (board 5734): whether its rounds go on. Given
/// up there, they end: its hand-over will be refused, the cell served here again, or
/// `AbortMigration` ends it.
async fn renew(outgoing: &Outgoing) -> bool {
    let renewal = MigrateRenewRequest { migration: outgoing.migration };
    match within(RENEW_BOUND, outgoing.client.clone().migrate_renew(renewal)).await {
        Ok(_) => true,
        Err(gone) if gone.code() == tonic::Code::NotFound => {
            log::warn!("cladefsd: migration {:x} given up by its target", outgoing.migration);
            count(&COUNTS.given_up, 1);
            false
        }
        Err(err) => {
            log::info!("cladefsd: renewing migration {:x}: {err}", outgoing.migration);
            true
        }
    }
}

/// The files of the cell at `path`, by their paths in it, with their lengths: all but its marker,
/// staged or not, and what deleting leaves.
async fn files(path: &Path) -> std::io::Result<Vec<(String, u64)>> {
    Ok(list_cell(path, false).await?.1)
}

// A live upload can rename or unlink an entry after read_dir. Only the
// preliminary pass can skip it. Never skip the root or mask a disk error.
async fn list_cell(path: &Path, live: bool) -> std::io::Result<(Vec<String>, Vec<(String, u64)>)> {
    use std::io::ErrorKind::NotFound;
    let mut directories = Vec::new();
    let mut found = Vec::new();
    let mut pending = vec![String::new()];
    while let Some(dir) = pending.pop() {
        let mut entries = match host_fs::aio::read_dir(path.join(&dir)).await {
            Err(e) if live && !dir.is_empty() && e.kind() == NotFound => continue,
            result => result?,
        };
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if [MARKER, MARKER_STAGED, "store.deleted"].contains(&relative.as_str()) {
                continue;
            }
            let metadata = match entry.metadata().await {
                Err(e) if live && e.kind() == NotFound => continue,
                result => result?,
            };
            if metadata.is_dir() {
                directories.push(relative.clone());
                pending.push(relative);
            } else {
                found.push((relative, metadata.len()));
            }
        }
    }
    directories.sort();
    found.sort();
    Ok((directories, found))
}

/// Streams the file at `relative` in the cell at `path`, `len` bytes long, whole — its data in
/// [`PIECE`] chunks bypassing the host OS page cache (board 5997) and its holes — over a single
/// client-streaming `MigrateFile` RPC (hotbed question 710), overlapping source reads, wire
/// transfer, and target writes: returns the bytes it takes of the disk.
async fn send(outgoing: &Outgoing, path: &Path, relative: &str, len: u64) -> Result<u64, Status> {
    let full = path.join(relative);
    let label = relative.to_owned();
    let file = host_fs::aio::File::open(&full).await.map_err(|err| status(&label, err))?;
    bucket_cell::direct::aio::bypass(&file, &full).await.map_err(|err| status(&label, err))?;
    let (data, allocated) = layout_of(&file, len).await.map_err(|err| status(&label, err))?;
    let file = Arc::new(file);
    let holes = gaps(&data, len);
    let mut holes = holes.chunks(HOLES_MOST);
    let mut pieces: Vec<(u64, usize)> = Vec::new();
    for &(start, end) in &data {
        let mut at = start;
        while at < end {
            let take = (end - at).min(PIECE as u64) as usize;
            pieces.push((at, take));
            at += take as u64;
        }
    }
    if pieces.is_empty() {
        pieces.push((0, 0));
    }
    let last = pieces.len() - 1;
    let (tx, rx) = tokio::sync::mpsc::channel::<MigrateFileRequest>(STREAM_PREFETCH);
    let mut client = outgoing.client.clone();
    let rpc = client.migrate_file(tokio_stream::wrappers::ReceiverStream::new(rx));
    let producer = async move {
        let mut bytes_sent = 0u64;
        for (piece, (offset, take)) in pieces.into_iter().enumerate() {
            let bytes = if take == 0 {
                Vec::new()
            } else {
                let mut buf = vec![0u8; take];
                bucket_cell::direct::aio::read_at(&file, &mut buf, offset)
                    .await
                    .map_err(|err| status(relative, err))?;
                buf
            };
            let sent = bytes.len() as u64;
            let request = MigrateFileRequest {
                migration: outgoing.migration,
                path: relative.to_owned(),
                offset,
                bytes,
                len,
                holes: if piece == last {
                    holes.next().unwrap_or_default().to_vec()
                } else {
                    Vec::new()
                },
            };
            if bucket_cell::buggify_fault!("migration::stream_piece_err", 0.08) {
                return Err(Status::unavailable("buggify: stream piece failed"));
            }
            match tokio::time::timeout(PIECE_BOUND, tx.send(request)).await {
                Ok(Ok(())) => bytes_sent += sent,
                // An incomplete round cannot establish convergence.
                Ok(Err(_)) => return Ok((bytes_sent, false)),
                Err(_) => {
                    return Err(Status::deadline_exceeded(format!(
                        "no answer within {PIECE_BOUND:?}"
                    )));
                }
            }
        }
        for hole_chunk in holes {
            let request = MigrateFileRequest {
                migration: outgoing.migration,
                path: relative.to_owned(),
                offset: 0,
                bytes: Vec::new(),
                len,
                holes: hole_chunk.to_vec(),
            };
            match tokio::time::timeout(PIECE_BOUND, tx.send(request)).await {
                Ok(Ok(())) => {}
                // An incomplete round cannot establish convergence.
                Ok(Err(_)) => return Ok((bytes_sent, false)),
                Err(_) => {
                    return Err(Status::deadline_exceeded(format!(
                        "no answer within {PIECE_BOUND:?}"
                    )));
                }
            }
        }
        drop(tx);
        Ok((bytes_sent, true))
    };
    tokio::pin!(rpc);
    tokio::pin!(producer);
    let mut rpc_done: Option<
        Result<tonic::Response<crate::peers::proto::MigrateFileResponse>, Status>,
    > = None;
    let prod_res = loop {
        tokio::select! {
            biased;
            res = &mut rpc, if rpc_done.is_none() => {
                if let Err(err) = res {
                    return Err(err);
                }
                rpc_done = Some(res);
            }
            res = &mut producer => break res,
        }
    };
    let (bytes_sent, all_sent) = prod_res?;
    match rpc_done {
        Some(res) => {
            res?;
        }
        None => {
            within(PIECE_BOUND, rpc).await?;
        }
    }
    if !all_sent {
        return Err(Status::internal(format!(
            "{relative}: target closed MigrateFile stream before receiving all pieces"
        )));
    }
    count(&COUNTS.sent_bytes, bytes_sent);
    Ok(allocated)
}

/// Streams a batch of `MigrateFileRequest` messages (directories or holes) over a single
/// `MigrateFile` client stream with per-message backpressure and completion timeout
/// ([`PIECE_BOUND`]).
async fn send_requests(
    outgoing: &Outgoing,
    requests: Vec<MigrateFileRequest>,
) -> Result<(), Status> {
    if requests.is_empty() {
        return Ok(());
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<MigrateFileRequest>(STREAM_PREFETCH);
    let mut client = outgoing.client.clone();
    let rpc = client.migrate_file(tokio_stream::wrappers::ReceiverStream::new(rx));
    let producer = async move {
        for request in requests {
            match tokio::time::timeout(PIECE_BOUND, tx.send(request)).await {
                Ok(Ok(())) => {}
                // An incomplete round cannot establish convergence.
                Ok(Err(_)) => return Ok(false),
                Err(_) => {
                    return Err(Status::deadline_exceeded(format!(
                        "no answer within {PIECE_BOUND:?}"
                    )));
                }
            }
        }
        drop(tx);
        Ok(true)
    };
    tokio::pin!(rpc);
    tokio::pin!(producer);
    let mut rpc_done: Option<
        Result<tonic::Response<crate::peers::proto::MigrateFileResponse>, Status>,
    > = None;
    let prod_res = loop {
        tokio::select! {
            biased;
            res = &mut rpc, if rpc_done.is_none() => {
                if let Err(err) = res {
                    return Err(err);
                }
                rpc_done = Some(res);
            }
            res = &mut producer => break res,
        }
    };
    let all_sent = prod_res?;
    match rpc_done {
        Some(res) => {
            res?;
        }
        None => {
            within(PIECE_BOUND, rpc).await?;
        }
    }
    if !all_sent {
        return Err(Status::internal(
            "target closed MigrateFile stream before receiving all requests",
        ));
    }
    Ok(())
}

/// Sends batches of holes separately from the bytes they clear in the target's copy.
async fn send_holes(
    outgoing: &Outgoing,
    relative: &str,
    len: u64,
    holes: std::slice::Chunks<'_, Range>,
) -> Result<(), Status> {
    let requests: Vec<MigrateFileRequest> = holes
        .map(|holes| MigrateFileRequest {
            migration: outgoing.migration,
            path: relative.to_owned(),
            offset: 0,
            bytes: Vec::new(),
            len,
            holes: holes.to_vec(),
        })
        .collect();
    send_requests(outgoing, requests).await
}

/// The ranges of data of `file`, `len` bytes long, by its holes, and the bytes it takes of the
/// disk: as `lseek`'s `SEEK_DATA` and `SEEK_HOLE` find them.
async fn layout_of(file: &host_fs::aio::File, len: u64) -> std::io::Result<(Vec<(u64, u64)>, u64)> {
    use host_fs::MetadataExt as _;
    let allocated = file.metadata().await?.blocks() * 512;
    let data = file.data_ranges(len).await?;
    Ok((data.into_iter().map(|range| (range.start, range.end)).collect(), allocated))
}

/// The holes of a file `len` bytes long whose ranges of data are `data`: what lies between them.
fn gaps(data: &[(u64, u64)], len: u64) -> Vec<Range> {
    let mut holes = Vec::new();
    let mut at = 0;
    for &(start, end) in data.iter().chain([&(len, len)]) {
        if start > at {
            holes.push(Range { offset: at, len: start - at });
        }
        at = end;
    }
    holes
}

/// Fixed buffer size for streaming [`crc_of`] bypassing the host OS page cache (board 5997).
const CRC_CHUNK: usize = 64 << 10;

/// The CRC32C of the file at `path`, streamed in a fixed buffer bypassing the host OS page cache
/// (board 5997).
async fn crc_of(path: &Path) -> std::io::Result<u32> {
    let file = host_fs::aio::File::open(path).await?;
    bucket_cell::direct::aio::bypass(&file, path).await?;
    let len = file.metadata().await?.len();
    let mut buf = bucket_cell::direct::Buffer::new(CRC_CHUNK);
    let mut crc = extent_frame::Crc::new();
    let mut offset = 0u64;
    while offset < len {
        let take = (len - offset).min(CRC_CHUNK as u64) as usize;
        let slice = &mut buf.bytes_mut()[..take];
        bucket_cell::direct::aio::read_at(&file, slice, offset).await?;
        crc.update(slice);
        offset += take as u64;
    }
    Ok(crc.finish())
}

/// Hands the ephemeral cell at `path` over to the target of its migration (`HandOverCell`), once
/// nothing has it open here (`EBUSY` otherwise): see the module's docs. Refuses bucket-backed
/// cells with `ENOTSUP`. `EAGAIN` if the target refused, the cell served here again; `ENOTCONN` if
/// it did not answer, the cell given up still, to be asked again; `EIO` if letting the cell go
/// failed once the target took it, which asking again finishes.
async fn peek_outgoing_child(
    host: Option<&Arc<ephemeral_host::Host>>,
    path: &Path,
) -> Result<Option<CellId>, Errno> {
    if let Some(cell) = crate::cells::peek_ephemeral_child(path).await? {
        return Ok(Some(cell));
    }
    let Some(host) = host else {
        return Ok(None);
    };
    let handed = host.handed_over(path).await.map_err(|err| {
        log::error!("cladefsd: the journal: {err:#}");
        Errno::EIO
    })?;
    Ok(handed.first().map(|entry| entry.child))
}

/// Acquires `target::taking(child)` BEFORE `cells::hold_cell_alone(path)` (matching
/// `cells::delete_alone` and `target::take_over` lock order: `taking` -> path hold) so outgoing
/// hand-over / abort / let-go are serialized by child ID against `target::finish_accepted` and
/// `target::release` without blocking live guest writers on the target side (review 354 #2088,
/// review 355 #2093, #2095, review 356 #2103, #2104).
async fn hold_outgoing(
    daemon: &Arc<Daemon>,
    host: Option<&Arc<ephemeral_host::Host>>,
    path: &Path,
) -> Result<(Option<target::Taking>, crate::cells::AloneHold), Errno> {
    loop {
        let child = peek_outgoing_child(host, path).await?;
        let taking = match child {
            Some(c) => Some(target::taking(daemon, c).await),
            None => None,
        };
        let held = crate::cells::hold_cell_alone(daemon, path).await?;
        if peek_outgoing_child(host, path).await? == child {
            return Ok((taking, held));
        }
    }
}

/// A completed hand-over can already have removed the description. Only absence lets
/// the journal settle a retry without reading the kind of the cell.
async fn bucket_backed(path: PathBuf) -> Result<bool, Errno> {
    crate::cells::blocking(move || match local_cell::host_ephemeral(&path) {
        Ok(ephemeral) => Ok(!ephemeral),
        Err(err)
            if err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(false)
        }
        Err(err) => {
            log::warn!("cladefsd: reading migration cell {}: {err:#}", path.display());
            Err(Errno::EIO)
        }
    })
    .await
}

pub(super) async fn hand_over_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    let path = crate::cells::cell_dir_key(&path);
    let (_taking, _held) =
        // No configured journal means no journal child to lock. Checked again below.
        hold_outgoing(daemon, ephemeral_host::host_on(&daemon.host).ok().as_ref(), &path)
            .await
            .map_err(control_errno)?;
    if bucket_backed(path.clone()).await.map_err(control_errno)? {
        return Err(bucket_backed_refusal("HandOverEphemeralCell"));
    }
    let host = ephemeral_host::host_on(&daemon.host).map_err(control_errno)?;
    // Handed over before, and asked again: what is left of letting it go (board 5730).
    if let_go_handed_over_at(daemon, &host, &path).await.map_err(control_errno)? {
        return Ok(());
    }
    let marked = marker_at(&path).await.map_err(control_errno)?;
    let Handing { outgoing, under_way, unmarked } =
        handing(daemon, &path, marked).map_err(control_errno)?;
    // Held alone, the cell changes no more: rounds are over.
    if let Some(under_way) = under_way {
        under_way.stop().await;
    }
    if unmarked {
        give_up_to(daemon, &path, &outgoing).await.map_err(control_errno)?;
    } else {
        // Ensure a pre-existing marker (whose rename may have succeeded before a directory sync
        // failure) is durable before contacting the target (board 11530).
        sync_marker(&path).await.map_err(control_errno)?;
    }
    ask(daemon, &host, &path, &outgoing).await.map_err(control_errno)
}

/// Syncs an existing `MARKER` file and its parent cell directory so a power loss after target
/// takeover cannot erase an unsynced marker (board 11530).
async fn sync_marker(path: &Path) -> Result<(), Errno> {
    let marker = path.join(MARKER);
    async {
        let file = host_fs::aio::File::open(&marker).await?;
        file.sync_all().await?;
        host_fs::aio::sync_dir(path).await
    }
    .await
    .map_err(|err| {
        log::warn!("cladefsd: syncing {}: {err}", marker.display());
        Errno::EIO
    })
}

/// Gives the cell at `path`, held alone, up to `outgoing`, its migration, its marker written
/// durably. Failing so, the cell not given up (no marker there, its write failing before its
/// rename), the migration is under way again ([`Underway::Moving`]), its rounds going on, so that
/// it may be aborted, or handed over again, its guest running meanwhile (board 8577's review: left
/// [`Underway::Handing`], every abort, migration and hand-over answered `EBUSY` while the guest
/// ran). A marker there, renamed into place, its directory's sync failing, gives the cell up still.
async fn give_up_to(
    daemon: &Arc<Daemon>,
    path: &Path,
    outgoing: &Arc<Outgoing>,
) -> Result<(), Errno> {
    let bytes = outgoing.marker().bytes();
    let Err(err) = write_marker(&path.join(MARKER), &bytes).await else { return Ok(()) };
    log::warn!("cladefsd: giving {} up: {err}", path.display());
    if marker_at(path).await?.is_none() {
        start_rounds(daemon, outgoing, path.to_owned())?;
        let moving = Underway::Moving(outgoing.clone());
        daemon.migrations.outgoing.lock().unwrap().insert(path.to_owned(), moving);
    }
    Err(Errno::EIO)
}

/// Writes a cell's marker, `bytes`, at `path`, durably ([`write_durably`]); failpoint
/// `migration::marking` fails it before anything is written.
async fn write_marker(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fail::fail_point!("migration::marking", |_| {
        Err(std::io::Error::other("failpoint migration::marking"))
    });
    write_durably(path, bytes).await
}

/// The hand-over of the migration of the cell at `path`, begun ([`handing`]).
struct Handing {
    /// The migration to hand over.
    outgoing: Arc<Outgoing>,
    /// The migration under way, whose rounds to stop: `outgoing`, or one its marker's replaces.
    under_way: Option<Arc<Outgoing>>,
    /// Whether the cell is to be given up: no marker says so yet.
    unmarked: bool,
}

/// Begins the hand-over of the migration of the cell at `path`, held alone, its marker `marked`
/// if it has one: the migration under way, or the one its marker names, under way again, after a
/// restart too, until its marker goes durably (board 5721), noted [`Underway::Handing`], which an
/// abort leaves to the target's answer. `EBUSY` while its prepare is unanswered, `ENOENT` if no
/// migration of it is under way.
fn handing(daemon: &Daemon, path: &Path, marked: Option<Marker>) -> Result<Handing, Errno> {
    let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
    let under_way = match outgoing.get(path) {
        // Its prepare not answered yet, or being deleted: nothing to hand over.
        Some(Underway::Preparing | Underway::Deleting) => return Err(Errno::EBUSY),
        Some(Underway::Moving(under_way) | Underway::Handing(under_way)) => Some(under_way.clone()),
        None => None,
    };
    let (handed, unmarked) = match (marked, &under_way) {
        (None, Some(under_way)) => (under_way.clone(), true),
        // Given up before: asked again, the marker naming the migration.
        (Some(marker), Some(under_way)) if under_way.migration == marker.migration => {
            (under_way.clone(), false)
        }
        (Some(marker), _) => (Arc::new(Outgoing::resumed(daemon, marker)?), false),
        (None, None) => return Err(Errno::ENOENT),
    };
    outgoing.insert(path.to_owned(), Underway::Handing(handed.clone()));
    Ok(Handing { outgoing: handed, under_way, unmarked })
}

/// The marker of the cell at `path`, if it has one. cladefs: a marker there but unread, its disk
/// failing, or not whole, which its durable write never leaves, fails it (`EIO`): taken for none,
/// a migration under way after a restart would be answered as none (board 6908).
async fn marker_at(path: &Path) -> Result<Option<Marker>, Errno> {
    let marker_path = path.join(MARKER);
    let read = match host_fs::aio::read(&marker_path).await {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        read => read,
    };
    let marker = read.map_err(anyhow::Error::from).and_then(|bytes| Marker::read(&bytes));
    let marker = marker.map_err(|err| {
        log::error!("cladefsd: {}: {err:#}", marker_path.display());
        Errno::EIO
    })?;
    Ok(Some(marker))
}

/// Lets go of the cell at `path`, held, if this host's journal notes it handed over: whether it
/// did, asked again after a failure or a crash letting it go (board 5730).
async fn let_go_handed_over_at(
    daemon: &Daemon,
    host: &Arc<ephemeral_host::Host>,
    path: &Path,
) -> Result<bool, Errno> {
    let handed = host.handed_over(path).await.map_err(|err| {
        log::error!("cladefsd: the journal: {err:#}");
        Errno::EIO
    })?;
    for entry in &handed {
        log::info!("cladefsd: {} handed over: letting it go", entry.child);
        let_go(daemon, host, entry).await?;
    }
    Ok(!handed.is_empty())
}

/// Asks the target of `outgoing`, the migration of the cell at `path`, held alone and given up, to
/// take the cell over: what it lacks sent first, then the hand-over. Accepted, the cell is let go
/// of here; refused, served here again (`EAGAIN`); unanswered, given up still (`ENOTCONN`).
async fn ask(
    daemon: &Daemon,
    host: &Arc<ephemeral_host::Host>,
    path: &Path,
    outgoing: &Outgoing,
) -> Result<(), Errno> {
    let migration = outgoing.migration;
    // What the target lacks, sent again however often asked; staged there no more, the target
    // accepted the migration or gave it up, as its answer says.
    match finish(outgoing, path).await {
        Ok(()) => {}
        Err(gone) if gone.code() == tonic::Code::NotFound => {
            log::info!("cladefsd: migration {migration:x} staged no more: {}", gone.message());
        }
        Err(err) => {
            log::warn!("cladefsd: migration {migration:x}'s last files: {err}");
            return Err(Errno::ENOTCONN);
        }
    }
    // The hand-over names every file of the cell, so that the target takes it only whole
    // (`openAtNamed`), and the take its prepare answered (`boundToPrepare`).
    let files = named(path).await.map_err(|err| {
        log::warn!("cladefsd: naming {}'s files: {err}", path.display());
        Errno::EIO
    })?;
    let (incarnation, token) = (outgoing.incarnation, outgoing.token);
    let request = MigrateHandOverRequest {
        migration,
        incarnation,
        files,
        token,
        #[allow(deprecated)]
        placement_token: None,
        #[allow(deprecated)]
        bucket_backed: false,
    };
    let mut client = outgoing.client.clone();
    let accepted = match within(HAND_OVER_BOUND, client.migrate_hand_over(request)).await {
        Ok(answer) => answer.accepted,
        Err(unanswered) => {
            log::warn!("cladefsd: migration {migration:x}'s hand-over: {unanswered}");
            return Err(Errno::ENOTCONN);
        }
    };
    if !accepted {
        // Served here again: durably, before any opening, so that no crash brings the marker
        // back, a later migration then asking for this one's hand-over. Under way until then
        // (board 5721): its marker unlinked, its directory's sync failing, asking again finds the
        // migration under way, writes its marker again, is refused again, and removes it again,
        // where it would find neither and answer ENOENT.
        let marker = path.join(MARKER);
        remove_durably(&marker).await.map_err(|err| {
            log::warn!("cladefsd: serving {} again: {err}", path.display());
            Errno::EIO
        })?;
        daemon.migrations.outgoing.lock().unwrap().remove(path);
        count(&COUNTS.refused, 1);
        return Err(Errno::EAGAIN);
    }
    daemon.migrations.outgoing.lock().unwrap().remove(path);
    count(&COUNTS.accepted, 1);
    // Accepted: noted so in the cell's entry, durably, then let go of, as asking again, or the
    // daemon starting again, finds it noted (board 5730).
    let (path, host, peer) = (path.to_owned(), host.clone(), outgoing.peer.clone());
    let cell_path = path.clone();
    let cell =
        crate::cells::blocking(move || local_cell::host_cell(&cell_path).map_err(|_| Errno::EIO))
            .await?;
    let entry = host.entry(cell).await.map_err(|err| {
        log::warn!("cladefsd: the journal: {err:#}");
        Errno::EIO
    })?;
    let entry = entry.ok_or(Errno::EIO)?;
    let handed = Entry { migrating: Some(Migrating::HandedOver { id: migration, peer }), ..entry };
    host.note(&handed).await.map_err(|err| {
        log::warn!("cladefsd: noting {} handed over: {err:#}", path.display());
        Errno::EIO
    })?;
    let_go(daemon, &host, &handed).await
}

/// Waits on this target daemon until an incoming ephemeral live migration hand-over of `cell` is
/// accepted and ready to open, or fails (refused, aborted, idle-reaped, or superseded). When
/// `migration` is 0, waits for any migration of `cell` (or returns immediately if `cell` is
/// already present on disk as an ephemeral cell with no active migration for it). When `migration`
/// is non-zero, waits specifically for that migration of `cell`. Refuses bucket-backed cells with
/// `ENOTSUP`. Respects caller cancellation/deadlines and daemon drain.
pub(super) async fn wait_hand_over_on(
    daemon: &Arc<Daemon>,
    cell: CellId,
    migration: u64,
) -> Result<HandedOver, Status> {
    let host = ephemeral_host::host_on(&daemon.host).map_err(|errno| match errno {
        Errno::ENOTSUP => bucket_backed_refusal("WaitEphemeralHandOver"),
        other => control_errno(other),
    })?;
    let mut gen_rx = daemon.migrations.incoming_gen.subscribe();
    let mut serving = daemon.serving.subscribe();
    let mut checked_bucket = false;
    loop {
        // Snapshot the current generation before inspecting state so no transition between the
        // check and `gen_rx.changed().await` can be missed.
        gen_rx.borrow_and_update();
        let active_here = {
            let incoming = daemon.migrations.incoming.lock().unwrap();
            if migration != 0 {
                if let Some((out_cell, _, outcome)) = incoming.outcomes_by_id.get(&migration) {
                    if *out_cell != cell {
                        return Err(super::control::saying(
                            Errno::EINVAL,
                            format!("migration {migration:x} targeted {out_cell}, not {cell}"),
                        ));
                    }
                    return match outcome {
                        IncomingOutcome::Accepted(handed) => Ok(*handed),
                        IncomingOutcome::Failed { errno, reason } => {
                            Err(super::control::saying(*errno, reason.clone()))
                        }
                    };
                }
                incoming.active.get(&cell).is_some_and(|&m| m == migration)
            } else if incoming.active.contains_key(&cell) {
                true
            } else if let Some((_, outcome)) = incoming.outcomes.get(&cell) {
                return match outcome {
                    IncomingOutcome::Accepted(handed) => Ok(*handed),
                    IncomingOutcome::Failed { errno, reason } => {
                        Err(super::control::saying(*errno, reason.clone()))
                    }
                };
            } else {
                false
            }
        };
        if !active_here {
            if let Some(pool) = daemon.disk_pool().cloned() {
                let local = Arc::clone(daemon.host.local());
                let found_dir = super::cells::blocking(move || pool.find_cell(cell))
                    .await
                    .map_err(control_errno)?;
                let on_disk = match found_dir {
                    None => None,
                    Some(check) => {
                        if !crate::cells::exists(&check.join(local_cell::DESCRIPTION))
                            .await
                            .map_err(control_errno)?
                        {
                            None
                        } else {
                            super::cells::blocking(move || {
                                let stat = |err| crate::cells::stat_failed(&check, err);
                                if local_cell::unmade_host_on(&local, &check).map_err(stat)?
                                    || local_cell::deleting_host(&check).map_err(stat)?
                                {
                                    return Ok(None);
                                }
                                // Best-effort read: if the cell was just removed concurrently, keep waiting.
                                let Ok(found) = local_cell::host_cell(&check) else {
                                    return Ok(None);
                                };
                                let Ok(ephemeral) = local_cell::host_ephemeral(&check) else {
                                    return Ok(None);
                                };
                                Ok(Some((check, found, ephemeral)))
                            })
                            .await
                            .map_err(control_errno)?
                        }
                    }
                };
                if let Some((check_dir, found, ephemeral)) = on_disk
                    && found == cell
                {
                    if !ephemeral {
                        return Err(bucket_backed_refusal("WaitEphemeralHandOver"));
                    }
                    let still_idle =
                        !daemon.migrations.incoming.lock().unwrap().active.contains_key(&cell);
                    if still_idle {
                        // Review 397 #2426, review 400 #2440-#2441, review 402 #2457-#2460:
                        // align disk readiness with `Open` by rejecting durable outgoing/promotion
                        // markers, requiring `same_dir_checked(&entry.path, &check_dir)` for
                        // finalized entries, verifying `accepted_cell(migration) == Some(cell)`
                        // when `migration != 0`, and running full keyed checkpoint + live-segment
                        // verification for both finalized forked entries and standalone cells.
                        let local = Arc::clone(daemon.host.local());
                        let blocked_by_marker =
                            crate::cells::exists(&check_dir.join(crate::migration::MARKER))
                                .await
                                .map_err(control_errno)?
                                || crate::cells::exists(
                                    &check_dir.join(local_cell::PROMOTING_MARKER),
                                )
                                .await
                                .map_err(control_errno)?;
                        let ready_on_disk = if blocked_by_marker {
                            false
                        } else {
                            let entry = host
                                .entry(cell)
                                .await
                                .map_err(|err| status("reading ephemeral journal entry", err))?;
                            match entry {
                                Some(entry) if entry.migrating.is_none() => {
                                    let same =
                                        crate::cells::same_dir_checked(&entry.path, &check_dir)
                                            .await
                                            .map_err(control_errno)?;
                                    if !same {
                                        false
                                    } else if migration != 0
                                        && host
                                            .accepted_cell(migration)
                                            .await
                                            .map_err(|err| status("reading its acceptance", err))?
                                            != Some(cell)
                                    {
                                        false
                                    } else if migration != 0
                                        && daemon.migrations.is_verified_accepted(migration, cell)
                                    {
                                        let entry_path = entry.path.clone();
                                        let local_chk = Arc::clone(&local);
                                        host_fs::blocking_async(move || {
                                            Ok::<bool, anyhow::Error>(
                                                !local_cell::unmade_host_on(
                                                    &local_chk,
                                                    &entry_path,
                                                )? && local_cell::host_ephemeral(&entry_path)?
                                                    && local_cell::host_cell(&entry_path)? == cell,
                                            )
                                        })
                                        .await
                                        .map_err(
                                            |err| {
                                                status("verifying ephemeral hand-over state", err)
                                            },
                                        )?
                                    } else {
                                        host.verify_held(&entry)
                                            .await
                                            .map_err(|err| {
                                                status("verifying ephemeral hand-over state", err)
                                            })?
                                            .is_none()
                                    }
                                }
                                Some(_) => false,
                                None if migration == 0 => {
                                    let has_accepted = host
                                        .has_accepted_for(cell)
                                        .await
                                        .map_err(|err| status("reading acceptances", err))?;
                                    if has_accepted {
                                        false
                                    } else {
                                        ephemeral_host::verify_standalone_on(
                                            &daemon.host,
                                            &check_dir,
                                            cell,
                                        )
                                        .await
                                        .map_err(|err| {
                                            status("verifying standalone ephemeral cell", err)
                                        })?
                                        .is_none()
                                    }
                                }
                                None => false,
                            }
                        };
                        if ready_on_disk {
                            return Ok(HandedOver { migration, cell });
                        }
                    }
                }
            }
            if !checked_bucket {
                checked_bucket = true;
                if let Ok(bucket) = crate::storage::daemon_bucket_on(daemon)
                    && matches!(
                        tokio::time::timeout(BUCKET_BOUND, bucket_cell::head::get(&*bucket, cell))
                            .await,
                        // A staged head still belongs to an ephemeral cell.
                        // Boot may have deferred its transfer until the next sweep.
                        Ok(Ok(Some(head))) if head.promoting.is_none()
                    )
                {
                    return Err(bucket_backed_refusal("WaitEphemeralHandOver"));
                }
            }
        }
        if !*serving.borrow() {
            return Err(Status::unavailable("the extent daemon drains, as it is about to exit"));
        }
        tokio::select! {
            biased;
            () = cladefs_core::caller::gone() => {
                return Err(Status::cancelled("caller cancelled WaitEphemeralHandOver"));
            }
            changed = serving.changed() => {
                if changed.is_err() || !*serving.borrow() {
                    return Err(Status::unavailable(
                        "the extent daemon drains, as it is about to exit",
                    ));
                }
            }
            changed = gen_rx.changed() => {
                if changed.is_err() {
                    return Err(Status::unavailable("daemon shutting down"));
                }
            }
        }
    }
}

/// Ends the migration of the ephemeral cell at `path` (`AbortMigration`, board 8577), as the
/// module's docs say. Refuses bucket-backed cells with `ENOTSUP`. Its hand-over not begun: its
/// rounds stopped, its target told to give it up, and the cell free to migrate again, its guest
/// running on; told not, the target gives it up idle, or at the cell's next prepare there
/// (`SourceLoses`, `TargetAbort`, `supersedes`). Its hand-over begun, the cell held alone as a
/// hand-over holds it (`EBUSY` while open), its marker's migration is told to give up, then asked
/// to take the cell over, as `HandOverCell` asks: refused, the cell served here again (`EAGAIN`,
/// as `HandOverCell` answers); unanswered, given up still (`ENOTCONN`); accepted before the target
/// heard the abort, or handed over before, the cell let go of here, the target's (`EEXIST`).
/// `EBUSY` while its prepare is unanswered, `ENOENT` if no migration of the cell is under way.
pub(super) async fn abort_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    let path = crate::cells::cell_dir_key(&path);
    // While its guest runs, the cell open: no hold, which an open cell refuses.
    if let Some(moving) = take_moving(daemon, &path, false).map_err(control_errno)? {
        return abort_moving(daemon, &moving).await.map_err(control_errno);
    }
    if bucket_backed(path.clone()).await.map_err(control_errno)? {
        return Err(bucket_backed_refusal("AbortEphemeralMigration"));
    }
    let host = ephemeral_host::host_on(&daemon.host).map_err(control_errno)?;
    // Nothing of it under way, given up or handed over: nothing to end, its guest running or not.
    // A hand-over gives it up only under way, which a migration begun since is.
    let under_way = daemon.migrations.outgoing.lock().unwrap().contains_key(&path);
    let handed = host.handed_over(&path).await.map_err(|err| {
        log::error!("cladefsd: the journal: {err:#}");
        control_errno(Errno::EIO)
    })?;
    let has_marker = if !under_way && handed.is_empty() {
        marker_at(&path).await.map_err(control_errno)?.is_some()
    } else {
        false
    };
    if !under_way && handed.is_empty() && !has_marker {
        return Err(control_errno(Errno::ENOENT));
    }
    let (_taking, _held) =
        hold_outgoing(daemon, Some(&host), &path).await.map_err(control_errno)?;
    if let_go_handed_over_at(daemon, &host, &path).await.map_err(control_errno)? {
        return Err(control_errno(Errno::EEXIST));
    }
    let marker = marker_at(&path).await.map_err(control_errno)?;
    let Some(marker) = marker else {
        // Held alone, no hand-over goes on: its hand-over failed before giving the cell up, if
        // it began, which leaves it not given up, a migration under way still.
        return match take_moving(daemon, &path, true).map_err(control_errno)? {
            Some(moving) => abort_moving(daemon, &moving).await.map_err(control_errno),
            None => Err(control_errno(Errno::ENOENT)),
        };
    };
    let Handing { outgoing, under_way, .. } =
        handing(daemon, &path, Some(marker)).map_err(control_errno)?;
    if let Some(under_way) = under_way {
        under_way.stop().await;
    }
    sync_marker(&path).await.map_err(control_errno)?;
    bucket_cell::buggify::maybe_yield("migration::abort_cleanup").await;
    // Unheard, the target may yet accept: the cell given up still, asked again.
    if let Err(err) = outgoing.abort(daemon).await {
        log::warn!("cladefsd: aborting migration {:x}: {err}", outgoing.migration);
        if crate::drain::draining(daemon) {
            return Err(draining_status());
        }
        return Err(control_errno(Errno::ENOTCONN));
    }
    if crate::drain::draining(daemon) {
        return Err(draining_status());
    }
    match ask(daemon, &host, &path, &outgoing).await {
        // Accepted before the abort: handed over, the cell the target's, which an abort answering
        // Ok would hide (hotbed question 519).
        Ok(()) => Err(control_errno(Errno::EEXIST)),
        Err(errno) => Err(control_errno(errno)),
    }
}

/// The migration of the cell at `path` taken out of `daemon.migrations.outgoing`, if its hand-over
/// has not begun, or, `handing`, the cell held alone, whose hand-over then went no further than
/// stopping its rounds: `EBUSY` while its prepare is unanswered.
fn take_moving(
    daemon: &Daemon,
    path: &Path,
    handing: bool,
) -> Result<Option<Arc<Outgoing>>, Errno> {
    let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
    let taken = match outgoing.get(path) {
        Some(Underway::Preparing | Underway::Deleting) => return Err(Errno::EBUSY),
        Some(Underway::Moving(moving)) => moving.clone(),
        Some(Underway::Handing(begun)) if handing => begun.clone(),
        Some(Underway::Handing(_)) | None => return Ok(None),
    };
    outgoing.remove(path);
    Ok(Some(taken))
}

/// Ends `moving`, a migration out of `daemon.migrations.outgoing` whose cell is not given up: its
/// rounds stopped, its target told to give it up. Told not, the target gives it up idle, or at the
/// cell's next prepare there: this host pursues it no more either way.
async fn abort_moving(daemon: &Daemon, moving: &Outgoing) -> Result<(), Errno> {
    moving.stop().await;
    let migration = moving.migration;
    match moving.abort(daemon).await {
        Ok(()) => log::info!("cladefsd: migration {migration:x} aborted"),
        Err(err) => log::warn!("cladefsd: aborting migration {migration:x}, unheard: {err}"),
    }
    Ok(())
}

/// Lets go of the cell `entry` notes handed over: its cell directory goes, if it is the cell's
/// still, then its target is told it may forget it accepted the migration, then this host's
/// reference and the entry go (`sourceRetiresLast`). `EIO` if the directory does not go, the entry
/// kept, from which asking again goes on.
async fn let_go(
    daemon: &Daemon,
    host: &Arc<ephemeral_host::Host>,
    entry: &Entry,
) -> Result<(), Errno> {
    let Some(Migrating::HandedOver { id: migration, peer }) = &entry.migrating else {
        return Err(Errno::EINVAL);
    };
    let (path, child) = (entry.path.clone(), entry.child);
    let local = Arc::clone(daemon.host.local());
    let sync_parent = || async {
        ephemeral_host::sync_removed_parent(&path).await.map_err(|io| {
            log::warn!("cladefsd: syncing parent of {}, handed over: {io}", path.display());
            Errno::EIO
        })
    };
    for attempt in 0..2 {
        enum Action {
            Leave,
            CheckNotFound,
            RemoveCell,
        }
        let check_path = path.clone();
        let action = crate::cells::blocking(move || {
            // The cell, or its removal stopped part way: gone. Another cell put there since, its
            // own. Its description there but unread fails it, asked again: taken for another's,
            // the cell handed over would stay here, its entry forgotten (board 6908).
            let not_found = |err: &anyhow::Error| {
                err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                })
            };
            match local_cell::host_cell(&check_path) {
                Ok(cell) if cell == child => Ok(Action::RemoveCell),
                Ok(_) => Ok(Action::Leave),
                // Its removal stopped part way: its own still.
                Err(_)
                    if local_cell::deleting_host(&check_path)
                        .map_err(|err| crate::cells::stat_failed(&check_path, err))? =>
                {
                    Ok(Action::RemoveCell)
                }
                Err(err) if not_found(&err) => Ok(Action::CheckNotFound),
                Err(err) => {
                    log::warn!("cladefsd: {}, handed over: {err:#}", check_path.display());
                    Err(Errno::EIO)
                }
            }
        })
        .await?;
        match action {
            Action::Leave => break,
            Action::RemoveCell => {
                let rm_local = Arc::clone(&local);
                let rm_path = path.clone();
                crate::cells::blocking(move || {
                    local_cell::remove_cell_dir_on(&rm_local, &rm_path).map_err(|err| {
                        log::warn!(
                            "cladefsd: removing {}, handed over: {err:#}",
                            rm_path.display()
                        );
                        Errno::EIO
                    })
                })
                .await?;
                break;
            }
            Action::CheckNotFound => {
                // `remove_cell` unlinks `store.deleted` immediately before `remove_dir(cell_dir)`;
                // if a disk fault failed `remove_dir`, an empty directory remains with neither
                // `store` nor `store.deleted` (board 14556). If `path` is already gone (e.g., a
                // retry after `rmdir` succeeded but parent sync failed; hotbed review 429 #2696),
                // sync the parent directory before retiring the journal entry. Otherwise hand
                // `path` directly to `remove_empty_cell_dir_on` (exclusive `TombstonedDir` lock +
                // parent-locked inode check + empty-only `rmdir`) with no racy pre-check
                // `read_dir` (hotbed review 428 #2677, review 429 #2694/#2695).
                let present = host_fs::aio::exists(&path)
                    .await
                    .map_err(|io| crate::cells::stat_failed(&path, io))?;
                if !present {
                    sync_parent().await?;
                    break;
                }
                if attempt > 0 {
                    break;
                }
                let rm_local = Arc::clone(&local);
                let rm_path = path.clone();
                match crate::cells::blocking(move || {
                    local_cell::remove_empty_cell_dir_on(&rm_local, &rm_path).map_err(|err| {
                        log::warn!(
                            "cladefsd: removing empty {}, handed over: {err:#}",
                            rm_path.display()
                        );
                        Errno::EIO
                    })
                })
                .await?
                {
                    local_cell::EmptyDirRemoval::Removed => break,
                    local_cell::EmptyDirRemoval::Gone => {
                        sync_parent().await?;
                        break;
                    }
                    // Positively identified live `store` or non-empty directory: re-evaluate
                    // once so we remove if it is `child`'s own cell/tombstone or leave a
                    // replacement untouched (hotbed review 432 #2703).
                    local_cell::EmptyDirRemoval::NotEmpty => {}
                }
            }
        }
    }
    if let Some(pool) = daemon.disk_pool() {
        pool.forget_cell(child);
    }
    cladefs_core::faults::crashpoint!("migration::let_go");
    release(daemon, peer, *migration).await;
    // Track per-attempt remote DELETE ambiguity (and mid-flight cancellation) so a returning cell
    // cannot reuse the same bucket reference key after an ambiguous/retried `let_go` DELETE
    // (review 479 #3030).
    let ambiguous = std::sync::atomic::AtomicBool::new(false);
    struct TaintOnDrop<'a> {
        daemon: &'a Daemon,
        ref_key: Option<(CellId, CellId, u64, String)>,
    }
    impl Drop for TaintOnDrop<'_> {
        fn drop(&mut self) {
            if let Some(ref_key) = self.ref_key.take() {
                self.daemon.migrations.tainted_refs.lock().unwrap().insert(ref_key);
            }
        }
    }
    let mut taint = TaintOnDrop {
        daemon,
        ref_key: Some((child, entry.origin.parent, entry.origin.at, entry.bucket.clone())),
    };
    let retired = host.retire_reference_tracked(entry, &ambiguous).await;
    if retired.is_ok() && !ambiguous.load(std::sync::atomic::Ordering::Acquire) {
        taint.ref_key = None;
    }
    drop(taint);
    let retired = match retired {
        Ok(()) => host.forget(child).await,
        Err(err) => Err(err),
    };
    match retired {
        Ok(()) => Ok(()),
        // The entry gone, its directory's sync failing: let go of all the same (board 5721), as
        // asking again would find nothing to go on from (`ENOENT`). A crash may bring the entry
        // back, which the daemon starting lets go of again, each step again as before.
        Err(err) if matches!(host.entry(child).await, Ok(None)) => {
            log::warn!("cladefsd: {child} let go of, its entry's removal not durable: {err:#}");
            Ok(())
        }
        Err(err) => {
            log::warn!("cladefsd: retiring {child}'s reference, handed over: {err:#}");
            Err(Errno::EIO)
        }
    }
}

/// Tells the target at `peer` it may forget it accepted `migration`, its cell let go of here
/// (board 5734). Unheard, the target keeps remembering it: one empty file.
async fn release(daemon: &Daemon, peer: &str, migration: u64) {
    let Ok((mut client, _channel)) = client(daemon, peer) else { return };
    let released = MigrateReleaseRequest { migration };
    // Unanswered: said; the target forgets the migration when it is idle as long.
    if let Err(err) = within(BUCKET_BOUND, client.migrate_release(released)).await {
        log::info!("cladefsd: releasing migration {migration:x} at {peer}: {err}");
    }
}

/// Lets go of every cell this host's journal notes handed over, as `daemon` starts, before it
/// serves (board 5730): a crash part way through letting one go. Those it fails to it leaves to
/// asking again.
pub(super) async fn let_go_handed_over_on(
    daemon: &Daemon,
    host: &Arc<ephemeral_host::Host>,
) -> anyhow::Result<usize> {
    let mut let_go_of = 0;
    for entry in host.entries().await? {
        if !matches!(entry.migrating, Some(Migrating::HandedOver { .. })) {
            continue;
        }
        match let_go(daemon, host, &entry).await {
            Ok(()) => let_go_of += 1,
            Err(err) => log::warn!("cladefsd: letting {} go, handed over: {err}", entry.child),
        }
    }
    Ok(let_go_of)
}

/// Sends what `outgoing` has not sent of the cell at `path`, given up: its directories; the kept
/// segments not sent, and the holes of those sent that gave back more since; and every other file,
/// whole. Its rounds stopped, it is the one sender ([`Outgoing`]).
async fn finish(outgoing: &Outgoing, path: &Path) -> Result<(), Status> {
    // Its directories first, the empty ones among them: a directory's path ends with `/`.
    let (listed_dirs, listed_files) =
        list_cell(path, false).await.map_err(|err| status("listing", err))?;
    let dir_requests: Vec<MigrateFileRequest> = listed_dirs
        .into_iter()
        .map(|dir| MigrateFileRequest {
            migration: outgoing.migration,
            path: format!("{dir}/"),
            offset: 0,
            bytes: Vec::new(),
            len: 0,
            holes: Vec::new(),
        })
        .collect();
    send_requests(outgoing, dir_requests).await?;
    for (relative, len) in listed_files {
        let sent = outgoing.sent.lock().unwrap().get(&relative).copied();
        match sent {
            Some((was, allocated)) if is_segment(&relative) && was == len => {
                let full = path.join(&relative);
                let file =
                    host_fs::aio::File::open(&full).await.map_err(|err| status(&relative, err))?;
                let (data, now) =
                    layout_of(&file, len).await.map_err(|err| status(&relative, err))?;
                if now != allocated {
                    send_holes(outgoing, &relative, len, gaps(&data, len).chunks(HOLES_MOST))
                        .await?;
                    outgoing.sent.lock().unwrap().insert(relative, (len, now));
                }
            }
            _ => {
                let allocated = send(outgoing, path, &relative, len).await?;
                outgoing.sent.lock().unwrap().insert(relative, (len, allocated));
            }
        }
    }
    Ok(())
}

/// Every file of the cell at `path`, given up, as its hand-over names them: its length, and the
/// CRC of each but the finalized segments'.
async fn named(path: &Path) -> std::io::Result<Vec<FileDigest>> {
    let mut named = Vec::new();
    for (relative, len) in files(path).await? {
        let crc = match is_segment(&relative) {
            true => None,
            false => Some(crc_of(&path.join(&relative)).await?),
        };
        named.push(FileDigest { path: relative, len, crc });
    }
    Ok(named)
}

/// Removes the file at `path`, durably: gone already, its directory synced still, so that removing
/// it again finishes a removal whose sync failed.
async fn remove_durably(path: &Path) -> std::io::Result<()> {
    match host_fs::aio::remove_file(path).await {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        removed => removed?,
    }
    host_fs::aio::sync_dir(path.parent().unwrap_or(Path::new("."))).await
}

/// Writes `bytes` to a file at `path`, whole, durably: staged beside it ([`staged`]), synced, then
/// renamed over it, so that `path` holds them whole or as it was, whatever fails or crashes on the
/// way (board 5721: a marker created and its write failing was left empty, read as none, still
/// refusing the cell's openings). The staged file goes if a step fails.
async fn write_durably(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let staged = staged(path);
    use host_fs::aio::{self, Staging, WriteStep};
    match aio::write_durably(
        &staged,
        path,
        bytes,
        Staging::Positioned,
        || Ok(path.parent().unwrap_or(Path::new("."))),
        |step, err| (step, err),
    )
    .await
    {
        Ok(()) => Ok(()),
        Err((WriteStep::SyncDir(_), err)) => Err(err),
        Err((_, err)) => {
            // The original error takes precedence over failure to clean up the staged file.
            let _ = aio::remove_file(&staged).await;
            Err(err)
        }
    }
}

/// Where [`write_durably`] stages what it writes at `path`: beside it, its name and `.new`.
fn staged(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    path.with_file_name(name)
}

/// The target's side: what its peer server does of a migration to it.
pub(crate) mod handover;
#[cfg(madsim)]
pub use handover::stalled_pre_copy;
pub(super) mod target;

#[cfg(all(test, not(madsim)))]
mod description_tests {
    use super::*;

    #[tokio::test]
    async fn unreadable_or_corrupt_kind_cannot_begin_hand_over_or_abort() {
        let daemon = Daemon::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let store = path.join("store");
        assert_eq!(bucket_backed(path.clone()).await, Ok(false));
        for corrupt in [true, false] {
            if corrupt {
                std::fs::write(&store, b"broken description").unwrap();
            } else {
                std::fs::remove_file(&store).unwrap();
                std::fs::create_dir(&store).unwrap();
            }
            for result in
                [abort_on(&daemon, path.clone()).await, hand_over_on(&daemon, path.clone()).await]
            {
                assert_eq!(crate::control::errno(&result.unwrap_err()), Some(Errno::EIO));
            }
        }
    }
}
