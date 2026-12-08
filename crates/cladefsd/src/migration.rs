// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: live migration of an ephemeral cell from this host, the source, to another, the target
//! (backlog doc-25, TASK-698.4; specs/ephemeral). An ephemeral cell is files: its local checkpoint,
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
use crate::peers::proto::{
    FileDigest, MigrateAbortRequest, MigrateFileRequest, MigrateHandOverRequest,
    MigratePrepareRequest, MigratePrepareResponse, MigrateReleaseRequest, MigrateRenewRequest,
    Range,
};
use bucket_cell::layout::Origin;
use cladefs_core::cell_dir::Marker;
use cladefs_core::ephemeral_host::{self, Entry, Migrating, staging};
use cladefs_core::{CellId, Errno};
use host_fs::FileExt as _;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tonic::Status;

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
/// (board 15769): `specs/ephemeral` (`SourceLoses` / `TargetAbort`) guarantees safety if the abort
/// goes undelivered, so drain must never wedge on a stuck or partitioned peer for [`ABORT_BOUND`].
const DRAIN_ABORT_BOUND: Duration = Duration::from_millis(250);

/// Status returned by control migration RPCs interrupted by daemon drain (board 15769).
fn draining_status() -> Status {
    Status::unavailable("draining")
}

/// Sends `MigrateAbort` for `migration` to `client`, respecting daemon drain (board 15769): waits
/// up to [`ABORT_BOUND`] while serving, or at most [`DRAIN_ABORT_BOUND`] once `daemon` drains
/// (`specs/ephemeral` `SourceLoses` / `TargetAbort` makes undelivered aborts safe).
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

/// Per-daemon migration state: outgoing ephemeral migrations from this host and incoming ephemeral
/// migrations being taken here (Wave 4C.5, board 10774).
pub(super) struct State {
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
    /// does not outlive its daemon (specs/ephemeral: `Crash` makes a cell being received none),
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
pub(super) struct DeleteGuard {
    daemon: Arc<Daemon>,
    path: PathBuf,
}

pub(super) fn guard_delete(daemon: &Arc<Daemon>, path: &Path) -> Result<DeleteGuard, Errno> {
    let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
    if outgoing.contains_key(path) {
        return Err(Errno::EBUSY);
    }
    outgoing.insert(path.to_owned(), Underway::Deleting);
    Ok(DeleteGuard { daemon: Arc::clone(daemon), path: path.to_owned() })
}

impl Drop for DeleteGuard {
    fn drop(&mut self) {
        let mut outgoing = self.daemon.migrations.outgoing.lock().unwrap();
        if let Some(Underway::Deleting) = outgoing.get(&self.path) {
            outgoing.remove(&self.path);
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

/// Converts a plain `Errno` into a control API `Status`.
fn control_errno(errno: Errno) -> Status {
    crate::control::saying(errno, format!("{errno:?}"))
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
    let read = path.clone();
    let local = Arc::clone(daemon.host.local());
    let (cell, parent) = crate::cells::blocking(move || {
        // Given up to a migration or mid-promotion already: refuse concurrently.
        if crate::cells::exists(&read.join(MARKER))?
            || crate::cells::exists(&read.join(local_cell::PROMOTING_MARKER))?
        {
            return Err(Errno::EBUSY);
        }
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
            // cell's next prepare there (specs/ephemeral, `SourceLoses`, `TargetAbort`,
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
    let listed = path.to_owned();
    let listed = crate::run::off_the_runtime(move || files(&listed))
        .await
        .map_err(|err| status("listing", err))?
        .map_err(|err| status("listing", err))?;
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

/// The directories of the cell at `path`, by their paths in it: those its files are in, and those
/// it keeps empty, which its opening lists.
fn dirs(path: &Path) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    let mut pending = vec![String::new()];
    while let Some(dir) = pending.pop() {
        for entry in host_fs::read_dir(path.join(&dir))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if entry.metadata()?.is_dir() {
                found.push(relative.clone());
                pending.push(relative);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The files of the cell at `path`, by their paths in it, with their lengths: all but its marker,
/// staged or not, and what deleting leaves.
fn files(path: &Path) -> std::io::Result<Vec<(String, u64)>> {
    let mut found = Vec::new();
    let mut dirs = vec![String::new()];
    while let Some(dir) = dirs.pop() {
        for entry in host_fs::read_dir(path.join(&dir))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if [MARKER, MARKER_STAGED, "store.deleted"].contains(&relative.as_str()) {
                continue;
            }
            let metadata = entry.metadata()?;
            match metadata.is_dir() {
                true => dirs.push(relative),
                false => found.push((relative, metadata.len())),
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Streams the file at `relative` in the cell at `path`, `len` bytes long, whole — its data in
/// [`PIECE`] chunks bypassing the host OS page cache (board 5997) and its holes — over a single
/// client-streaming `MigrateFile` RPC (hotbed question 710), overlapping source reads, wire
/// transfer, and target writes: returns the bytes it takes of the disk.
async fn send(outgoing: &Outgoing, path: &Path, relative: &str, len: u64) -> Result<u64, Status> {
    let full = path.join(relative);
    let label = relative.to_owned();
    let (file, data, allocated) = crate::run::off_the_runtime(move || {
        let file = host_fs::File::open(&full)?;
        bucket_cell::direct::bypass(&file, &full)?;
        let (data, allocated) = layout_of(&file, len)?;
        Ok::<_, std::io::Error>((Arc::new(file), data, allocated))
    })
    .await
    .map_err(|err| status(&label, err))?
    .map_err(|err| status(&label, err))?;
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
                let file = file.clone();
                crate::run::off_the_runtime(move || {
                    let mut buf = vec![0u8; take];
                    bucket_cell::direct::read_at(&file, &mut buf, offset)?;
                    Ok::<_, std::io::Error>(buf)
                })
                .await
                .map_err(|err| status(relative, err))?
                .map_err(|err| status(relative, err))?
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
fn layout_of(file: &host_fs::File, len: u64) -> std::io::Result<(Vec<(u64, u64)>, u64)> {
    use host_fs::MetadataExt as _;
    let allocated = file.metadata()?.blocks() * 512;
    let data = host_fs::data_ranges(file, len)?;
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
fn crc_of(path: &Path) -> std::io::Result<u32> {
    let file = host_fs::File::open(path)?;
    bucket_cell::direct::bypass(&file, path)?;
    let len = file.metadata()?.len();
    let mut buf = bucket_cell::direct::Buffer::new(CRC_CHUNK);
    let mut crc = extent_frame::Crc::new();
    let mut offset = 0u64;
    while offset < len {
        let take = (len - offset).min(CRC_CHUNK as u64) as usize;
        let slice = &mut buf.bytes_mut()[..take];
        bucket_cell::direct::read_at(&file, slice, offset)?;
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
) -> Result<(Option<target::Taking>, crate::cells::Hold), Errno> {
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

pub(super) async fn hand_over_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    let path = crate::cells::cell_dir_key(&path);
    let (_taking, _held) =
        hold_outgoing(daemon, ephemeral_host::host_on(&daemon.host).ok().as_ref(), &path)
            .await
            .map_err(control_errno)?;
    let check = path.clone();
    let is_bucket_backed =
        crate::cells::blocking(move || match local_cell::host_ephemeral(&check) {
            Ok(ephemeral) => Ok(!ephemeral),
            Err(_) => Ok(false),
        })
        .await
        .map_err(control_errno)?;
    if is_bucket_backed {
        return Err(bucket_backed_refusal("HandOverEphemeralCell"));
    }
    let host = ephemeral_host::host_on(&daemon.host).map_err(control_errno)?;
    // Handed over before, and asked again: what is left of letting it go (board 5730).
    if let_go_handed_over_at(daemon, &host, &path).await.map_err(control_errno)? {
        return Ok(());
    }
    let marking = path.clone();
    let marked =
        crate::cells::blocking(move || marker_at(&marking)).await.map_err(control_errno)?;
    let Handing { outgoing, under_way, unmarked } =
        handing(daemon, &path, marked).map_err(control_errno)?;
    // Held alone, the cell changes no more: rounds are over.
    if let Some(under_way) = under_way {
        under_way.stop().await;
    }
    if unmarked {
        let (daemon, path, outgoing) = (daemon.clone(), path.clone(), outgoing.clone());
        crate::cells::blocking(move || give_up_to(&daemon, &path, &outgoing))
            .await
            .map_err(control_errno)?;
    } else {
        // Ensure a pre-existing marker (whose rename may have succeeded before a directory sync
        // failure) is durable before contacting the target (board 11530).
        let sync_path = path.clone();
        crate::cells::blocking(move || sync_marker(&sync_path)).await.map_err(control_errno)?;
    }
    ask(daemon, &host, &path, &outgoing).await.map_err(control_errno)
}

/// Syncs an existing `MARKER` file and its parent cell directory so a power loss after target
/// takeover cannot erase an unsynced marker (board 11530).
fn sync_marker(path: &Path) -> Result<(), Errno> {
    let marker = path.join(MARKER);
    host_fs::File::open(&marker)
        .and_then(|file| file.sync_all())
        .and_then(|()| host_fs::sync_dir(path))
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
fn give_up_to(daemon: &Arc<Daemon>, path: &Path, outgoing: &Arc<Outgoing>) -> Result<(), Errno> {
    let bytes = outgoing.marker().bytes();
    let Err(err) = write_marker(&path.join(MARKER), &bytes) else { return Ok(()) };
    log::warn!("cladefsd: giving {} up: {err}", path.display());
    if marker_at(path)?.is_none() {
        start_rounds(daemon, outgoing, path.to_owned())?;
        let moving = Underway::Moving(outgoing.clone());
        daemon.migrations.outgoing.lock().unwrap().insert(path.to_owned(), moving);
    }
    Err(Errno::EIO)
}

/// Writes a cell's marker, `bytes`, at `path`, durably ([`write_durably`]); failpoint
/// `migration::marking` fails it before anything is written.
fn write_marker(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fail::fail_point!("migration::marking", |_| {
        Err(std::io::Error::other("failpoint migration::marking"))
    });
    write_durably(path, bytes)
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
fn marker_at(path: &Path) -> Result<Option<Marker>, Errno> {
    let marker_path = path.join(MARKER);
    let read = match host_fs::read(&marker_path) {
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
    let naming = path.to_owned();
    let files = crate::cells::blocking(move || {
        named(&naming).map_err(|err| {
            log::warn!("cladefsd: naming {}'s files: {err}", naming.display());
            Errno::EIO
        })
    })
    .await?;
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
        let display = path.to_owned();
        crate::cells::blocking(move || {
            remove_durably(&marker).map_err(|err| {
                log::warn!("cladefsd: serving {} again: {err}", display.display());
                Errno::EIO
            })
        })
        .await?;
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
                let on_disk = super::cells::blocking(move || {
                    let Some(check) = pool.find_cell(cell)? else {
                        return Ok(None);
                    };
                    let stat = |err| crate::cells::stat_failed(&check, err);
                    if !crate::cells::exists(&check.join(local_cell::DESCRIPTION))?
                        || local_cell::unmade_host_on(&local, &check).map_err(stat)?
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
                .map_err(control_errno)?;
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
                        let check_dir_for_markers = check_dir.clone();
                        let blocked_by_marker = host_fs::blocking_async(move || {
                            Ok::<bool, Errno>(
                                crate::cells::exists(
                                    &check_dir_for_markers.join(crate::migration::MARKER),
                                )? || crate::cells::exists(
                                    &check_dir_for_markers.join(local_cell::PROMOTING_MARKER),
                                )?,
                            )
                        })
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
                                    let entry_path = entry.path.clone();
                                    let check_dir_for_same = check_dir.clone();
                                    let same = host_fs::blocking_async(move || {
                                        crate::cells::same_dir_checked(
                                            &entry_path,
                                            &check_dir_for_same,
                                        )
                                    })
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
                        Ok(Ok(Some(_)))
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
    let check = path.clone();
    let is_bucket_backed =
        crate::cells::blocking(move || match local_cell::host_ephemeral(&check) {
            Ok(ephemeral) => Ok(!ephemeral),
            Err(_) => Ok(false),
        })
        .await
        .map_err(control_errno)?;
    if is_bucket_backed {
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
        let looking = path.clone();
        crate::cells::blocking(move || Ok(marker_at(&looking)?.is_some()))
            .await
            .map_err(control_errno)?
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
    let marking = path.clone();
    let marker =
        crate::cells::blocking(move || marker_at(&marking)).await.map_err(control_errno)?;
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
    let sync_path = path.clone();
    crate::cells::blocking(move || sync_marker(&sync_path)).await.map_err(control_errno)?;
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
    crate::cells::blocking(move || {
        // The cell, or its removal stopped part way: gone. Another cell put there since, its own.
        // Its description there but unread fails it, asked again: taken for another's, the cell
        // handed over would stay here, its entry forgotten (board 6908).
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        let sync_parent = || -> Result<(), Errno> {
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => std::path::Path::new("."),
            };
            match host_fs::sync_dir(parent) {
                Ok(()) => Ok(()),
                Err(io) if io.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(io) => {
                    log::warn!("cladefsd: syncing parent of {}, handed over: {io}", path.display());
                    Err(Errno::EIO)
                }
            }
        };
        for attempt in 0..2 {
            enum Action {
                Leave,
                GoneSyncParent,
                RemoveCell,
                TryRemoveEmptyDir,
            }
            let action = match local_cell::host_cell(&path) {
                Ok(cell) if cell == child => Action::RemoveCell,
                Ok(_) => Action::Leave,
                // Its removal stopped part way: its own still.
                Err(_)
                    if local_cell::deleting_host(&path)
                        .map_err(|err| crate::cells::stat_failed(&path, err))? =>
                {
                    Action::RemoveCell
                }
                // `remove_cell` unlinks `store.deleted` immediately before `remove_dir(cell_dir)`;
                // if a disk fault failed `remove_dir`, an empty directory remains with neither
                // `store` nor `store.deleted` (board 14556). If `path` is already gone (e.g., a
                // retry after `rmdir` succeeded but parent sync failed; hotbed review 429 #2696),
                // sync the parent directory before retiring the journal entry. Otherwise hand
                // `path` directly to `remove_empty_cell_dir_on` (exclusive `TombstonedDir` lock +
                // parent-locked inode check + empty-only `rmdir`) with no racy pre-check
                // `read_dir` (hotbed review 428 #2677, review 429 #2694/#2695).
                Err(err) if not_found(&err) => {
                    match host_fs::exists(&path)
                        .map_err(|io| crate::cells::stat_failed(&path, io))?
                    {
                        false => Action::GoneSyncParent,
                        true if attempt == 0 => Action::TryRemoveEmptyDir,
                        true => Action::Leave,
                    }
                }
                Err(err) => {
                    log::warn!("cladefsd: {}, handed over: {err:#}", path.display());
                    return Err(Errno::EIO);
                }
            };
            match action {
                Action::Leave => return Ok(()),
                Action::GoneSyncParent => return sync_parent(),
                Action::RemoveCell => {
                    return local_cell::remove_cell_dir_on(&local, &path).map_err(|err| {
                        log::warn!("cladefsd: removing {}, handed over: {err:#}", path.display());
                        Errno::EIO
                    });
                }
                Action::TryRemoveEmptyDir => {
                    match local_cell::remove_empty_cell_dir_on(&local, &path).map_err(|err| {
                        log::warn!(
                            "cladefsd: removing empty {}, handed over: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })? {
                        local_cell::EmptyDirRemoval::Removed => return Ok(()),
                        local_cell::EmptyDirRemoval::Gone => return sync_parent(),
                        // Positively identified live `store` or non-empty directory: re-evaluate
                        // once so we remove if it is `child`'s own cell/tombstone or leave a
                        // replacement untouched (hotbed review 432 #2703).
                        local_cell::EmptyDirRemoval::NotEmpty => {}
                    }
                }
            }
        }
        Ok(())
    })
    .await?;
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
    let listing = path.to_owned();
    let (listed_dirs, listed_files) = crate::run::off_the_runtime(move || {
        Ok::<_, std::io::Error>((dirs(&listing)?, files(&listing)?))
    })
    .await
    .map_err(|err| status("listing", err))?
    .map_err(|err| status("listing", err))?;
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
                let label = relative.clone();
                let (data, now) = crate::run::off_the_runtime(move || {
                    let file = host_fs::File::open(&full)?;
                    layout_of(&file, len)
                })
                .await
                .map_err(|err| status(&label, err))?
                .map_err(|err| status(&label, err))?;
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
fn named(path: &Path) -> std::io::Result<Vec<FileDigest>> {
    let mut named = Vec::new();
    for (relative, len) in files(path)? {
        let crc = match is_segment(&relative) {
            true => None,
            false => Some(crc_of(&path.join(&relative))?),
        };
        named.push(FileDigest { path: relative, len, crc });
    }
    Ok(named)
}

/// Removes the file at `path`, durably: gone already, its directory synced still, so that removing
/// it again finishes a removal whose sync failed.
fn remove_durably(path: &Path) -> std::io::Result<()> {
    match host_fs::remove_file(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        removed => removed?,
    }
    host_fs::sync_dir(path.parent().unwrap_or(Path::new(".")))
}

/// Writes `bytes` to a file at `path`, whole, durably: staged beside it ([`staged`]), synced, then
/// renamed over it, so that `path` holds them whole or as it was, whatever fails or crashes on the
/// way (board 5721: a marker created and its write failing was left empty, read as none, still
/// refusing the cell's openings). The staged file goes if a step fails.
fn write_durably(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let staged = staged(path);
    let written = (|| {
        let file = host_fs::File::create(&staged)?;
        file.write_all_at(bytes, 0)?;
        file.sync_all()?;
        host_fs::rename(&staged, path)
    })();
    if let Err(err) = written {
        // Failing already: what is left of the staged file, gone if it can go; the error is the
        // caller's.
        let _ = host_fs::remove_file(&staged);
        return Err(err);
    }
    host_fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

/// Where [`write_durably`] stages what it writes at `path`: beside it, its name and `.new`.
fn staged(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    path.with_file_name(name)
}

/// The target's side: what its peer server does of a migration to it.
pub(super) mod target {
    use super::*;
    use tokio::time::Instant;

    /// cladefs: how many migrations `daemon` takes, prepared and not yet gone (board 8565).
    pub(super) fn being_taken(daemon: &Daemon) -> usize {
        daemon.migrations.prepared.lock().unwrap().len()
    }

    /// cladefs: forgets migration `migration`, being taken here no more (board 8451): what
    /// `prepared`, `heard` and `staging` keep of it.
    fn forget(daemon: &Daemon, migration: u64) {
        daemon.migrations.prepared.lock().unwrap().remove(&migration);
        daemon.migrations.heard.lock().unwrap().remove(&migration);
        daemon.migrations.staging.lock().unwrap().remove(&migration);
    }

    /// cladefs: allocates the next monotonic `prep_seq` stamp with Release ordering so any
    /// prior `host.note` or `bucket_migrations.receiving.insert` is visible to a `reap_idle` that
    /// loaded a cutoff >= this stamp (board 11653).
    fn next_prep_seq(daemon: &Daemon) -> u64 {
        daemon.migrations.prep_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// cladefs: migration `migration`'s staging directory at `staged`, open: the one open, or
    /// opened now, counted as its files are written.
    fn staging_dir(
        daemon: &Daemon,
        migration: u64,
        staged: &Path,
    ) -> std::io::Result<local_cell::HostDir> {
        let mut open = daemon.migrations.staging.lock().unwrap();
        if let Some((_, dir)) = open.get(&migration) {
            return Ok(dir.clone());
        }
        let dir = local_cell::HostDir::new_on(daemon.host.local(), staged)?;
        let seq = next_prep_seq(daemon);
        open.insert(migration, (seq, dir.clone()));
        Ok(dir)
    }

    /// The host's ephemeral cells' directory, for a peer: `FAILED_PRECONDITION` if it keeps none.
    fn host(daemon: &Daemon) -> Result<Arc<ephemeral_host::Host>, Status> {
        ephemeral_host::host_on(&daemon.host).map_err(|_| {
            Status::failed_precondition("no ephemeral cells here (CLADEFSD_EPHEMERAL)")
        })
    }

    /// The journal's failure, for a peer.
    fn journal(err: anyhow::Error) -> Status {
        status("the journal", err)
    }

    /// A cell a migration is taking here, held while one request of its migrations is served, so
    /// that each sees the journal entry and staging directory as the one before left them (board
    /// 5732). Also acquired by `cells::delete_alone` (before `hold_alone`) to serialize ephemeral
    /// deletion and retirement against `target::prepare` for the same child ID (review 331
    /// #1953/#1957).
    pub(crate) struct Taking {
        daemon: Arc<Daemon>,
        child: CellId,
        held: Option<tokio::sync::OwnedMutexGuard<()>>,
    }

    /// Holds `child` ([`Taking`]), once no other request of its migrations is served.
    pub(crate) async fn taking(daemon: &Arc<Daemon>, child: CellId) -> Taking {
        let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
        Taking { daemon: Arc::clone(daemon), child, held: Some(lock.lock_owned().await) }
    }

    /// Like [`taking`], aborting promptly with `ECONNABORTED` when the RPC caller disconnects
    /// (`cladefs_core::caller::until_gone`) and cleaning up the per-cell map entry on cancellation
    /// (board 16427, review 765).
    pub(crate) async fn taking_cancelable(
        daemon: &Arc<Daemon>,
        child: CellId,
    ) -> Result<Taking, Errno> {
        // Declare `guard` before `lock` so `lock` (and its `lock_owned` future) drops before
        // `Taking::drop` checks `Arc::strong_count == 1` on cancellation.
        let mut guard = Taking { daemon: Arc::clone(daemon), child, held: None };
        let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
        let held =
            cladefs_core::caller::until_gone(lock.lock_owned()).await.ok_or(Errno::ECONNABORTED)?;
        guard.held = Some(held);
        Ok(guard)
    }

    /// Holds `child` ([`Taking`]) unless `daemon` is draining or begins draining while waiting
    /// (board 15769): cleans up the per-cell lock entry on early exit or cancellation.
    pub(super) async fn taking_unless_draining(
        daemon: &Arc<Daemon>,
        child: CellId,
    ) -> Option<Taking> {
        if crate::drain::draining(daemon) {
            return None;
        }
        // Declare `guard` before `lock` so `lock` (and its `lock_owned` future) drops before
        // `Taking::drop` checks `Arc::strong_count == 1` on early exit or cancellation.
        let mut guard = Taking { daemon: Arc::clone(daemon), child, held: None };
        let lock = daemon.migrations.taking.lock().unwrap().entry(child).or_default().clone();
        tokio::select! {
            biased;
            () = crate::drain::started(daemon) => None,
            held = lock.lock_owned() => {
                if crate::drain::draining(daemon) {
                    drop(held);
                    return None;
                }
                guard.held = Some(held);
                Some(guard)
            }
        }
    }

    impl Drop for Taking {
        fn drop(&mut self) {
            self.held = None;
            // Its lock gone unless another request holds it, or waits for it.
            let mut taking = self.daemon.migrations.taking.lock().unwrap();
            if taking.get(&self.child).is_some_and(|lock| Arc::strong_count(lock) == 1) {
                taking.remove(&self.child);
            }
        }
    }

    /// Checks `migration`'s receiving entry under an already-held [`Taking`] lock, refusing a
    /// stale entry prepared by an earlier daemon instance (review 466 #2958).
    async fn receiving_held(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        migration: u64,
    ) -> Result<Option<Entry>, Status> {
        // As the request served before this one left it.
        let Some(entry) = host.receiving(migration).await.map_err(journal)? else {
            return Ok(None);
        };
        if !daemon.migrations.prepared.lock().unwrap().contains_key(&migration) {
            log::warn!("cladefsd: migration {migration:x} prepared by a daemon before: given up");
            refuse(
                daemon,
                host,
                &entry,
                Errno::EAGAIN,
                "migration prepared by an earlier daemon instance",
            )
            .await?;
            return Ok(None);
        }
        Ok(Some(entry))
    }

    /// The entry of the cell migration `migration` is taking here, held ([`Taking`]), if one is.
    /// One a daemon before this one prepared it gives up (`prepared`), its start having failed
    /// to, its disk failing.
    async fn held(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        migration: u64,
    ) -> Result<Option<(Taking, Entry)>, Status> {
        let Some(entry) = host.receiving(migration).await.map_err(journal)? else {
            return Ok(None);
        };
        let taking = taking(daemon, entry.child).await;
        if daemon.migrations.is_retiring(entry.child) {
            return Err(Status::unavailable(format!(
                "retiring {}'s previous reference is still in flight",
                entry.child
            )));
        }
        let Some(entry) = receiving_held(daemon, host, migration).await? else {
            return Ok(None);
        };
        Ok(Some((taking, entry)))
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NotePurpose {
        FinishAccepted,
        Release,
    }

    /// Notes, durably, the cell migration `migration`, accepted, took as taken (caller holds
    /// `taking(child)`): returns `(taken, from_receiving)` where `from_receiving` is true when the
    /// journal entry still named `Migrating::Receiving { id: migration }`.
    /// - Returns `Ok(None)` if the cell departed, moved to another migration, or was already
    ///   promoted to bucket-backed on disk (`host_ephemeral == Ok(false)`).
    /// - For [`NotePurpose::FinishAccepted`], returns `Err(Status::unavailable)` if the cell's
    ///   description is unreadable/missing/corrupt (review 358 #2115) or carries an unresolved
    ///   outgoing hand-over `MARKER` (review 357 #2109), deferring acknowledgement until the cell
    ///   is readable and onward ownership resolves.
    /// - For [`NotePurpose::Release`], when the journal entry is already `migrating == None`
    ///   (`!from_receiving`), returns `Ok(None)` immediately without reading the cell description
    ///   or onward `MARKER` so the already-acknowledged source's `accepted/<migration>` record is
    ///   cleaned up immediately even when an onward marker or store is present or unreadable
    ///   (review 358 #2116, review 359 #2120); a still-`Receiving` entry still verifies metadata
    ///   and defers with `UNAVAILABLE` if it cannot be finalized safely.
    async fn note_taken_held(
        daemon: &Daemon,
        host: &ephemeral_host::Host,
        child: CellId,
        migration: u64,
        purpose: NotePurpose,
    ) -> Result<Option<(Entry, bool)>, Status> {
        let Some(entry) = host.entry(child).await.map_err(journal)? else {
            daemon.migrations.clear_verified_accepted(migration, child);
            return Ok(None);
        };
        let from_receiving = match entry.migrating {
            // For `Release` on an already-finalized `migrating == None` entry, the source
            // already received `Ok(true)` and retired: return `Ok(None)` immediately without
            // reading the cell description or onward `MARKER` (even if corrupt/unreadable) so
            // `release` cleans up `accepted/<migration>` instead of leaking it (review 358
            // #2116, review 359 #2120).
            None if purpose == NotePurpose::Release => return Ok(None),
            None => false,
            Some(Migrating::Receiving { id, .. }) if id == migration => true,
            Some(Migrating::Receiving { .. }) | Some(Migrating::HandedOver { .. }) => {
                daemon.migrations.clear_verified_accepted(migration, child);
                return Ok(None);
            }
        };
        // Check description kind and outgoing hand-over `MARKER` first so promoted/departed or
        // marked cells avoid scanning live segments unnecessarily.
        let path_for_check = entry.path.clone();
        let local_for_check = Arc::clone(daemon.host.local());
        enum EphemeralKind {
            Ephemeral { unmade: bool, cell: Option<CellId> },
            Promoted,
        }
        let kind = host_fs::blocking_async(move || -> Result<EphemeralKind, Status> {
            match local_cell::host_ephemeral(&path_for_check) {
                Ok(true) => {
                    // An unanswered outgoing `hand_over_on` leaves a durable `MARKER` on disk
                    // even while `entry.migrating` is still `None`. Defer with `UNAVAILABLE` so
                    // the original source does not retire while onward ownership (and any staged
                    // `Head::promoting`) is unresolved (review 355 #2092, review 357 #2109).
                    if super::marker_at(&path_for_check)
                        .map_err(|errno| status("checking outgoing hand-over marker", errno))?
                        .is_some()
                    {
                        return Err(Status::unavailable(format!(
                            "cell {child} has an unresolved outgoing hand-over marker"
                        )));
                    }
                    let unmade = local_cell::unmade_host_on(&local_for_check, &path_for_check)
                        .map_err(|err| {
                            Status::unavailable(format!(
                                "checking cell {child} at {}: {err:#}",
                                path_for_check.display()
                            ))
                        })?;
                    let cell = local_cell::host_cell(&path_for_check).ok();
                    Ok(EphemeralKind::Ephemeral { unmade, cell })
                }
                Ok(false) => match local_cell::host_cell(&path_for_check) {
                    Ok(id) if id == child => Ok(EphemeralKind::Promoted),
                    Ok(other) => Err(Status::unavailable(format!(
                        "bucket-backed cell at {} is {other}, not {child}",
                        path_for_check.display()
                    ))),
                    Err(err) => Err(Status::unavailable(format!(
                        "reading promoted cell {child} id at {}: {err:#}",
                        path_for_check.display()
                    ))),
                },
                Err(err) => Err(Status::unavailable(format!(
                    "reading cell {child} description at {}: {err:#}",
                    path_for_check.display()
                ))),
            }
        })
        .await?;
        match kind {
            EphemeralKind::Promoted => {
                daemon.migrations.clear_verified_accepted(migration, child);
                return Ok(None);
            }
            EphemeralKind::Ephemeral { unmade, cell } => {
                // Review 402 #2456: once this daemon has verified `(migration, child)` on disk
                // and finalized its journal entry, reuse that verification on subsequent
                // `finish_accepted` retries so large cells do not repeatedly re-scan every live
                // byte past the source's fixed RPC deadline.
                let reuse_verified = !from_receiving
                    && purpose == NotePurpose::FinishAccepted
                    && daemon.migrations.is_verified_accepted(migration, child)
                    && !unmade
                    && cell == Some(entry.child);
                if !reuse_verified {
                    if !from_receiving && daemon.migrations.is_verified_accepted(migration, child) {
                        daemon.migrations.clear_verified_accepted(migration, child);
                    }
                    match host.verify_held(&entry).await {
                        Ok(None) => {}
                        Ok(Some(reason)) => {
                            return Err(Status::unavailable(format!(
                                "cell {child} at {} is not validly held: {reason}",
                                entry.path.display()
                            )));
                        }
                        Err(err) => {
                            return Err(Status::unavailable(format!(
                                "verifying cell {child} at {}: {err:#}",
                                entry.path.display()
                            )));
                        }
                    }
                }
            }
        }
        let taken = Entry { migrating: None, ..entry };
        host.note(&taken).await.map_err(|err| status("noting the cell", err))?;
        daemon.migrations.note_verified_accepted(migration, child);
        Ok(Some((taken, from_receiving)))
    }

    /// Notes migration `migration` heard of now (board 5734, board 11653). Never revives a
    /// migration already marked `Retiring` (review 333 #1979).
    fn heard(daemon: &Daemon, migration: u64) {
        let mut heard = daemon.migrations.heard.lock().unwrap();
        if matches!(heard.get(&migration), Some(super::Heard::Retiring)) {
            return;
        }
        let seq = next_prep_seq(daemon);
        heard.insert(migration, super::Heard::Active { seq, at: Instant::now() });
    }

    /// Marks `migration` active when prepared (fresh or re-prepared) on this daemon.
    fn heard_prepared(daemon: &Daemon, migration: u64) {
        let seq = next_prep_seq(daemon);
        daemon
            .migrations
            .heard
            .lock()
            .unwrap()
            .insert(migration, super::Heard::Active { seq, at: Instant::now() });
    }

    /// Marks `migration` committed to refusal/retirement under `heard` and clears its `prepared`
    /// and cached `staging` handles so concurrent `renew`, `file`, and re-prepare requests cannot
    /// revive it or reuse a forgotten staging footprint (review 330 #1955, review 333 #1979,
    /// review 334 #1986).
    fn mark_retiring(daemon: &Daemon, migration: u64) {
        daemon.migrations.prepared.lock().unwrap().remove(&migration);
        daemon.migrations.staging.lock().unwrap().remove(&migration);
        daemon.migrations.heard.lock().unwrap().insert(migration, super::Heard::Retiring);
    }

    /// Runs `work`, a request's, to its end however its asker goes: a request cancelled leaves
    /// none of its steps half taken, each its bucket calls bounded.
    async fn to_the_end<T: Send + 'static>(
        daemon: &Daemon,
        work: impl std::future::Future<Output = Result<T, Status>> + Send + 'static,
    ) -> Result<T, Status> {
        let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host)
            .map_err(|err| status("its runtime", err))?;
        let tracked = daemon.peers_work.track();
        // cladefs: in the call's trace context, the parent of its spans (board 8569), and tracked
        // in `peers_work` so SIGTERM drain waits for detached target migrations (board 5380,
        // review 460 #2922).
        let done = runtime
            .spawn(bucket_cell::trace::Parent::current().around(async move {
                let _tracked = tracked;
                work.await
            }))
            .await;
        done.unwrap_or_else(|err| Err(status("serving it", err)))
    }

    /// The directories ephemeral cells migrated to this host may go in: the managed disk pool's
    /// cell roots (`[[disks]]`).
    fn cells_roots(daemon: &Daemon) -> Result<Vec<PathBuf>, String> {
        let pool = daemon
            .disk_pool()
            .ok_or_else(|| "no managed disks configured for migrated cells".to_owned())?;
        let roots = pool.cell_roots();
        if roots.is_empty() {
            return Err("no managed disks configured for migrated cells".into());
        }
        Ok(roots)
    }

    /// The longest name of a migrated cell's directory, `NAME_MAX` less what its staging adds:
    /// `.`, `.migrating-` and a migration's ID in hexadecimal.
    const NAME_MOST: usize = 255 - 1 - ".migrating-".len() - 16;

    /// The path in `root`, a directory of migrated cells, a peer's `to` names, if it names one:
    /// a name directly in `root`, `root` as it resolves, then `/` and a name neither empty, nor
    /// beginning with `.` (as `.`, `..` and every staging do), nor holding a `/` or a NUL, nor
    /// longer than [`NAME_MOST`] (board 8447). A peer's paths are untrusted (AGENTS.md, Trust
    /// boundaries): one relative, through `..`, deeper, of `root` by another path (a link to it),
    /// or `root` itself, names none, which every use of `to` checks here, never by itself.
    fn cell_path(root: &Path, to: &str) -> Option<PathBuf> {
        let name = to.strip_prefix(root.to_str()?)?.strip_prefix('/')?;
        let normal = !name.is_empty()
            && !name.starts_with('.')
            && !name.contains(['/', '\0'])
            && name.len() <= NAME_MOST;
        normal.then(|| root.join(name))
    }

    /// Checks `to` against any of the configured `CLADEFSD_EPHEMERAL_CELLS` JBOD roots.
    fn cell_path_in_roots(roots: &[PathBuf], to: &str) -> Option<PathBuf> {
        roots.iter().find_map(|root| cell_path(root, to))
    }

    /// A migration's prepare, decoded, its request checked once, where it enters (AGENTS.md, Trust
    /// boundaries), before anything is noted, made or opened: the source's formats this host's
    /// (board 8455), its bucket this host's (board 8443), and where its cell goes a new name in
    /// the allowed directory (board 8447).
    pub(crate) struct Prepare {
        migration: u64,
        child: CellId,
        origin: Origin,
        bucket: String,
        path: PathBuf,
        epoch: u64,
    }

    impl Prepare {
        /// `request` decoded: `FAILED_PRECONDITION` if its formats are not this host's, an older
        /// source's naming none among them, or its bucket is not this host's, or it requests a
        /// bucket-backed migration, or this host takes no ephemeral migrations; `INVALID_ARGUMENT`
        /// if its `to` names no allowed new cell path.
        pub(crate) async fn decode(
            daemon: &Daemon,
            request: MigratePrepareRequest,
        ) -> Result<Self, Status> {
            #[allow(deprecated)]
            let MigratePrepareRequest {
                migration,
                tenant,
                cell,
                parent_tenant,
                parent_cell,
                at,
                parent_epoch,
                bucket,
                to,
                epoch,
                formats: _,
                versions,
                bucket_backed,
                site,
                streaming_migrate_file,
            } = request;
            if bucket_backed {
                return Err(Status::failed_precondition(
                    "MigratePrepare serves ephemeral cells only; move bucket-backed cells through \
                     the bucket: SyncCell on source, CreateCell + PlaceCell on target, PUT \
                     /snapshot/load, then DropCell on source",
                ));
            }
            if !streaming_migrate_file {
                return Err(Status::failed_precondition(format!(
                    "migration {migration:x}: source does not support streaming MigrateFile \
                     (older build): refused"
                )));
            }
            crate::peers::check_site(&site).map_err(Status::invalid_argument)?;
            if site != crate::peers::site_on(daemon) {
                return Err(Status::failed_precondition(format!(
                    "migration {migration:x}: source site {site:?} is not this host's: live \
                     migration is intra-site only"
                )));
            }
            crate::peers::check_migration_formats(migration, versions)?;
            // Never echoed: the host's bucket's URL is no peer's to learn (board 8437).
            if cladefs_core::host_cell::host_bucket_url_on(&daemon.host).as_deref()
                != Some(bucket.as_str())
            {
                return Err(Status::failed_precondition(format!(
                    "migration {migration:x}: its bucket is not this host's"
                )));
            }
            if parent_cell == 0 {
                return Err(Status::invalid_argument(format!(
                    "migration {migration:x}: ephemeral prepare names no parent cell"
                )));
            }
            let child = CellId { tenant, id: cell };
            let path = if to.is_empty() {
                // Reuse the already-chosen destination path on idempotent retries of `Prepare`
                // so a multi-disk `pick_disk()` never changes the path between retries.
                let existing = match ephemeral_host::host_on(&daemon.host) {
                    Ok(host) => host
                        .entry(child)
                        .await
                        .map_err(|err| status("reading ephemeral host entry", err))?
                        .filter(|e| {
                            matches!(e.migrating, Some(Migrating::Receiving { id, .. }) if id == migration)
                        })
                        .map(|e| e.path),
                    // Ephemeral host is not configured; fall through to normal target path
                    // allocation (`take` will fail cleanly below).
                    Err(_) => None,
                };
                if let Some(existing) = existing {
                    existing
                } else {
                    let pool = daemon.disk_pool().ok_or_else(|| {
                        Status::failed_precondition(
                            "no managed disks configured for incoming migrations",
                        )
                    })?;
                    host_fs::blocking_async(|| -> Result<PathBuf, Status> {
                        let disk = pool.pick_disk().map_err(|_| {
                            Status::resource_exhausted(format!(
                                "migration {migration:x}: no writable disk with spare space"
                            ))
                        })?;
                        crate::disks::DiskPool::ensure_tenant_dir(&disk, tenant).map_err(
                            |errno| {
                                Status::internal(format!(
                                    "migration {migration:x}: creating tenant dir: {errno}"
                                ))
                            },
                        )?;
                        Ok(crate::disks::DiskPool::cell_path(&disk, child))
                    })
                    .await?
                }
            } else {
                let roots = cells_roots(daemon).map_err(Status::failed_precondition)?;
                cell_path_in_roots(&roots, &to).ok_or_else(|| {
                    let shown =
                        roots.iter().map(|r| r.display().to_string()).collect::<Vec<_>>().join(":");
                    Status::invalid_argument(format!(
                        "migration {migration:x}: {to:?} is no new name in {shown}"
                    ))
                })?
            };
            let parent = CellId { tenant: parent_tenant, id: parent_cell };
            let origin = Origin { parent, at, epoch: parent_epoch };
            Ok(Prepare { migration, child, origin, bucket, path, epoch })
        }
    }

    /// Prepares the migration `request` names: the cell noted, then its reference written here
    /// before anything is taken, then its staging directory made. Returns this host's incarnation
    /// and the token of its take of it. Asked again, it prepares again, each step as it did,
    /// answering the same. An older migration of the cell it is taking, never accepted, it gives
    /// up first; a migration older than the one it takes, by the cell's epoch, it refuses
    /// (`ABORTED`, board 5732).
    pub(crate) async fn prepare(
        daemon: &Arc<Daemon>,
        request: MigratePrepareRequest,
    ) -> Result<(u64, u64), Status> {
        let prepare = Prepare::decode(daemon, request).await?;
        to_the_end(daemon, take(Arc::clone(daemon), prepare)).await
    }

    async fn take(daemon: Arc<Daemon>, prepare: Prepare) -> Result<(u64, u64), Status> {
        let host = host(&daemon)?;
        let Prepare { migration, child, origin, bucket, path, epoch } = prepare;
        // The bucket its reference goes in, this host's, opened before anything is noted: a
        // failure after the note left an entry (board 8443).
        let opened = cladefs_core::host_cell::bucket_loaded_on(&daemon.host, &bucket)
            .await
            .map_err(|err| status("its bucket", err))?;
        let _taking = taking(&daemon, child).await;
        if daemon.migrations.is_retiring(child) {
            return Err(Status::unavailable(format!(
                "retiring {child}'s previous reference is still in flight"
            )));
        }
        if daemon.migrations.is_ref_tainted(child, origin, &bucket) {
            // Taint is permanent for this daemon incarnation (board 15836): return
            // `FailedPrecondition` (-> `ENOTSUP`, non-retryable by `unanswered()`) so source
            // `prepare` and callers fail fast and pick another host instead of livelocking on
            // `Unavailable` / `ENOTCONN` (board 13812).
            return Err(Status::failed_precondition(format!(
                "previous reference DELETE for {child} had an ambiguous outcome on this host"
            )));
        }
        if bucket_cell::buggify_fault!("migration::target_prepare_err", 0.10) {
            return Err(Status::unavailable("buggify: target prepare unavailable"));
        }
        // Its source has its answer: asked again, late.
        if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
            return Err(Status::already_exists(format!("migration {migration:x} accepted")));
        }
        // Another cell's migration going to the same path: the later rename would fail, or find
        // the other cell there.
        let entries = host.entries().await.map_err(journal)?;
        if let Some(other) = entries
            .iter()
            .find(|other| other.path == path && other.child != child && other.receiving().is_some())
        {
            return Err(Status::already_exists(format!(
                "{} is where a migration of cell {} goes",
                path.display(),
                other.child
            )));
        }
        let found = entries.into_iter().find(|found| found.child == child);
        let prepared = |id: &u64| daemon.migrations.prepared.lock().unwrap().contains_key(id);
        let mut superseded = None;
        let token = match found.as_ref().map(|found| (found, &found.migrating)) {
            None => None,
            // Asked again, its path another: no retry of it, which names what it named.
            Some((found, Some(Migrating::Receiving { id, .. })))
                if *id == migration && found.path != path =>
            {
                return Err(Status::failed_precondition(format!(
                    "migration {migration:x} goes to {}",
                    found.path.display()
                )));
            }
            Some((_, Some(Migrating::Receiving { id, token })))
                if *id == migration && prepared(id) =>
            {
                Some(*token)
            }
            // Prepared by a daemon before this one, whose staging it trusts not: taken afresh.
            Some((found, Some(Migrating::Receiving { id, .. }))) if *id == migration => {
                host.drop_moved(found).await.map_err(journal)?;
                None
            }
            Some((found, Some(Migrating::Receiving { id: older, .. }))) if found.epoch < epoch => {
                // If the older migration was already durably accepted on this host (e.g.
                // `host.accept` succeeded and `host.note(&taken)` failed before retry), never
                // supersede or delete its moved cell directory (board 15088): release our per-cell
                // lock so `finish_accepted` -> `noted_taken` can finish noting it taken without
                // self-deadlocking, then refuse the superseding prepare.
                if host.accepted(*older).await.map_err(journal)? {
                    let older = *older;
                    drop(_taking);
                    finish_accepted(&daemon, &host, older).await?;
                    return Err(Status::already_exists(format!(
                        "cell {child} is here (migration {older:x} accepted)"
                    )));
                }
                log::info!("cladefsd: migration {older:x} of {child} superseded by {migration:x}");
                mark_retiring(&daemon, *older);
                let older_id = *older;
                let older_path = found.path.clone();
                let older_staged = staging(&older_path, older_id);
                // When `supersede` runs `retire` (different origin/bucket), `retire`'s background
                // worker finishes `forget` + `note_incoming_superseded` + `drop_staged` while
                // holding `RetiringChildGuard` BEFORE signaling completion, so neither a later
                // `take` failure nor a post-unlink `sync_dir` failure can strand waiters (review
                // 477 #3018, review 479 #3031, review 482 #3040). Only the same-origin shortcut
                // (`retired_now == false`) defers cleanup until `host.note` overwrites the entry.
                let retired_now = supersede(&daemon, &host, found, origin, &bucket).await?;
                if !retired_now {
                    superseded = Some((older_id, older_path, older_staged));
                }
                None
            }
            Some((found, Some(Migrating::Receiving { id: newer, .. }))) => {
                return Err(Status::aborted(format!(
                    "migration {migration:x} of {child}, of epoch {epoch}, is older than \
                     {newer:x}, of epoch {}",
                    found.epoch
                )));
            }
            // Handed over from here, coming back before its letting go finished: finished first.
            Some((found, Some(Migrating::HandedOver { .. }))) => {
                super::let_go(&daemon, &host, found).await.map_err(|err| {
                    Status::unavailable(format!("cell {child} is being let go here: {err}"))
                })?;
                None
            }
            // Noted, but held here no more: its letting go stopped part way, its disk failing
            // (board 5721). Only retire automatically once its directory is actually gone AND no
            // unreleased acceptance record still names `found.child` (review 339 #2020, review 394
            // #2393) so a preserved acceptance entry with a missing directory is never retired or
            // replaced before the source's retry is answered.
            Some((found, None))
                if !host_fs::aio::exists(&found.path).await.map_err(|err| {
                    status(format_args!("a stat of {}", found.path.display()), err)
                })? && !host.has_accepted_for(found.child).await.map_err(journal)?
                    && matches!(host.holds(found).await, Ok(false)) =>
            {
                log::info!("cladefsd: {child} noted here, held not: its entry retired");
                retire(&daemon, &host, found, RetireKind::Stale).await?;
                None
            }
            Some((_, None)) => return Err(Status::already_exists(format!("cell {child} is here"))),
        };
        // Re-check taint after any superseding/stale `retire` above: if that retirement suffered
        // an ambiguous retried DELETE on a shared `(child, origin.parent, origin.at, bucket)` key
        // (e.g. differing only in `origin.epoch`) and still returned `Ok(())`, refuse to reuse the
        // tainted bucket reference key (review 477 #3011).
        if daemon.migrations.is_ref_tainted(child, origin, &bucket) {
            // Taint is permanent for this daemon incarnation (board 15836): return
            // `FailedPrecondition` (-> `ENOTSUP`, non-retryable by `unanswered()`) so source
            // `prepare` and callers fail fast and pick another host instead of livelocking on
            // `Unavailable` / `ENOTCONN` (board 13812).
            return Err(Status::failed_precondition(format!(
                "previous reference DELETE for {child} had an ambiguous outcome on this host"
            )));
        }
        // Reserve `child` across the managed disk pool and check every managed disk (in addition
        // to `path`) so a replacement migration cannot be prepared on another disk while an
        // existing or partially deleted (`store.deleted`) directory for `child` still exists on
        // this host (review 337 #2005).
        let _pool_reserved = if token.is_none()
            && let Some(pool) = daemon.disk_pool()
        {
            Some(pool.reserve_cell(child).map_err(|_| {
                Status::already_exists(format!("cell {child} is being created on this host"))
            })?)
        } else {
            None
        };
        if token.is_none()
            && let Some(pool) = daemon.disk_pool()
            && let Some(existing) = host_fs::blocking_async(|| pool.find_cell(child))
                .await
                .map_err(|errno| status(format_args!("finding existing cell {child}"), errno))?
        {
            return Err(Status::already_exists(format!("{} is there", existing.display())));
        }
        // Anything there, a link to nowhere among them, which the rename would replace.
        if token.is_none()
            && host_fs::blocking_async(|| match host_fs::symlink_metadata(&path) {
                Ok(_) => Ok(true),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(err),
            })
            .await
            .map_err(|err| status(format_args!("a stat of {}", path.display()), err))?
        {
            return Err(Status::already_exists(format!("{} is there", path.display())));
        }
        let token =
            token.unwrap_or_else(|| node_local::sim_random_u64().unwrap_or_else(rand::random) | 1);
        let migrating = Some(Migrating::Receiving { id: migration, token });
        let entry = Entry { child, origin, path, bucket, epoch, migrating };
        host.note(&entry).await.map_err(|err| status("noting the cell", err))?;
        heard_prepared(&daemon, migration);
        // The older migration's files dropped once no entry names it: dropped part way, a staging
        // an entry names is one a retry of its migration may take for whole (board 5721).
        if let Some((older_id, _older_path, older)) = superseded {
            forget(&daemon, older_id);
            daemon.migrations.note_incoming_superseded(child, older_id);
            if let Err(err) =
                host_fs::blocking_async(|| drop_staged(daemon.host.local(), &older)).await
            {
                log::warn!("cladefsd: dropping {}, superseded: {err}", older.display());
            }
        }
        // Record `migration` as the active/latest incoming operation as soon as its `Receiving`
        // journal entry is durable so any failure during bucket referral or staging creation
        // publishes this migration's failure rather than being masked by an older outcome
        // (review 354 #2087).
        daemon.migrations.note_incoming_preparing(migration, child);
        let incarnation = host.incarnation();
        let referring =
            bucket_cell::lifecycle::refer_ephemeral(&*opened, origin, incarnation, child);
        let failed = match tokio::time::timeout(BUCKET_BOUND, referring).await {
            Ok(Ok(())) => None,
            Ok(Err(err)) => Some(status("its reference", err)),
            // Timed out: the failure said, as the others are.
            Err(_) => Some(Status::unavailable(format!("referring to {origin:?} timed out"))),
        };
        if let Some(failed) = failed {
            // Referred or not: given up, its reference retired, or, that timing out too, left to
            // the reaping of migrations idle too long.
            refuse(&daemon, &host, &entry, Errno::EAGAIN, failed.message()).await?;
            return Err(failed);
        }
        // Staged afresh but by this daemon: what a daemon before it staged, it may have lost part
        // of, unsynced, at its host's restart (board 5721).
        // Failing, given up, its entry and reference with it: kept, the migration waited for its
        // reaping (board 8443).
        let staged = staging(&entry.path, migration);
        let already_prepared = prepared(&migration);
        let staging = host_fs::blocking_async(|| {
            if !already_prepared {
                drop_staged(daemon.host.local(), &staged)?;
            }
            // In the directory of migrated cells, there already: no directory above it made.
            host_fs::create_dir(&staged).or_else(|err| match err.kind() {
                std::io::ErrorKind::AlreadyExists if host_fs::is_dir(&staged)? => Ok(()),
                _ => Err(err),
            })
        })
        .await;
        if let Err(err) = staging {
            refuse(&daemon, &host, &entry, Errno::EIO, &format!("staging failed: {err}")).await?;
            return Err(status("staging", err));
        }
        let seq = next_prep_seq(&daemon);
        daemon.migrations.prepared.lock().unwrap().insert(migration, seq);
        log::info!(
            "cladefsd: migration {migration:x} of {child} prepared, to {}",
            entry.path.display()
        );
        Ok((incarnation, token))
    }

    /// Gives up the older migration of `found`, never accepted, for one of `origin` in `bucket`:
    /// its cell, if taken into place, and its reference, unless the newer one's is the same;
    /// returns `true` when `retire` ran and durably removed `found`'s journal entry (so the caller
    /// must publish supersession and drop staging immediately, review 477 #3018), or `false` when
    /// the same-origin shortcut kept `found`'s entry until `host.note` overwrites it.
    async fn supersede(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        found: &Entry,
        origin: Origin,
        bucket: &str,
    ) -> Result<bool, Status> {
        host.drop_moved(found).await.map_err(journal)?;
        if (found.origin, found.bucket.as_str()) != (origin, bucket) {
            retire(daemon, host, found, RetireKind::Supersede).await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Why [`retire`] is retiring `entry`, determining what detached background completion must
    /// publish if the RPC caller timed out at [`BUCKET_BOUND`] (review 473 #2987).
    #[derive(Clone, Copy)]
    enum RetireKind {
        Refuse,
        Supersede,
        Stale,
    }

    /// RAII guard clearing `retiring_children` once a background `host.retire` and any detached
    /// cleanup finish (board 15836, review 473 #2986).
    struct RetiringChildGuard {
        daemon: Arc<Daemon>,
        child: CellId,
    }

    impl Drop for RetiringChildGuard {
        fn drop(&mut self) {
            self.daemon.migrations.retiring_children.lock().unwrap().remove(&self.child);
        }
    }

    /// Retires `entry`'s reference, then the entry, waiting up to [`BUCKET_BOUND`] for the RPC
    /// caller: if `BUCKET_BOUND` expires while the bucket `DELETE` is still in flight, returns
    /// `UNAVAILABLE` promptly while keeping the `host.retire` task running in the background and
    /// fencing `entry.child` in `retiring_children` until the DELETE and any detached cleanup
    /// complete (board 15836, review 467 #2965, review 473 #2985-#2987).
    ///
    /// If `host.retire` fails ambiguously (or is interrupted by daemon drain),
    /// `(child, origin.parent, origin.at, bucket)` (matching `layout::ephemeral_reference`, which
    /// omits `origin.epoch`) is permanently marked in `tainted_refs` so this daemon refuses to
    /// reuse that bucket reference key on any subsequent `Prepare` while still allowing journal
    /// cleanup.
    async fn retire(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        entry: &Entry,
        kind: RetireKind,
    ) -> Result<(), Status> {
        let child = entry.child;
        let ref_key = (child, entry.origin.parent, entry.origin.at, entry.bucket.clone());
        {
            let mut retiring = daemon.migrations.retiring_children.lock().unwrap();
            if !retiring.insert(child) {
                return Err(Status::unavailable(format!(
                    "retiring {child}'s previous reference is still in flight"
                )));
            }
        }
        let guard = RetiringChildGuard { daemon: Arc::clone(daemon), child };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let daemon_bg = Arc::clone(daemon);
        let host_bg = Arc::clone(host);
        let entry_bg = entry.clone();
        let _bg = daemon.spawn(async move {
            // Keep `_guard` alive across BOTH remote DELETE, local journal forget, AND any
            // detached staging cleanup / outcome publication so a retry cannot recreate the
            // staging directory before cleanup finishes (review 473 #2986).
            let _guard = guard;
            // Track per-attempt remote DELETE ambiguity separately from local journal cleanup:
            // - Any failed/retried remote DELETE (even if a later retry returns `Ok(())`) or
            //   daemon drain interrupting remote DELETE permanently taints `ref_key` (review 477
            //   #3011).
            // - A clean first-attempt remote DELETE followed by a local journal error does NOT
            //   taint `ref_key`, allowing local cleanup to be retried after disk recovery (review
            //   477 #3017).
            let ambiguous = std::sync::atomic::AtomicBool::new(false);
            let remote = tokio::select! {
                biased;
                () = crate::drain::started(&daemon_bg) => {
                    daemon_bg.migrations.tainted_refs.lock().unwrap().insert(ref_key);
                    return;
                }
                res = host_bg.retire_reference_tracked(&entry_bg, &ambiguous) => res,
            };
            if remote.is_err() || ambiguous.load(std::sync::atomic::Ordering::Acquire) {
                daemon_bg.migrations.tainted_refs.lock().unwrap().insert(ref_key);
            }
            let remote_ok = remote.is_ok();
            let retired = match remote {
                Ok(()) => host_bg.forget(entry_bg.child).await,
                Err(err) => Err(err),
            };
            let entry_gone = retired.is_ok()
                || (remote_ok && matches!(host_bg.entry(entry_bg.child).await, Ok(None)));
            // For `RetireKind::Supersede`, complete supersession bookkeeping and drop staging
            // BEFORE signaling `tx.send` (while still holding `_guard`) whenever the old journal
            // entry is confirmed absent—even if `sync_dir` failed after unlink—eliminating any
            // handoff race between the worker and `Prepare` (review 482 #3040).
            let superseded_cleaned = entry_gone
                && matches!(kind, RetireKind::Supersede)
                && if let Some((migration, _)) = entry_bg.receiving() {
                    forget(&daemon_bg, migration);
                    daemon_bg.migrations.note_incoming_superseded(child, migration);
                    let staged = staging(&entry_bg.path, migration);
                    if let Err(err) =
                        host_fs::blocking_async(|| drop_staged(daemon_bg.host.local(), &staged))
                            .await
                    {
                        log::warn!("cladefsd: dropping {}, superseded: {err}", staged.display());
                    }
                    true
                } else {
                    false
                };
            let caller_dropped = tx.send(retired).is_err();
            if caller_dropped
                && entry_gone
                && !superseded_cleaned
                && let Some((migration, _)) = entry_bg.receiving()
            {
                // The caller already timed out before a non-superseding retirement completed and
                // the journal entry is gone: clean up the orphaned staging directory while still
                // holding `_guard` (review 473 #2986, review 479 #3031).
                let staged = staging(&entry_bg.path, migration);
                let _ =
                    host_fs::blocking_async(|| drop_staged(daemon_bg.host.local(), &staged)).await;
            }
        });
        match tokio::time::timeout(BUCKET_BOUND, rx).await {
            Ok(Ok(retired)) => retired.map_err(|err| status("retiring its reference", err)),
            Ok(Err(_)) => Err(Status::unavailable(format!(
                "retiring {child}'s reference was interrupted by daemon drain"
            ))),
            Err(_) => Err(Status::unavailable(format!("retiring {child}'s reference timed out"))),
        }
    }

    /// Streams chunks from a client-streaming `MigrateFile` RPC into their migration's staging
    /// directory (hotbed question 710). Reads each chunk outside `taking` so a slow/stalled sender
    /// never deadlocks `MigrateAbort`, `MigrateHandOver`, or `reap`, while running every chunk's
    /// disk write through [`file`] (`taking` + `to_the_end`).
    pub(crate) async fn file_stream(
        daemon: &Arc<Daemon>,
        mut stream: tonic::Streaming<MigrateFileRequest>,
    ) -> Result<(), Status> {
        let mut first_migration: Option<u64> = None;
        while let Some(request) = stream.message().await? {
            match first_migration {
                Some(expected) if expected != request.migration => {
                    return Err(Status::invalid_argument(format!(
                        "MigrateFile stream changed migration from {expected:x} to {:x}",
                        request.migration
                    )));
                }
                None => first_migration = Some(request.migration),
                Some(_) => {}
            }
            file(daemon, request).await?;
        }
        if first_migration.is_none() {
            return Err(Status::invalid_argument("empty MigrateFile stream"));
        }
        Ok(())
    }

    /// Writes the piece of a file `request` carries into its migration's staging directory. It
    /// waits its turn for the cell as its asker does, a request given up on before its turn holding
    /// nothing, its piece let go of (Codex's review, hotbed review 86: waiting detached, a peer's
    /// requests given up on piled up behind a stalled write, their pieces with them); its turn
    /// come, it runs to its end however its asker goes, holding the cell until written: its source
    /// giving up on it at its bound (board 8577) dropped the request, and the cell's hold, while
    /// its write went on off the runtime, the next request, a hand-over's last copy of the file
    /// among them, overtaking it (hotbed review 83).
    pub(crate) async fn file(
        daemon: &Arc<Daemon>,
        request: MigrateFileRequest,
    ) -> Result<(), Status> {
        if wedged() {
            std::future::pending::<()>().await;
        }
        let migration = request.migration;
        let Ok(host) = ephemeral_host::host_on(&daemon.host) else {
            return Err(Status::not_found(format!("no migration {migration:x}")));
        };
        let Some(entry) = host.receiving(migration).await.map_err(journal)? else {
            return Err(Status::not_found(format!("no migration {migration:x}")));
        };
        // Only the cell-lock wait is cancellable; once `taking` is held, both stale-entry
        // retirement (`refuse` -> bucket reference DELETE) and the disk write run to completion
        // inside `to_the_end` while owning `taking` and `peers_work` (review 466 #2958).
        let taking = taking(daemon, entry.child).await;
        if daemon.migrations.is_retiring(entry.child) {
            return Err(Status::unavailable(format!(
                "retiring {}'s previous reference is still in flight",
                entry.child
            )));
        }
        let daemon_moved = Arc::clone(daemon);
        to_the_end(daemon, async move {
            let Some(entry) = receiving_held(&daemon_moved, &host, migration).await? else {
                drop(taking);
                return Err(Status::not_found(format!("no migration {migration:x}")));
            };
            write_held_path(daemon_moved, taking, entry.path, request).await
        })
        .await
    }

    /// Writes the piece of a file `request` carries into the staging directory for `path`, its
    /// cell held, `_taking`, until written.
    async fn write_held_path(
        daemon: Arc<Daemon>,
        _taking: Taking,
        path: PathBuf,
        request: MigrateFileRequest,
    ) -> Result<(), Status> {
        let migration = request.migration;
        heard(&daemon, migration);
        let staged = staging(&path, migration);
        let written = crate::run::off_the_runtime(move || {
            // Dropped, as the migration was given up as this request came: not made again.
            let staged_there = host_fs::is_dir(&staged)
                .map_err(|err| status(format_args!("a stat of {}", staged.display()), err))?;
            if !staged_there {
                return Err(Status::not_found(format!("migration {migration:x} given up")));
            }
            let dir =
                staging_dir(&daemon, migration, &staged).map_err(|err| status("staging", err))?;
            write(&dir, request)
        });
        written.await.map_err(|err| status("writing", err))?
    }

    /// Whether this target is wedged, taking a file's piece and never answering, as a stalled disk
    /// or a lock leaves its handler (failpoint `migration::file_unanswered`): its source's bound
    /// ends the wait (board 8577's tests).
    fn wedged() -> bool {
        fail::fail_point!("migration::file_unanswered", |_| true);
        false
    }

    /// Maximum length of a single data file (segment or extent) accepted during migration
    /// (board 9316).
    const MAX_DATA_FILE_BYTES: u64 = 1 << 30;

    /// Maximum length of a metadata file (`store`, `start`, markers) accepted by `target::write`
    /// (board 9316; `hand_over` and `local_cell` further enforce `DESCRIPTION_MOST` = 64 KiB).
    const MAX_METADATA_FILE_BYTES: u64 = 1 << 20;

    /// Maximum total bytes staged by a single migration (board 9316).
    const MAX_MIGRATION_BYTES: u64 = 64 << 30;

    /// Per-file length limit for `path` in a migration staging directory, by its format role
    /// (board 9316).
    fn max_file_len(path: &str) -> u64 {
        if path == "local-checkpoint" {
            local_cell::MAX_LOCAL_CHECKPOINT_BYTES
        } else if path.starts_with("logs/") {
            local_cell::MAX_LOG_BYTES
        } else if path == local_cell::DESCRIPTION
            || path == "start"
            || path == "unmade"
            // Written by builds before shared volumes went (board 14527), which none reads.
            || path == "attached-bases"
            || path == "ancestry"
            || path.starts_with("public-")
        {
            MAX_METADATA_FILE_BYTES
        } else {
            MAX_DATA_FILE_BYTES
        }
    }

    /// Writes the piece of a file `request` carries into `staging`, its migration's staging
    /// directory: what it adds to the disk admitted by the disk governor first (board 8451),
    /// `RESOURCE_EXHAUSTED` if it has no room, and counted in the directory's footprint as it is
    /// written: its bytes, and the length it gives the file, holes and all. Refuses per-file and
    /// total lengths past their protocol bounds where they enter (board 9316).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn write(staging: &local_cell::HostDir, request: MigrateFileRequest) -> Result<(), Status> {
        use local_cell::{Dir as _, File as _};
        fail::fail_point!("migration::writing");
        let MigrateFileRequest { migration, path, offset, bytes, len, holes } = request;
        let staged = staging.path();
        if path
            .split('/')
            .next()
            .is_some_and(|first| [MARKER, MARKER_STAGED, "store.deleted"].contains(&first))
        {
            return Err(Status::invalid_argument(format!(
                "{path:?} uses a reserved daemon control name"
            )));
        }
        // A directory, empty or not, its path ending with `/`.
        let left = || Status::invalid_argument(format!("{path:?} leaves the cell"));
        if let Some(dir) = path.strip_suffix('/') {
            within(staged, dir).ok_or_else(left)?;
            if offset != 0 || len != 0 || !bytes.is_empty() || !holes.is_empty() {
                return Err(Status::invalid_argument(format!("{path:?}: directory has file data")));
            }
            return made_dirs(staging, dir).map_err(|err| status(&path, err));
        }
        within(staged, &path).ok_or_else(left)?;
        let limit = max_file_len(&path);
        // Direct writes, including the last byte of a sparse file, round up to DIRECT_BLOCK.
        let end = offset.checked_add(bytes.len() as u64);
        let valid_len = len <= limit
            && len
                .checked_next_multiple_of(bucket_cell::direct::DIRECT_BLOCK)
                .is_some_and(|end| end <= i64::MAX as u64);
        if !valid_len || bytes.len() > PIECE || end.is_none_or(|end| end > len) {
            return Err(Status::invalid_argument(format!(
                "{path:?}: offset {offset} or len {len} out of range (limit {limit})"
            )));
        }
        if holes.len() > HOLES_MOST {
            return Err(Status::invalid_argument(format!("{path:?}: too many holes")));
        }
        // Validate the whole list before making directories, changing bytes, or punching a hole.
        for hole in &holes {
            if hole.len == 0 || hole.offset.checked_add(hole.len).is_none_or(|end| end > len) {
                return Err(Status::invalid_argument(format!(
                    "{path:?}: hole at {} of length {} outside {len} bytes or empty",
                    hole.offset, hole.len
                )));
            }
        }
        let failed = |err: std::io::Error| status(&path, err);
        if let Some((dir, _)) = path.rsplit_once('/') {
            made_dirs(staging, dir).map_err(failed)?;
        }
        // The file staged so far, if any: a file not there yet is made once admitted.
        let file = match staging.open(&path, false) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            opened => Some(opened.map_err(failed)?),
        };
        let size = file.as_ref().map_or(Ok(0), |file| file.size()).map_err(failed)?;
        // Staged longer than `len` (e.g. a direct write's `set_len` failed on its last unaligned
        // block, or a delayed EOF piece from a timed-out send extended the file past the retry's
        // length): truncate in place rather than unlinking so any already-acknowledged prefix
        // `0..offset` of the active retry stays intact (board 16186, board 16208).
        if let Some(existing) = file.as_ref()
            && size > len
        {
            existing.truncate(len).map_err(failed)?;
        }
        // Account for both tail growth past `size` and newly written interior blocks in reopened
        // or hole-punched sparse segments whose `FileLen::len < FileLen::size` (review 705 #4377).
        let grows = match file.as_ref() {
            Some(existing) => existing.write_charge(offset, bytes.len() as u64, len),
            None => len,
        };
        if staging
            .footprint()
            .bytes()
            .checked_add(grows)
            .is_none_or(|total| total > MAX_MIGRATION_BYTES)
        {
            return Err(Status::invalid_argument(format!(
                "{path:?}: total staged bytes past limit {MAX_MIGRATION_BYTES}"
            )));
        }
        let admitted = staging.footprint().admit(bytes.len() as u64, grows);
        let _pledge = admitted.map_err(|full| {
            Status::resource_exhausted(format!(
                "migration {migration:x}: {path:?}: no room on the disk: {full}"
            ))
        })?;
        let file = match file {
            Some(file) => file,
            None => staging.create(&path, false).map_err(failed)?,
        };
        if !bytes.is_empty() {
            file.write_at(&bytes, offset).map_err(failed)?;
            count(&COUNTS.taken_bytes, bytes.len() as u64);
        }
        // Its length, past its last data a hole, which its holes' punching gives back.
        if let Some(last) = len.checked_sub(1)
            && len > file.size().map_err(failed)?
        {
            file.write_at(&[0], last).map_err(failed)?;
        }
        for Range { offset, len } in holes {
            file.punch(offset, len).map_err(failed)?;
        }
        Ok(())
    }

    /// cladefs: makes the directory `dir` of `staging` and those it is in, those there already
    /// left as they are, each counted in its footprint as it is made.
    fn made_dirs(staging: &local_cell::HostDir, dir: &str) -> std::io::Result<()> {
        use local_cell::Dir as _;
        let mut at = String::new();
        for name in dir.split('/') {
            if !at.is_empty() {
                at.push('/');
            }
            at.push_str(name);
            match staging.create_dir(&at) {
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => made?,
            }
        }
        Ok(())
    }

    /// Takes the migration `request` names over, or refuses it, as the module's docs say.
    pub(crate) async fn hand_over(
        daemon: &Arc<Daemon>,
        request: MigrateHandOverRequest,
    ) -> Result<bool, Status> {
        to_the_end(daemon, take_over(Arc::clone(daemon), request)).await
    }

    async fn take_over(
        daemon: Arc<Daemon>,
        request: MigrateHandOverRequest,
    ) -> Result<bool, Status> {
        #[allow(deprecated)]
        let MigrateHandOverRequest {
            migration,
            incarnation,
            files,
            token,
            placement_token,
            bucket_backed,
        } = request;
        if bucket_backed {
            return Err(Status::failed_precondition(
                "MigrateHandOver serves ephemeral cells only; move bucket-backed cells through the \
                 bucket: SyncCell on source, CreateCell + PlaceCell on target, PUT /snapshot/load, \
                 then DropCell on source",
            ));
        }
        if placement_token.is_some() {
            return Err(Status::invalid_argument(
                "placement_token is not supported; MigrateHandOver serves ephemeral cells only",
            ));
        }
        let host = ephemeral_host::host_on(&daemon.host).map_err(|_| {
            Status::failed_precondition("ephemeral migrations require CLADEFSD_EPHEMERAL")
        })?;
        // Asked of another incarnation of this host's, which alone knows the migration: this one,
        // its disk lost since, can say neither yes nor no (specs/ephemeral).
        if incarnation != host.incarnation() {
            return Err(Status::failed_precondition(format!(
                "migration {migration:x} asked of incarnation {incarnation:x}, this host's {:x}",
                host.incarnation()
            )));
        }
        if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
            finish_accepted(&daemon, &host, migration).await?;
            return Ok(true);
        }
        let Some((_taking, entry)) = held(&daemon, &host, migration).await? else {
            // An overlapping hand-over may have durably accepted the cell and cleared `Receiving`
            // while we waited for the per-cell lock: recheck durable acceptance so we never reply
            // `false` (refused) after acceptance (review 273 #1512).
            if host
                .accepted(migration)
                .await
                .map_err(|err| status("reading its acceptance", err))?
            {
                finish_accepted(&daemon, &host, migration).await?;
                return Ok(true);
            }
            log::warn!("cladefsd: refusing migration {migration:x}: not taking it");
            return Ok(false);
        };
        heard(&daemon, migration);
        // Serialize target directory rename, bucket reference, durable acceptance, and cleanup
        // against control mutations (`DropCell`, `DeleteCell`, `PlaceCell`, `Open`, `Promote`) on
        // the same managed path (review 323 #1893). Lock order: `taking` -> `cells::hold_cell_alone`.
        let _cell_hold = crate::cells::hold_cell_alone(&daemon, &entry.path)
            .await
            .map_err(|errno| status("holding the cell directory", errno))?;
        let staged = staging(&entry.path, migration);
        // Taken into place before, what followed failing: what is left of taking it, as asking
        // again finishes it (board 5721). A failure reading it says neither: answered so, asked
        // again later. Its files read whole for their CRCs off the runtime's workers, as all of
        // the hand-over's disk work is (board 5378).
        let checked = {
            let (entry, staged) = (entry.clone(), staged.clone());
            off(move || {
                let staged_there = host_fs::exists(&staged)
                    .map_err(|err| status("a stat of the cell staged", err))?;
                let moved_before = !staged_there
                    && host_fs::exists(&entry.path)
                        .map_err(|err| status("a stat of the cell taken", err))?;
                let lacking = match entry.receiving() {
                    Some((_, taken)) if taken != token => {
                        Some(format!("it names token {token:x}, of another take of it"))
                    }
                    // Review 397 #2427, review 400 #2445, review 402 #2454: a pre-acceptance retry
                    // after rename must verify both that every listed file matches its length/CRC
                    // (`lacking`) AND that no file on disk was omitted from `files` (`extra_files`,
                    // matching `!moved_before`'s `prune_extra_files`), before full keyed
                    // verification below.
                    _ if moved_before => match lacking(&entry.path, &files) {
                        Some(lacking) => Some(lacking),
                        None => extra_files(&entry.path, &files)
                            .map_err(|err| status("checking moved files", err))?,
                    },
                    _ => match lacking(&staged, &files) {
                        Some(lacking) => Some(lacking),
                        // Remove any staged segments reaped on the source after an earlier round
                        // (board 5376), plus any unlisted control files, BEFORE validating the
                        // staged cell so a manifest omitting a required file (e.g.
                        // `local-checkpoint` or a live segment) cannot pass validation and be
                        // renamed into place gutted (board 8455, board 15294, review 273 #1511).
                        // Transient prune I/O errors return a retryable error preserving staging
                        // rather than refusing and discarding the transfer (review 273 #1516).
                        None => {
                            prune_extra_files(&staged, &files)
                                .map_err(|err| status("pruning staged files", err))?;
                            None
                        }
                    },
                };
                Ok((moved_before, lacking))
            })
        };
        let (moved_before, mut lacking) = checked.await?;
        if lacking.is_none() {
            let verify_path = if moved_before { &entry.path } else { &staged };
            lacking = ephemeral_host::verify_dir_on(&daemon.host, verify_path, &entry)
                .await
                .map_err(|err| status("verifying the cell", err))?;
        }
        if let Some(lacking) = lacking {
            log::warn!("cladefsd: refusing migration {migration:x}: {lacking}");
            mark_retiring(&daemon, migration);
            refuse(&daemon, &host, &entry, Errno::EAGAIN, &format!("hand-over refused: {lacking}"))
                .await?;
            return Ok(false);
        }
        let into = entry.path.clone();
        let into_for_move = into.clone();
        // Its staging directory closed before it goes into place, its footprint the cell's.
        // Rename precedes `host.accept` without writing a target-side `migrating` file because
        // prior builds' post-accept recovery (`retire_if_stale` / `noted_taken`) neither removes
        // target markers nor renames `staged` (and retires accepted cells absent from `entry.path`,
        // review 319 #1849); under normal `CLADEFSD_EPHEMERAL` config prior builds clean up
        // unaccepted `Receiving` directories via `retire_stale -> drop_moved` at boot before
        // serving, while this build also refuses open/promote/delete/place without a non-migrating
        // journal entry (board 15089, review 323 #1893-#1895).
        daemon.migrations.staging.lock().unwrap().remove(&migration);
        let moved = move || -> std::io::Result<()> {
            if !moved_before {
                sync_tree(&staged)?;
                host_fs::rename(&staged, &into_for_move)?;
            }
            host_fs::File::open(into_for_move.parent().unwrap_or(Path::new(".")))?.sync_all()
        };
        off(move || moved().map_err(|err| status("taking the cell", err))).await?;
        cladefs_core::faults::crashpoint!("migration::renamed");
        // Its reference written again before it is accepted (`targetRefersFirst`): a restart since
        // its prepare may have retired it, its entry's removal failing after (board 5721).
        let taken = Entry { migrating: None, ..entry };
        let bucket = cladefs_core::host_cell::bucket_loaded_on(&daemon.host, &taken.bucket)
            .await
            .map_err(|err| status("its bucket", err))?;
        let (origin, child) = (taken.origin, taken.child);
        let referring =
            bucket_cell::lifecycle::refer_ephemeral(&*bucket, origin, host.incarnation(), child);
        match tokio::time::timeout(BUCKET_BOUND, referring).await {
            Ok(referred) => referred.map_err(|err| status("its reference", err))?,
            Err(_) => {
                return Err(Status::unavailable(format!("referring to {origin:?} timed out")));
            }
        }
        let incarnation = host.incarnation();
        fail::fail_point!("migration::accepting");
        host.accept(migration, taken.child)
            .await
            .map_err(|err| status("remembering it accepted", err))?;
        // Once acceptance is durable, clear renewable state immediately so a post-accept
        // noting or promotion-transfer failure cannot leave `renew` succeeding (review 337
        // #2010).
        daemon.migrations.prepared.lock().unwrap().remove(&migration);
        daemon.migrations.heard.lock().unwrap().remove(&migration);
        fail::fail_point!("migration::noting_taken", |_| {
            Err(status("noting the cell", "failpoint migration::noting_taken"))
        });
        if bucket_cell::buggify_fault!("migration::noting_taken_err", 0.10) {
            return Err(status("noting the cell", "buggify: migration::noting_taken"));
        }
        host.note(&taken).await.map_err(|err| status("noting the cell", err))?;
        daemon.migrations.note_verified_accepted(migration, taken.child);
        // Transfer any staged `Head::promoting` ownership ONLY AFTER `host.accept` succeeds so a
        // refused or failed acceptance never leaves the destination owning a live source cell's
        // staged head; retries after a post-accept timeout finish transfer in the `accepted_before`
        // branch above (board 15127 #1272, board 15163 / review 246 finding 1318).
        let transferring = bucket_cell::lifecycle::transfer_promotion(&*bucket, child, incarnation);
        match tokio::time::timeout(BUCKET_BOUND, transferring).await {
            Ok(transferred) => {
                transferred.map_err(|err| status("transferring staged promotion", err))?
            }
            Err(_) => {
                return Err(Status::unavailable(format!(
                    "transferring staged promotion for {child} timed out"
                )));
            }
        }
        complete_accepted(&daemon, migration, child, Some(into), true, true);
        Ok(true)
    }

    /// Post-acceptance completion shared by `take_over`, `finish_accepted`, and
    /// `refuse`-already-accepted (board 15206, review 352 #2072, review 354 #2086, review 355
    /// #2093): registers `register_path` in the disk pool when provided, clears target-side
    /// migration staging state, and records acceptance. Only updates the cell-wide
    /// `WaitEphemeralHandOver(cell, 0)` outcome when `update_cell_outcome` is true and the
    /// migration is explicitly proved current (`was_active`, `latest == migration`, or
    /// `from_receiving`).
    fn complete_accepted(
        daemon: &Daemon,
        migration: u64,
        child: CellId,
        register_path: Option<PathBuf>,
        update_cell_outcome: bool,
        from_receiving: bool,
    ) {
        if let (Some(pool), Some(path)) = (daemon.disk_pool(), register_path) {
            pool.register_cell(child, path);
        }
        forget(daemon, migration);
        daemon.migrations.note_incoming_accepted(
            migration,
            child,
            update_cell_outcome,
            from_receiving,
        );
    }

    /// Removes any files in `staged` not named in `files`: segments pre-copied in an earlier round
    /// and later reaped on the source before hand-over (board 5376), plus any unlisted control
    /// files (board 11530). Walks `staged` directly without skipping daemon marker names.
    fn prune_extra_files(staged: &Path, files: &[FileDigest]) -> std::io::Result<()> {
        let keep: HashSet<&str> = files.iter().map(|digest| digest.path.as_str()).collect();
        prune_dir(staged, "", &keep)
    }

    /// Read-only counterpart of [`prune_extra_files`] for post-rename retries (`moved_before`,
    /// review 402 #2454): returns the first file present in `dir` that is not listed in `files`,
    /// ensuring an incomplete manifest omitting `local-checkpoint` or a live segment cannot skip
    /// source CRC comparison against the destination directory.
    fn extra_files(dir: &Path, files: &[FileDigest]) -> std::io::Result<Option<String>> {
        let keep: HashSet<&str> = files.iter().map(|digest| digest.path.as_str()).collect();
        find_extra_in_dir(dir, "", &keep)
    }

    fn find_extra_in_dir(
        dir: &Path,
        prefix: &str,
        keep: &HashSet<&str>,
    ) -> std::io::Result<Option<String>> {
        for entry in host_fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let relative =
                if prefix.is_empty() { name.into_owned() } else { format!("{prefix}/{name}") };
            if entry.file_type()?.is_dir() {
                if let Some(extra) = find_extra_in_dir(&path, &relative, keep)? {
                    return Ok(Some(extra));
                }
            } else if !keep.contains(relative.as_str()) {
                return Ok(Some(format!(
                    "destination holds {relative:?} which is omitted from the hand-over manifest"
                )));
            }
        }
        Ok(None)
    }

    /// Completes durable acceptance finalization for a migration already recorded accepted in
    /// `host`'s journal (board 5721, board 15163, review 273 #1512, board 15206, review 354
    /// #2086, #2088, review 355 #2092, #2093).
    async fn finish_accepted(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        migration: u64,
    ) -> Result<(), Status> {
        finish_accepted_with_hook(daemon, host, migration, || std::future::ready(())).await
    }

    async fn finish_accepted_with_hook<F, Fut>(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        migration: u64,
        after_read_accepted: F,
    ) -> Result<(), Status>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        // Accepted before: what is left of noting it so, as asking again finishes it (board
        // 5721): its acceptance made durable again, and the cell noted taken. A failure past
        // the acceptance's writing left it there but not for good; answered yes at once, a
        // crash then lost it, and its entry, its cell's source having let the cell go.
        let Some(child) = host.accepted_cell(migration).await.map_err(journal)? else {
            forget(daemon, migration);
            return Ok(());
        };
        after_read_accepted().await;
        // Hold `taking(child)` across acceptance revalidation, `note_taken_held`,
        // `transfer_promotion`, and `complete_accepted`. Because `release`, `hand_over_on`,
        // `abort_on`, `migrate_on`, `promote::promote_on`, and `cells::delete_alone` all acquire
        // `taking(child)` before mutating acceptance, the journal, `MARKER`, staged promotion, or
        // `DiskPool`, this prevents duplicate hand-overs from recreating released acceptance
        // (review 358 #2119) and serializes against outgoing hand-over, promotion retirement, and
        // deletion (review 354 #2088, review 357 #2108) while never failing `EBUSY` on a live
        // guest writer (review 355 #2093), never skipping `transfer_promotion` (review 356 #2103),
        // and always durably finalizing a `Receiving` journal entry (review 356 #2104).
        let _taking = taking(daemon, child).await;
        let still_accepted = if !host.accepted(migration).await.map_err(journal)? {
            false
        } else {
            host.accept(migration, child)
                .await
                .map_err(|err| status("remembering it accepted", err))?;
            true
        };
        // Ensure renewable state is cleared even when resuming acceptance after a prior failure
        // (review 337 #2010).
        forget(daemon, migration);
        if !still_accepted {
            return Ok(());
        }
        let Some((taken, from_receiving)) =
            note_taken_held(daemon, host, child, migration, NotePurpose::FinishAccepted).await?
        else {
            complete_accepted(daemon, migration, child, None, false, false);
            return Ok(());
        };
        // Complete staged-promotion ownership transfer while still holding `_taking` so no
        // outgoing hand-over can transfer ownership elsewhere concurrently (board 15163, review
        // 246 #1318, review 354 #2088, review 356 #2103).
        let bucket = cladefs_core::host_cell::bucket_loaded_on(&daemon.host, &taken.bucket)
            .await
            .map_err(|err| status("its bucket", err))?;
        let transferring =
            bucket_cell::lifecycle::transfer_promotion(&*bucket, taken.child, host.incarnation());
        match tokio::time::timeout(BUCKET_BOUND, transferring).await {
            Ok(transferred) => {
                transferred.map_err(|err| status("transferring staged promotion", err))?
            }
            Err(_) => {
                return Err(Status::unavailable(format!(
                    "transferring staged promotion for {} timed out",
                    taken.child
                )));
            }
        }
        complete_accepted(daemon, migration, taken.child, Some(taken.path), true, from_receiving);
        Ok(())
    }

    fn prune_dir(dir: &Path, prefix: &str, keep: &HashSet<&str>) -> std::io::Result<()> {
        for entry in host_fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let relative =
                if prefix.is_empty() { name.into_owned() } else { format!("{prefix}/{name}") };
            if entry.file_type()?.is_dir() {
                prune_dir(&path, &relative, keep)?;
            } else if !keep.contains(relative.as_str()) {
                host_fs::remove_file(&path)?;
            }
        }
        Ok(())
    }

    /// Runs `work`, of the host's disk, off the runtime's workers ([`run::off_the_runtime`]): a
    /// hand-over's reads and syncs held a bucket runtime's worker for as long as a cell's files
    /// took to read whole and sync (board 5378).
    ///
    /// [`run::off_the_runtime`]: super::super::run::off_the_runtime
    async fn off<T: Send + 'static>(
        work: impl FnOnce() -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        crate::run::off_the_runtime(work).await.map_err(|err| status("its disk work", err))?
    }

    /// Gives the migration `request` names up, if this host holds it not yet.
    pub(crate) async fn abort(
        daemon: &Arc<Daemon>,
        request: MigrateAbortRequest,
    ) -> Result<(), Status> {
        to_the_end(daemon, give_up(Arc::clone(daemon), request.migration)).await
    }

    async fn give_up(daemon: Arc<Daemon>, migration: u64) -> Result<(), Status> {
        let Ok(host) = ephemeral_host::host_on(&daemon.host) else { return Ok(()) };
        if host.accepted(migration).await.map_err(|err| status("reading its acceptance", err))? {
            return Ok(());
        }
        // Accepted while this waited its turn: refused not ([`refuse`]).
        let Some((_taking, entry)) = held(&daemon, &host, migration).await? else { return Ok(()) };
        let _cell_hold = crate::cells::hold_cell_alone(&daemon, &entry.path)
            .await
            .map_err(|errno| status("holding the cell directory", errno))?;
        mark_retiring(&daemon, migration);
        refuse(&daemon, &host, &entry, Errno::EAGAIN, "migration aborted by source").await?;
        count(&COUNTS.taken_given_up, 1);
        Ok(())
    }

    /// Gives up the migration taking `entry`'s cell: its cell, if taken into place, then its
    /// entry and reference, then its files. Dropped part way, a staging an entry names is one a
    /// retry of its migration may take for whole, a kept segment's file made again of holes alone
    /// (board 5721).
    ///
    /// A migration this host accepted is never given up, its entry a migration's still, its noting
    /// of the cell taken having failed after it was accepted: the cell taken into place is the one
    /// copy once its source hears so. It is noted taken instead. An abort, or the reaper, waiting
    /// behind that hand-over dropped it (Codex's review, hotbed review 83; board 5372).
    async fn refuse(
        daemon: &Arc<Daemon>,
        host: &Arc<ephemeral_host::Host>,
        entry: &Entry,
        errno: Errno,
        reason: &str,
    ) -> Result<(), Status> {
        if let Some((migration, _)) = entry.receiving() {
            // Mark retiring at the common refusal boundary so no concurrent `renew` can
            // acknowledge a migration once refusal starts (from `prepare`, `held`, `take_over`,
            // `abort`, or `reap_idle`, review 330 #1955, review 331 #1963).
            mark_retiring(daemon, migration);
            if host
                .accepted(migration)
                .await
                .map_err(|err| status("reading its acceptance", err))?
            {
                log::warn!("cladefsd: migration {migration:x} accepted: noted taken, not given up");
                // Its acceptance made durable again first, as a hand-over asked again makes it: its
                // writing may have failed past its rename, before its directory's sync, which a crash
                // then undid, the cell noted taken here while its source, refused, served it again
                // (Codex's review, hotbed review 86).
                host.accept(migration, entry.child)
                    .await
                    .map_err(|err| status("remembering it accepted", err))?;
                // Run the same held-state validation as `finish_accepted` before finalizing the
                // journal entry or publishing a successful `WaitEphemeralHandOver` outcome so idle
                // reaping never finalizes a damaged `Receiving` cell (review 394 #2392).
                match note_taken_held(
                    daemon,
                    host,
                    entry.child,
                    migration,
                    NotePurpose::FinishAccepted,
                )
                .await?
                {
                    Some((taken, from_receiving)) => complete_accepted(
                        daemon,
                        migration,
                        taken.child,
                        Some(taken.path),
                        true,
                        from_receiving,
                    ),
                    None => complete_accepted(daemon, migration, entry.child, None, false, false),
                }
                return Ok(());
            }
            daemon.migrations.clear_verified_accepted(migration, entry.child);
        }
        let retired = async {
            host.drop_moved(entry).await.map_err(journal)?;
            retire(daemon, host, entry, RetireKind::Refuse).await
        }
        .await;
        if let Some((migration, _)) = entry.receiving() {
            forget(daemon, migration);
            if retired.is_ok() {
                let staged = staging(&entry.path, migration);
                if let Err(err) =
                    host_fs::blocking_async(|| drop_staged(daemon.host.local(), &staged)).await
                {
                    log::warn!("cladefsd: dropping {}, refused: {err}", staged.display());
                }
            }
            // Always clear `active` and publish the failure even if `drop_moved` or `retire`
            // failed partway (e.g., `Host::forget` unlinked the entry before `sync_dir` failed),
            // so `WaitEphemeralHandOver` cannot strand waiting forever (review 355 #2094).
            daemon.migrations.note_incoming_failed(
                entry.child,
                migration,
                errno,
                reason.to_owned(),
            );
        }
        retired
    }

    /// Removes the directory `staged`, if there, durably: no crash brings it back. cladefs: as a
    /// cell directory goes (`local_cell::remove_cell_dir`), so that what its files took of the
    /// disk, counted as they were staged, goes with them (board 8451).
    fn drop_staged(local: &Arc<local_cell::Host>, staged: &Path) -> std::io::Result<()> {
        if !host_fs::exists(staged)? {
            return Ok(());
        }
        local_cell::remove_cell_dir_on(local, staged).map_err(std::io::Error::other)
    }

    /// Notes migration `migration` goes on, its source there still: `NOT_FOUND` if this host
    /// takes it no more or has already committed to retiring it (board 5734, review 330 #1955).
    pub(crate) fn renew(daemon: &Daemon, migration: u64) -> Result<(), Status> {
        if ephemeral_host::host_on(&daemon.host).is_err() {
            return Err(Status::not_found(format!("no migration {migration:x}")));
        }
        let mut heard = daemon.migrations.heard.lock().unwrap();
        match heard.get_mut(&migration) {
            Some(super::Heard::Active { at, .. }) => {
                *at = tokio::time::Instant::now();
                Ok(())
            }
            Some(super::Heard::Retiring) | None => {
                Err(Status::not_found(format!("no migration {migration:x}")))
            }
        }
    }

    /// Forgets this host accepted migration `migration`: its source let the cell go, and asks no
    /// more (board 5734). The cell noted taken first, durably ([`note_taken_held`]).
    pub(crate) async fn release(daemon: &Arc<Daemon>, migration: u64) -> Result<(), Status> {
        let Ok(host) = ephemeral_host::host_on(&daemon.host) else { return Ok(()) };
        // Return without unlinking when no acceptance record exists so a premature `Release` never
        // discards an active `Receiving` transfer or races to unlink a concurrent `host.accept`
        // before `host.note(&taken)` runs (review 339 #2024, review 341 #2026), while still
        // syncing `accepted/` so a retried `Release` after a failed directory sync makes any
        // prior unlink durable before acknowledging (review #954 #5476).
        let Some(child) = host.accepted_cell(migration).await.map_err(journal)? else {
            host.sync_accepted().await.map_err(|err| status("syncing accepted directory", err))?;
            return Ok(());
        };
        let _taking = taking(daemon, child).await;
        if !host.accepted(migration).await.map_err(journal)? {
            host.sync_accepted().await.map_err(|err| status("syncing accepted directory", err))?;
            return Ok(());
        }
        // `_taking` serializes against `hand_over_on`, `abort_on`, `migrate_on`,
        // `promote::promote_on`, and `cells::delete_alone` (review 355 #2095, review 357 #2108)
        // while ALWAYS finalizing any matching `Receiving` entry durably before deleting the
        // acceptance record even if a live writer or opening attempt holds `Claim::Writer`
        // (review 356 #2104).
        let _ = note_taken_held(daemon, &host, child, migration, NotePurpose::Release).await?;
        daemon.migrations.clear_verified_accepted(migration, child);
        forget(daemon, migration);
        host.release(migration).await.map_err(|err| status("forgetting it accepted", err))
    }

    /// Gives up, every so often, each migration being taken on `daemon` that it heard nothing of
    /// for `idle` (board 5734; specs/ephemeral, `TargetAbort`): its source crashed,
    /// or the source's abort lost. Heard of for the first time, a migration's wait begins.
    pub(crate) async fn reap(daemon: Arc<Daemon>, idle: Duration) {
        loop {
            tokio::time::sleep((idle / 4).max(Duration::from_millis(250))).await;
            if let Err(err) = reap_idle(&daemon, idle).await {
                log::warn!("cladefsd: giving up migrations idle too long: {err}");
            }
        }
    }

    async fn reap_idle(daemon: &Arc<Daemon>, idle: Duration) -> Result<(), Status> {
        reap_idle_with_hook(daemon, idle, || std::future::ready(())).await
    }

    async fn reap_idle_with_hook<F, Fut>(
        daemon: &Arc<Daemon>,
        idle: Duration,
        before_retain: F,
    ) -> Result<(), Status>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        // Capture `prep_seq` BEFORE snapshotting active ephemeral migrations so any
        // migration inserted concurrently into `prepared`/`staging`/`heard` gets a sequence
        // strictly greater than `cutoff` and can never be pruned by this pass (board 11653).
        let cutoff = daemon.migrations.prep_seq.load(Ordering::Acquire);
        let outcome_ttl = idle.max(Duration::from_secs(60));
        daemon.migrations.incoming.lock().unwrap().prune(outcome_ttl);
        let Ok(host) = ephemeral_host::host_on(&daemon.host) else {
            return Ok(());
        };
        let ephemeral_taken: Vec<u64> = host
            .entries()
            .await
            .map_err(journal)?
            .iter()
            .filter_map(Entry::receiving)
            .map(|(id, _)| id)
            .collect();
        let all_taken: HashSet<u64> = ephemeral_taken.iter().copied().collect();
        before_retain().await;
        // cladefs: what is kept of migrations being taken no more (board 8451, board 11653).
        // Entries stamped after `cutoff` were prepared concurrently and must stay.
        daemon
            .migrations
            .prepared
            .lock()
            .unwrap()
            .retain(|migration, seq| *seq > cutoff || all_taken.contains(migration));
        daemon
            .migrations
            .staging
            .lock()
            .unwrap()
            .retain(|migration, (seq, _)| *seq > cutoff || all_taken.contains(migration));
        let ephemeral_idle: Vec<u64> = {
            let mut heard = daemon.migrations.heard.lock().unwrap();
            heard.retain(|migration, state| match state {
                super::Heard::Active { seq, .. } => *seq > cutoff || all_taken.contains(migration),
                super::Heard::Retiring => all_taken.contains(migration),
            });
            let now = tokio::time::Instant::now();
            // Do not insert `Active` for IDs missing from `heard`: every live migration prepared
            // by this daemon already has an entry in `heard`, whereas an absent ID from the
            // snapshot was either already aborted/completed (must not be resurrected as renewable,
            // review 331 #1962) or left over from a prior daemon instance (`held` refuses it).
            let quiet = |migration: &u64| match heard.get(migration) {
                Some(super::Heard::Active { at, .. }) => now - *at >= idle,
                Some(super::Heard::Retiring) | None => true,
            };
            ephemeral_taken.into_iter().filter(|m| quiet(m)).collect()
        };
        for migration in ephemeral_idle {
            let Some((_taking, entry)) = (match held(daemon, &host, migration).await {
                Ok(found) => found,
                // Review 473 #2988: a child fenced by an in-flight background retirement must not
                // abort the entire reaper sweep; skip it and continue reaping other idle entries.
                Err(err) if err.code() == tonic::Code::Unavailable => {
                    log::debug!(
                        "cladefsd: skipping idle migration {migration:x} while fenced: {}",
                        err.message()
                    );
                    continue;
                }
                Err(err) => return Err(err),
            }) else {
                continue;
            };
            let _cell_hold = crate::cells::hold_cell_alone(daemon, &entry.path)
                .await
                .map_err(|errno| status("holding the cell directory", errno))?;
            // Atomically check whether `migration` was renewed while waiting for `taking` or
            // `hold_cell_alone` (review 326 #1921) and mark it `Retiring` under the `heard` lock
            // before awaiting bucket retirement in `refuse` so no concurrent `renew` can
            // acknowledge it after expiry (review 330 #1955).
            {
                let mut heard = daemon.migrations.heard.lock().unwrap();
                if matches!(
                    heard.get(&migration),
                    Some(super::Heard::Active { at, .. }) if at.elapsed() < idle
                ) {
                    continue;
                }
                heard.insert(migration, super::Heard::Retiring);
            }
            log::warn!(
                "cladefsd: migration {migration:x} of {} idle {idle:?}: given up",
                entry.child
            );
            match refuse(
                daemon,
                &host,
                &entry,
                Errno::ETIMEDOUT,
                &format!("migration {migration:x} idle {idle:?}: given up"),
            )
            .await
            {
                Ok(()) => count(&COUNTS.taken_given_up, 1),
                Err(err) if err.code() == tonic::Code::Unavailable => {
                    log::warn!(
                        "cladefsd: reaping idle migration {migration:x} deferred (unavailable): {}",
                        err.message()
                    );
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// What `staged` lacks of `files`, each of its length, of its CRC if named: the first file it
    /// lacks so, if any. A cell has files: a hand-over naming none names no cell.
    fn lacking(staged: &Path, files: &[FileDigest]) -> Option<String> {
        if files.is_empty() {
            return Some("the hand-over names no file".to_owned());
        }
        files.iter().find_map(|FileDigest { path, len, crc }| {
            let Some(at) = within(staged, path) else {
                return Some(format!("{path:?} leaves the cell"));
            };
            let found = host_fs::metadata(&at).map(|metadata| metadata.len());
            // Unread: said below, with the error.
            if found.as_ref().ok() != Some(len) {
                return Some(format!("{path}: {found:?} bytes, not {len}"));
            }
            // Unread: no CRC, which differs from the one named, said below.
            let found = crc.and_then(|_| crc_of(&at).ok());
            (crc.is_some() && found != *crc).then(|| format!("{path}: CRC {found:?}, not {crc:?}"))
        })
    }

    /// cladefs: the path in `staged` a peer's `path` names, if it names one in it: of names, each
    /// neither empty nor `.` nor `..`, joined by `/` (board 5374). A peer's paths are untrusted
    /// (AGENTS.md, Trust boundaries): an absolute one joined replaced `staged`, and one through
    /// `..` left it, which every use of a peer's path checks here, never by itself.
    fn within(staged: &Path, path: &str) -> Option<PathBuf> {
        let normal = |name: &str| !matches!(name, "" | "." | "..");
        (!path.is_empty() && path.split('/').all(normal)).then(|| staged.join(path))
    }

    /// Syncs every file and directory under `dir`, and it.
    fn sync_tree(dir: &Path) -> std::io::Result<()> {
        for entry in host_fs::read_dir(dir)? {
            let path = entry?.path();
            if host_fs::is_dir(&path)? {
                sync_tree(&path)?;
            } else {
                host_fs::File::open(&path)?.sync_all()?;
            }
        }
        host_fs::File::open(dir)?.sync_all()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Board 5374: a peer's path names a file in the staging directory only as names joined by
        /// `/`; an absolute one, one through `..` or `.`, an empty one or one with an empty name, none.
        #[test]
        fn peers_paths_stay_in_their_staging_directory() {
            let staged = Path::new("/cells/.cell.migrating-1");
            assert_eq!(within(staged, "segments/a.0"), Some(staged.join("segments/a.0")));
            for path in ["", "/etc/passwd", "../x", "a/../../x", "a//b", "./a", "a/.", "a/"] {
                assert_eq!(within(staged, path), None, "{path:?}");
            }
        }

        /// Board 8447: a peer's `to` names a cell's path only as a name directly in the directory
        /// of migrated cells, as its path resolves: an absolute path elsewhere, a relative one, one
        /// through `.` or `..`, deeper, of a name a staging's, or too long, the directory itself, a
        /// path of another directory sharing its name's start, none.
        #[test]
        fn peers_cell_paths_are_new_names_in_the_directory_of_migrated_cells() {
            let root = Path::new("/cells/migrated");
            let longest = "n".repeat(NAME_MOST);
            for name in ["vm1", "a.b", "-x", longest.as_str()] {
                let to = format!("/cells/migrated/{name}");
                assert_eq!(cell_path(root, &to), Some(root.join(name)), "{to:?}");
            }
            let too_long = format!("/cells/migrated/{longest}n");
            for to in [
                "",
                "vm1",
                "cells/migrated/vm1",
                "/cells/migrated",
                "/cells/migrated/",
                "/cells/migrated/.",
                "/cells/migrated/..",
                "/cells/migrated/../x",
                "/cells/migrated/./x",
                "/cells/migrated/a/b",
                "/cells/migrated/a/",
                "/cells/migrated//a",
                "/cells/migrated/.a.migrating-1",
                "/cells/migrated/a\0b",
                "/cells/migratedx",
                "/cells/migrated-other/a",
                "/etc/systemd/system/cladefsd.service.d",
                "//cells/migrated/a",
                too_long.as_str(),
            ] {
                assert_eq!(cell_path(root, to), None, "{to:?}");
            }
        }

        /// Board 8451: what a peer stages is counted in its staging directory's footprint as it is
        /// written, 10,000 files of it, and admitted by the disk governor first: a file whose
        /// length the disk has no room for, a peer's terabyte of holes, refused
        /// (`RESOURCE_EXHAUSTED`) before it is made; dropping the staging gives its count back.
        #[test]
        fn what_peers_stage_is_counted_and_admitted() {
            use bucket_cell::host_disk::GRANULE;
            use tonic::Code;
            let dir = tempfile::tempdir().unwrap();
            let staged = dir.path().join("cell.migrating-1");
            host_fs::create_dir(&staged).unwrap();
            let staging = local_cell::HostDir::new(&staged).unwrap();
            let footprint = staging.footprint().clone();
            let disk = footprint.disk().unwrap().clone();
            let before = disk.cells.bytes();
            let piece = |path: String, len: u64| MigrateFileRequest {
                migration: 1,
                path,
                offset: 0,
                bytes: vec![7; 100],
                len,
                holes: Vec::new(),
            };
            const FILES: u64 = 10_000;
            for file in 0..FILES {
                write(&staging, piece(format!("extents/{file}"), 100)).unwrap();
            }
            // Each file a granule, and its directory.
            assert_eq!(footprint.bytes(), (FILES + 1) * GRANULE);
            assert_eq!(disk.cells.bytes() - before, (FILES + 1) * GRANULE);
            disk.govern(disk.cells.bytes() + (64 << 20), 0, false);
            let refused = write(&staging, piece("huge".into(), 128 << 20)).unwrap_err();
            assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
            assert!(!staged.join("huge").exists(), "a file refused made");
            write(&staging, piece("small".into(), 1 << 20)).unwrap();
            assert_eq!(std::fs::metadata(staged.join("small")).unwrap().len(), 1 << 20);
            disk.govern(u64::MAX, 0, false);
            drop(staging);
            drop_staged(cladefs_core::Host::process().local(), &staged).unwrap();
            assert!(!staged.exists());
            assert_eq!(disk.cells.bytes(), before);
        }

        /// The daemon's environment of a test of a target's prepares, in `dir`: its bucket in
        /// memory, its ephemeral cells' directory, and `dir`, as it resolves, its directory of
        /// migrated cells, which it answers.
        fn target_host(daemon: &Daemon, dir: &Path) -> (Arc<ephemeral_host::Host>, PathBuf) {
            let root = host_fs::canonicalize(dir).unwrap();
            // SAFETY: nextest runs each test in a process of its own, whose other threads don't
            // read the environment yet.
            unsafe {
                std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
                std::env::set_var("CLADEFSD_TOKEN", "1");
            }
            daemon.configure_disks(std::slice::from_ref(&root)).unwrap();
            let _ = cladefs_core::bucket::set_kms_on(
                &daemon.host,
                Arc::new(extent_keys::testing::KnownKms),
            );
            let cells_root = daemon.disk_pool().unwrap().cell_roots().into_iter().next().unwrap();
            (
                futures::executor::block_on(ephemeral_host::open_on(
                    &daemon.host,
                    &cells_root.join("ephemeral"),
                ))
                .unwrap(),
                cells_root,
            )
        }

        /// A prepare of migration `migration` of cell 1/7, of 1/2's segment 3, to `to`, as a
        /// source of this build in this host's bucket asks it.
        fn prepare_of(migration: u64, to: &Path) -> MigratePrepareRequest {
            MigratePrepareRequest {
                migration,
                tenant: 1,
                cell: 7,
                parent_tenant: 1,
                parent_cell: 2,
                at: 3,
                parent_epoch: 1,
                bucket: "memory:///cells".into(),
                to: to.display().to_string(),
                epoch: 1,
                #[allow(deprecated)]
                formats: String::new(),
                versions: Some(crate::peers::current_formats()),
                #[allow(deprecated)]
                bucket_backed: false,
                site: String::new(),
                streaming_migrate_file: true,
            }
        }

        /// Boards 8443, 8447 and 8455: a prepare naming what this host is not is refused before
        /// anything is noted, made or opened: formats not its own, an older build's naming none
        /// among them (`FAILED_PRECONDITION`); a bucket not its own, a `file://` directory not
        /// made by it, nor any of 10,000 others opened (`FAILED_PRECONDITION`); a `to` not a new
        /// name in its directory of migrated cells, a link in it to elsewhere and a path through
        /// a link to it among them (`INVALID_ARGUMENT`), or a name there already, the link to
        /// nowhere among them (`ALREADY_EXISTS`).
        #[test]
        fn prepares_naming_what_this_host_is_not_are_refused_first() {
            use tonic::Code;
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
            std::os::unix::fs::symlink(root.join("nowhere"), root.join("dangling")).unwrap();
            let alias = outside.path().join("alias");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            let listed = |dir: &Path| -> Vec<String> {
                let mut names: Vec<String> = host_fs::read_dir(dir)
                    .unwrap()
                    .map(|found| found.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                names
            };
            let (before, opened) =
                (listed(&root), cladefs_core::host_cell::buckets_opened_on(&daemon.host));
            let refused = |request: MigratePrepareRequest| {
                let prepared = futures::executor::block_on(prepare(&daemon, request));
                prepared.map_err(|status| (status.code(), status.message().to_owned()))
            };
            let cell = root.join("vm");
            let ours = crate::peers::current_formats();
            let other = |versions: Option<crate::peers::proto::Formats>| MigratePrepareRequest {
                versions,
                ..prepare_of(0x11, &cell)
            };
            assert_eq!(
                refused(other(None)),
                Err((
                    Code::FailedPrecondition,
                    "migration 11: the source named no format versions (older build): refused"
                        .to_owned()
                ))
            );
            // Review 868 #5097: an older source that does not advertise streaming `MigrateFile`
            // is refused at `MigratePrepare` before any file transfer begins.
            assert_eq!(
                refused(MigratePrepareRequest {
                    streaming_migrate_file: false,
                    ..prepare_of(0x11, &cell)
                }),
                Err((
                    Code::FailedPrecondition,
                    "migration 11: source does not support streaming MigrateFile (older build): refused"
                        .to_owned()
                ))
            );
            for (versions, family) in [
                (
                    crate::peers::proto::Formats { cell_directory: 15, ..ours },
                    "cell directory version 15",
                ),
                (
                    crate::peers::proto::Formats { cell_records: 99, ..ours },
                    "cell records version 99",
                ),
                (
                    crate::peers::proto::Formats { extent_frame: 2, ..ours },
                    "extent frame version 2",
                ),
                (
                    crate::peers::proto::Formats { bucket_layout: 1, ..ours },
                    "bucket layout version 1",
                ),
            ] {
                let (code, message) = refused(other(Some(versions))).unwrap_err();
                assert_eq!(code, Code::FailedPrecondition, "{family}: {message}");
                assert!(message.contains(family), "{family} not in {message:?}");
            }
            let made = outside.path().join("made");
            let file = format!("file://{}/", made.display());
            let buckets = (0..10_000).map(|bucket| format!("memory:///other{bucket}"));
            for bucket in [file, "memory:///cells/".to_owned()].into_iter().chain(buckets) {
                let request = MigratePrepareRequest { bucket, ..prepare_of(0x13, &cell) };
                assert_eq!(
                    refused(request),
                    Err((
                        Code::FailedPrecondition,
                        "migration 13: its bucket is not this host's".to_owned()
                    ))
                );
            }
            assert!(!made.exists(), "the file bucket's directory made");
            assert_eq!(
                cladefs_core::host_cell::buckets_opened_on(&daemon.host),
                opened,
                "buckets opened"
            );
            let out = outside.path().join("x");
            for to in [
                out.clone(),
                root.clone(),
                root.join("link").join("x"),
                alias.join("x"),
                root.join("a/b"),
                root.join(".vm.migrating-1"),
                root.join("ephemeral").join("cells"),
            ] {
                let message = format!(
                    "migration 15: {:?} is no new name in {}",
                    to.display().to_string(),
                    root.display()
                );
                assert_eq!(
                    refused(prepare_of(0x15, &to)),
                    Err((Code::InvalidArgument, message)),
                    "{}",
                    to.display()
                );
            }
            for name in ["link", "dangling", "ephemeral"] {
                let to = root.join(name);
                assert_eq!(
                    refused(prepare_of(0x17, &to)),
                    Err((Code::AlreadyExists, format!("{} is there", to.display()))),
                    "{name}"
                );
            }
            assert_eq!(
                futures::executor::block_on(host.entries()).unwrap(),
                vec![],
                "nothing noted"
            );
            assert_eq!(listed(&root), before, "nothing made");
            assert_eq!(listed(outside.path()), vec!["alias".to_owned()], "nothing made");
        }

        /// Board 8455: a hand-over naming every file it staged whole is refused if the cell they
        /// make does not open as the cell prepared: a cell directory of another build's format,
        /// its description's first line another, which its first opening would refuse (`ENOTSUP`)
        /// once its source let go of it; and one whose description, of the cell prepared and this
        /// format, is longer than a description is, which the check reads not (board 8455's
        /// review: a staged file's length is the peer's to name). Nothing goes into place, and
        /// what it took goes, its reference and entry with it.
        #[test]
        fn hand_overs_of_cells_that_do_not_open_are_refused() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            // Its writes of a file's pieces run off a runtime's workers.
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let runtime = runtime.unwrap();
            let other = b"cladefs extent store 15\nblock_size 4096\ncell 1/7\n".to_vec();
            let child = CellId { tenant: 1, id: 7 };
            let long = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\npadding {}\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
                "x".repeat(64 << 10)
            );
            for (migration, bytes) in [(0x21, other), (0x23, long.into_bytes())] {
                let len = bytes.len() as u64;
                let cell = root.join("vm");
                let prepared = runtime.block_on(prepare(&daemon, prepare_of(migration, &cell)));
                let (incarnation, token) = prepared.unwrap();
                let staged = staging(&cell, migration);
                assert!(staged.is_dir());
                let crc = Some(extent_frame::crc(&bytes));
                let path = local_cell::DESCRIPTION.to_owned();
                let holes = Vec::new();
                let piece = MigrateFileRequest { migration, path, offset: 0, bytes, len, holes };
                runtime.block_on(file(&daemon, piece)).unwrap();
                let path = local_cell::DESCRIPTION.to_owned();
                let files = vec![FileDigest { path, len, crc }];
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
                let answered = runtime.block_on(hand_over(&daemon, request)).map_err(|s| s.code());
                assert_eq!(answered, Ok(false), "{migration:x}");
                assert!(!cell.exists(), "taken into place");
                assert!(!staged.exists(), "what it took kept");
                assert_eq!(
                    futures::executor::block_on(host.entries()).unwrap(),
                    vec![],
                    "its entry kept"
                );
                assert!(!futures::executor::block_on(host.accepted(migration)).unwrap());
            }
        }

        /// `target::take_over` calls `ephemeral_host::not_its_on` BEFORE `prune_extra_files`: if a
        /// buggy or untrusted peer stages a valid cell (`store` + `local-checkpoint`) and sends a
        /// hand-over whose `files` list omits `local-checkpoint`, `not_its_on` passes on the
        /// pre-pruned directory, `prune_extra_files` deletes `local-checkpoint`, the gutted
        /// unopenable directory is renamed into place, and `hand_over` returns `Ok(true)` so the
        /// source deletes the only live copy.
        #[test]
        fn hand_over_must_validate_after_pruning_unlisted_files() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let migration = 0x25;
            let cell = root.join("vm-gutted");
            let child = CellId { tenant: 1, id: 7 };
            let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
            let (incarnation, token) =
                runtime.block_on(prepare(&daemon, prepare_of(migration, &cell))).unwrap();

            let store_bytes = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            )
            .into_bytes();
            let ckpt_bytes = make_checkpoint_bytes(child, origin);

            for (path, bytes) in [
                (local_cell::DESCRIPTION.to_owned(), store_bytes.clone()),
                (local_cell::LOCAL_CHECKPOINT.to_owned(), ckpt_bytes),
            ] {
                let len = bytes.len() as u64;
                let piece = MigrateFileRequest {
                    migration,
                    path,
                    offset: 0,
                    bytes,
                    len,
                    holes: Vec::new(),
                };
                runtime.block_on(file(&daemon, piece)).unwrap();
            }

            // Omit `local-checkpoint` from the hand-over manifest so `prune_extra_files` deletes
            // it after `not_its_on` has already validated the unpruned staging directory.
            let files = vec![FileDigest {
                path: local_cell::DESCRIPTION.to_owned(),
                len: store_bytes.len() as u64,
                crc: Some(extent_frame::crc(&store_bytes)),
            }];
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
            let answered = runtime.block_on(hand_over(&daemon, request)).map_err(|s| s.code());
            assert_eq!(
                answered,
                Ok(false),
                "hand-over omitting required local-checkpoint must be refused rather than \
                 pruning it after validation and accepting a corrupt cell (local-checkpoint \
                 exists after rename: {})",
                cell.join(local_cell::LOCAL_CHECKPOINT).exists()
            );
            assert!(!cell.exists(), "corrupt cell directory must not be moved into place");
            assert!(!futures::executor::block_on(host.accepted(migration)).unwrap());
        }

        /// A source hand-over must write its durable marker away from the control worker.
        #[test]
        fn hand_overs_write_the_source_marker_on_a_blocking_thread() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (_, root) = target_host(&daemon, dir.path());
            let path = root.join("vm");
            host_fs::create_dir(&path).unwrap();
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let worker = std::thread::current().id();
            let (marking, marked) = std::sync::mpsc::channel();
            // Holding a listener without serving gives the migration a destination without an
            // answer. The caller below stops as soon as the durable marker has been written.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let marker = Marker {
                migration: 0x27,
                peer: listener.local_addr().unwrap().to_string(),
                incarnation: 1,
                token: 1,
            };
            let outgoing = Arc::new(Outgoing::resumed(&daemon, marker).unwrap());
            daemon
                .migrations
                .outgoing
                .lock()
                .unwrap()
                .insert(path.clone(), Underway::Moving(outgoing));
            fail::cfg_callback("migration::marking", move || {
                marking.send(std::thread::current().id()).unwrap();
            })
            .unwrap();
            runtime.block_on(async {
                let hand_over = hand_over_on(&daemon, path.clone());
                let marked = async {
                    loop {
                        if crate::run::off_the_runtime({
                            let path = path.clone();
                            move || marker_at(&path).unwrap().is_some()
                        }).await.unwrap() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                tokio::select! {
                    result = hand_over => panic!("hand-over answered before it reached the peer: {result:?}"),
                    result = tokio::time::timeout(Duration::from_secs(5), marked) => result.unwrap(),
                }
            });
            fail::remove("migration::marking");
            assert_ne!(marked.try_recv().unwrap(), worker);
        }

        /// A malformed hole must refuse the entire piece, even after a valid hole in the list.
        #[test]
        fn invalid_holes_are_refused_before_staged_files_change() {
            use local_cell::{Dir as _, File as _};

            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (_host, root) = target_host(&daemon, dir.path());
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let (migration, cell) = (0x29, root.join("vm"));
            runtime.block_on(prepare(&daemon, prepare_of(migration, &cell))).unwrap();
            let staged = staging(&cell, migration);
            let path = "segments/one";
            let len = 8192;
            let piece = |path: &str, value, holes| MigrateFileRequest {
                migration,
                path: path.to_owned(),
                offset: 0,
                bytes: vec![value; len as usize],
                len,
                holes,
            };
            runtime.block_on(file(&daemon, piece(path, 7, Vec::new()))).unwrap();
            let first = Range { offset: 0, len: 4096 };
            let short = Range { offset: len, len: 1 };
            let excess = vec![first.clone(); HOLES_MOST + 1];
            for holes in [
                vec![first.clone(), short.clone()],
                vec![first.clone(), Range { offset: 1, len: u64::MAX }],
                vec![first.clone(), Range { offset: len - 1, len: 2 }],
                vec![first.clone(), Range { offset: 0, len: 0 }],
                excess,
            ] {
                let refused = runtime.block_on(file(&daemon, piece(path, 9, holes))).unwrap_err();
                assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused:?}");
                let staging = staging_dir(&daemon, migration, &staged).unwrap();
                let mut bytes = vec![0; len as usize];
                let written = staging.open(path, false).unwrap();
                assert_eq!(written.size().unwrap(), len);
                written.read_at(&mut bytes, 0).unwrap();
                assert_eq!(bytes, vec![7; len as usize]);
            }
            let refused =
                runtime.block_on(file(&daemon, piece("new/two", 9, vec![short]))).unwrap_err();
            assert_eq!(refused.code(), tonic::Code::InvalidArgument);
            assert!(!staged.join("new").exists());

            let mut punch = piece(path, 0, vec![Range { offset: 4096, len: 4096 }]);
            punch.bytes.clear();
            runtime.block_on(file(&daemon, punch)).unwrap();
            let staging = staging_dir(&daemon, migration, &staged).unwrap();
            let mut bytes = vec![0; len as usize];
            staging.open(path, false).unwrap().read_at(&mut bytes, 0).unwrap();
            assert_eq!(&bytes[..4096], &[7; 4096]);
            assert_eq!(&bytes[4096..], &[0; 4096]);
        }

        /// The cell 1/7's locks held, by requests of its migrations and those waiting for it.
        fn holders(daemon: &Daemon) -> usize {
            let child = CellId { tenant: 1, id: 7 };
            daemon.migrations.taking.lock().unwrap().get(&child).map_or(0, Arc::strong_count)
        }

        /// Waits until `done` holds, 30 s at most.
        fn until(what: &str, done: impl Fn() -> bool) {
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::yield_now();
            }
        }

        /// Codex's reviews of board 8577 (hotbed reviews 83, 86): a request of a migration's file
        /// its source gave up on at its bound, dropped as its write runs off the runtime, holds the
        /// cell until the write ends: the next request of the migration waits its turn rather than
        /// overtaking it, as a hand-over's last copy of the file would, the late write then landing
        /// in the cell taken over. Requests given up on while they wait their turn hold nothing.
        #[test]
        fn file_requests_given_up_on_hold_the_cell_until_written() {
            use std::sync::Barrier;
            use std::sync::atomic::{AtomicUsize, Ordering};
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (_host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let (migration, cell) = (0x41, root.join("vm"));
            runtime.block_on(prepare(&daemon, prepare_of(migration, &cell))).unwrap();
            let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
            let writes = Arc::new(AtomicUsize::new(0));
            let (entering, releasing) = (entered.clone(), release.clone());
            fail::cfg_callback("migration::writing", move || {
                // The first write held until let go; the others as they come.
                if writes.fetch_add(1, Ordering::SeqCst) == 0 {
                    entering.wait();
                    releasing.wait();
                }
            })
            .unwrap();
            let piece = |path: &str| MigrateFileRequest {
                migration,
                path: path.to_owned(),
                offset: 0,
                bytes: vec![7; 100],
                len: 100,
                holes: Vec::new(),
            };
            let d = Arc::clone(&daemon);
            let req = piece("first");
            let first = runtime.spawn(async move { file(&d, req).await });
            entered.wait();
            first.abort();
            until("the first request, given up on, never ended", || first.is_finished());
            // Requests given up on before their turn hold nothing, their pieces let go of (hotbed
            // review 86): the cell's lock is the first write's alone again.
            let mut waiting = Vec::new();
            for queued in 0..3 {
                let d = Arc::clone(&daemon);
                let req = piece(&format!("waiting{queued}"));
                waiting.push(runtime.spawn(async move { file(&d, req).await }));
                until("a request never waited its turn", || holders(&daemon) == 3 + queued);
            }
            for given_up in &waiting {
                given_up.abort();
            }
            until("requests given up on before their turn wait still", || holders(&daemon) == 2);
            let d = Arc::clone(&daemon);
            let req = piece("second");
            let second = runtime.spawn(async move { file(&d, req).await });
            until("the second neither waited nor ended", || {
                holders(&daemon) == 3 || second.is_finished()
            });
            let overtook = second.is_finished();
            release.wait();
            let second = runtime.block_on(second).unwrap().map_err(|status| status.code());
            fail::remove("migration::writing");
            assert!(!overtook, "the second request overtook the first's write");
            assert_eq!(second, Ok(()));
            let staged = staging(&cell, migration);
            assert_eq!(std::fs::read(staged.join("first")).unwrap(), vec![7; 100]);
        }

        /// Builds real `KnownKms`-wrapped `EphemeralKeys` bytes and matching `Ring` for `child`
        /// (forked from `origin` if `Some`, or standalone if `None`), so keyed verification
        /// (`open_ephemeral_ring` + `LocalCheckpoint::decode_under` + `Parts::of_suffix`) works
        /// end-to-end in unit tests (review 402 #2453).
        fn make_ephemeral_keys(
            child: CellId,
            origin: Option<Origin>,
        ) -> (Vec<u8>, Arc<bucket_cell::keys::Ring>) {
            let kms = extent_keys::testing::KnownKms;
            let kek_secret = extent_frame::Secret::from_bytes(&[0x22u8; 32]);
            let wrapped = futures::executor::block_on(extent_keys::kms::Kms::wrap(
                &kms,
                child.tenant,
                &kek_secret,
            ))
            .unwrap();
            let kek = bucket_cell::keys::Kek { generation: 1, wrapped };
            let dek_secret = extent_frame::Secret::from_bytes(&[0x33u8; 32]);
            let dek =
                bucket_cell::keys::wrap_dek((&kek_secret, kek.generation), child, 1, &dek_secret);
            let inherited = origin
                .map(|o| {
                    let parent_dek = extent_frame::Secret::from_bytes(&[0x44u8; 32]);
                    vec![bucket_cell::keys::wrap_inherited(
                        (&kek_secret, kek.generation),
                        child,
                        o.parent,
                        1,
                        &parent_dek,
                    )]
                })
                .unwrap_or_default();
            let promote = bucket_cell::lifecycle::PromoteKeys {
                owner: 1,
                kek: Some(kek),
                deks: vec![dek],
                inherited,
            };
            let encoded = local_cell::upload::encode_ephemeral_keys_for_test(&promote);
            let ring = bucket_cell::keys::Ring::writing_under(child, dek_secret);
            (encoded, ring)
        }

        /// Encodes a valid, key-authenticated ephemeral `local-checkpoint` whose parent matches
        /// `origin`, for unit tests that stage synthetic ephemeral cell files (board 15174,
        /// review 402 #2453).
        fn make_checkpoint_bytes(child: CellId, origin: Origin) -> Vec<u8> {
            let dir = local_cell::MemDir::new();
            let (encoded_keys, keys) = make_ephemeral_keys(child, Some(origin));
            let state = bucket_cell::State::of(child, bucket_cell::recovery::Extents::new());
            let parent = local_cell::Parent {
                cell: origin.parent,
                version: 1,
                at: origin.at,
                epoch: origin.epoch,
            };
            let checkpoint = local_cell::LocalCheckpoint::fork(parent, &state, encoded_keys);
            let desc = local_cell::Description { block_size: 4096, capacity: 4096, cell: child };
            local_cell::LocalCell::make_ephemeral(
                &dir,
                desc,
                Some("memory:///cells"),
                Some(bucket_cell::cell::Kind::RemovedFxfs),
                &checkpoint,
                keys.encrypting(),
                |_| Ok(()),
            )
            .unwrap();
            dir.files()
                .into_iter()
                .find(|(path, _)| path == local_cell::LOCAL_CHECKPOINT)
                .expect("local-checkpoint written")
                .1
        }

        /// Codex's review of board 8577 (hotbed review 83; board 5372): a migration accepted is
        /// never given up. An abort waiting behind a hand-over that accepts the migration, whose
        /// noting of the cell taken then fails (failpoint `migration::noting_taken`), its entry a
        /// migration's still, gave up the cell taken into place, the one copy once its source heard
        /// the hand-over accepted again. It is noted taken instead, and accepted again.
        #[test]
        fn migrations_accepted_are_never_given_up() {
            use std::sync::Barrier;
            use tonic::Code;
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let (migration, cell) = (0x43, root.join("vm"));
            let prepared = runtime.block_on(prepare(&daemon, prepare_of(migration, &cell)));
            let (incarnation, token) = prepared.unwrap();
            let child = CellId { tenant: 1, id: 7 };
            let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
            let description = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            )
            .into_bytes();
            let (len, crc) = (description.len() as u64, Some(extent_frame::crc(&description)));
            let path = local_cell::DESCRIPTION.to_owned();
            let holes = Vec::new();
            let bytes = description;
            let piece = MigrateFileRequest { migration, path, offset: 0, bytes, len, holes };
            runtime.block_on(file(&daemon, piece)).unwrap();
            let ckpt = make_checkpoint_bytes(child, origin);
            let (ckpt_len, ckpt_crc) = (ckpt.len() as u64, Some(extent_frame::crc(&ckpt)));
            runtime
                .block_on(file(
                    &daemon,
                    MigrateFileRequest {
                        migration,
                        path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                        offset: 0,
                        bytes: ckpt,
                        len: ckpt_len,
                        holes: Vec::new(),
                    },
                ))
                .unwrap();
            let files = vec![
                FileDigest { path: local_cell::DESCRIPTION.to_owned(), len, crc },
                FileDigest {
                    path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                    len: ckpt_len,
                    crc: ckpt_crc,
                },
            ];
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
            let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
            let (entering, releasing) = (entered.clone(), release.clone());
            fail::cfg_callback("migration::accepting", move || {
                entering.wait();
                releasing.wait();
            })
            .unwrap();
            fail::cfg("migration::noting_taken", "1*return").unwrap();
            let d = Arc::clone(&daemon);
            let req = request.clone();
            let handing = runtime.spawn(async move { hand_over(&d, req).await });
            entered.wait();
            let d = Arc::clone(&daemon);
            let aborting =
                runtime.spawn(async move { abort(&d, MigrateAbortRequest { migration }).await });
            until("the abort never waited behind the hand-over", || holders(&daemon) == 3);
            fail::remove("migration::accepting");
            release.wait();
            let handed = runtime.block_on(handing).unwrap().map_err(|status| status.code());
            let aborted = runtime.block_on(aborting).unwrap().map_err(|status| status.code());
            fail::remove("migration::noting_taken");
            assert_eq!(handed, Err(Code::Internal), "its noting of the cell taken failing");
            assert_eq!(aborted, Ok(()));
            assert!(futures::executor::block_on(host.accepted(migration)).unwrap());
            assert!(cell.exists(), "the cell accepted, given up");
            let noted = futures::executor::block_on(host.entry(child)).unwrap();
            assert!(matches!(noted, Some(Entry { migrating: None, .. })), "{noted:?}");
            let again =
                runtime.block_on(hand_over(&daemon, request)).map_err(|status| status.code());
            assert_eq!(again, Ok(true));
            assert!(cell.exists());
        }

        /// A target's acceptance of a migration is checked as `Host::accepted` says, which takes a
        /// failed `stat` of `accepted/<migration>` for no acceptance (`host_fs::exists`, which is
        /// `metadata(path).is_ok()`): a hand-over asked again after its answer was lost is refused,
        /// `Ok(false)`, and its source takes the cell back while this host holds it, two owners.
        /// Its reaper and its start (`refuse`, `retire_if_stale`) drop a cell accepted so, its
        /// source then told it is taken (`noted_taken`): no owner. Each check must fail, not answer.
        #[test]
        fn migrations_accepted_are_never_refused_for_a_stat_that_failed() {
            use std::sync::Barrier;
            use tonic::Code;
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let (migration, cell) = (0x43, root.join("vm"));
            let prepared = runtime.block_on(prepare(&daemon, prepare_of(migration, &cell)));
            let (incarnation, token) = prepared.unwrap();
            let child = CellId { tenant: 1, id: 7 };
            let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
            let description = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            )
            .into_bytes();
            let (len, crc) = (description.len() as u64, Some(extent_frame::crc(&description)));
            let path = local_cell::DESCRIPTION.to_owned();
            let holes = Vec::new();
            let bytes = description;
            let piece = MigrateFileRequest { migration, path, offset: 0, bytes, len, holes };
            runtime.block_on(file(&daemon, piece)).unwrap();
            let ckpt = make_checkpoint_bytes(child, origin);
            let (ckpt_len, ckpt_crc) = (ckpt.len() as u64, Some(extent_frame::crc(&ckpt)));
            runtime
                .block_on(file(
                    &daemon,
                    MigrateFileRequest {
                        migration,
                        path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                        offset: 0,
                        bytes: ckpt,
                        len: ckpt_len,
                        holes: Vec::new(),
                    },
                ))
                .unwrap();
            let files = vec![
                FileDigest { path: local_cell::DESCRIPTION.to_owned(), len, crc },
                FileDigest {
                    path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                    len: ckpt_len,
                    crc: ckpt_crc,
                },
            ];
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
            let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
            let (entering, releasing) = (entered.clone(), release.clone());
            fail::cfg_callback("migration::accepting", move || {
                entering.wait();
                releasing.wait();
            })
            .unwrap();
            fail::cfg("migration::noting_taken", "1*return").unwrap();
            let d = Arc::clone(&daemon);
            let req = request.clone();
            let handing = runtime.spawn(async move { hand_over(&d, req).await });
            entered.wait();
            let d = Arc::clone(&daemon);
            let aborting =
                runtime.spawn(async move { abort(&d, MigrateAbortRequest { migration }).await });
            until("the abort never waited behind the hand-over", || holders(&daemon) == 3);
            fail::remove("migration::accepting");
            release.wait();
            let handed = runtime.block_on(handing).unwrap().map_err(|status| status.code());
            let aborted = runtime.block_on(aborting).unwrap().map_err(|status| status.code());
            fail::remove("migration::noting_taken");
            assert_eq!(handed, Err(Code::Internal), "its noting of the cell taken failing");
            assert_eq!(aborted, Ok(()));
            assert!(futures::executor::block_on(host.accepted(migration)).unwrap());
            assert!(cell.exists(), "the cell accepted, given up");
            let noted = futures::executor::block_on(host.entry(child)).unwrap();
            assert!(matches!(noted, Some(Entry { migrating: None, .. })), "{noted:?}");
            let again = runtime
                .block_on(hand_over(&daemon, request.clone()))
                .map_err(|status| status.code());
            assert_eq!(again, Ok(true));
            assert!(cell.exists());
            // Its source asks again, its answer lost: the acceptance's `stat` fails (ELOOP here,
            // EIO or ENOMEM on a failing disk), which `host_fs::exists` takes for none, and
            // `Host::accepted` with it: the migration is refused, `Ok(false)`, its source serving
            // the cell again while this host holds it too. A check that can't tell must fail.
            let accepted = root.join("ephemeral").join("accepted");
            std::fs::rename(&accepted, root.join("ephemeral").join("accepted.real")).unwrap();
            std::os::unix::fs::symlink("accepted", &accepted).unwrap();
            let refused = runtime.block_on(hand_over(&daemon, request.clone()));
            let refused = refused.map_err(|status| status.code());
            assert!(
                matches!(refused, Err(_)),
                "an acceptance unreadable taken for none: {refused:?}"
            );
            assert!(cell.exists());
        }

        /// Board 5374: a hand-over naming a file outside its staging directory lacks it, as named,
        /// rather than reading what is there: `/dev/zero` of 0 bytes, read to its end, had no end.
        #[test]
        fn hand_overs_naming_files_outside_lack_them() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("kept"), b"x").unwrap();
            let digest = |path: &str, len| FileDigest { path: path.to_owned(), len, crc: None };
            assert_eq!(lacking(dir.path(), &[digest("kept", 1)]), None);
            assert_eq!(
                lacking(dir.path(), &[digest("kept", 1), digest("/dev/zero", 0)]),
                Some("\"/dev/zero\" leaves the cell".to_owned())
            );
        }

        /// Board 5997: streaming `crc_of` matches full-buffer `extent_frame::crc` across empty,
        /// unaligned, and multi-chunk files, and `target::write` writes bypassing the host OS page
        /// cache (failing hard when `direct::bypass` is refused).
        #[test]
        fn streaming_crc_and_direct_target_write() {
            let dir = tempfile::tempdir().unwrap();
            let staging = local_cell::HostDir::new(dir.path()).unwrap();
            for len in [0usize, 13, 4096, 4097, CRC_CHUNK, CRC_CHUNK * 2 + 123] {
                let data: Vec<u8> =
                    (0..len).map(|i| (i.wrapping_mul(31) ^ (i >> 5)) as u8).collect();
                let name = format!("f-{len}");
                let request = MigrateFileRequest {
                    migration: 1,
                    path: name.clone(),
                    offset: 0,
                    bytes: data.clone(),
                    len: len as u64,
                    holes: Vec::new(),
                };
                write(&staging, request).unwrap();
                let path = dir.path().join(&name);
                assert_eq!(std::fs::read(&path).unwrap(), data, "len {len}");
                assert_eq!(crc_of(&path).unwrap(), extent_frame::crc(&data), "crc len {len}");
            }
            // Refused when the filesystem cannot bypass the host OS page cache.
            fail::cfg("direct::bypass", "return").unwrap();
            let err_crc = crc_of(&dir.path().join("f-13"));
            let err_write = write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: "refused".to_owned(),
                    offset: 0,
                    bytes: b"hello".to_vec(),
                    len: 5,
                    holes: Vec::new(),
                },
            );
            fail::cfg("direct::bypass", "off").unwrap();
            assert!(err_crc.is_err(), "crc_of must fail hard without page-cache bypass");
            assert!(err_write.is_err(), "target::write must fail hard without page-cache bypass");
            // Hostile peer offsets that would overflow `direct::write_at`'s block rounding are
            // rejected cleanly with InvalidArgument rather than panicking.
            for (bad_offset, bad_len) in
                [(u64::MAX, 1), (u64::MAX - 10, 1), (i64::MAX as u64, 1), (0, u64::MAX)]
            {
                let status = write(
                    &staging,
                    MigrateFileRequest {
                        migration: 1,
                        path: "bad-offset".to_owned(),
                        offset: bad_offset,
                        bytes: vec![1],
                        len: bad_len,
                        holes: Vec::new(),
                    },
                )
                .unwrap_err();
                assert_eq!(status.code(), tonic::Code::InvalidArgument, "{bad_offset} {bad_len}");
            }
        }

        /// Board 16208: when a delayed unaligned EOF piece extends a staged file past `len` (e.g.
        /// its `set_len` failed after writing the full direct block), a subsequent nonzero-offset
        /// piece of the active retry must trim the file in place without erasing the already-
        /// acknowledged prefix `0..offset`.
        #[test]
        fn delayed_oversized_piece_preserves_acknowledged_prefix() {
            let dir = tempfile::tempdir().unwrap();
            let staging = local_cell::HostDir::new(dir.path()).unwrap();
            let total_len: u64 = 16_384 + 123;
            let expected: Vec<u8> =
                (0..total_len as usize).map(|i| (i.wrapping_mul(37) ^ (i >> 4)) as u8).collect();
            let name = "logs/1".to_owned();

            // 1. Retry writes piece 0 (0..8192) and receives an acknowledgement.
            write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: name.clone(),
                    offset: 0,
                    bytes: expected[..8192].to_vec(),
                    len: total_len,
                    holes: Vec::new(),
                },
            )
            .unwrap();

            // 2. Simulate a delayed unaligned EOF piece from an earlier send that wrote its full
            // 4 KiB direct block at 16384..20480 and failed `set_len`, leaving file size > total_len.
            let raw_path = dir.path().join(&name);
            let extended_len = 16_384 + 4096;
            std::fs::OpenOptions::new()
                .write(true)
                .open(&raw_path)
                .unwrap()
                .set_len(extended_len)
                .unwrap();
            assert_eq!(std::fs::metadata(&raw_path).unwrap().len(), extended_len);

            // 3. Retry sends piece 1 (8192..16384) and piece 2 (16384..total_len).
            write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: name.clone(),
                    offset: 8192,
                    bytes: expected[8192..16_384].to_vec(),
                    len: total_len,
                    holes: Vec::new(),
                },
            )
            .unwrap();
            write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: name.clone(),
                    offset: 16_384,
                    bytes: expected[16_384..].to_vec(),
                    len: total_len,
                    holes: Vec::new(),
                },
            )
            .unwrap();

            let actual = std::fs::read(&raw_path).unwrap();
            assert_eq!(actual.len(), expected.len());
            assert_eq!(actual, expected, "acknowledged prefix 0..8192 must survive in-place trim");

            // Review 702 #4356: trimming a sparse pre-extended staging file must preserve its
            // logical footprint reservation so subsequent dense writes below EOF stay accounted
            // for in `staging.footprint()`.
            let sparse_len: u64 = 128 * 1024;
            let sparse_name = "segments/1/sparse".to_owned();
            write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: sparse_name.clone(),
                    offset: 0,
                    bytes: vec![0x11; 4096],
                    len: sparse_len,
                    holes: Vec::new(),
                },
            )
            .unwrap();
            let before_ext = staging.footprint().bytes();
            let sparse_path = dir.path().join(&sparse_name);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&sparse_path)
                .unwrap()
                .set_len(sparse_len + 4096)
                .unwrap();
            write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: sparse_name,
                    offset: 4096,
                    bytes: vec![0x22; 4096],
                    len: sparse_len,
                    holes: Vec::new(),
                },
            )
            .unwrap();
            assert!(
                staging.footprint().bytes() >= before_ext,
                "sparse interior reservation must not drop after in-place trim ({} < {})",
                staging.footprint().bytes(),
                before_ext
            );

            // Review 705 #4377: reopening a staging directory (or punching holes) counts a sparse
            // segment by its allocated blocks (`state.len < state.size`). Trimming it to 64 KiB
            // and filling its interior without holes must charge the newly written dense blocks
            // under footprint and admission.
            let reopened_name = "segments/1/reopened-sparse".to_owned();
            write(
                &staging,
                MigrateFileRequest {
                    migration: 1,
                    path: reopened_name.clone(),
                    offset: 0,
                    bytes: vec![0x33; 4096],
                    len: 128 * 1024,
                    holes: vec![Range { offset: 4096, len: 120 * 1024 }],
                },
            )
            .unwrap();
            drop(staging);
            let reopened = local_cell::HostDir::new(dir.path()).unwrap();
            let before_fill = reopened.footprint().bytes();
            // Trim 128 KiB -> 64 KiB and fill 56 KiB of its interior densely (4 KiB..60 KiB).
            write(
                &reopened,
                MigrateFileRequest {
                    migration: 1,
                    path: reopened_name.clone(),
                    offset: 4096,
                    bytes: vec![0x44; 56 * 1024],
                    len: 64 * 1024,
                    holes: Vec::new(),
                },
            )
            .unwrap();
            let after_fill = reopened.footprint().bytes();
            assert!(
                after_fill >= before_fill + 48 * 1024,
                "filling interior of trimmed reopened sparse segment must increase footprint \
                 (before={before_fill}, after={after_fill})"
            );

            // Review 713: replaying an already-allocated interior piece on a reopened sparse
            // segment must be idempotent and never inflate footprint across retries.
            let reopened_replay_name = "segments/1/reopened-replay".to_owned();
            write(
                &reopened,
                MigrateFileRequest {
                    migration: 1,
                    path: reopened_replay_name.clone(),
                    offset: 0,
                    bytes: vec![0x55; 4096],
                    len: 128 * 1024,
                    holes: vec![Range { offset: 4096, len: 120 * 1024 }],
                },
            )
            .unwrap();
            drop(reopened);
            let reopened2 = local_cell::HostDir::new(dir.path()).unwrap();
            let before_replay = reopened2.footprint().bytes();
            for _ in 0..8 {
                write(
                    &reopened2,
                    MigrateFileRequest {
                        migration: 1,
                        path: reopened_replay_name.clone(),
                        offset: 0,
                        bytes: vec![0x55; 4096],
                        len: 128 * 1024,
                        holes: Vec::new(),
                    },
                )
                .unwrap();
            }
            assert_eq!(
                reopened2.footprint().bytes(),
                before_replay,
                "replaying an already-allocated piece on a reopened sparse segment must not \
                 inflate footprint"
            );
        }

        /// Board 5376, board 11530: `prune_extra_files` removes staged files not listed in the
        /// hand-over manifest (including planted daemon control files like `migrating` or
        /// `store.deleted`) while keeping all listed files intact.
        #[test]
        fn prune_extra_files_removes_only_unlisted_staged_files() {
            let dir = tempfile::tempdir().unwrap();
            let seg_dir = dir.path().join("segments/1");
            host_fs::create_dir_all(&seg_dir).unwrap();
            std::fs::write(dir.path().join("store"), b"desc").unwrap();
            std::fs::write(dir.path().join(MARKER), b"planted").unwrap();
            std::fs::write(dir.path().join("store.deleted"), b"planted").unwrap();
            std::fs::write(seg_dir.join("1"), b"uploaded-on-source").unwrap();
            std::fs::write(seg_dir.join("2"), b"still-unuploaded").unwrap();
            let keep = vec![
                FileDigest { path: "store".into(), len: 4, crc: None },
                FileDigest { path: "segments/1/2".into(), len: 16, crc: None },
            ];
            prune_extra_files(dir.path(), &keep).unwrap();
            assert!(dir.path().join("store").exists());
            assert!(seg_dir.join("2").exists());
            assert!(!seg_dir.join("1").exists(), "stale pre-copied segment must be pruned");
            assert!(!dir.path().join(MARKER).exists());
            assert!(!dir.path().join("store.deleted").exists());
        }

        /// board 9316: `target::write` refuses oversized sparse files (such as a 1 TiB sparse
        /// `local-checkpoint`) with `InvalidArgument` before touching disk.
        #[test]
        fn target_write_refuses_oversized_migration_files() {
            let dir = tempfile::tempdir().unwrap();
            let host = local_cell::Host::new();
            let staging = local_cell::HostDir::new_on(&host, dir.path()).unwrap();
            let cases = [
                ("local-checkpoint", 1u64 << 40),
                ("local-checkpoint", local_cell::MAX_LOCAL_CHECKPOINT_BYTES + 4096),
                ("store", MAX_METADATA_FILE_BYTES + 4096),
                ("logs/1/0", local_cell::MAX_LOG_BYTES + 4096),
                ("segments/1/0", MAX_DATA_FILE_BYTES + 4096),
            ];
            for (path, len) in cases {
                let status = write(
                    &staging,
                    MigrateFileRequest {
                        migration: 1,
                        path: path.to_owned(),
                        offset: 0,
                        bytes: Vec::new(),
                        len,
                        holes: Vec::new(),
                    },
                )
                .unwrap_err();
                assert_eq!(status.code(), tonic::Code::InvalidArgument, "{path} len={len}");
                assert!(!dir.path().join(path).exists(), "{path} must not be created");
            }
        }

        /// board 5370: a prepare that fails after `host.note` rolls back its journal entry and
        /// leaves nothing a replay mistakes for a finished prepare; even an un-prepared `Receiving`
        /// entry left in the journal is refused by hand-over and replayed cleanly against the same
        /// running target.
        #[test]
        fn failed_prepare_after_note_is_refused_by_hand_over_and_replays_cleanly() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let runtime = runtime.unwrap();

            let migration = 0x5370;
            let cell = root.join("vm");
            let staged = staging(&cell, migration);
            // A regular file at `staged` causes `create_dir(&staged)` to fail after `host.note`
            // and `refer_ephemeral`.
            std::fs::write(&staged, b"blocker").unwrap();

            let failed = runtime.block_on(prepare(&daemon, prepare_of(migration, &cell)));
            assert!(failed.is_err(), "prepare must fail when staging directory cannot be created");
            assert_eq!(
                futures::executor::block_on(host.entries()).unwrap(),
                vec![],
                "failed prepare rolled back journal entry"
            );
            assert!(
                !daemon.migrations.prepared.lock().unwrap().contains_key(&migration),
                "failed prepare must not be marked prepared"
            );

            // Hand-over of a migration that never finished prepare is refused.
            let refused = runtime.block_on(hand_over(
                &daemon,
                MigrateHandOverRequest {
                    migration,
                    incarnation: host.incarnation(),
                    files: vec![FileDigest {
                        path: local_cell::DESCRIPTION.into(),
                        len: 1,
                        crc: None,
                    }],
                    token: 1,
                    #[allow(deprecated)]
                    placement_token: None,
                    #[allow(deprecated)]
                    bucket_backed: false,
                },
            ));
            assert_eq!(refused.map_err(|s| s.code()), Ok(false));

            // Even if a Receiving entry remained in the journal without `prepared` (e.g. rollback
            // failed before `prepared.insert`), hand-over refuses it and replaying prepare against
            // the same running target succeeds once the blocker is cleared.
            let orphan = Entry {
                child: CellId { tenant: 1, id: 7 },
                origin: Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 },
                path: cell.clone(),
                bucket: "memory:///cells".into(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: migration, token: 0x99 }),
            };
            futures::executor::block_on(host.note(&orphan)).unwrap();
            let refused_orphan = runtime.block_on(hand_over(
                &daemon,
                MigrateHandOverRequest {
                    migration,
                    incarnation: host.incarnation(),
                    files: vec![FileDigest {
                        path: local_cell::DESCRIPTION.into(),
                        len: 1,
                        crc: None,
                    }],
                    token: 0x99,
                    #[allow(deprecated)]
                    placement_token: None,
                    #[allow(deprecated)]
                    bucket_backed: false,
                },
            ));
            assert_eq!(refused_orphan.map_err(|s| s.code()), Ok(false));

            futures::executor::block_on(host.note(&orphan)).unwrap();
            std::fs::remove_file(&staged).unwrap();
            let (incarnation, token) =
                runtime.block_on(prepare(&daemon, prepare_of(migration, &cell))).unwrap();
            assert_eq!(incarnation, host.incarnation());
            assert_ne!(token, 0x99, "replay of un-prepared entry must prepare afresh");
            assert!(staged.is_dir(), "replayed prepare created staging directory");
            assert!(daemon.migrations.prepared.lock().unwrap().contains_key(&migration));
        }

        /// board 11653: `reap_idle` must not prune an ephemeral migration that was prepared
        /// concurrently between snapshotting active entries and retaining
        /// `prepared`/`staging`/`heard`, while still pruning genuinely stale entries.
        #[test]
        fn reap_idle_does_not_prune_concurrently_prepared_migrations() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

            // Plant a genuinely stale entry from before `reap_idle` starts.
            let stale_id = 0xdead_beef;
            let stale_seq = next_prep_seq(&daemon);
            daemon.migrations.prepared.lock().unwrap().insert(stale_id, stale_seq);
            daemon
                .migrations
                .heard
                .lock()
                .unwrap()
                .insert(stale_id, super::Heard::Active { seq: stale_seq, at: Instant::now() });

            let eph_id = 0x11653_e;
            let eph_cell = root.join("vm-eph");

            runtime.block_on(async {
                reap_idle_with_hook(&daemon, Duration::from_secs(60), || {
                    let daemon = Arc::clone(&daemon);
                    let eph_cell = eph_cell.clone();
                    async move {
                        prepare(&daemon, prepare_of(eph_id, &eph_cell)).await.unwrap();
                        let staged_eph = staging(&eph_cell, eph_id);
                        local_cell::upload::blocking(|| staging_dir(&daemon, eph_id, &staged_eph))
                            .unwrap();
                    }
                })
                .await
                .unwrap();

                assert!(
                    !daemon.migrations.prepared.lock().unwrap().contains_key(&stale_id),
                    "stale entry from before cutoff must still be pruned"
                );
                assert!(
                    !daemon.migrations.heard.lock().unwrap().contains_key(&stale_id),
                    "stale heard entry from before cutoff must still be pruned"
                );
                assert!(
                    daemon.migrations.prepared.lock().unwrap().contains_key(&eph_id),
                    "concurrently prepared ephemeral migration must not be pruned"
                );
                assert!(
                    daemon.migrations.staging.lock().unwrap().contains_key(&eph_id),
                    "concurrently opened staging dir must not be pruned"
                );
                assert!(
                    daemon.migrations.heard.lock().unwrap().contains_key(&eph_id),
                    "concurrently prepared ephemeral heard entry must not be pruned"
                );
                // Ephemeral `held()` must still accept the migration rather than refusing it.
                assert!(
                    held(&daemon, &host, eph_id).await.unwrap().is_some(),
                    "concurrently prepared ephemeral migration must remain held, not refused"
                );
            });
        }

        /// Creates a real standalone ephemeral cell at `src`, prepares `migration` of it to `to`
        /// with `epoch`, stages all of its files via `file()`, and returns its `CellId` and the
        /// corresponding `MigrateHandOverRequest`.
        fn stage_real_ephemeral(
            daemon: &Arc<Daemon>,
            runtime: &tokio::runtime::Runtime,
            src: &Path,
            migration: u64,
            to: &Path,
            epoch: u64,
        ) -> (CellId, MigrateHandOverRequest) {
            let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
            let child = runtime
                .block_on(cladefs_core::OpenCell::create_ephemeral_closed_on(
                    &daemon.host,
                    src,
                    1 << 20,
                    1,
                    bucket_cell::cell::Kind::RemovedFxfs,
                    &keeping,
                ))
                .unwrap();
            let req = MigratePrepareRequest {
                tenant: child.tenant,
                cell: child.id,
                epoch,
                ..prepare_of(migration, to)
            };
            let (incarnation, token) = runtime.block_on(prepare(daemon, req)).unwrap();
            for subdir in dirs(src).unwrap() {
                let piece = MigrateFileRequest {
                    migration,
                    path: format!("{subdir}/"),
                    offset: 0,
                    bytes: Vec::new(),
                    len: 0,
                    holes: Vec::new(),
                };
                runtime.block_on(file(daemon, piece)).unwrap();
            }
            let digests = named(src).unwrap();
            for digest in &digests {
                let bytes = std::fs::read(src.join(&digest.path)).unwrap();
                let piece = MigrateFileRequest {
                    migration,
                    path: digest.path.clone(),
                    offset: 0,
                    bytes,
                    len: digest.len,
                    holes: Vec::new(),
                };
                runtime.block_on(file(daemon, piece)).unwrap();
            }
            let hand_over_req = MigrateHandOverRequest {
                migration,
                incarnation,
                files: digests,
                token,
                #[allow(deprecated)]
                placement_token: None,
                #[allow(deprecated)]
                bucket_backed: false,
            };
            (child, hand_over_req)
        }

        /// Creates a real forked ephemeral cell at `src` (with a valid parent origin in its
        /// `local-checkpoint`), prepares `migration` of it to `to` with `epoch`, stages all of its
        /// files via `file()`, and returns its `CellId`, `Origin`, and `MigrateHandOverRequest`.
        fn stage_forked_ephemeral(
            daemon: &Arc<Daemon>,
            runtime: &tokio::runtime::Runtime,
            host: &Arc<ephemeral_host::Host>,
            src: &Path,
            migration: u64,
            to: &Path,
            epoch: u64,
        ) -> (CellId, Origin, MigrateHandOverRequest) {
            let parent_dir = src.with_extension("parent");
            let child = runtime.block_on(async {
                let parent = cladefs_core::Opening::here_on(daemon.host.clone())
                    .unwrap()
                    .create(&parent_dir, 1 << 20, cladefs_core::host_cell::CellOf::New(1))
                    .await
                    .unwrap();
                let parent_id = parent.cell();
                parent.commit(None).await.unwrap();
                let version = parent.make_version(None).await.unwrap();
                parent.wait_uploaded().await.unwrap();
                parent.close().await;
                crate::cells::fork_ephemeral_of_version(
                    daemon,
                    parent_id,
                    version,
                    src.to_path_buf(),
                    Some(1),
                )
                .await
                .unwrap()
            });
            let entry = futures::executor::block_on(host.entry(child))
                .unwrap()
                .expect("forked ephemeral entry");
            let origin = entry.origin;
            let bucket = entry.bucket;
            // Remove the source's journal entry on `host` since this test uses one `host`
            // instance to simulate the target receiving `child` from another host.
            futures::executor::block_on(host.forget(child)).unwrap();
            let req = MigratePrepareRequest {
                tenant: child.tenant,
                cell: child.id,
                parent_tenant: origin.parent.tenant,
                parent_cell: origin.parent.id,
                at: origin.at,
                parent_epoch: origin.epoch,
                bucket,
                epoch,
                ..prepare_of(migration, to)
            };
            let (incarnation, token) = runtime.block_on(prepare(daemon, req)).unwrap();
            for subdir in dirs(src).unwrap() {
                let piece = MigrateFileRequest {
                    migration,
                    path: format!("{subdir}/"),
                    offset: 0,
                    bytes: Vec::new(),
                    len: 0,
                    holes: Vec::new(),
                };
                runtime.block_on(file(daemon, piece)).unwrap();
            }
            let digests = named(src).unwrap();
            for digest in &digests {
                let bytes = std::fs::read(src.join(&digest.path)).unwrap();
                let piece = MigrateFileRequest {
                    migration,
                    path: digest.path.clone(),
                    offset: 0,
                    bytes,
                    len: digest.len,
                    holes: Vec::new(),
                };
                runtime.block_on(file(daemon, piece)).unwrap();
            }
            let hand_over_req = MigrateHandOverRequest {
                migration,
                incarnation,
                files: digests,
                token,
                #[allow(deprecated)]
                placement_token: None,
                #[allow(deprecated)]
                bucket_backed: false,
            };
            (child, origin, hand_over_req)
        }

        /// Reproducer: `target::take` supersedes an accepted migration whose `host.note(&taken)`
        /// failed without checking `host.accepted(*older)`, calling `supersede` -> `host.drop_moved`
        /// and permanently deleting the accepted cell directory on disk while a retry of the first
        /// hand-over still answers `Ok(true)` (causing the source to delete its copy too).
        #[test]
        fn superseded_prepare_does_not_drop_an_accepted_migration() {
            use tonic::Code;
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let (m1, m2) = (0x51, 0x52);
            let cell = root.join("vm");
            let (child, origin, hand_over_m1) =
                stage_forked_ephemeral(&daemon, &runtime, &host, &root.join("src"), m1, &cell, 1);

            // Hand-over accepts M1 durably (`host.accept`) and then fails `host.note(&taken)`,
            // leaving `entry.migrating = Some(Migrating::Receiving { id: m1, .. })` while
            // `host.accepted(m1) == true` and `cell` holds the accepted cell directory.
            fail::cfg("migration::noting_taken", "1*return").unwrap();
            let handed = runtime.block_on(hand_over(&daemon, hand_over_m1.clone()));
            fail::remove("migration::noting_taken");
            assert_eq!(handed.map_err(|s| s.code()), Err(Code::Internal));
            assert!(
                futures::executor::block_on(host.accepted(m1)).unwrap(),
                "M1 must be durably accepted"
            );
            let entry = futures::executor::block_on(host.entry(child))
                .unwrap()
                .expect("journal entry present");
            assert!(entry.receiving().is_some(), "entry still Receiving after noting_taken failed");
            assert!(
                futures::executor::block_on(host.holds(&entry)).unwrap(),
                "target must hold the moved cell directory"
            );

            // A superseding MigratePrepare for the same cell with higher epoch arrives before
            // M1's retry notes the cell taken. It must NOT delete the already-accepted cell.
            let prepare_m2 = MigratePrepareRequest {
                tenant: child.tenant,
                cell: child.id,
                parent_tenant: origin.parent.tenant,
                parent_cell: origin.parent.id,
                at: origin.at,
                parent_epoch: origin.epoch,
                epoch: 2,
                ..prepare_of(m2, &root.join("vm2"))
            };
            let superseded = runtime.block_on(prepare(&daemon, prepare_m2));
            let retry_m1 = runtime.block_on(hand_over(&daemon, hand_over_m1));
            assert!(
                cell.exists(),
                "accepted cell directory at {} was deleted by superseding prepare (prepare={:?}, \
                 retry_m1={:?})",
                cell.display(),
                superseded.as_ref().map_err(|s| s.code()),
                retry_m1.as_ref().map_err(|s| s.code()),
            );
            assert_eq!(
                superseded.map_err(|s| s.code()),
                Err(Code::AlreadyExists),
                "prepare of M2 must be refused because M1 was already accepted"
            );
            assert_eq!(retry_m1.map_err(|s| s.code()), Ok(true));
        }

        /// Reproducer: `target::take_over` renames `staged` into `entry.path` with no `migrating`
        /// marker before `host.accept()`. If hand-over fails before `host.accept()` (or while it
        /// is in flight), `Opening::open` opens the unaccepted `Receiving` cell without checking
        /// `ephemeral_host`, accepts committed writes on the target, and then `abort` calls
        /// `host.drop_moved`, silently destroying the target's committed writes while the source
        /// retains ownership (split-brain + dirty data loss).
        #[test]
        fn unaccepted_receiving_cell_cannot_be_opened_and_wiped_on_abort() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let m1 = 0x53;
            let cell = root.join("vm");
            let (child, _origin, hand_over_m1) =
                stage_forked_ephemeral(&daemon, &runtime, &host, &root.join("src"), m1, &cell, 1);

            // Fail right before `host.accept()` after `staged` has already been renamed into
            // `cell` (`root.join("vm")`) with no `migrating` marker.
            fail::cfg("migration::accepting", "1*panic").unwrap();
            let handed = runtime.block_on(hand_over(&daemon, hand_over_m1));
            fail::remove("migration::accepting");
            assert!(handed.is_err(), "hand-over must fail before acceptance");
            assert!(
                !futures::executor::block_on(host.accepted(m1)).unwrap(),
                "M1 must NOT be accepted"
            );
            let entry = futures::executor::block_on(host.entry(child))
                .unwrap()
                .expect("journal entry present");
            assert!(entry.receiving().is_some(), "entry must still be Migrating::Receiving");
            assert!(cell.exists(), "cell directory was already moved into place before accept");

            // Opening the unaccepted `Receiving` cell directory on the target MUST be refused
            // with EBUSY, both with the host's ephemeral journal and on a host started without
            // `CLADEFSD_EPHEMERAL` (forked ephemerals require ownership evidence in the host
            // journal, review 318 #1838 / review 319 #1846-#1849).
            let without_journal = cladefs_core::Host::new();
            let opened_no_journal = runtime
                .block_on(cladefs_core::Opening::here_on(without_journal).unwrap().open(&cell));
            assert_eq!(
                opened_no_journal.err().and_then(|err| err.errno()),
                Some(Errno::EBUSY),
                "unaccepted Receiving cell must be refused with EBUSY even without ephemeral journal"
            );
            // Control mutations (`DropCell`, `PlaceCell`) must also refuse an unaccepted
            // `Receiving` cell directory with `EBUSY` and leave the directory intact (review 323
            // #1893).
            assert_eq!(
                runtime.block_on(crate::cells::drop_here(&daemon, cell.clone())),
                Err(Errno::EBUSY),
                "DropCell must refuse an unaccepted Receiving cell with EBUSY"
            );
            assert_eq!(
                runtime
                    .block_on(crate::cells::place(&daemon, cell.clone(), 99))
                    .map_err(|e| e.errno),
                Err(Errno::EBUSY),
                "PlaceCell must refuse an unaccepted Receiving cell with EBUSY"
            );
            assert!(cell.exists(), "refused DropCell must leave Receiving cell directory intact");
            // A daemon restarted with a fresh ephemeral journal (missing the fork's ownership
            // entry) must refuse `PrepareEphemeralPromotion`, `PlaceCell`, and `DropCell` on an
            // intact fork with `EBUSY` (review 323 #1894, review 337 #2007).
            let fresh_daemon = Daemon::new();
            let fresh_journal_dir = dir.path().join("fresh-ephemeral");
            let _fresh_eph = futures::executor::block_on(ephemeral_host::open_on(
                &fresh_daemon.host,
                &fresh_journal_dir,
            ))
            .unwrap();
            let prep_fresh =
                runtime.block_on(crate::promote::prepare_on(&fresh_daemon, cell.clone(), 0));
            assert_eq!(
                prep_fresh.err().and_then(|s| crate::control::errno(&s)),
                Some(Errno::EBUSY),
                "PrepareEphemeralPromotion must refuse a fork with no journal entry with EBUSY"
            );
            assert_eq!(
                runtime
                    .block_on(crate::cells::place(&fresh_daemon, cell.clone(), 99))
                    .map_err(|e| e.errno),
                Err(Errno::EBUSY),
                "PlaceCell must refuse a fork with no journal entry"
            );
            assert_eq!(
                runtime.block_on(crate::cells::drop_here(&fresh_daemon, cell.clone())),
                Err(Errno::EBUSY),
                "DropCell must refuse an intact fork with no journal entry"
            );
            assert!(cell.exists(), "refused fresh-journal DropCell must leave intact fork alone");
            // Renewing a migration already marked retiring must fail with `NOT_FOUND` (review 330
            // #1955).
            mark_retiring(&daemon, m1);
            assert_eq!(
                renew(&daemon, m1).err().map(|s| s.code()),
                Some(tonic::Code::NotFound),
                "renew must return NOT_FOUND once retirement begins"
            );
            let opened = runtime
                .block_on(cladefs_core::Opening::here_on(daemon.host.clone()).unwrap().open(&cell));
            match opened {
                Ok(open_cell) => {
                    runtime.block_on(async {
                        open_cell.commit(Some(b"committed-on-target")).await.unwrap();
                        open_cell.close().await;
                    });
                    runtime
                        .block_on(abort(&daemon, MigrateAbortRequest { migration: m1 }))
                        .unwrap();
                    panic!(
                        "Opening::open succeeded on unaccepted Receiving cell {child}, committed \
                         writes, and subsequent abort deleted cell (exists={})",
                        cell.exists()
                    );
                }
                Err(err) => {
                    assert_eq!(
                        err.errno(),
                        Some(Errno::EBUSY),
                        "unaccepted Receiving cell must be refused with EBUSY, got: {err:#}"
                    );
                }
            }
        }

        /// Reproducer: `target::take_over` validates staged files only with
        /// `ephemeral_host::not_its_on`, which checks `description` (`ephemeral`, `child`,
        /// `bucket`) and never checks `local-checkpoint` presence, decodability, or whether
        /// `local-checkpoint`'s parent origin matches the prepared `entry.origin`. An untrusted
        /// peer can thus hand over (a) a cell missing `local-checkpoint` (accepted despite being
        /// unopenable and `host.holds(&entry) == false`), or (b) a cell whose `local-checkpoint`
        /// names a different parent origin than the bucket GC reference registered in `Prepare`.
        #[test]
        fn hand_over_must_refuse_missing_or_mismatched_local_checkpoint_origin() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            // Sub-case A: valid ephemeral `description` only, NO `local-checkpoint` at all.
            let m_missing = 0x61;
            let cell_missing = root.join("vm-missing-ckpt");
            let child_missing = CellId { tenant: 1, id: 7 };
            let (incarnation, token) =
                runtime.block_on(prepare(&daemon, prepare_of(m_missing, &cell_missing))).unwrap();
            let desc = format!(
                "{}{}\nblock_size 4096\ncell {child_missing}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            )
            .into_bytes();
            let desc_len = desc.len() as u64;
            let desc_crc = Some(extent_frame::crc(&desc));
            runtime
                .block_on(file(
                    &daemon,
                    MigrateFileRequest {
                        migration: m_missing,
                        path: local_cell::DESCRIPTION.to_owned(),
                        offset: 0,
                        bytes: desc,
                        len: desc_len,
                        holes: Vec::new(),
                    },
                ))
                .unwrap();
            let req_missing = MigrateHandOverRequest {
                migration: m_missing,
                incarnation,
                files: vec![FileDigest {
                    path: local_cell::DESCRIPTION.to_owned(),
                    len: desc_len,
                    crc: desc_crc,
                }],
                token,
                #[allow(deprecated)]
                placement_token: None,
                #[allow(deprecated)]
                bucket_backed: false,
            };
            let ans_missing = runtime.block_on(hand_over(&daemon, req_missing)).unwrap();
            let missing_holds =
                futures::executor::block_on(host.entry(child_missing)).unwrap().as_ref().map(|e| {
                    futures::executor::block_on(host.holds(e)).map_err(|err| format!("{err:#}"))
                });

            // Sub-case B: real ephemeral cell whose `local-checkpoint` has `parent() == None`
            // (different from `prepare_of`'s declared origin `parent_cell = 9`).
            let m_mismatch = 0x62;
            let cell_mismatch = root.join("vm-mismatch-origin");
            let (_child_mismatch, req_mismatch) = stage_real_ephemeral(
                &daemon,
                &runtime,
                &root.join("src-mismatch"),
                m_mismatch,
                &cell_mismatch,
                1,
            );
            let ans_mismatch = runtime.block_on(hand_over(&daemon, req_mismatch)).unwrap();
            assert!(
                !ans_missing && !ans_mismatch,
                "target::hand_over accepted invalid staged ephemeral cell(s): \
                 missing_local_checkpoint_accepted={ans_missing} (host.holds={missing_holds:?}, \
                 exists={}), mismatched_origin_accepted={ans_mismatch}",
                cell_missing.exists()
            );
        }

        /// Reproducer: when `target::take_over` fails after `host.accept(migration, child)` (e.g.
        /// `migration::noting_taken` fails or `transfer_promotion` times out), a retry of
        /// `MigrateHandOver` enters the `if host.accepted(migration)` branch and returns `Ok(true)`
        /// without calling `pool.register_cell`, `forget(&daemon, migration)`, or
        /// `daemon.migrations.note_incoming_accepted(migration, child)`. Because `incoming.active`
        /// still contains `(child, migration)` while `entry.migrating` was cleared to `None`, every
        /// `WaitEphemeralHandOver` call (both specific `migration` and `migration == 0`) skips the
        /// on-disk fallback and hangs forever.
        #[test]
        fn accepted_retry_wakes_wait_hand_over_and_registers_cell() {
            use tonic::Code;
            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let migration = 0x63;
            let cell = root.join("vm-accepted-retry");
            let prepared = prepare_of(migration, &cell);
            let child = CellId { tenant: prepared.tenant, id: prepared.cell };
            let origin = bucket_cell::layout::Origin {
                parent: CellId { tenant: prepared.parent_tenant, id: prepared.parent_cell },
                at: prepared.at,
                epoch: prepared.parent_epoch,
            };
            let (incarnation, token) = runtime.block_on(prepare(&daemon, prepared)).unwrap();

            let description = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            )
            .into_bytes();
            let (len, crc) = (description.len() as u64, Some(extent_frame::crc(&description)));
            runtime
                .block_on(file(
                    &daemon,
                    MigrateFileRequest {
                        migration,
                        path: local_cell::DESCRIPTION.to_owned(),
                        offset: 0,
                        bytes: description,
                        len,
                        holes: Vec::new(),
                    },
                ))
                .unwrap();
            let ckpt = make_checkpoint_bytes(child, origin);
            let (ckpt_len, ckpt_crc) = (ckpt.len() as u64, Some(extent_frame::crc(&ckpt)));
            runtime
                .block_on(file(
                    &daemon,
                    MigrateFileRequest {
                        migration,
                        path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                        offset: 0,
                        bytes: ckpt,
                        len: ckpt_len,
                        holes: Vec::new(),
                    },
                ))
                .unwrap();
            let request = MigrateHandOverRequest {
                migration,
                incarnation,
                files: vec![
                    FileDigest { path: local_cell::DESCRIPTION.to_owned(), len, crc },
                    FileDigest {
                        path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                        len: ckpt_len,
                        crc: ckpt_crc,
                    },
                ],
                token,
                #[allow(deprecated)]
                placement_token: None,
                #[allow(deprecated)]
                bucket_backed: false,
            };

            // Attempt 1 accepts durably (`host.accept`) then fails before `host.note(&taken)` /
            // `note_incoming_accepted`.
            fail::cfg("migration::noting_taken", "1*return").unwrap();
            let first = runtime.block_on(hand_over(&daemon, request.clone()));
            fail::remove("migration::noting_taken");
            assert_eq!(first.map_err(|s| s.code()), Err(Code::Internal));
            assert!(
                futures::executor::block_on(host.accepted(migration)).unwrap(),
                "migration must be durably accepted"
            );

            // Attempt 2 retries `MigrateHandOver` via the `accepted_before` path and succeeds.
            let second = runtime.block_on(hand_over(&daemon, request));
            assert_eq!(second.map_err(|s| s.code()), Ok(true));
            let entry = futures::executor::block_on(host.entry(child))
                .unwrap()
                .expect("journal entry present");
            assert!(entry.migrating.is_none(), "entry must be noted taken on disk");

            // `WaitEphemeralHandOver` (for both explicit migration ID and migration=0) must return
            // `Accepted` immediately instead of hanging forever.
            let waited_exact = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, migration),
                )
                .await
            });
            assert!(
                matches!(
                    waited_exact,
                    Ok(Ok(HandedOver { migration: m, cell: c })) if m == migration && c == child
                ),
                "WaitEphemeralHandOver(migration={migration:x}) hung or failed after accepted retry: \
                 {waited_exact:?}"
            );
            let waited_any = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, 0),
                )
                .await
            });
            assert!(
                matches!(waited_any, Ok(Ok(HandedOver { cell: c, .. })) if c == child),
                "WaitEphemeralHandOver(migration=0) hung or failed after accepted retry: {waited_any:?}"
            );
        }

        /// Review 352 #2072: when a late hand-over retry arrives for an older accepted migration
        /// whose cell has already moved on (`noted_taken` returns `None`), it must record
        /// acceptance by migration ID without overwriting a newer migration's cell-wide outcome
        /// for `WaitEphemeralHandOver(cell, 0)`.
        #[test]
        fn late_historical_accepted_retry_does_not_overwrite_newer_migration_failure() {
            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let old_migration = 0x71;
            let new_migration = 0x72;
            let cell = root.join("vm-late-retry");
            let prepared = prepare_of(old_migration, &cell);
            let child = CellId { tenant: prepared.tenant, id: prepared.cell };

            // Historical acceptance record for `old_migration`, while the cell itself has already
            // left this host (no journal entry for `child`).
            futures::executor::block_on(host.accept(old_migration, child)).unwrap();
            assert!(futures::executor::block_on(host.entry(child)).unwrap().is_none());

            // A newer migration for `child` subsequently fails on this host.
            daemon.migrations.note_incoming_failed(
                child,
                new_migration,
                Errno::EIO,
                "newer migration failed".into(),
            );

            // A late `finish_accepted` retry for `old_migration` runs while `noted_taken == None`.
            runtime.block_on(finish_accepted(&daemon, &host, old_migration)).unwrap();

            // Explicit `WaitEphemeralHandOver(child, old_migration)` still reports `old_migration`
            // accepted.
            let waited_old = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, old_migration),
                )
                .await
            });
            assert!(
                matches!(
                    waited_old,
                    Ok(Ok(HandedOver { migration: m, cell: c })) if m == old_migration && c == child
                ),
                "explicit WaitEphemeralHandOver(old_migration) should succeed: {waited_old:?}"
            );

            // Cell-wide `WaitEphemeralHandOver(child, 0)` must STILL report `new_migration`'s
            // failure rather than falsely reporting success for the absent cell.
            let waited_any = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, 0),
                )
                .await
            });
            assert!(
                matches!(waited_any, Ok(Err(_))),
                "WaitEphemeralHandOver(cell, 0) must preserve newer migration failure, got {waited_any:?}"
            );
        }

        /// Review 353 #2079: when migration A was accepted, the cell left and returned through
        /// newer migration B (`entry.migrating == None`, cell-wide outcome is B), retrying A via
        /// `finish_accepted` must preserve B as the `WaitEphemeralHandOver(cell, 0)` outcome while
        /// still reporting A accepted for explicit `WaitEphemeralHandOver(cell, A)`.
        #[test]
        fn historical_retry_does_not_overwrite_newer_acceptance() {
            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let old_migration = 0x81;
            let new_migration = 0x82;
            let cell = root.join("vm-reaccepted");
            let prepared = prepare_of(old_migration, &cell);
            let child = CellId { tenant: prepared.tenant, id: prepared.cell };

            // Migration A was accepted earlier.
            daemon.migrations.note_incoming_preparing(old_migration, child);
            futures::executor::block_on(host.accept(old_migration, child)).unwrap();
            daemon.migrations.note_incoming_accepted(old_migration, child, true, true);

            // Cell later returns through newer migration B with an owned journal entry and valid
            // ephemeral description on disk (review 358 #2115).
            runtime.block_on(prepare(&daemon, prepare_of(new_migration, &cell))).unwrap();
            std::fs::create_dir_all(&cell).unwrap();
            let store_b = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket {}\nephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
                prepared.bucket,
            );
            std::fs::write(cell.join(local_cell::DESCRIPTION), store_b).unwrap();
            let origin_b = Origin {
                parent: CellId { tenant: prepared.parent_tenant, id: prepared.parent_cell },
                at: prepared.at,
                epoch: prepared.parent_epoch,
            };
            std::fs::write(
                cell.join(local_cell::LOCAL_CHECKPOINT),
                make_checkpoint_bytes(child, origin_b),
            )
            .unwrap();
            futures::executor::block_on(host.accept(new_migration, child)).unwrap();
            let entry_b = Entry {
                migrating: None,
                ..futures::executor::block_on(host.entry(child)).unwrap().unwrap()
            };
            futures::executor::block_on(host.note(&entry_b)).unwrap();
            complete_accepted(&daemon, new_migration, child, Some(cell.clone()), true, true);

            // Retrying historical migration A sees `entry.migrating == None`, completes promotion
            // transfer, and must NOT overwrite B's cell-wide outcome.
            runtime.block_on(finish_accepted(&daemon, &host, old_migration)).unwrap();

            let waited_old = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, old_migration),
                )
                .await
            });
            assert!(
                matches!(
                    waited_old,
                    Ok(Ok(HandedOver { migration: m, cell: c })) if m == old_migration && c == child
                ),
                "explicit WaitEphemeralHandOver(old_migration) should succeed: {waited_old:?}"
            );

            let waited_any = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, 0),
                )
                .await
            });
            assert!(
                matches!(
                    waited_any,
                    Ok(Ok(HandedOver { migration: m, cell: c })) if m == new_migration && c == child
                ),
                "WaitEphemeralHandOver(cell, 0) must stay at newer migration {new_migration:#x}, got {waited_any:?}"
            );

            // Review 354 #2086: after `IncomingEvents` is pruned/cleared (or after restart),
            // retrying historical migration A when `entry.migrating == None` must NOT publish A
            // as the cell-wide outcome.
            daemon.migrations.incoming.lock().unwrap().prune(Duration::ZERO);
            assert!(daemon.migrations.incoming.lock().unwrap().latest.is_empty());
            runtime.block_on(finish_accepted(&daemon, &host, old_migration)).unwrap();
            assert!(
                !daemon.migrations.incoming.lock().unwrap().outcomes.contains_key(&child),
                "historical retry after identity expiry must not publish cell-wide outcome"
            );
            assert!(
                daemon
                    .migrations
                    .incoming
                    .lock()
                    .unwrap()
                    .outcomes_by_id
                    .contains_key(&old_migration),
                "historical retry must still record acceptance by migration ID"
            );
        }

        /// Review 354 #2087: if a newer `prepare` fails during staging creation after writing its
        /// `Receiving` journal entry, `refuse` must publish that failure as the cell-wide outcome
        /// instead of letting an earlier migration's acceptance remain in `outcomes[child]`.
        #[test]
        fn prepare_staging_failure_replaces_prior_cell_outcome() {
            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let old_migration = 0x91;
            let new_migration = 0x92;
            let cell = root.join("vm-staging-fail");
            let prepared = prepare_of(old_migration, &cell);
            let child = CellId { tenant: prepared.tenant, id: prepared.cell };

            // Migration A was accepted earlier, then the cell departed (no journal entry).
            daemon.migrations.note_incoming_preparing(old_migration, child);
            futures::executor::block_on(host.accept(old_migration, child)).unwrap();
            daemon.migrations.note_incoming_accepted(old_migration, child, true, true);

            // Plant a regular file at `staging(&cell, new_migration)` so `create_dir(&staged)`
            // fails during `prepare(new_migration)` AFTER `host.note(&entry)` succeeds.
            // Pre-mark `new_migration` as already prepared so `prepare` skips `drop_staged` and
            // hits `create_dir(&staged)` directly against the regular file.
            let staged_path = staging(&cell, new_migration);
            std::fs::write(&staged_path, b"not-a-dir").unwrap();
            daemon.migrations.prepared.lock().unwrap().insert(new_migration, 1);

            let err = runtime
                .block_on(prepare(&daemon, prepare_of(new_migration, &cell)))
                .expect_err("prepare must fail when staging path is a regular file");
            assert_eq!(err.code(), tonic::Code::Internal);

            // Cell-wide `WaitEphemeralHandOver(child, 0)` must report B's failure, not A's old
            // acceptance.
            let waited_any = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, child, 0),
                )
                .await
            });
            assert!(
                matches!(waited_any, Ok(Err(_))),
                "WaitEphemeralHandOver(cell, 0) must reflect B's prepare failure, got {waited_any:?}"
            );
        }

        /// Review 354 #2088: `finish_accepted` must acquire the cell path hold before
        /// `transfer_promotion` and `complete_accepted`, so an in-flight outgoing hand-over
        /// holding the cell path completes removal before `finish_accepted` re-checks ownership
        /// and skips `transfer_promotion` and `DiskPool` registration for the departed cell.
        #[test]
        fn finish_accepted_waits_for_path_hold_and_skips_departed_cell() {
            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let migration = 0xa1;
            let cell = root.join("vm-departing");
            let mut req = prepare_of(migration, &cell);
            // Unreachable/invalid bucket scheme: if `finish_accepted` wrongly attempts
            // `transfer_promotion` after departure, it will fail with an error.
            req.bucket = "not-a-real-bucket://unreachable".to_owned();
            let child = CellId { tenant: req.tenant, id: req.cell };

            futures::executor::block_on(host.accept(migration, child)).unwrap();
            let entry = Entry {
                child,
                path: cell.clone(),
                origin: Origin {
                    parent: CellId { tenant: req.tenant, id: req.parent_cell },
                    at: req.at,
                    epoch: req.parent_epoch,
                },
                bucket: req.bucket.clone(),
                epoch: req.epoch,
                migrating: None,
            };
            futures::executor::block_on(host.note(&entry)).unwrap();

            // Create the ephemeral cell description file on disk so `hold_outgoing` resolves
            // `child` via `peek_ephemeral_child` and acquires `taking(child)` before holding
            // `cell` (matching `hand_over_on` end-to-end).
            std::fs::create_dir_all(&cell).unwrap();
            let store_bytes = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket {}\nephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
                req.bucket,
            );
            std::fs::write(cell.join(local_cell::DESCRIPTION), store_bytes).unwrap();

            runtime.block_on(async {
                // Hold the cell as `hand_over_on` does (`hold_outgoing` acquires `taking(child)`
                // -> `hold_cell_alone(cell)`).
                let (taking_hold, path_hold) =
                    super::super::hold_outgoing(&daemon, Some(&host), &cell).await.unwrap();
                assert!(taking_hold.is_some(), "hold_outgoing must acquire taking(child)");
                let d2 = Arc::clone(&daemon);
                let h2 = Arc::clone(&host);
                let retry = tokio::spawn(async move { finish_accepted(&d2, &h2, migration).await });

                // Give `finish_accepted` time to block on `taking(child)`.
                tokio::time::sleep(Duration::from_millis(40)).await;
                assert!(
                    !retry.is_finished(),
                    "finish_accepted must wait for active outgoing hand-over before transfer_promotion"
                );

                // Outgoing hand-over removes the journal entry and releases its holds.
                futures::executor::block_on(host.forget(child)).unwrap();
                drop(path_hold);
                drop(taking_hold);

                // `finish_accepted` now wakes, observes the cell has departed, skips
                // `transfer_promotion` (so the invalid bucket URL is never opened), and succeeds.
                tokio::time::timeout(Duration::from_secs(5), retry)
                    .await
                    .expect("finish_accepted timed out after outgoing hand-over released")
                    .unwrap()
                    .expect("finish_accepted must skip transfer_promotion for departed cell");

                // Cell must not have been registered in `DiskPool` or published as cell-wide
                // accepted.
                assert!(
                    !daemon.migrations.incoming.lock().unwrap().outcomes.contains_key(&child),
                    "departed cell retry must not publish cell-wide acceptance"
                );
            });
        }

        /// Review 355 #2092-#2094, Review 356 #2103-#2104, Review 357 #2108-#2110, Review 358
        /// #2114-#2116 & #2119, and Review 359 #2120-#2121:
        /// - #2092, #2109, #2116 & #2120: an unanswered outgoing hand-over leaves a durable
        ///   `MARKER` on disk while `entry.migrating == None`; `finish_accepted` must defer with
        ///   `UNAVAILABLE` (without opening the bucket) until the onward hand-over resolves,
        ///   whereas finalized `release` (`migrating == None`) must still succeed and remove
        ///   `accepted/<migration>` without reading or altering `MARKER` (even if corrupt); once
        ///   `MARKER` clears (refused onward hand-over), `finish_accepted` transfers staged
        ///   promotion ownership to this host's incarnation.
        /// - #2093, #2103, #2110 & #2115: a live guest writer (`Claim::Writer`) must NOT block
        ///   `finish_accepted` with `EBUSY`, an unreadable/corrupt description defers with
        ///   `UNAVAILABLE`, and with a valid ephemeral description `finish_accepted` transfers a
        ///   real staged `Head::promoting` from the source incarnation to `host.incarnation()` and
        ///   finalizes any `Receiving` journal entry.
        /// - #2104, #2119 & #2121: `release` must durably finalize a `Receiving` journal entry to
        ///   `None` before deleting acceptance even while `Claim::Writer` is held, and a duplicate
        ///   `finish_accepted` paused after reading `accepted_cell` must not recreate an
        ///   already-released acceptance record.
        /// - #2108 & #2114: `promote::hold_for_promote` requires a readable cell ID and acquires
        ///   `taking(child)` before `hold_cell_alone` so `finish_accepted` and `release` cannot
        ///   race `host.retire` and recreate a promoted cell's retired journal entry; an
        ///   already-flipped bucket-backed directory also causes `note_taken_held` to return
        ///   `Ok(None)`.
        /// - #2094: if `refuse` fails partway during `retire`, it must still clear `active` and
        ///   record `Failed` so `WaitEphemeralHandOver` does not strand waiting forever.
        #[test]
        fn finish_accepted_respects_outgoing_marker_and_live_writer_and_refuse_clears_active() {
            struct LiveWriter;
            impl cladefs_core::cell_table::Writer for LiveWriter {
                fn going(&self) -> bool {
                    false
                }
            }
            impl crate::cells::CellWriter for LiveWriter {
                fn cell(&self) -> Option<&Arc<cladefs_core::OpenCell>> {
                    None
                }
                fn resize(
                    &self,
                    _capacity: u64,
                ) -> std::pin::Pin<
                    Box<dyn std::future::Future<Output = Result<(), Errno>> + Send + '_>,
                > {
                    Box::pin(async { Ok(()) })
                }
                fn connection(self: Arc<Self>) -> Option<Arc<crate::server::Connection>> {
                    None
                }
            }

            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let source_inc = host.incarnation() ^ 0x55aa_1234;
            assert_ne!(source_inc, 0);
            assert_ne!(source_inc, host.incarnation());

            let write_desc = |dir: &Path,
                              child: CellId,
                              origin: Origin,
                              bucket: &str,
                              ephemeral: bool| {
                std::fs::create_dir_all(dir).unwrap();
                let eph = if ephemeral { "ephemeral yes\n" } else { "" };
                let body = format!(
                    "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket {bucket}\n{eph}",
                    local_cell::DESCRIPTION_HEADER,
                    local_cell::FORMAT.current,
                );
                std::fs::write(dir.join(local_cell::DESCRIPTION), body).unwrap();
                if ephemeral {
                    std::fs::write(
                        dir.join(local_cell::LOCAL_CHECKPOINT),
                        make_checkpoint_bytes(child, origin),
                    )
                    .unwrap();
                }
            };

            // #2092, #2109 & #2116: outgoing hand-over marker on disk causes `finish_accepted` to
            // defer with `UNAVAILABLE` (proven by unreachable bucket URL never being opened),
            // while `release` on an already-finalized `migrating == None` entry still succeeds and
            // unlinks `accepted/<migration>` rather than leaking it indefinitely. Once `MARKER` is
            // removed (onward hand-over refused), `finish_accepted` transfers the staged promotion
            // head to this host.
            let m_marked = 0xb1;
            let cell_marked = root.join("vm-outgoing-marked");
            let req = prepare_of(m_marked, &cell_marked);
            let child_marked = CellId { tenant: req.tenant, id: req.cell };
            let origin_marked = Origin {
                parent: CellId { tenant: req.tenant, id: req.parent_cell },
                at: req.at,
                epoch: req.parent_epoch,
            };
            write_desc(
                &cell_marked,
                child_marked,
                origin_marked,
                "not-a-real-bucket://unreachable",
                true,
            );
            futures::executor::block_on(host.accept(m_marked, child_marked)).unwrap();
            let entry_marked = Entry {
                child: child_marked,
                path: cell_marked.clone(),
                origin: Origin {
                    parent: CellId { tenant: req.tenant, id: req.parent_cell },
                    at: req.at,
                    epoch: req.parent_epoch,
                },
                bucket: "not-a-real-bucket://unreachable".to_owned(),
                epoch: req.epoch,
                migrating: None,
            };
            futures::executor::block_on(host.note(&entry_marked)).unwrap();
            let outgoing_marker = super::super::Marker {
                migration: 0xdead_beef,
                peer: "127.0.0.1:9".to_owned(),
                incarnation: 42,
                token: 7,
            };
            std::fs::write(cell_marked.join(super::super::MARKER), outgoing_marker.bytes())
                .unwrap();
            let marked_err =
                runtime.block_on(finish_accepted(&daemon, &host, m_marked)).expect_err(
                    "#2109: finish_accepted must defer with UNAVAILABLE while MARKER exists",
                );
            assert_eq!(marked_err.code(), tonic::Code::Unavailable, "{marked_err:?}");
            // #2116: `release` on `migrating == None` with an onward `MARKER` still cleans up
            // `accepted/<m_marked>` without rewriting the journal or touching `MARKER`.
            runtime.block_on(release(&daemon, m_marked)).expect(
                "#2116: release on finalized entry with onward MARKER must clean up acceptance",
            );
            assert!(
                !futures::executor::block_on(host.accepted(m_marked)).unwrap(),
                "#2116: release must unlink accepted/<migration> instead of leaking it"
            );
            assert!(
                cell_marked.join(super::super::MARKER).exists(),
                "#2116: release must leave onward MARKER intact"
            );

            // #2120: finalized `release` must also succeed when the onward `MARKER` is corrupt or
            // unreadable (never propagating a marker decode/I/O error and leaking acceptance),
            // preserving the corrupt marker on disk.
            futures::executor::block_on(host.accept(m_marked, child_marked)).unwrap();
            std::fs::write(cell_marked.join(super::super::MARKER), b"corrupt-marker").unwrap();
            runtime.block_on(release(&daemon, m_marked)).expect(
                "#2120: release on finalized entry with corrupt MARKER must still clean up acceptance",
            );
            assert!(
                !futures::executor::block_on(host.accepted(m_marked)).unwrap(),
                "#2120: release must unlink accepted/<migration> despite corrupt onward MARKER"
            );
            assert_eq!(
                std::fs::read(cell_marked.join(super::super::MARKER)).unwrap(),
                b"corrupt-marker",
                "#2120: release must preserve the onward MARKER file untouched"
            );

            // Simulate onward hand-over refused: re-seed acceptance, remove `MARKER`, and verify
            // retry now transfers the staged promotion still naming `source_inc`.
            futures::executor::block_on(host.accept(m_marked, child_marked)).unwrap();
            std::fs::remove_file(cell_marked.join(super::super::MARKER)).unwrap();
            let entry_marked_live =
                Entry { bucket: "memory:///live-writer-promo".to_owned(), ..entry_marked.clone() };
            write_desc(
                &cell_marked,
                child_marked,
                entry_marked.origin,
                "memory:///live-writer-promo",
                true,
            );
            futures::executor::block_on(host.note(&entry_marked_live)).unwrap();
            runtime.block_on(async {
                let bucket = cladefs_core::host_cell::bucket_loaded_on(
                    &daemon.host,
                    "memory:///live-writer-promo",
                )
                .await
                .unwrap();
                let pkeys = bucket_cell::lifecycle::PromoteKeys {
                    owner: 1,
                    kek: None,
                    deks: Vec::new(),
                    inherited: Vec::new(),
                };
                bucket_cell::lifecycle::promote_ephemeral(
                    &*bucket,
                    child_marked,
                    bucket_cell::cell::Kind::Disk,
                    None,
                    source_inc,
                    &pkeys,
                )
                .await
                .unwrap();
                finish_accepted(&daemon, &host, m_marked)
                    .await
                    .expect("#2109: finish_accepted must succeed once MARKER clears");
                let head = bucket_cell::head::get(&*bucket, child_marked).await.unwrap().unwrap();
                assert_eq!(
                    head.promoting,
                    Some(host.incarnation()),
                    "#2109: once MARKER clears, retry must transfer staged promotion to destination"
                );
            });

            // #2093, #2103, #2104, #2110 & #2115: a live writer / opening attempt holding
            // `Claim::Writer` must NOT block `finish_accepted` with `EBUSY`, AND `finish_accepted`
            // must transfer a real staged `Head::promoting` owned by `source_inc` to
            // `host.incarnation()` and finalize `Receiving` -> `None`. First verify #2115: an
            // unreadable/missing/corrupt cell description defers with `UNAVAILABLE`.
            let m_live = 0xb2;
            let cell_live = root.join("vm-live-writer");
            std::fs::create_dir_all(&cell_live).unwrap();
            let child_live = CellId { tenant: req.tenant, id: req.cell + 1 };
            futures::executor::block_on(host.accept(m_live, child_live)).unwrap();
            let entry_live = Entry {
                child: child_live,
                path: cell_live.clone(),
                origin: entry_marked.origin,
                bucket: "memory:///live-writer-promo".to_owned(),
                epoch: req.epoch,
                migrating: Some(Migrating::Receiving { id: m_live, token: 5 }),
            };
            futures::executor::block_on(host.note(&entry_live)).unwrap();
            // Missing description -> UNAVAILABLE (#2115).
            let missing_err = runtime
                .block_on(finish_accepted(&daemon, &host, m_live))
                .expect_err("#2115: missing cell description must defer finish_accepted");
            assert_eq!(missing_err.code(), tonic::Code::Unavailable, "{missing_err:?}");
            // Corrupt description -> UNAVAILABLE (#2115).
            std::fs::write(cell_live.join(local_cell::DESCRIPTION), b"corrupt-store").unwrap();
            let corrupt_err = runtime
                .block_on(finish_accepted(&daemon, &host, m_live))
                .expect_err("#2115: corrupt cell description must defer finish_accepted");
            assert_eq!(corrupt_err.code(), tonic::Code::Unavailable, "{corrupt_err:?}");
            // Valid ephemeral description -> proceeds (#2115).
            write_desc(
                &cell_live,
                child_live,
                entry_marked.origin,
                "memory:///live-writer-promo",
                true,
            );
            runtime.block_on(async {
                let bucket = cladefs_core::host_cell::bucket_loaded_on(
                    &daemon.host,
                    "memory:///live-writer-promo",
                )
                .await
                .unwrap();
                let pkeys = bucket_cell::lifecycle::PromoteKeys {
                    owner: 1,
                    kek: None,
                    deks: Vec::new(),
                    inherited: Vec::new(),
                };
                bucket_cell::lifecycle::promote_ephemeral(
                    &*bucket,
                    child_live,
                    bucket_cell::cell::Kind::Disk,
                    None,
                    source_inc,
                    &pkeys,
                )
                .await
                .unwrap();
                assert_eq!(
                    bucket_cell::head::get(&*bucket, child_live).await.unwrap().unwrap().promoting,
                    Some(source_inc)
                );

                let writer: Arc<dyn crate::cells::CellWriter> = Arc::new(LiveWriter);
                let key = crate::cells::cell_dir_key(&cell_live);
                let _writer_hold =
                    crate::cells::hold_to_write(&daemon, &key, Arc::downgrade(&writer))
                        .await
                        .unwrap();
                finish_accepted(&daemon, &host, m_live)
                    .await
                    .expect("#2093/#2103: live writer must not block durable acceptance ack");
                let head_after =
                    bucket_cell::head::get(&*bucket, child_live).await.unwrap().unwrap();
                assert_eq!(
                    head_after.promoting,
                    Some(host.incarnation()),
                    "#2110: finish_accepted under Claim::Writer must transfer Head::promoting to destination"
                );
                let finalized = futures::executor::block_on(host.entry(child_live))
                    .unwrap()
                    .unwrap();
                assert!(
                    finalized.migrating.is_none(),
                    "#2104: finish_accepted must finalize Receiving -> None even while Claim::Writer is held"
                );
                assert!(
                    daemon.migrations.incoming.lock().unwrap().outcomes_by_id.contains_key(&m_live)
                );

                // #2104 for `release`: reset entry to `Receiving` with durable acceptance while
                // `Claim::Writer` is still held, call `release`, and verify the journal entry is
                // finalized to `migrating = None` before the acceptance record is removed.
                futures::executor::block_on(host.note(&entry_live)).unwrap();
                release(&daemon, m_live).await.unwrap();
                let after_release = futures::executor::block_on(host.entry(child_live))
                    .unwrap()
                    .unwrap();
                assert!(
                    after_release.migrating.is_none(),
                    "#2104: release must finalize Receiving -> None before deleting acceptance"
                );
                assert!(!futures::executor::block_on(host.accepted(m_live)).unwrap());

                // #2119 & #2121: deterministically pause a duplicate `finish_accepted` right AFTER
                // `host.accepted_cell(m_dup)` returns `Some(child_live)` and BEFORE acquiring
                // `taking(child)` or rewriting `host.accept`; run `release` while the duplicate is
                // paused, then resume it and assert `accepted/<m_dup>` stays absent.
                let m_dup = 0xb5;
                futures::executor::block_on(host.accept(m_dup, child_live)).unwrap();
                let (paused_tx, paused_rx) = tokio::sync::oneshot::channel::<()>();
                let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
                let d_dup = Arc::clone(&daemon);
                let h_dup = Arc::clone(&host);
                let dup_task = tokio::spawn(async move {
                    finish_accepted_with_hook(&d_dup, &h_dup, m_dup, move || async move {
                        let _ = paused_tx.send(());
                        let _ = resume_rx.await;
                    })
                    .await
                });
                tokio::time::timeout(Duration::from_secs(5), paused_rx)
                    .await
                    .expect("#2121: duplicate finish_accepted did not pause after accepted_cell")
                    .unwrap();
                release(&daemon, m_dup).await.unwrap();
                assert!(
                    !futures::executor::block_on(host.accepted(m_dup)).unwrap(),
                    "#2121: release must remove accepted/<m_dup> while duplicate is paused"
                );
                resume_tx.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(5), dup_task)
                    .await
                    .unwrap()
                    .unwrap()
                    .expect("#2119: duplicate finish_accepted after release must return Ok");
                assert!(
                    !futures::executor::block_on(host.accepted(m_dup)).unwrap(),
                    "#2119/#2121: duplicate finish_accepted must not recreate released acceptance record"
                );
            });

            // #2108 & #2114: `promote::hold_for_promote` requires a readable cell ID (refusing
            // missing/corrupt dirs instead of returning without `Taking`) and acquires
            // `taking(child)` before `hold_cell_alone` so `finish_accepted` and `release` cannot
            // race `host.retire` and recreate a retired journal entry.
            let m_promo = 0xb4;
            let cell_promo = root.join("vm-promote-race");
            let child_promo = CellId { tenant: req.tenant, id: req.cell + 3 };
            // #2114: missing dir -> ENOENT, corrupt description -> EINVAL.
            runtime.block_on(async {
                assert_eq!(
                    crate::promote::hold_for_promote(&daemon, &cell_promo).await.err(),
                    Some(Errno::ENOENT),
                    "#2114: hold_for_promote must fail ENOENT when directory is absent"
                );
                std::fs::create_dir_all(&cell_promo).unwrap();
                std::fs::write(cell_promo.join(local_cell::DESCRIPTION), b"corrupt").unwrap();
                assert_eq!(
                    crate::promote::hold_for_promote(&daemon, &cell_promo).await.err(),
                    Some(Errno::EINVAL),
                    "#2114: hold_for_promote must fail EINVAL when description is corrupt"
                );
            });
            write_desc(
                &cell_promo,
                child_promo,
                entry_marked.origin,
                "not-a-real-bucket://unreachable",
                true,
            );
            futures::executor::block_on(host.accept(m_promo, child_promo)).unwrap();
            let entry_promo = Entry {
                child: child_promo,
                path: cell_promo.clone(),
                origin: entry_marked.origin,
                bucket: "not-a-real-bucket://unreachable".to_owned(),
                epoch: req.epoch,
                migrating: None,
            };
            futures::executor::block_on(host.note(&entry_promo)).unwrap();
            runtime.block_on(async {
                let (taking_hold, path_hold) =
                    crate::promote::hold_for_promote(&daemon, &cell_promo).await.unwrap();
                let d_fin = Arc::clone(&daemon);
                let h_fin = Arc::clone(&host);
                let fin_task =
                    tokio::spawn(async move { finish_accepted(&d_fin, &h_fin, m_promo).await });
                let d_rel = Arc::clone(&daemon);
                let rel_task = tokio::spawn(async move { release(&d_rel, m_promo).await });
                tokio::time::sleep(Duration::from_millis(40)).await;
                assert!(
                    !fin_task.is_finished() && !rel_task.is_finished(),
                    "#2108: finish_accepted and release must wait on taking(child) during promotion"
                );
                // Promotion flips `store` to bucket-backed and retires the ephemeral journal entry.
                write_desc(
                    &cell_promo,
                    child_promo,
                    entry_marked.origin,
                    "not-a-real-bucket://unreachable",
                    false,
                );
                futures::executor::block_on(host.forget(child_promo)).unwrap();
                drop(path_hold);
                drop(taking_hold);
                tokio::time::timeout(Duration::from_secs(5), fin_task)
                    .await
                    .unwrap()
                    .unwrap()
                    .expect("#2108: finish_accepted after promotion retirement must succeed");
                tokio::time::timeout(Duration::from_secs(5), rel_task)
                    .await
                    .unwrap()
                    .unwrap()
                    .expect("#2108: release after promotion retirement must succeed");
                assert!(
                    futures::executor::block_on(host.entry(child_promo)).unwrap().is_none(),
                    "#2108: acceptance retry/release must never recreate retired promoted journal entry"
                );

                // Defense-in-depth crash window: even if a stale `migrating: None` journal entry
                // remains after `store` already flipped to bucket-backed, `finish_accepted` must
                // skip `transfer_promotion` (unreachable bucket never opened) and return `Ok(())`.
                local_cell::upload::blocking(|| {
                    futures::executor::block_on(host.accept(m_promo, child_promo)).unwrap();
                    futures::executor::block_on(host.note(&entry_promo)).unwrap();
                });
                finish_accepted(&daemon, &host, m_promo).await.expect(
                    "#2108: already bucket-backed cell must skip transfer_promotion and journal rewrite",
                );
            });

            // #2094: a partial failure inside `refuse` (`retire` fails on invalid bucket URL)
            // still clears `active` and publishes `Failed`.
            let m_refuse = 0xb3;
            let cell_refuse = root.join("vm-partial-refuse");
            let child_refuse = CellId { tenant: req.tenant, id: req.cell + 2 };
            let entry_refuse = Entry {
                child: child_refuse,
                path: cell_refuse,
                origin: entry_marked.origin,
                bucket: "not-a-real-bucket://unreachable".to_owned(),
                epoch: req.epoch,
                migrating: Some(Migrating::Receiving { id: m_refuse, token: 9 }),
            };
            daemon.migrations.note_incoming_preparing(m_refuse, child_refuse);
            let res = runtime.block_on(refuse(
                &daemon,
                &host,
                &entry_refuse,
                Errno::EIO,
                "staging failed",
            ));
            assert!(res.is_err(), "retire must fail on unreachable bucket URL");
            let incoming = daemon.migrations.incoming.lock().unwrap();
            assert!(
                !incoming.active.contains_key(&child_refuse),
                "#2094: partial refuse failure must not strand active entry"
            );
            assert!(
                matches!(
                    incoming.outcomes.get(&child_refuse),
                    Some((_, IncomingOutcome::Failed { .. }))
                ),
                "#2094: partial refuse failure must publish cell-wide Failed outcome"
            );
        }

        /// Regression test for review 337 findings #2005-#2010:
        /// - #2005: a partially deleted fork on disk A (`store.deleted` after `delete::cell`)
        ///   blocks `target::prepare` from preparing a replacement on disk B until cleanup finishes.
        /// - #2006/#2007: `delete_on` commits `store -> store.deleted` before retiring the parent
        ///   reference so the directory is immediately unopenable, and retries finish removal.
        /// - #2008: `open_ephemeral_on` and `promote::prepare_on` refuse a copy whose path does
        ///   not match the journal entry's directory.
        /// - #2009: a leftover `PROMOTING_MARKER` does not block retrying a deletion whose `store`
        ///   was already renamed to `store.deleted`.
        /// - #2010: `renew` returns `NOT_FOUND` immediately once `host.accept` succeeds and stays
        ///   `NOT_FOUND` after `finish_accepted` completes.
        #[test]
        fn ephemeral_delete_retry_ownership_and_post_accept_renew() {
            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let disk_a = dir.path().join("disk-a");
            let disk_b = dir.path().join("disk-b");
            std::fs::create_dir_all(&disk_a).unwrap();
            std::fs::create_dir_all(&disk_b).unwrap();
            let pool =
                crate::disks::DiskPool::from_roots(daemon.host.bucket_host(), &[disk_a, disk_b])
                    .unwrap();
            daemon.disk_pool.set(std::sync::Arc::new(pool)).ok().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            // Use a shared local `file://` bucket so separate `Daemon::new()` instances
            // (`no_journal_daemon`, `fresh_daemon`) observe the exact same bucket state and
            // ephemeral GC references as `daemon`.
            let bucket_dir = root.join("bucket");
            std::fs::create_dir_all(&bucket_dir).unwrap();
            let bucket_url = format!("file://{}", bucket_dir.display());
            // SAFETY: each test runs in its own nextest/bazel process before spawning worker
            // threads that read `CLADEFSD_BUCKET`.
            unsafe {
                std::env::set_var("CLADEFSD_BUCKET", &bucket_url);
            }
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

            let m1 = 0x71;
            let (child, origin, hand_over_m1) = stage_forked_ephemeral(
                &daemon,
                &runtime,
                &host,
                &root.join("src-a"),
                m1,
                Path::new(""),
                1,
            );
            let canonical_a = futures::executor::block_on(host.entry(child))
                .unwrap()
                .expect("receiving entry")
                .path;

            // #2024: Premature `release` on an active `Receiving` migration must be a no-op and
            // leave `renew` succeeding.
            runtime.block_on(release(&daemon, m1)).unwrap();
            assert!(
                renew(&daemon, m1).is_ok(),
                "premature release on Receiving migration must not clear renew state"
            );

            // #2010: Fail after `host.accept` (at `migration::noting_taken`) and verify `renew`
            // already returns `NOT_FOUND`, and remains `NOT_FOUND` after retry via
            // `finish_accepted`.
            fail::cfg("migration::noting_taken", "1*return").unwrap();
            let first = runtime.block_on(hand_over(&daemon, hand_over_m1.clone()));
            fail::remove("migration::noting_taken");
            assert_eq!(first.err().map(|s| s.code()), Some(tonic::Code::Internal));
            assert_eq!(
                renew(&daemon, m1).err().map(|s| s.code()),
                Some(tonic::Code::NotFound),
                "renew must return NOT_FOUND once host.accept succeeded"
            );
            assert!(runtime.block_on(hand_over(&daemon, hand_over_m1)).unwrap());
            assert_eq!(
                renew(&daemon, m1).err().map(|s| s.code()),
                Some(tonic::Code::NotFound),
                "renew must stay NOT_FOUND after accepted retry completes"
            );
            daemon.disk_pool().unwrap().register_cell(child, canonical_a.clone());

            // #2008: A copy of the same cell at another directory must be refused by both open
            // and promote while the journal owns `canonical_a`.
            let other_copy = root.join("other-copy");
            std::fs::create_dir_all(&other_copy).unwrap();
            for entry in std::fs::read_dir(&canonical_a).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    std::fs::copy(entry.path(), other_copy.join(entry.file_name())).unwrap();
                }
            }
            let open_other = runtime.block_on(
                cladefs_core::Opening::here_on(daemon.host.clone()).unwrap().open(&other_copy),
            );
            assert_eq!(
                open_other.err().and_then(|err| err.errno()),
                Some(Errno::EBUSY),
                "Opening::open must refuse a copy whose path differs from the journal entry"
            );
            let promote_other =
                runtime.block_on(crate::promote::prepare_on(&daemon, other_copy.clone(), 0));
            assert_eq!(
                promote_other.err().and_then(|s| crate::control::errno(&s)),
                Some(Errno::EBUSY),
                "promote::prepare_on must refuse a copy whose path differs from the journal entry"
            );

            // #2021: A fork whose `store` was renamed to `store.deleted` while `local-checkpoint`
            // (naming a parent) is still present must NOT be deleted by a daemon without
            // `CLADEFSD_EPHEMERAL` or with a fresh journal missing its ownership entry.
            local_cell::commit_delete_host(&other_copy).unwrap();
            let no_journal_daemon = Daemon::new();
            assert_eq!(
                runtime.block_on(crate::cells::drop_here(&no_journal_daemon, other_copy.clone())),
                Err(Errno::EBUSY),
                "store.deleted fork with pending local-checkpoint must be refused without journal"
            );
            let fresh_daemon = Daemon::new();
            let _fresh_eph = futures::executor::block_on(ephemeral_host::open_on(
                &fresh_daemon.host,
                &dir.path().join("fresh-eph-339"),
            ))
            .unwrap();
            assert_eq!(
                runtime.block_on(crate::cells::drop_here(&fresh_daemon, other_copy.clone())),
                Err(Errno::EBUSY),
                "store.deleted fork with pending local-checkpoint must be refused with fresh journal"
            );
            // #2048: `DeleteCell` passing a different default bucket (e.g. an empty fallback
            // bucket B after `store` was renamed) must still check the bucket URL recorded in
            // `store.deleted` and refuse with `EBUSY`.
            let other_bucket_dir = root.join("other-bucket");
            std::fs::create_dir_all(&other_bucket_dir).unwrap();
            let other_bucket = runtime
                .block_on(cladefs_core::host_cell::bucket_loaded_on(
                    &fresh_daemon.host,
                    &format!("file://{}", other_bucket_dir.display()),
                ))
                .unwrap();
            let del_wrong_bucket = runtime.block_on(cladefs_core::OpenCell::delete_on(
                &fresh_daemon.host,
                &other_copy,
                Some(&other_bucket),
            ));
            assert_eq!(
                del_wrong_bucket.err().and_then(|err| err.errno()),
                Some(Errno::EBUSY),
                "DeleteCell with a different default bucket must still check store.deleted's bucket"
            );
            assert!(other_copy.exists(), "refused pending-retirement fork must stay on disk");

            // #2023: An empty unmarked directory (as left by a failed final `rmdir` in
            // `remove_cell`) must NOT be removed by `removed_if_unmade_marked_on`.
            let failed_rmdir_dir = root.join("failed-rmdir");
            std::fs::create_dir_all(&failed_rmdir_dir).unwrap();
            crate::cells::removed_if_unmade_marked_on(&daemon.host, &failed_rmdir_dir).unwrap();
            assert!(
                failed_rmdir_dir.exists(),
                "empty unmarked directory from failed rmdir must not be wiped as unmade"
            );

            // #2006/#2009/#2005/#2025: Place `PROMOTING_MARKER` on the unpromoted fork, fail
            // `DropCell` at `delete::cell`, verify `store` is already renamed to `store.deleted`
            // and `local-checkpoint` was removed once retirement finished, force `pick_disk()`
            // onto `disk-1` (distinct from `disk-0`) and verify `target::prepare` still returns
            // `ALREADY_EXISTS`, and verify retry deletes cleanly even with `PROMOTING_MARKER`.
            local_cell::mark_promoting_on(daemon.host.local(), &canonical_a).unwrap();
            fail::cfg("delete::cell", "1*return").unwrap();
            let dropped = runtime.block_on(crate::cells::drop_here(&daemon, canonical_a.clone()));
            fail::remove("delete::cell");
            assert!(dropped.is_err(), "DropCell must fail at delete::cell failpoint");
            assert!(
                !canonical_a.join(local_cell::DESCRIPTION).exists()
                    && local_cell::deleting_host(&canonical_a).unwrap(),
                "store must be committed to store.deleted before retirement"
            );
            assert!(
                !canonical_a.join(local_cell::LOCAL_CHECKPOINT).exists(),
                "local-checkpoint must be removed before forgetting journal entry"
            );
            assert!(
                canonical_a.join(local_cell::PROMOTING_MARKER).exists(),
                "PROMOTING_MARKER remains on disk after delete::cell interruption"
            );
            assert!(
                futures::executor::block_on(host.entry(child)).unwrap().is_none(),
                "journal entry retired after committing store.deleted"
            );
            let open_deleting = runtime.block_on(
                cladefs_core::Opening::here_on(daemon.host.clone()).unwrap().open(&canonical_a),
            );
            assert!(open_deleting.is_err(), "committed-to-delete fork must not open");

            // #2005/#2025: Drain disk-0 so `pick_disk()` MUST select disk-1 (`canonical_b`, which
            // does not exist), exercising the pool-wide `find_cell` check across disks.
            let pool_ref = daemon.disk_pool().unwrap();
            pool_ref
                .update_governance(
                    "disk-0",
                    crate::disks::GovernanceUpdate {
                        placement: Some(bucket_cell::host_disk::DiskPlacement::Drain),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(pool_ref.pick_disk().unwrap().id, "disk-1");
            let canonical_b = crate::disks::DiskPool::cell_path(&pool_ref.disks()[1], child);
            assert_ne!(canonical_b, canonical_a);
            assert!(!canonical_b.exists(), "destination path on disk-1 must be absent");
            let replacement_req = MigratePrepareRequest {
                tenant: child.tenant,
                cell: child.id,
                parent_tenant: origin.parent.tenant,
                parent_cell: origin.parent.id,
                at: origin.at,
                parent_epoch: origin.epoch,
                bucket: bucket_url,
                epoch: 2,
                ..prepare_of(0x73, Path::new(""))
            };
            let prep_dup = runtime.block_on(prepare(&daemon, replacement_req));
            assert_eq!(
                prep_dup.err().map(|s| s.code()),
                Some(tonic::Code::AlreadyExists),
                "target::prepare on disk-1 must refuse replacement while disk-0 holds store.deleted"
            );

            // #2009: Retrying `DropCell` must succeed despite leftover `PROMOTING_MARKER` and
            // absent journal entry, removing `canonical_a` completely.
            runtime.block_on(crate::cells::drop_here(&daemon, canonical_a.clone())).unwrap();
            assert!(!canonical_a.exists(), "DropCell retry must finish deleting canonical_a");

            // #2029: Now that the bucket reference for `child` has been retired, `other_copy`
            // (which still has `store.deleted` and `local-checkpoint`, matching an upgrade from a
            // pre-fix daemon that stopped between `store` rename and checkpoint removal) must
            // delete cleanly instead of returning `EBUSY` indefinitely.
            assert!(
                other_copy.join(local_cell::LOCAL_CHECKPOINT).exists(),
                "other_copy still carries local-checkpoint for upgrade-recovery check"
            );
            runtime.block_on(crate::cells::drop_here(&daemon, other_copy.clone())).unwrap();
            assert!(!other_copy.exists(), "already-retired upgraded fork must delete cleanly");
        }

        /// Board 15554: boot cleanup (`retire_stale`) must NOT retire/forget an accepted
        /// migration's journal entry when `store` or `local-checkpoint` is missing on disk,
        /// because forgetting the entry would make a retried `MigrateHandOver` (`finish_accepted`)
        /// see `host.entry(child) == None` and falsely acknowledge `true` to the source.
        #[test]
        fn retire_stale_preserves_accepted_entry_with_missing_store_so_retry_defers() {
            let daemon = Daemon::new();
            daemon.serving.send_replace(true);
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            let bucket_url = "memory:///cells".to_owned();

            // Helper to write a valid ephemeral cell description (optionally with local-checkpoint).
            let write_store = |cell_dir: &Path, child: CellId, ephemeral: bool, with_ckpt: bool| {
                std::fs::create_dir_all(cell_dir).unwrap();
                let eph = if ephemeral { "ephemeral yes\n" } else { "" };
                let body = format!(
                    "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket {bucket_url}\n{eph}",
                    local_cell::DESCRIPTION_HEADER,
                    local_cell::FORMAT.current,
                );
                std::fs::write(cell_dir.join(local_cell::DESCRIPTION), body).unwrap();
                if with_ckpt {
                    let origin =
                        Origin { parent: CellId { tenant: child.tenant, id: 1 }, at: 1, epoch: 1 };
                    std::fs::write(
                        cell_dir.join(local_cell::LOCAL_CHECKPOINT),
                        make_checkpoint_bytes(child, origin),
                    )
                    .unwrap();
                }
            };

            // 1. Accepted `Receiving` entry with missing `store` (unmade): `retire_stale` must
            //    keep the `Receiving` journal entry and `finish_accepted` retry must defer with
            //    `UNAVAILABLE` instead of acknowledging `true`.
            let m_missing = 0xd1;
            let child_missing = CellId { tenant: 1, id: 501 };
            let dir_missing = root.join("accepted-missing-store");
            std::fs::create_dir_all(&dir_missing).unwrap();
            futures::executor::block_on(host.accept(m_missing, child_missing)).unwrap();
            let entry_missing = Entry {
                child: child_missing,
                path: dir_missing.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: m_missing, token: 1 }),
            };
            futures::executor::block_on(host.note(&entry_missing)).unwrap();

            // 2. Accepted `Receiving` entry with `store` present but missing `local-checkpoint`:
            //    `retire_stale` must keep the entry and `finish_accepted` must defer `UNAVAILABLE`.
            let m_no_ckpt = 0xd2;
            let child_no_ckpt = CellId { tenant: 1, id: 502 };
            let dir_no_ckpt = root.join("accepted-missing-ckpt");
            write_store(&dir_no_ckpt, child_no_ckpt, true, false);
            futures::executor::block_on(host.accept(m_no_ckpt, child_no_ckpt)).unwrap();
            let entry_no_ckpt = Entry {
                child: child_no_ckpt,
                path: dir_no_ckpt.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: m_no_ckpt, token: 2 }),
            };
            futures::executor::block_on(host.note(&entry_no_ckpt)).unwrap();

            // 3. Accepted entry already finalized to `migrating == None` with missing `store`
            //    while `accepted/<migration>` still exists: `retire_stale` must also preserve the
            //    entry so retry defers `UNAVAILABLE`.
            let m_finalized = 0xd3;
            let child_finalized = CellId { tenant: 1, id: 503 };
            let dir_finalized = root.join("accepted-finalized-missing-store");
            std::fs::create_dir_all(&dir_finalized).unwrap();
            futures::executor::block_on(host.accept(m_finalized, child_finalized)).unwrap();
            let entry_finalized = Entry {
                child: child_finalized,
                path: dir_finalized.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: None,
            };
            futures::executor::block_on(host.note(&entry_finalized)).unwrap();

            // 4. Accepted `Receiving` entry whose cell was genuinely promoted to bucket-backed on
            //    disk: `retire_stale` retires it cleanly.
            let m_promoted = 0xd4;
            let child_promoted = CellId { tenant: 1, id: 504 };
            let dir_promoted = root.join("accepted-promoted");
            write_store(&dir_promoted, child_promoted, false, false);
            futures::executor::block_on(host.accept(m_promoted, child_promoted)).unwrap();
            let entry_promoted = Entry {
                child: child_promoted,
                path: dir_promoted.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: m_promoted, token: 4 }),
            };
            futures::executor::block_on(host.note(&entry_promoted)).unwrap();

            // 5. Review 394 #2390: a bucket-backed cell with a DIFFERENT CellId at `entry.path`
            //    must NOT be treated as promoted (retire_stale preserves entry, finish_accepted
            //    defers UNAVAILABLE).
            let m_other_cell = 0xd5;
            let child_other = CellId { tenant: 1, id: 505 };
            let dir_other = root.join("accepted-different-bucket-cell");
            write_store(&dir_other, CellId { tenant: 1, id: 9999 }, false, false);
            futures::executor::block_on(host.accept(m_other_cell, child_other)).unwrap();
            let entry_other = Entry {
                child: child_other,
                path: dir_other.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: m_other_cell, token: 5 }),
            };
            futures::executor::block_on(host.note(&entry_other)).unwrap();

            // 6. Review 394 #2391: an ephemeral cell with valid `store` and valid
            //    `local-checkpoint` whose referenced live segment is missing must NOT be finalized
            //    at boot or acknowledged on retry.
            let m_missing_seg = 0xd6;
            let child_missing_seg = CellId { tenant: 1, id: 506 };
            let dir_missing_seg = root.join("accepted-missing-segment");
            {
                let seg_origin = Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 };
                let mem_dir = local_cell::MemDir::new();
                let (encoded_keys, keys) = make_ephemeral_keys(child_missing_seg, Some(seg_origin));
                let state = bucket_cell::State::of(
                    child_missing_seg,
                    bucket_cell::recovery::Extents::new(),
                );
                let parent = local_cell::Parent {
                    cell: seg_origin.parent,
                    version: 1,
                    at: seg_origin.at,
                    epoch: seg_origin.epoch,
                };
                let checkpoint = local_cell::LocalCheckpoint::fork(parent, &state, encoded_keys);
                let desc = local_cell::Description {
                    block_size: 4096,
                    capacity: 1 << 20,
                    cell: child_missing_seg,
                };
                local_cell::LocalCell::make_ephemeral(
                    &mem_dir,
                    desc,
                    Some(&bucket_url),
                    Some(bucket_cell::cell::Kind::Disk),
                    &checkpoint,
                    keys.encrypting(),
                    |_| Ok(()),
                )
                .unwrap();
                let opened = local_cell::LocalCell::recover_unmade(mem_dir.clone())
                    .unwrap()
                    .open_ephemeral(
                        local_cell::Options::default(),
                        local_cell::EphemeralOpening {
                            parent: Some(Arc::new(state)),
                            keys,
                            cache: None,
                            held: None,
                        },
                    )
                    .unwrap();
                runtime.block_on(async {
                    opened.made().unwrap();
                    let ext = cladefs_core::ExtentId::new(child_missing_seg.id, 1);
                    opened.write(ext, 0, &vec![0x77u8; 4096]).await.unwrap();
                    opened.commit(None).await.unwrap();
                    opened.close_now().await.unwrap();
                    assert!(opened.checkpoint(true).await.unwrap());
                    opened.close().await.unwrap();
                });
                // Copy store + local-checkpoint to `dir_missing_seg` WITHOUT the live segment,
                // and also build `dir_trunc_seg` with the live segment truncated to 1 byte
                // (review 397 #2428).
                std::fs::create_dir_all(&dir_missing_seg).unwrap();
                let dir_trunc_seg = root.join("accepted-truncated-segment");
                std::fs::create_dir_all(&dir_trunc_seg).unwrap();
                for (rel, bytes) in mem_dir.files() {
                    if rel == local_cell::DESCRIPTION || rel == local_cell::LOCAL_CHECKPOINT {
                        std::fs::write(dir_missing_seg.join(&rel), &bytes).unwrap();
                        std::fs::write(dir_trunc_seg.join(&rel), &bytes).unwrap();
                    }
                }
                let ckpt = local_cell::LocalCheckpoint::decode_unauthenticated(
                    &std::fs::read(dir_missing_seg.join(local_cell::LOCAL_CHECKPOINT)).unwrap(),
                )
                .unwrap();
                let req_segs = ckpt.required_segments(child_missing_seg).unwrap();
                assert!(
                    !req_segs.is_empty(),
                    "test setup must produce a checkpoint referencing a live segment"
                );
                for rel in req_segs {
                    let trunc_path = dir_trunc_seg.join(&rel);
                    std::fs::create_dir_all(trunc_path.parent().unwrap()).unwrap();
                    std::fs::write(&trunc_path, b"x").unwrap();
                }
            }
            futures::executor::block_on(host.accept(m_missing_seg, child_missing_seg)).unwrap();
            let entry_missing_seg = Entry {
                child: child_missing_seg,
                path: dir_missing_seg.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: m_missing_seg, token: 6 }),
            };
            futures::executor::block_on(host.note(&entry_missing_seg)).unwrap();

            // 7. Review 397 #2428: a 1-byte truncated live segment must fail `verify_held`
            //    instead of passing a nonzero-length check.
            let m_trunc_seg = 0xd7;
            let child_trunc_seg = child_missing_seg;
            let dir_trunc_seg = root.join("accepted-truncated-segment");
            let entry_trunc_seg = Entry {
                child: child_trunc_seg,
                path: dir_trunc_seg.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: bucket_url.clone(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: m_trunc_seg, token: 7 }),
            };
            let trunc_reason = runtime
                .block_on(host.verify_held(&entry_trunc_seg))
                .unwrap()
                .expect("review 397 #2428: 1-byte truncated live segment must be rejected");
            assert!(
                trunc_reason.contains("truncated"),
                "expected truncated segment reason, got: {trunc_reason}"
            );

            // Review 397 #2426: `wait_hand_over_on` must NOT report a damaged accepted cell
            // (`child_missing_seg`) as ready for either the explicit migration ID or `0`.
            let disk0 = dir.path().join("disk0");
            std::fs::create_dir_all(&disk0).unwrap();
            daemon.configure_disks(&[disk0.clone()]).unwrap();
            let managed_missing = crate::disks::DiskPool::cell_path(
                &daemon.disk_pool().unwrap().disks()[0],
                child_missing_seg,
            );
            std::fs::create_dir_all(managed_missing.parent().unwrap()).unwrap();
            for entry_file in std::fs::read_dir(&dir_missing_seg).unwrap() {
                let entry_file = entry_file.unwrap();
                std::fs::create_dir_all(&managed_missing).unwrap();
                std::fs::copy(entry_file.path(), managed_missing.join(entry_file.file_name()))
                    .unwrap();
            }
            for query_m in [m_missing_seg, 0] {
                let waited = runtime.block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(120),
                        super::super::wait_hand_over_on(&daemon, child_missing_seg, query_m),
                    )
                    .await
                });
                assert!(
                    waited.is_err(),
                    "review 397 #2426: wait_hand_over_on(m={query_m:x}) must not report damaged \
                     Receiving cell as ready, got {waited:?}"
                );
            }
            std::fs::remove_dir_all(&managed_missing).unwrap();

            let retired = runtime.block_on(host.retire_stale()).unwrap();
            assert_eq!(retired, 1, "only the genuinely promoted accepted cell should be retired");
            assert_eq!(
                futures::executor::block_on(host.entry(child_missing)).unwrap(),
                Some(entry_missing.clone()),
                "board 15554: accepted Receiving entry with missing store must stay intact"
            );
            assert_eq!(
                futures::executor::block_on(host.entry(child_no_ckpt)).unwrap(),
                Some(entry_no_ckpt),
                "board 15554: accepted Receiving entry with missing local-checkpoint must stay intact"
            );
            assert_eq!(
                futures::executor::block_on(host.entry(child_finalized)).unwrap(),
                Some(entry_finalized.clone()),
                "board 15554: accepted finalized entry with missing store must stay intact"
            );
            assert_eq!(
                futures::executor::block_on(host.entry(child_other)).unwrap(),
                Some(entry_other),
                "review 394 #2390: mismatched bucket-backed cell must not retire accepted entry"
            );
            assert_eq!(
                futures::executor::block_on(host.entry(child_missing_seg)).unwrap(),
                Some(entry_missing_seg),
                "review 394 #2391: missing live checkpoint segment must keep Receiving intact"
            );
            assert!(
                futures::executor::block_on(host.entry(child_promoted)).unwrap().is_none(),
                "promoted accepted entry must retire cleanly"
            );

            // Retried hand-over (`finish_accepted`) must defer with `UNAVAILABLE` for all five
            // damaged/mismatched cells instead of acknowledging `true`.
            for (migration, label) in [
                (m_missing, "missing store"),
                (m_no_ckpt, "missing local-checkpoint"),
                (m_finalized, "finalized missing store"),
                (m_other_cell, "different bucket-backed cell"),
                (m_missing_seg, "missing live segment"),
            ] {
                let err = runtime.block_on(finish_accepted(&daemon, &host, migration)).expect_err(
                    &format!("board 15554: retry with {label} must not acknowledge true"),
                );
                assert_eq!(
                    err.code(),
                    tonic::Code::Unavailable,
                    "board 15554: retry with {label} must return UNAVAILABLE, got {err:?}"
                );
            }

            // Review 394 #2392: `refuse` (e.g. invoked by `reap_idle`) on a preserved damaged
            // `Receiving` entry must return `UNAVAILABLE` without finalizing the journal entry or
            // publishing a successful `WaitEphemeralHandOver` outcome.
            let refuse_err = runtime
                .block_on(refuse(
                    &daemon,
                    &host,
                    &entry_missing,
                    Errno::EAGAIN,
                    "reaping idle damaged migration",
                ))
                .expect_err("review 394 #2392: refuse must not finalize damaged Receiving cell");
            assert_eq!(refuse_err.code(), tonic::Code::Unavailable);
            assert_eq!(
                futures::executor::block_on(host.entry(child_missing)).unwrap(),
                Some(entry_missing.clone()),
                "review 394 #2392: damaged Receiving entry must remain Receiving after refuse"
            );

            // Review 394 #2393: a new `prepare` for `child_finalized` (whose directory is removed
            // while its acceptance record still exists) must refuse with `ALREADY_EXISTS` without
            // retiring the preserved journal entry, and retrying `prepare` for `child_missing`
            // (same migration ID after restart while accepted) must defer with `UNAVAILABLE`
            // without wiping the preserved `Receiving` entry.
            std::fs::remove_dir_all(&dir_finalized).unwrap();
            let prep_req = MigratePrepareRequest {
                tenant: child_finalized.tenant,
                cell: child_finalized.id,
                parent_tenant: entry_finalized.origin.parent.tenant,
                parent_cell: entry_finalized.origin.parent.id,
                at: entry_finalized.origin.at,
                parent_epoch: entry_finalized.origin.epoch,
                bucket: bucket_url.clone(),
                epoch: 2,
                ..prepare_of(0xd9, &root.join("new-finalized"))
            };
            let prep_err = runtime
                .block_on(prepare(&daemon, prep_req))
                .expect_err("review 394 #2393: prepare must not retire preserved acceptance");
            assert_eq!(prep_err.code(), tonic::Code::AlreadyExists, "{prep_err:?}");
            assert_eq!(
                futures::executor::block_on(host.entry(child_finalized)).unwrap(),
                Some(entry_finalized),
                "review 394 #2393: preserved finalized entry must remain intact after prepare"
            );

            let same_id_req = MigratePrepareRequest {
                tenant: child_missing.tenant,
                cell: child_missing.id,
                parent_tenant: entry_missing.origin.parent.tenant,
                parent_cell: entry_missing.origin.parent.id,
                at: entry_missing.origin.at,
                parent_epoch: entry_missing.origin.epoch,
                bucket: bucket_url.clone(),
                epoch: entry_missing.epoch,
                ..prepare_of(m_missing, &entry_missing.path)
            };
            let same_id_err = runtime.block_on(prepare(&daemon, same_id_req)).expect_err(
                "review 394 #2393: same-id prepare retry must not wipe accepted Receiving",
            );
            assert_eq!(same_id_err.code(), tonic::Code::AlreadyExists, "{same_id_err:?}");
            assert_eq!(
                futures::executor::block_on(host.entry(child_missing)).unwrap(),
                Some(entry_missing),
                "review 394 #2393: preserved Receiving entry must remain intact after same-id prepare"
            );

            // Review 400 #2440 & review 402 #2460: a populated standalone (parentless) ephemeral
            // cell has no journal entry, must return immediately from `WaitEphemeralHandOver(cell,
            // 0)` when its live segment is intact, and must NOT report ready when a live segment
            // is missing.
            let standalone_id = CellId { tenant: 1, id: 590 };
            let standalone_path = crate::disks::DiskPool::cell_path(
                &daemon.disk_pool().unwrap().disks()[0],
                standalone_id,
            );
            std::fs::create_dir_all(standalone_path.parent().unwrap()).unwrap();
            let standalone_seg_rel = {
                let (encoded_keys, keys) = make_ephemeral_keys(standalone_id, None);
                let ckpt = local_cell::LocalCheckpoint::root(1 << 20, encoded_keys);
                let desc = local_cell::Description {
                    block_size: 4096,
                    capacity: 1 << 20,
                    cell: standalone_id,
                };
                let mem_dir = local_cell::MemDir::new();
                local_cell::LocalCell::make_ephemeral(
                    &mem_dir,
                    desc,
                    Some("memory:///cells"),
                    Some(bucket_cell::cell::Kind::Disk),
                    &ckpt,
                    keys.encrypting(),
                    |_| Ok(()),
                )
                .unwrap();
                let opened = local_cell::LocalCell::recover_unmade(mem_dir.clone())
                    .unwrap()
                    .open_ephemeral(
                        local_cell::Options::default(),
                        local_cell::EphemeralOpening {
                            parent: None,
                            keys,
                            cache: None,
                            held: None,
                        },
                    )
                    .unwrap();
                runtime.block_on(async {
                    opened.made().unwrap();
                    let ext = cladefs_core::ExtentId::new(standalone_id.id, 1);
                    opened.write(ext, 0, &vec![0x66u8; 4096]).await.unwrap();
                    opened.commit(None).await.unwrap();
                    opened.close_now().await.unwrap();
                    assert!(opened.checkpoint(true).await.unwrap());
                    opened.close().await.unwrap();
                });
                std::fs::create_dir_all(&standalone_path).unwrap();
                for (rel, bytes) in mem_dir.files() {
                    let dst = standalone_path.join(&rel);
                    std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                    std::fs::write(&dst, bytes).unwrap();
                }
                let ckpt = local_cell::LocalCheckpoint::decode_unauthenticated(
                    &std::fs::read(standalone_path.join(local_cell::LOCAL_CHECKPOINT)).unwrap(),
                )
                .unwrap();
                ckpt.required_segments(standalone_id).unwrap().into_iter().next().unwrap()
            };
            let waited_standalone = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(300),
                    super::super::wait_hand_over_on(&daemon, standalone_id, 0),
                )
                .await
            });
            assert!(
                matches!(
                    waited_standalone,
                    Ok(Ok(HandedOver { migration: 0, cell })) if cell == standalone_id
                ),
                "review 400 #2440 / review 402 #2460: healthy populated standalone ephemeral cell \
                 must return immediately for migration=0, got {waited_standalone:?}"
            );
            // Remove the standalone cell's live segment: readiness must NOT succeed (#2460).
            std::fs::remove_file(standalone_path.join(&standalone_seg_rel)).unwrap();
            let waited_standalone_missing = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(120),
                    super::super::wait_hand_over_on(&daemon, standalone_id, 0),
                )
                .await
            });
            assert!(
                waited_standalone_missing.is_err(),
                "review 402 #2460: standalone cell missing a live segment must not report ready, \
                 got {waited_standalone_missing:?}"
            );

            // Review 400 #2441, review 402 #2457 & #2458:
            // - Acceptance for another cell (`m_missing`) must NOT satisfy `cell_a`.
            // - Finalized entry pointing to a DIFFERENT directory than `check_dir` must NOT report
            //   ready (#2457).
            // - Durable outgoing `MARKER` or `PROMOTING_MARKER` on `check_dir` must NOT report
            //   ready (#2458).
            let cell_a = CellId { tenant: 1, id: 591 };
            let path_a =
                crate::disks::DiskPool::cell_path(&daemon.disk_pool().unwrap().disks()[0], cell_a);
            write_store(&path_a, cell_a, true, true);
            let entry_a = Entry {
                child: cell_a,
                path: path_a.clone(),
                origin: Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 },
                bucket: "memory:///cells".into(),
                epoch: 1,
                migrating: None,
            };
            futures::executor::block_on(host.note(&entry_a)).unwrap();
            let waited_wrong_m = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(120),
                    super::super::wait_hand_over_on(&daemon, cell_a, m_missing),
                )
                .await
            });
            assert!(
                waited_wrong_m.is_err(),
                "review 400 #2441: acceptance for another cell must not satisfy wait_hand_over_on, \
                 got {waited_wrong_m:?}"
            );
            // #2458: `MARKER` and `PROMOTING_MARKER` must block readiness.
            for marker in [super::super::MARKER, local_cell::PROMOTING_MARKER] {
                let marker_path = path_a.join(marker);
                std::fs::write(&marker_path, b"1").unwrap();
                let waited_marked = runtime.block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(120),
                        super::super::wait_hand_over_on(&daemon, cell_a, 0),
                    )
                    .await
                });
                assert!(
                    waited_marked.is_err(),
                    "review 402 #2458: marker {marker} must prevent wait_hand_over_on readiness, \
                     got {waited_marked:?}"
                );
                std::fs::remove_file(&marker_path).unwrap();
            }
            // #2457: finalized entry naming a different directory than `path_a` must not report
            // ready even if that other directory holds a valid cell for `cell_a`.
            let other_path_a = root.join("cell-a-elsewhere");
            write_store(&other_path_a, cell_a, true, true);
            futures::executor::block_on(
                host.note(&Entry { path: other_path_a, ..entry_a.clone() }),
            )
            .unwrap();
            let waited_wrong_dir = runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(120),
                    super::super::wait_hand_over_on(&daemon, cell_a, 0),
                )
                .await
            });
            assert!(
                waited_wrong_dir.is_err(),
                "review 402 #2457: finalized entry pointing to a different directory must not \
                 satisfy wait_hand_over_on, got {waited_wrong_dir:?}"
            );
            futures::executor::block_on(host.note(&entry_a)).unwrap();

            // Review 400 #2442-#2443 & review 402 #2451-#2453 & #2456:
            // - WAL-recovered `Encryption::Sectors` segment (`footer.segment == 0` under file 1)
            //   passes keyed `verify_held`.
            // - `finish_accepted` caches verification across retries (#2456) and clears on release.
            // - Swapping two equal-length valid segments of the same cell is rejected (#2451).
            // - Flipping 1 ciphertext byte in a wholly-live part is rejected (#2452).
            // - Punching a dead sector in a partially-live part passes, while zeroing/punching a
            //   live sector in that partially-live part is rejected (#2452).
            // - Replacing a segment with one framed under a wrong DEK (passes `NoKeys` CRC!) is
            //   rejected by keyed `Parts::of_suffix` (#2453).
            // - Replacing a segment with an `Encryption::Encrypted` (non-Sectors) frame is
            //   rejected (#2443).
            let child_wal = CellId { tenant: 1, id: 592 };
            let dir_wal = root.join("accepted-wal-recovered-seg");
            {
                let seg_origin = Origin { parent: CellId { tenant: 1, id: 1 }, at: 1, epoch: 1 };
                let mem_dir = local_cell::MemDir::new();
                let (encoded_keys, keys) = make_ephemeral_keys(child_wal, Some(seg_origin));
                let state =
                    bucket_cell::State::of(child_wal, bucket_cell::recovery::Extents::new());
                let parent = local_cell::Parent {
                    cell: seg_origin.parent,
                    version: 1,
                    at: seg_origin.at,
                    epoch: seg_origin.epoch,
                };
                let checkpoint = local_cell::LocalCheckpoint::fork(parent, &state, encoded_keys);
                let desc = local_cell::Description {
                    block_size: 4096,
                    capacity: 1 << 20,
                    cell: child_wal,
                };
                local_cell::LocalCell::make_ephemeral(
                    &mem_dir,
                    desc,
                    Some("memory:///cells"),
                    Some(bucket_cell::cell::Kind::Disk),
                    &checkpoint,
                    keys.encrypting(),
                    |_| Ok(()),
                )
                .unwrap();
                // Segment 0 -> checkpoint; then write extent 2 into segment 1 and crash-recover
                // so `closed_again` closes segment 1 with provisional `footer.segment == 0`.
                let opened = local_cell::LocalCell::recover_unmade(mem_dir.clone())
                    .unwrap()
                    .open_ephemeral(
                        local_cell::Options::default(),
                        local_cell::EphemeralOpening {
                            parent: Some(Arc::new(state.clone())),
                            keys: keys.clone(),
                            cache: None,
                            held: None,
                        },
                    )
                    .unwrap();
                runtime.block_on(async {
                    opened.made().unwrap();
                    let ext1 = cladefs_core::ExtentId::new(child_wal.id, 1);
                    opened.write(ext1, 0, &vec![0x11u8; 4096]).await.unwrap();
                    opened.commit(None).await.unwrap();
                    opened.close_now().await.unwrap();
                    assert!(opened.checkpoint(true).await.unwrap());
                    let ext2 = cladefs_core::ExtentId::new(child_wal.id, 2);
                    opened.write(ext2, 0, &vec![0x22u8; 4096]).await.unwrap();
                    opened.commit(None).await.unwrap();
                    // Drop without closing segment 1 to exercise WAL recovery (`closed_again`).
                    drop(opened);
                });
                let recovered = local_cell::LocalCell::recover_unmade(mem_dir.clone())
                    .unwrap()
                    .open_ephemeral(
                        local_cell::Options::default(),
                        local_cell::EphemeralOpening {
                            parent: Some(Arc::new(state.clone())),
                            keys: keys.clone(),
                            cache: None,
                            held: None,
                        },
                    )
                    .unwrap();
                runtime.block_on(async {
                    assert!(recovered.checkpoint(true).await.unwrap());
                    recovered.close().await.unwrap();
                });
                std::fs::create_dir_all(&dir_wal).unwrap();
                for (rel, bytes) in mem_dir.files() {
                    let dst = dir_wal.join(&rel);
                    std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                    std::fs::write(&dst, bytes).unwrap();
                }
                let entry_wal = Entry {
                    child: child_wal,
                    path: dir_wal.clone(),
                    origin: seg_origin,
                    bucket: "memory:///cells".into(),
                    epoch: 1,
                    migrating: None,
                };
                assert_eq!(
                    runtime.block_on(host.verify_held(&entry_wal)).unwrap(),
                    None,
                    "review 400 #2442: WAL-recovered Sectors segment must pass verify_held"
                );

                // #2456: `finish_accepted` caches verification across retries and clears on
                // release so large cells do not repeatedly re-scan every live byte.
                let m_cached = 0xdd;
                futures::executor::block_on(host.accept(m_cached, child_wal)).unwrap();
                futures::executor::block_on(host.note(&entry_wal)).unwrap();
                let before_calls = host.verify_calls();
                runtime.block_on(finish_accepted(&daemon, &host, m_cached)).unwrap();
                let after_first = host.verify_calls();
                assert_eq!(
                    after_first,
                    before_calls + 1,
                    "first finish_accepted must verify the cell on disk"
                );
                runtime.block_on(finish_accepted(&daemon, &host, m_cached)).unwrap();
                assert_eq!(
                    host.verify_calls(),
                    after_first,
                    "review 402 #2456: second finish_accepted retry must reuse cached verification"
                );
                runtime.block_on(release(&daemon, m_cached)).unwrap();
                assert!(
                    !daemon.migrations.is_verified_accepted(m_cached, child_wal),
                    "release must clear verified_accepted entry"
                );

                // #2451: Swapping segment 0 and segment 1 of the SAME cell (same length, same key)
                // must fail because each footer's `(ExtentId, offset, len)` tuples do not match.
                let ckpt = local_cell::LocalCheckpoint::decode_unauthenticated(
                    &std::fs::read(dir_wal.join(local_cell::LOCAL_CHECKPOINT)).unwrap(),
                )
                .unwrap();
                let req_segs: Vec<String> =
                    ckpt.required_segments(child_wal).unwrap().into_iter().collect();
                assert_eq!(req_segs.len(), 2, "expected 2 live segments for swap test");
                let seg0_bytes = std::fs::read(dir_wal.join(&req_segs[0])).unwrap();
                let seg1_bytes = std::fs::read(dir_wal.join(&req_segs[1])).unwrap();
                std::fs::write(dir_wal.join(&req_segs[0]), &seg1_bytes).unwrap();
                std::fs::write(dir_wal.join(&req_segs[1]), &seg0_bytes).unwrap();
                let swap_reason = runtime
                    .block_on(host.verify_held(&entry_wal))
                    .unwrap()
                    .expect("review 402 #2451: swapped segments of same cell must be rejected");
                assert!(
                    swap_reason.contains("footer does not contain live extent"),
                    "expected footer tuple mismatch reason, got: {swap_reason}"
                );
                // Restore original segments.
                std::fs::write(dir_wal.join(&req_segs[0]), &seg0_bytes).unwrap();
                std::fs::write(dir_wal.join(&req_segs[1]), &seg1_bytes).unwrap();

                // #2452: Flipping 1 ciphertext byte in a wholly-live part must be rejected.
                let mut corrupted = seg0_bytes.clone();
                corrupted[0] ^= 0xff;
                std::fs::write(dir_wal.join(&req_segs[0]), &corrupted).unwrap();
                let corrupt_reason =
                    runtime.block_on(host.verify_held(&entry_wal)).unwrap().expect(
                        "review 402 #2452: flipped ciphertext byte in wholly-live part must fail",
                    );
                assert!(
                    corrupt_reason.contains("integrity"),
                    "expected integrity check failure, got: {corrupt_reason}"
                );
                std::fs::write(dir_wal.join(&req_segs[0]), &seg0_bytes).unwrap();

                // #2453: A valid `Encryption::Sectors` segment framed under an UNHELD key
                // (passing `NoKeys` CRC check!) must be rejected by keyed verification.
                let wrong_dek = extent_frame::Secret::from_bytes(&[0x99u8; 32]);
                let wrong_key_id = extent_frame::KeyId { cell: child_wal.id, generation: 99 };
                let obj_key = Arc::new(extent_frame::ObjectKey::sectors(
                    &wrong_dek,
                    wrong_key_id,
                    extent_frame::Salt([0x77u8; 32]),
                ));
                let mut raw_sector = vec![0x42u8; 4096];
                obj_key.encrypt_sectors(0, &mut raw_sector);
                let raw_part = extent_frame::RawPart::of(0, &raw_sector, &obj_key);
                let wrong_footer = extent_frame::segment::Footer {
                    cell: child_wal,
                    segment: 0,
                    epoch: 1,
                    contents: extent_frame::segment::Contents {
                        extents: vec![(cladefs_core::ExtentId::new(child_wal.id, 1), 0, 4096)],
                        ..Default::default()
                    },
                };
                let mut in_place = extent_frame::Packer::in_place(obj_key);
                in_place.push_raw_parts([raw_part]);
                let wrong_tail =
                    in_place.finish(&wrong_footer.encode(bucket_cell::layout::FORMAT.current));
                let mut wrong_seg = raw_sector;
                wrong_seg.extend_from_slice(&wrong_tail);
                // Confirm `NoKeys` WOULD have accepted its tail while keyed verification rejects.
                assert!(
                    extent_frame::Parts::of_suffix(&wrong_tail, &extent_frame::NoKeys).is_ok(),
                    "test fixture must pass NoKeys"
                );
                std::fs::write(dir_wal.join(&req_segs[0]), &wrong_seg).unwrap();
                let wrong_key_reason = runtime
                    .block_on(host.verify_held(&entry_wal))
                    .unwrap()
                    .expect("review 402 #2453: segment under unheld key must fail keyed verify");
                assert!(
                    wrong_key_reason.contains("keyed part-table"),
                    "expected keyed part-table rejection, got: {wrong_key_reason}"
                );
                std::fs::write(dir_wal.join(&req_segs[0]), &seg0_bytes).unwrap();

                // Replace the live segment with an `Encryption::Encrypted` (non-Sectors) frame:
                // `verify_held` must reject it (review 400 #2443).
                let footer = extent_frame::segment::Footer {
                    cell: child_wal,
                    segment: 0,
                    epoch: 1,
                    contents: extent_frame::segment::Contents::default(),
                };
                let key_id = extent_frame::KeyId { cell: child_wal.id, generation: 1 };
                let dek = extent_frame::Secret::from_bytes(&[0x33u8; 32]);
                let mut packer = extent_frame::Packer::new((&dek, key_id));
                let mut non_sectors = packer.push(&vec![0x33u8; 4096]);
                non_sectors.extend_from_slice(
                    &packer.finish(&footer.encode(bucket_cell::layout::FORMAT.current)),
                );
                std::fs::write(dir_wal.join(&req_segs[0]), &non_sectors).unwrap();
                let non_sectors_reason = runtime
                    .block_on(host.verify_held(&entry_wal))
                    .unwrap()
                    .expect("review 400 #2443: non-Sectors segment must be rejected");
                assert!(
                    non_sectors_reason.contains("Sectors"),
                    "expected Sectors rejection, got: {non_sectors_reason}"
                );

                // #2452 partially-live part: write two extents into segment 0, then free extent 1
                // so sector 0..4096 is punched dead while sector 4096..8192 stays live.
                let child_partial = CellId { tenant: 1, id: 594 };
                let dir_partial = root.join("accepted-partial-seg");
                let (p_keys_bytes, p_ring) = make_ephemeral_keys(child_partial, Some(seg_origin));
                let p_mem = local_cell::MemDir::new();
                let p_state =
                    bucket_cell::State::of(child_partial, bucket_cell::recovery::Extents::new());
                let p_ckpt = local_cell::LocalCheckpoint::fork(parent, &p_state, p_keys_bytes);
                local_cell::LocalCell::make_ephemeral(
                    &p_mem,
                    local_cell::Description {
                        block_size: 4096,
                        capacity: 1 << 20,
                        cell: child_partial,
                    },
                    Some("memory:///cells"),
                    Some(bucket_cell::cell::Kind::Disk),
                    &p_ckpt,
                    p_ring.encrypting(),
                    |_| Ok(()),
                )
                .unwrap();
                let p_cell = local_cell::LocalCell::recover_unmade(p_mem.clone())
                    .unwrap()
                    .open_ephemeral(
                        local_cell::Options::default(),
                        local_cell::EphemeralOpening {
                            parent: Some(Arc::new(p_state)),
                            keys: p_ring,
                            cache: None,
                            held: None,
                        },
                    )
                    .unwrap();
                runtime.block_on(async {
                    p_cell.made().unwrap();
                    let e1 = cladefs_core::ExtentId::new(child_partial.id, 1);
                    let e2 = cladefs_core::ExtentId::new(child_partial.id, 2);
                    p_cell.write(e1, 0, &vec![0xaa; 4096]).await.unwrap();
                    p_cell.write(e2, 0, &vec![0xbb; 4096]).await.unwrap();
                    p_cell.commit(None).await.unwrap();
                    p_cell.close_now().await.unwrap();
                    assert!(p_cell.checkpoint(true).await.unwrap());
                    // Free e1 so sector 0..4096 becomes a punched dead sector in segment 0.
                    p_cell.free(e1).unwrap();
                    p_cell.commit(None).await.unwrap();
                    p_cell.close_now().await.unwrap();
                    assert!(p_cell.checkpoint(true).await.unwrap());
                    p_cell.close().await.unwrap();
                });
                std::fs::create_dir_all(&dir_partial).unwrap();
                for (rel, bytes) in p_mem.files() {
                    let dst = dir_partial.join(&rel);
                    std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                    std::fs::write(&dst, bytes).unwrap();
                }
                let entry_partial = Entry {
                    child: child_partial,
                    path: dir_partial.clone(),
                    origin: seg_origin,
                    bucket: "memory:///cells".into(),
                    epoch: 1,
                    migrating: None,
                };
                assert_eq!(
                    runtime.block_on(host.verify_held(&entry_partial)).unwrap(),
                    None,
                    "partially-live segment with punched dead sector must pass verify_held"
                );
                // Zero out the live sector (4096..8192): must be rejected (#2452).
                let p_ckpt_dec = local_cell::LocalCheckpoint::decode_unauthenticated(
                    &std::fs::read(dir_partial.join(local_cell::LOCAL_CHECKPOINT)).unwrap(),
                )
                .unwrap();
                let p_seg_rel = p_ckpt_dec
                    .required_segments(child_partial)
                    .unwrap()
                    .into_iter()
                    .next()
                    .unwrap();
                let p_seg_path = dir_partial.join(&p_seg_rel);
                let mut p_seg_bytes = std::fs::read(&p_seg_path).unwrap();
                p_seg_bytes[4096..8192].fill(0);
                std::fs::write(&p_seg_path, &p_seg_bytes).unwrap();
                let zero_live_reason =
                    runtime.block_on(host.verify_held(&entry_partial)).unwrap().expect(
                        "review 402 #2452: zeroed live sector in partially-live part must fail",
                    );
                assert!(
                    zero_live_reason.contains("zeroed") || zero_live_reason.contains("sparse"),
                    "expected zeroed/sparse live sector rejection, got: {zero_live_reason}"
                );
            }

            // Review 400 #2445 & review 402 #2454-#2455: drive REAL prepared migrations through
            // `prepare` -> `file` -> `hand_over` (stopped at `migration::accepting` right after
            // `rename`, so `moved_before == true` AND `daemon.migrations.prepared` is populated)
            // and verify all three post-rename retry cases:
            //   1. Mismatched `local-checkpoint` CRC -> refused (`Ok(false)`).
            //   2. Incomplete manifest omitting `local-checkpoint` -> refused (`Ok(false)`).
            //   3. Matching manifest -> accepted (`Ok(true)`).
            let stage_moved_before = |m_id: u64, child_id: u64, dir_name: &str| {
                let c = CellId { tenant: 1, id: child_id };
                let cell_path = root.join(dir_name);
                let mut prep = prepare_of(m_id, &cell_path);
                prep.cell = child_id;
                let origin = Origin {
                    parent: CellId { tenant: prep.parent_tenant, id: prep.parent_cell },
                    at: prep.at,
                    epoch: prep.parent_epoch,
                };
                let (incarnation, token) = runtime.block_on(prepare(&daemon, prep)).unwrap();
                let store_bytes = format!(
                    "{}{}\nblock_size 4096\ncell {c}\ncapacity 4096\nbucket memory:///cells\n\
                     ephemeral yes\n",
                    local_cell::DESCRIPTION_HEADER,
                    local_cell::FORMAT.current,
                )
                .into_bytes();
                let ckpt_bytes = make_checkpoint_bytes(c, origin);
                for (path, bytes) in [
                    (local_cell::DESCRIPTION.to_owned(), store_bytes.clone()),
                    (local_cell::LOCAL_CHECKPOINT.to_owned(), ckpt_bytes.clone()),
                ] {
                    let len = bytes.len() as u64;
                    runtime
                        .block_on(file(
                            &daemon,
                            MigrateFileRequest {
                                migration: m_id,
                                path,
                                offset: 0,
                                bytes,
                                len,
                                holes: Vec::new(),
                            },
                        ))
                        .unwrap();
                }
                let good_files = vec![
                    FileDigest {
                        path: local_cell::DESCRIPTION.into(),
                        len: store_bytes.len() as u64,
                        crc: Some(extent_frame::crc(&store_bytes)),
                    },
                    FileDigest {
                        path: local_cell::LOCAL_CHECKPOINT.into(),
                        len: ckpt_bytes.len() as u64,
                        crc: Some(extent_frame::crc(&ckpt_bytes)),
                    },
                ];
                fail::cfg("migration::accepting", "1*panic").unwrap();
                let first_err = runtime
                    .block_on(hand_over(
                        &daemon,
                        MigrateHandOverRequest {
                            migration: m_id,
                            incarnation,
                            token,
                            files: good_files.clone(),
                            #[allow(deprecated)]
                            placement_token: None,
                            #[allow(deprecated)]
                            bucket_backed: false,
                        },
                    ))
                    .expect_err("first hand_over must fail at migration::accepting after rename");
                fail::remove("migration::accepting");
                assert_eq!(first_err.code(), tonic::Code::Internal);
                assert!(
                    cell_path.exists() && !staging(&cell_path, m_id).exists(),
                    "test setup must leave cell moved_before (renamed into place, not accepted)"
                );
                assert!(
                    daemon.migrations.prepared.lock().unwrap().contains_key(&m_id),
                    "review 402 #2455: prepared map must still contain migration before retry"
                );
                (incarnation, token, good_files)
            };

            // Case 1 (#2445/#2455): mismatched `local-checkpoint` CRC on `moved_before` retry.
            let (inc1, tok1, mut bad_crc_files) =
                stage_moved_before(0xde, 593, "moved-before-bad-crc");
            bad_crc_files[1].crc = Some(bad_crc_files[1].crc.unwrap() ^ 0xffff_ffff);
            let res_bad_crc = runtime
                .block_on(hand_over(
                    &daemon,
                    MigrateHandOverRequest {
                        migration: 0xde,
                        incarnation: inc1,
                        token: tok1,
                        files: bad_crc_files,
                        #[allow(deprecated)]
                        placement_token: None,
                        #[allow(deprecated)]
                        bucket_backed: false,
                    },
                ))
                .unwrap();
            assert!(
                !res_bad_crc,
                "review 402 #2455: moved_before retry with mismatched CRC must be refused"
            );

            // Case 2 (#2454): incomplete manifest omitting `local-checkpoint` on `moved_before`.
            let (inc2, tok2, good_files_2) =
                stage_moved_before(0xdf, 595, "moved-before-omitted-ckpt");
            let omitted_ckpt_files = vec![good_files_2[0].clone()];
            let res_omitted = runtime
                .block_on(hand_over(
                    &daemon,
                    MigrateHandOverRequest {
                        migration: 0xdf,
                        incarnation: inc2,
                        token: tok2,
                        files: omitted_ckpt_files,
                        #[allow(deprecated)]
                        placement_token: None,
                        #[allow(deprecated)]
                        bucket_backed: false,
                    },
                ))
                .unwrap();
            assert!(
                !res_omitted,
                "review 402 #2454: moved_before retry omitting local-checkpoint must be refused"
            );

            // Case 3 (#2455): matching manifest on `moved_before` retry must succeed (`Ok(true)`).
            let (inc3, tok3, good_files_3) = stage_moved_before(0xe0, 596, "moved-before-matching");
            let res_matching = runtime
                .block_on(hand_over(
                    &daemon,
                    MigrateHandOverRequest {
                        migration: 0xe0,
                        incarnation: inc3,
                        token: tok3,
                        files: good_files_3,
                        #[allow(deprecated)]
                        placement_token: None,
                        #[allow(deprecated)]
                        bucket_backed: false,
                    },
                ))
                .unwrap();
            assert!(
                res_matching,
                "review 402 #2455: moved_before retry with matching manifest must be accepted"
            );
        }

        /// Board 15769: `SIGTERM` drain must not wedge on `daemon.calls_work` when `migrate_on`
        /// is blocked in `MigratePrepare` (and subsequent cleanup `MigrateAbort`) against a
        /// stalled peer.
        #[cfg(not(madsim))]
        #[test]
        fn migrate_on_unblocks_drain_when_prepare_and_abort_stall() {
            struct StalledPeer {
                prepare_entered: Arc<tokio::sync::Notify>,
            }

            #[tonic::async_trait]
            impl crate::peers::proto::peer_server::Peer for StalledPeer {
                async fn migrate_prepare(
                    &self,
                    _request: tonic::Request<MigratePrepareRequest>,
                ) -> Result<tonic::Response<MigratePrepareResponse>, Status> {
                    self.prepare_entered.notify_one();
                    std::future::pending().await
                }

                async fn migrate_file(
                    &self,
                    _request: tonic::Request<tonic::Streaming<MigrateFileRequest>>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateFileResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn migrate_hand_over(
                    &self,
                    _request: tonic::Request<MigrateHandOverRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateHandOverResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn migrate_abort(
                    &self,
                    _request: tonic::Request<MigrateAbortRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateAbortResponse>, Status>
                {
                    // Stall cleanup `MigrateAbort` as well so this proves drain does not wait
                    // `ABORT_BOUND` (45s) on a wedged peer.
                    std::future::pending().await
                }

                async fn migrate_renew(
                    &self,
                    _request: tonic::Request<MigrateRenewRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateRenewResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn migrate_release(
                    &self,
                    _request: tonic::Request<MigrateReleaseRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateReleaseResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn get_part(
                    &self,
                    _request: tonic::Request<crate::peers::proto::GetPartRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::GetPartResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                type CasReadStream = std::pin::Pin<
                    Box<
                        dyn futures::Stream<
                                Item = Result<crate::peers::proto::CasReadChunk, Status>,
                            > + Send
                            + 'static,
                    >,
                >;

                async fn cas_read(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasReadRequest>,
                ) -> Result<tonic::Response<Self::CasReadStream>, Status> {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_locate(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasLocateRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasLocateResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_announce(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasAnnounceRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasAnnounceResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_get_action(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasGetActionRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasGetActionResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_put_action(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasPutActionRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasPutActionResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }
            }

            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());

            let child = CellId { tenant: 1, id: 701 };
            let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
            let cell_path = root.join("stalled-migrate-cell");
            std::fs::create_dir_all(&cell_path).unwrap();
            let store_bytes = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            );
            std::fs::write(cell_path.join(local_cell::DESCRIPTION), store_bytes).unwrap();
            std::fs::write(
                cell_path.join(local_cell::LOCAL_CHECKPOINT),
                make_checkpoint_bytes(child, origin),
            )
            .unwrap();
            futures::executor::block_on(host.note(&Entry {
                child,
                path: cell_path.clone(),
                origin,
                bucket: "memory:///cells".into(),
                epoch: 1,
                migrating: None,
            }))
            .unwrap();

            let tls_dir = std::env::var_os("CLADEFSD_PEER_TLS")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    Path::new(env!("CARGO_MANIFEST_DIR")).join("../cladefs/tests/peer-tls")
                });
            let ca = tonic::transport::Certificate::from_pem(
                std::fs::read(tls_dir.join("ca.crt")).unwrap(),
            );
            let identity = tonic::transport::Identity::from_pem(
                std::fs::read(tls_dir.join("peer.crt")).unwrap(),
                std::fs::read(tls_dir.join("peer.key")).unwrap(),
            );
            let server_tls =
                tonic::transport::ServerTlsConfig::new().identity(identity).client_ca_root(ca);

            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let peer_addr = listener.local_addr().unwrap().to_string();
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let prepare_entered = Arc::new(tokio::sync::Notify::new());
                let server_task = tokio::spawn({
                    let prepare_entered = Arc::clone(&prepare_entered);
                    async move {
                        let _ = tonic::transport::Server::builder()
                            .tls_config(server_tls)
                            .unwrap()
                            .add_service(crate::peers::proto::peer_server::PeerServer::new(
                                StalledPeer { prepare_entered },
                            ))
                            .serve_with_incoming(incoming)
                            .await;
                    }
                });

                // Hold `daemon.calls_work` exactly as `control::Drained` does for
                // `MigrateEphemeralCell`.
                let call = daemon.calls_work.begin(&daemon).expect("daemon must not be draining");
                let migrate_task = tokio::spawn({
                    let daemon = Arc::clone(&daemon);
                    let cell_path = cell_path.clone();
                    async move {
                        let result = super::super::migrate_on(&daemon, cell_path, peer_addr).await;
                        drop(call);
                        result
                    }
                });

                tokio::time::timeout(Duration::from_secs(5), prepare_entered.notified())
                    .await
                    .expect("migrate_on should reach the stalled MigratePrepare peer");

                let drain_started = std::time::Instant::now();
                let drained = daemon.drain(Duration::from_secs(2)).await;
                let elapsed = drain_started.elapsed();
                assert_eq!(
                    drained,
                    Ok(()),
                    "board 15769: drain must succeed promptly instead of wedging on stalled \
                     MigratePrepare/MigrateAbort"
                );
                assert!(
                    elapsed < Duration::from_secs(2),
                    "board 15769: drain took {elapsed:?}, expected well under 2s"
                );

                let migrate_err = migrate_task
                    .await
                    .unwrap()
                    .expect_err("migrate_on interrupted by drain must return Unavailable");
                assert_eq!(migrate_err.code(), tonic::Code::Unavailable, "{migrate_err:?}");
                assert_eq!(migrate_err.message(), "draining");
                assert!(
                    daemon.migrations.outgoing.lock().unwrap().is_empty(),
                    "Reserved guard must remove Underway::Preparing on drain exit"
                );

                // Calling `migrate_on` once already draining must return `Unavailable("draining")`
                // immediately without touching the peer.
                let fast_err =
                    super::super::migrate_on(&daemon, cell_path.clone(), "127.0.0.1:1".into())
                        .await
                        .expect_err("migrate_on on draining daemon must fail immediately");
                assert_eq!(fast_err.code(), tonic::Code::Unavailable, "{fast_err:?}");
                assert_eq!(fast_err.message(), "draining");

                server_task.abort();
            });
        }

        /// Review 868 #5097: when a rolling-upgrade target returns `streaming_migrate_file: false`
        /// in `MigratePrepareResponse` (as an older unary-`MigrateFile` daemon does), `migrate_on`
        /// must abort the migration before calling `MigrateFile` and fail with
        /// `FAILED_PRECONDITION`, preventing silent truncation of multi-piece files.
        #[cfg(not(madsim))]
        #[test]
        fn source_aborts_before_streaming_when_target_lacks_streaming_migrate_file() {
            struct LegacyUnaryPeer {
                aborted: Arc<std::sync::atomic::AtomicUsize>,
                files_called: Arc<std::sync::atomic::AtomicUsize>,
            }

            #[tonic::async_trait]
            impl crate::peers::proto::peer_server::Peer for LegacyUnaryPeer {
                async fn migrate_prepare(
                    &self,
                    _request: tonic::Request<MigratePrepareRequest>,
                ) -> Result<tonic::Response<MigratePrepareResponse>, Status> {
                    Ok(tonic::Response::new(MigratePrepareResponse {
                        incarnation: 1,
                        token: 1,
                        site: String::new(),
                        streaming_migrate_file: false,
                    }))
                }

                async fn migrate_file(
                    &self,
                    _request: tonic::Request<tonic::Streaming<MigrateFileRequest>>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateFileResponse>, Status>
                {
                    self.files_called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(tonic::Response::new(crate::peers::proto::MigrateFileResponse {}))
                }

                async fn migrate_hand_over(
                    &self,
                    _request: tonic::Request<MigrateHandOverRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateHandOverResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn migrate_abort(
                    &self,
                    _request: tonic::Request<MigrateAbortRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateAbortResponse>, Status>
                {
                    self.aborted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(tonic::Response::new(crate::peers::proto::MigrateAbortResponse {}))
                }

                async fn migrate_renew(
                    &self,
                    _request: tonic::Request<MigrateRenewRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateRenewResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn migrate_release(
                    &self,
                    _request: tonic::Request<MigrateReleaseRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::MigrateReleaseResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn get_part(
                    &self,
                    _request: tonic::Request<crate::peers::proto::GetPartRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::GetPartResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                type CasReadStream = std::pin::Pin<
                    Box<
                        dyn futures::Stream<
                                Item = Result<crate::peers::proto::CasReadChunk, Status>,
                            > + Send
                            + 'static,
                    >,
                >;

                async fn cas_read(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasReadRequest>,
                ) -> Result<tonic::Response<Self::CasReadStream>, Status> {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_locate(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasLocateRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasLocateResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_announce(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasAnnounceRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasAnnounceResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_get_action(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasGetActionRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasGetActionResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }

                async fn cas_put_action(
                    &self,
                    _request: tonic::Request<crate::peers::proto::CasPutActionRequest>,
                ) -> Result<tonic::Response<crate::peers::proto::CasPutActionResponse>, Status>
                {
                    Err(Status::unimplemented("unused in test"))
                }
            }

            let daemon = Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let (host, root) = target_host(&daemon, dir.path());

            let child = CellId { tenant: 1, id: 702 };
            let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
            let cell_path = root.join("legacy-target-migrate-cell");
            std::fs::create_dir_all(&cell_path).unwrap();
            let store_bytes = format!(
                "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
                 ephemeral yes\n",
                local_cell::DESCRIPTION_HEADER,
                local_cell::FORMAT.current,
            );
            std::fs::write(cell_path.join(local_cell::DESCRIPTION), store_bytes).unwrap();
            std::fs::write(
                cell_path.join(local_cell::LOCAL_CHECKPOINT),
                make_checkpoint_bytes(child, origin),
            )
            .unwrap();
            futures::executor::block_on(host.note(&Entry {
                child,
                path: cell_path.clone(),
                origin,
                bucket: "memory:///cells".into(),
                epoch: 1,
                migrating: None,
            }))
            .unwrap();

            let tls_dir = std::env::var("CLADEFS_PEER_TLS_DIR")
                .ok()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    Path::new(env!("CARGO_MANIFEST_DIR")).join("../cladefs/tests/peer-tls")
                });
            let ca = tonic::transport::Certificate::from_pem(
                std::fs::read(tls_dir.join("ca.crt")).unwrap(),
            );
            let identity = tonic::transport::Identity::from_pem(
                std::fs::read(tls_dir.join("peer.crt")).unwrap(),
                std::fs::read(tls_dir.join("peer.key")).unwrap(),
            );
            let server_tls =
                tonic::transport::ServerTlsConfig::new().identity(identity).client_ca_root(ca);

            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let peer_addr = listener.local_addr().unwrap().to_string();
                let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
                let aborted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let files_called = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let server_task = tokio::spawn({
                    let aborted = Arc::clone(&aborted);
                    let files_called = Arc::clone(&files_called);
                    async move {
                        let _ = tonic::transport::Server::builder()
                            .tls_config(server_tls)
                            .unwrap()
                            .add_service(crate::peers::proto::peer_server::PeerServer::new(
                                LegacyUnaryPeer { aborted, files_called },
                            ))
                            .serve_with_incoming(incoming)
                            .await;
                    }
                });

                let err = super::super::migrate_on(&daemon, cell_path.clone(), peer_addr)
                    .await
                    .expect_err("source must refuse target without streaming_migrate_file");
                assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
                assert_eq!(
                    files_called.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "MigrateFile must never be called when target lacks streaming_migrate_file"
                );
                assert!(
                    aborted.load(std::sync::atomic::Ordering::SeqCst) >= 1,
                    "MigrateAbort must be called to clean up prepared state on legacy target"
                );

                server_task.abort();
            });
        }

        /// Board 15836 (review 467 #2965): when `target::retire` times out at `BUCKET_BOUND` while
        /// a bucket reference `DELETE` is still in flight, the retirement task must continue in
        /// the background and fence `child` in `retiring_children` so a replacement `prepare`
        /// cannot reuse the reference key before the delayed DELETE completes and exposes live
        /// data to GC.
        #[cfg(not(madsim))]
        #[test]
        fn timed_out_retire_fences_replacement_prepare_until_delete_completes() {
            use bucket_cell::object_bucket::ObjectBucket;

            #[derive(Debug)]
            struct GatedDeleteStore {
                inner: object_store::memory::InMemory,
                gate_deletes: Arc<std::sync::atomic::AtomicBool>,
                delete_released: Arc<std::sync::atomic::AtomicBool>,
                delete_entered: Arc<tokio::sync::Notify>,
                delete_release: Arc<tokio::sync::Notify>,
            }
            impl std::fmt::Display for GatedDeleteStore {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("GatedDeleteStore")
                }
            }
            #[async_trait::async_trait]
            impl object_store::ObjectStore for GatedDeleteStore {
                async fn put_opts(
                    &self,
                    location: &object_store::path::Path,
                    payload: object_store::PutPayload,
                    opts: object_store::PutOptions,
                ) -> object_store::Result<object_store::PutResult> {
                    self.inner.put_opts(location, payload, opts).await
                }
                async fn put_multipart_opts(
                    &self,
                    location: &object_store::path::Path,
                    opts: object_store::PutMultipartOptions,
                ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
                    self.inner.put_multipart_opts(location, opts).await
                }
                async fn get_opts(
                    &self,
                    location: &object_store::path::Path,
                    options: object_store::GetOptions,
                ) -> object_store::Result<object_store::GetResult> {
                    self.inner.get_opts(location, options).await
                }
                fn delete_stream(
                    &self,
                    locations: futures::stream::BoxStream<
                        'static,
                        object_store::Result<object_store::path::Path>,
                    >,
                ) -> futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                > {
                    use futures::StreamExt as _;
                    let gate_deletes = Arc::clone(&self.gate_deletes);
                    let delete_released = Arc::clone(&self.delete_released);
                    let delete_entered = Arc::clone(&self.delete_entered);
                    let delete_release = Arc::clone(&self.delete_release);
                    let inner = self.inner.clone();
                    let gated = futures::stream::once(async move {
                        if gate_deletes.swap(false, Ordering::AcqRel) {
                            delete_entered.notify_one();
                            while !delete_released.load(Ordering::Acquire) {
                                let notified = delete_release.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if delete_released.load(Ordering::Acquire) {
                                    break;
                                }
                                notified.await;
                            }
                        }
                        inner.delete_stream(locations)
                    })
                    .flatten();
                    Box::pin(gated)
                }
                fn list(
                    &self,
                    prefix: Option<&object_store::path::Path>,
                ) -> futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::ObjectMeta>,
                > {
                    self.inner.list(prefix)
                }
                async fn list_with_delimiter(
                    &self,
                    prefix: Option<&object_store::path::Path>,
                ) -> object_store::Result<object_store::ListResult> {
                    self.inner.list_with_delimiter(prefix).await
                }
                async fn copy_opts(
                    &self,
                    from: &object_store::path::Path,
                    to: &object_store::path::Path,
                    options: object_store::CopyOptions,
                ) -> object_store::Result<()> {
                    self.inner.copy_opts(from, to, options).await
                }
            }

            let dir = tempfile::tempdir().unwrap();
            let journal_dir = dir.path().join("ephemeral");
            let cell_path = dir.path().join("cell");
            let bucket_url = "memory:///retire-fence-15836";
            let gate_deletes = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let delete_released = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let delete_entered = Arc::new(tokio::sync::Notify::new());
            let delete_release = Arc::new(tokio::sync::Notify::new());
            let store = Arc::new(GatedDeleteStore {
                inner: object_store::memory::InMemory::new(),
                gate_deletes: Arc::clone(&gate_deletes),
                delete_released: Arc::clone(&delete_released),
                delete_entered: Arc::clone(&delete_entered),
                delete_release: Arc::clone(&delete_release),
            });
            let bucket = Arc::new(ObjectBucket::new(store, "").unrouted());

            let daemon = Daemon::new();
            cladefs_core::host_cell::use_bucket_on(&daemon.host, bucket_url, Arc::clone(&bucket));
            let host =
                futures::executor::block_on(ephemeral_host::open_on(&daemon.host, &journal_dir))
                    .unwrap();
            let child = CellId { tenant: 7, id: 15836 };
            let origin = Origin { parent: CellId { tenant: 7, id: 1 }, at: 1, epoch: 1 };
            let entry = Entry {
                child,
                path: cell_path.clone(),
                origin,
                bucket: bucket_url.to_owned(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: 0xAA, token: 1 }),
            };

            futures::executor::block_on(host.note(&entry)).unwrap();

            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                bucket_cell::lifecycle::refer_ephemeral(
                    &*bucket,
                    origin,
                    host.incarnation(),
                    child,
                )
                .await
                .unwrap();

                // Hold the bucket DELETE so `target::retire` hits its `BUCKET_BOUND` timeout.
                gate_deletes.store(true, Ordering::Release);
                let retire_fut = super::super::target::retire(
                    &daemon,
                    &host,
                    &entry,
                    super::super::target::RetireKind::Refuse,
                );
                futures::pin_mut!(retire_fut);

                // Drive until the spawned background task enters `delete_stream` (runtime starts
                // unpaused so Tokio does not auto-advance past `BUCKET_BOUND` before the daemon's
                // runtime schedules the background DELETE).
                let entered = delete_entered.notified();
                futures::pin_mut!(entered);
                let mut retire_done = None;
                tokio::select! {
                    res = &mut retire_fut => {
                        retire_done = Some(res);
                    }
                    () = &mut entered => {}
                }
                assert!(
                    retire_done.is_none(),
                    "retire must still be waiting on gated DELETE, got {retire_done:?}"
                );

                // Now pause and advance virtual time past `BUCKET_BOUND` so `retire` returns
                // UNAVAILABLE while the background DELETE remains parked.
                tokio::time::pause();
                tokio::time::advance(super::super::BUCKET_BOUND + Duration::from_secs(1)).await;
                let err = retire_fut.await.expect_err("gated retire must time out");
                assert_eq!(err.code(), tonic::Code::Unavailable, "{err:?}");
                assert!(
                    daemon.migrations.is_retiring(child),
                    "child must remain fenced in retiring_children while DELETE is still in flight"
                );

                // A replacement `prepare` for the SAME `(child, origin)` MUST be refused with
                // UNAVAILABLE while the delayed DELETE is still in flight.
                let replacement_err = super::super::target::take(
                    Arc::clone(&daemon),
                    super::super::target::Prepare {
                        migration: 0xBB,
                        child,
                        origin,
                        bucket: bucket_url.to_owned(),
                        path: cell_path.clone(),
                        epoch: 2,
                    },
                )
                .await
                .expect_err("replacement prepare must be fenced while prior DELETE is in flight");
                assert_eq!(replacement_err.code(), tonic::Code::Unavailable, "{replacement_err:?}");

                // Release the delayed DELETE and wait for the background retirement to finish.
                tokio::time::resume();
                delete_released.store(true, Ordering::Release);
                delete_release.notify_waiters();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while daemon.migrations.is_retiring(child) {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "background retire should clear retiring_children once DELETE completes"
                    );
                    std::thread::yield_now();
                    tokio::task::yield_now().await;
                }

                // Now replacement `prepare` succeeds and its live reference stays intact in the
                // bucket (no delayed DELETE left to erase it).
                super::super::target::take(
                    Arc::clone(&daemon),
                    super::super::target::Prepare {
                        migration: 0xBB,
                        child,
                        origin,
                        bucket: bucket_url.to_owned(),
                        path: cell_path,
                        epoch: 2,
                    },
                )
                .await
                .expect("replacement prepare must succeed once prior DELETE completed");
                assert!(
                    bucket_cell::lifecycle::has_ephemeral_reference(&*bucket, origin, child)
                        .await
                        .unwrap(),
                    "replacement migration's GC reference must remain present in the bucket"
                );
            });
        }

        /// Review 473 #2985, #2987, #2988:
        /// 1. An ambiguous bucket `DELETE` failure permanently taints `(child, origin, bucket)` on
        ///    this daemon so subsequent `Prepare` retries (even for the same migration ID) are
        ///    refused with `UNAVAILABLE`.
        /// 1. A retried-then-succeeded bucket DELETE (ambiguous first attempt) taints
        ///    `(child, origin.parent, origin.at, bucket)` (omitting `origin.epoch`) and blocks
        ///    subsequent `Prepare` calls (review 473 #2985, review 477 #3011).
        /// 2. A clean first-attempt remote DELETE does NOT taint the reference key (review 477
        ///    #3017).
        /// 3. Foreground supersession whose `retire` removed the old journal entry publishes
        ///    `note_incoming_superseded` and removes old staging immediately even if `take`
        ///    subsequently fails (e.g. destination path already exists; review 477 #3018).
        /// 4. A fenced child in `retiring_children` is skipped by `reap_idle` so other idle
        ///    migrations in the same sweep are still reaped (review 473 #2988).
        #[test]
        fn ambiguous_retire_taints_ref_and_reaper_skips_fenced_child() {
            use bucket_cell::object_bucket::ObjectBucket;

            #[derive(Debug)]
            struct FlakyDeleteStore {
                inner: object_store::memory::InMemory,
                fail_remaining: Arc<std::sync::atomic::AtomicUsize>,
            }
            impl std::fmt::Display for FlakyDeleteStore {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("FlakyDeleteStore")
                }
            }
            #[async_trait::async_trait]
            impl object_store::ObjectStore for FlakyDeleteStore {
                async fn put_opts(
                    &self,
                    location: &object_store::path::Path,
                    payload: object_store::PutPayload,
                    opts: object_store::PutOptions,
                ) -> object_store::Result<object_store::PutResult> {
                    self.inner.put_opts(location, payload, opts).await
                }
                async fn put_multipart_opts(
                    &self,
                    location: &object_store::path::Path,
                    opts: object_store::PutMultipartOptions,
                ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
                    self.inner.put_multipart_opts(location, opts).await
                }
                async fn get_opts(
                    &self,
                    location: &object_store::path::Path,
                    options: object_store::GetOptions,
                ) -> object_store::Result<object_store::GetResult> {
                    self.inner.get_opts(location, options).await
                }
                fn delete_stream(
                    &self,
                    locations: futures::stream::BoxStream<
                        'static,
                        object_store::Result<object_store::path::Path>,
                    >,
                ) -> futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                > {
                    let prev =
                        self.fail_remaining
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
                    if prev.is_ok() {
                        return Box::pin(futures::stream::once(async {
                            Err(object_store::Error::Generic {
                                store: "FlakyDeleteStore",
                                source: anyhow::anyhow!("ambiguous DELETE network reset").into(),
                            })
                        }));
                    }
                    self.inner.delete_stream(locations)
                }
                fn list(
                    &self,
                    prefix: Option<&object_store::path::Path>,
                ) -> futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::ObjectMeta>,
                > {
                    self.inner.list(prefix)
                }
                async fn list_with_delimiter(
                    &self,
                    prefix: Option<&object_store::path::Path>,
                ) -> object_store::Result<object_store::ListResult> {
                    self.inner.list_with_delimiter(prefix).await
                }
                async fn copy_opts(
                    &self,
                    from: &object_store::path::Path,
                    to: &object_store::path::Path,
                    options: object_store::CopyOptions,
                ) -> object_store::Result<()> {
                    self.inner.copy_opts(from, to, options).await
                }
            }

            let dir = tempfile::tempdir().unwrap();
            let journal_dir = dir.path().join("ephemeral");
            let bucket_url = "memory:///ambiguous-retire-2985";
            let fail_remaining = Arc::new(std::sync::atomic::AtomicUsize::new(1));
            let store = Arc::new(FlakyDeleteStore {
                inner: object_store::memory::InMemory::new(),
                fail_remaining: Arc::clone(&fail_remaining),
            });
            let bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
            let daemon = Daemon::new();
            cladefs_core::host_cell::use_bucket_on(&daemon.host, bucket_url, Arc::clone(&bucket));
            let host =
                futures::executor::block_on(ephemeral_host::open_on(&daemon.host, &journal_dir))
                    .unwrap();

            let origin = Origin { parent: CellId { tenant: 7, id: 1 }, at: 1, epoch: 1 };
            let origin2 = Origin { parent: CellId { tenant: 7, id: 1 }, at: 2, epoch: 1 };
            let child_a = CellId { tenant: 7, id: 29851 };
            let child_b = CellId { tenant: 7, id: 29852 };
            let child_c = CellId { tenant: 7, id: 29853 };
            let child_d = CellId { tenant: 7, id: 29854 };
            let entry_a = Entry {
                child: child_a,
                path: dir.path().join("cell-a"),
                origin,
                bucket: bucket_url.to_owned(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: 0x101, token: 1 }),
            };
            let entry_b = Entry {
                child: child_b,
                path: dir.path().join("cell-b"),
                origin,
                bucket: bucket_url.to_owned(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: 0x102, token: 2 }),
            };
            let entry_c = Entry {
                child: child_c,
                path: dir.path().join("cell-c"),
                origin,
                bucket: bucket_url.to_owned(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: 0x104, token: 3 }),
            };
            let entry_d = Entry {
                child: child_d,
                path: dir.path().join("cell-d"),
                origin,
                bucket: bucket_url.to_owned(),
                epoch: 1,
                migrating: Some(Migrating::Receiving { id: 0x201, token: 4 }),
            };
            futures::executor::block_on(host.note(&entry_a)).unwrap();
            futures::executor::block_on(host.note(&entry_b)).unwrap();
            futures::executor::block_on(host.note(&entry_c)).unwrap();
            futures::executor::block_on(host.note(&entry_d)).unwrap();
            let staged_d = super::super::target::staging(&entry_d.path, 0x201);
            std::fs::create_dir_all(&staged_d).unwrap();
            let conflict_d_path = dir.path().join("cell-d-existing");
            std::fs::create_dir_all(&conflict_d_path).unwrap();

            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                // 1. First DELETE fails once with an ambiguous network error and retry succeeds:
                //    `retire` returns `Ok(())`, YET `(child_a, origin.parent, origin.at, bucket)`
                //    MUST be tainted (review 477 #3011) and block both same-epoch and
                //    different-epoch `Prepare` calls.
                super::super::target::retire(
                    &daemon,
                    &host,
                    &entry_a,
                    super::super::target::RetireKind::Refuse,
                )
                .await
                .expect("retry after single ambiguous DELETE succeeds");
                assert!(
                    daemon.migrations.is_ref_tainted(child_a, origin, bucket_url),
                    "retried-then-succeeded DELETE must still taint reference key"
                );
                let retry_err = super::super::target::take(
                    Arc::clone(&daemon),
                    super::super::target::Prepare {
                        migration: 0x101,
                        child: child_a,
                        origin,
                        bucket: bucket_url.to_owned(),
                        path: entry_a.path.clone(),
                        epoch: 1,
                    },
                )
                .await
                .expect_err("same-migration retry must be refused after ambiguous DELETE");
                assert_eq!(retry_err.code(), tonic::Code::FailedPrecondition, "{retry_err:?}");
                assert!(
                    !super::super::unanswered(&retry_err),
                    "tainted-ref refusal must not trigger prepare retries"
                );
                assert_eq!(
                    super::super::refusal(&retry_err),
                    Errno::ENOTSUP,
                    "tainted-ref refusal must map to ENOTSUP so callers pick another host"
                );

                let mut different_epoch = origin;
                different_epoch.epoch = origin.epoch.saturating_add(1);
                assert!(
                    daemon.migrations.is_ref_tainted(child_a, different_epoch, bucket_url),
                    "taint must match layout::ephemeral_reference regardless of origin.epoch"
                );
                let different_epoch_err = super::super::target::take(
                    Arc::clone(&daemon),
                    super::super::target::Prepare {
                        migration: 0x103,
                        child: child_a,
                        origin: different_epoch,
                        bucket: bucket_url.to_owned(),
                        path: entry_a.path.clone(),
                        epoch: 2,
                    },
                )
                .await
                .expect_err("different origin.epoch sharing bucket ref key must also be refused");
                assert_eq!(
                    different_epoch_err.code(),
                    tonic::Code::FailedPrecondition,
                    "{different_epoch_err:?}"
                );

                // 2. Clean first-attempt remote DELETE does NOT taint the reference key (review
                //    477 #3017).
                super::super::target::retire(
                    &daemon,
                    &host,
                    &entry_c,
                    super::super::target::RetireKind::Refuse,
                )
                .await
                .expect("clean first-attempt retire succeeds");
                assert!(
                    !daemon.migrations.is_ref_tainted(child_c, origin, bucket_url),
                    "clean first-attempt DELETE must not taint reference key"
                );

                // 3. Foreground supersession whose `retire` removes `entry_d` must publish
                //    superseded outcome and drop `staged_d` even when `take` fails afterward on
                //    `conflict_d_path` (review 477 #3018).
                daemon.migrations.note_incoming_preparing(0x201, child_d);
                let supersede_err = super::super::target::take(
                    Arc::clone(&daemon),
                    super::super::target::Prepare {
                        migration: 0x202,
                        child: child_d,
                        origin: origin2,
                        bucket: bucket_url.to_owned(),
                        path: conflict_d_path,
                        epoch: 2,
                    },
                )
                .await
                .expect_err("take to an already-existing destination path must fail");
                assert_eq!(supersede_err.code(), tonic::Code::AlreadyExists, "{supersede_err:?}");
                assert!(
                    !staged_d.exists(),
                    "superseded staging directory must be removed once old journal entry is retired"
                );
                assert!(
                    daemon.migrations.incoming.lock().unwrap().outcomes_by_id.contains_key(&0x201),
                    "superseded migration terminal outcome must be published even if new take fails"
                );

                // 4. While `child_a` is actively fenced in `retiring_children`, `reap_idle` must
                //    skip `child_a` and still reap `child_b` (review 473 #2988).
                daemon.migrations.retiring_children.lock().unwrap().insert(child_a);
                super::super::target::reap_idle(&daemon, Duration::ZERO)
                    .await
                    .expect("reap_idle must not abort sweep on a fenced child");
                daemon.migrations.retiring_children.lock().unwrap().remove(&child_a);
                assert!(
                    futures::executor::block_on(host.entry(child_b)).unwrap().is_none(),
                    "reap_idle must still reap other idle children when one child is fenced"
                );

                // 5. `let_go` for a `HandedOver` entry whose remote DELETE suffers an ambiguous
                //    retry must also taint `(child, origin.parent, origin.at, bucket)` so a
                //    returning `Prepare` is refused (review 479 #3030).
                let child_e = CellId { tenant: 7, id: 29855 };
                let entry_e = Entry {
                    child: child_e,
                    path: dir.path().join("cell-e-absent"),
                    origin,
                    bucket: bucket_url.to_owned(),
                    epoch: 1,
                    migrating: Some(Migrating::HandedOver {
                        id: 0x301,
                        peer: "http://127.0.0.1:1".to_owned(),
                    }),
                };
                futures::executor::block_on(host.note(&entry_e)).unwrap();
                fail_remaining.store(1, Ordering::Release);
                super::super::let_go(&daemon, &host, &entry_e)
                    .await
                    .expect("let_go succeeds after single DELETE retry");
                assert!(
                    daemon.migrations.is_ref_tainted(child_e, origin, bucket_url),
                    "ambiguous retry in let_go must taint reference key"
                );
                let returning_err = super::super::target::take(
                    Arc::clone(&daemon),
                    super::super::target::Prepare {
                        migration: 0x302,
                        child: child_e,
                        origin,
                        bucket: bucket_url.to_owned(),
                        path: dir.path().join("cell-e-return"),
                        epoch: 2,
                    },
                )
                .await
                .expect_err("returning cell Prepare must be refused after ambiguous let_go DELETE");
                assert_eq!(
                    returning_err.code(),
                    tonic::Code::FailedPrecondition,
                    "{returning_err:?}"
                );
            });
        }

        /// Board 15860: an active outbound migration's `start_rounds` loop must stop promptly once
        /// the daemon begins draining instead of continuing to run rounds and renew against peers.
        #[test]
        fn start_rounds_exits_promptly_on_drain() {
            let daemon = crate::Daemon::new();
            let dir = tempfile::tempdir().unwrap();
            let cell_path = dir.path().join("cell");
            std::fs::create_dir_all(&cell_path).unwrap();
            let rt = cladefs_core::bucket::bucket_runtime_on(&daemon.host).unwrap();
            rt.block_on(async {
                let (client, channel) = super::super::client(&daemon, "127.0.0.1:1").unwrap();
                let outgoing = Arc::new(super::super::Outgoing::new(
                    super::super::Marker {
                        migration: 0xdead_beef,
                        peer: "127.0.0.1:1".into(),
                        incarnation: 1,
                        token: 1,
                    },
                    (client, channel),
                ));
                super::super::start_rounds(&daemon, &outgoing, cell_path).unwrap();
                let handle = outgoing
                    .rounds
                    .lock()
                    .unwrap()
                    .take()
                    .expect("start_rounds should store task handle");
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert!(!handle.is_finished(), "rounds task should stay running before drain");

                let drained = daemon.drain(Duration::from_secs(2)).await;
                assert_eq!(drained, Ok(()));
                tokio::time::timeout(Duration::from_secs(2), handle)
                    .await
                    .expect("board 15860: start_rounds did not exit promptly after drain started")
                    .expect("start_rounds task panicked");
            });
        }
    }
}
