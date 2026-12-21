// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell's head (doc-33): its taking record ([`layout::Record`]), written conditionally
//! (S3 If-Match, GCS generation, Azure ETag) only on a take's claim ([`take`]), deletion, shred,
//! key rotation, promotion cutover, or POSIX WAL attach/detach. Every segment and per-epoch state
//! ([`layout::EpochState`]) is written once under `<C>e/<epoch>/`; a writer's writes count only
//! once a GET of the taking record after them still finds that writer's taking ([`crate::states`]).
//!
//! A taking is a host's placement of the cell and its writer's at once, one conditional write
//! ([`take`]): refused to a placement of a lower token than the one holding it ([`Error::Stale`]),
//! so that a placement cut off takes no cell back from the one after it (TASK-39.7). It gives the
//! cell what it lacks in the same write: a kind, a KEK, a DEK ([`Taking`]). Its writer then
//! freezes, recovers, and opens with its first state ([`crate::Writer::holding`]).
//!
//! Every conditional write writes bytes unique to its writer (incrementing `swaps` and naming its
//! `holder`), so that a write that landed though its reply was lost is recognised by reading it
//! back. A deletion swaps the record to [`Head::FINAL`], which no writer takes and nothing swaps
//! after. [`read`] joins the taking record with its newest per-epoch state into a [`Head`] view.

use crate::bucket::{self, Bucket, Created, PutMode, Version};
use crate::cell::Kind;
use crate::keys::{Dek, InheritedDek, Kek};
use crate::layout::{self, CellId, Head, Joined, Record};
use crate::lifecycle::{Start, Step};
use crate::{Error, rules};
use bytes::Bytes;

pub mod handover;

/// A head as its writer last swapped it, or a taking took it: what it holds, and the version of
/// its object, which its next swap is conditional on.
#[derive(Clone, Debug)]
pub struct Held {
    pub head: Head,
    version: Version,
    /// cladefs: whether this claim has yet to be opened by its writer (doc-33, Take): false once
    /// open, for a first claim (which opens at once), and for a promotion's claim (whose first
    /// state is its cutover's). The writer's alone ([`crate::Writer::holding`], of `full`,
    /// board 16378).
    #[cfg(feature = "full")]
    pub(crate) opens_later: bool,
    /// Predecessor-epoch leftovers observed by `states::freeze` (and any uncleaned own-cell
    /// candidates) carried across a same-epoch clean-close handoff (`CreateCell(take)` ->
    /// `open_cell`, board 18874, step 4). In-memory only; never serialized.
    #[cfg(feature = "full")]
    pub(crate) take_leftovers: std::collections::BTreeSet<String>,
    /// cladefs (review 1068 #5759): when [`take`] replaced an `Fsync::Ordered` head matching one
    /// of [`Taking::ordered_recovery_epochs`] on [`Taking::wal`] (either directly by `head.epoch`
    /// or via an unbroken [`ordered_recovery_holder`] lineage), records that matched origin epoch
    /// so `Shared::opened` replays strictly that epoch's entries. `None` whenever a foreign take
    /// intervened, the head was `Fsync::Wal` / WAL-attached, or no recovery epochs were supplied.
    pub ordered_recovery_origin: Option<u64>,
    /// The cell's `Fsync` level recorded on `<C>head` BEFORE [`take`] replaced it (boards 17308).
    /// Lets `Shared::opened` distinguish an already-`Fsync::Wal` cell reopening with
    /// `head.wal == None` (pre-CAS crash or post-`force_drop_wal` — must discard stale local WAL)
    /// from an in-place `Ordered -> Fsync::Wal` upgrade.
    pub prior_level: Option<layout::Fsync>,
}

/// cladefs: the keys of `cell`'s epochs, as its taking record says (doc-33, Keys): its record's
/// `paths_from`; one GET, its states read none. What a reader of another cell's objects (a child's
/// of its parent's version) keys them by. [`Error::Lost`] if the cell has no head.
pub async fn paths(bucket: &impl Bucket, cell: CellId) -> Result<layout::Paths, Error> {
    let key = layout::head(cell);
    let Some(object) = bucket::get(bucket, &key).await? else { return Err(Error::Lost(key)) };
    Ok(layout::Paths { from: Record::decode(cell, &object.bytes)?.paths_from })
}

impl Held {
    /// The head as its write left it: what a later change of it starts from
    /// ([`crate::lifecycle::Start::Found`]), a read less.
    pub fn read(&self) -> Read {
        Read {
            version: Some(self.version.clone()),
            head: Ok(Some(self.head.clone())),
            trusted: false,
        }
    }

    /// The version of the head object its write left: what a read after finds while no other
    /// write landed since.
    pub(crate) fn version(&self) -> &Version {
        &self.version
    }

    /// Replaces the underlying taking-record fields and ETag from `refreshed` (obtained via
    /// [`read_record`]) while preserving this writer's in-memory counted epoch progress (`end`,
    /// `runs`, `checkpoint`, `versions`, `fast_wal`, `dropped`, `state`) and local opening
    /// metadata. Only valid when `refreshed` holds the exact same `(epoch, holder)` taking (e.g.
    /// after an orthogonal `sweep-storage` or key-rotation swap).
    #[cfg(feature = "full")]
    pub(crate) fn refresh_record(&mut self, refreshed: Held) {
        self.version = refreshed.version;
        self.head = Head {
            end: self.head.end,
            runs: std::mem::take(&mut self.head.runs),
            checkpoint: self.head.checkpoint,
            versions: std::mem::take(&mut self.head.versions),
            fast_wal: self.head.fast_wal.take(),
            dropped: std::mem::take(&mut self.head.dropped),
            state: self.head.state,
            ..refreshed.head
        };
    }
}

/// `cell`'s head as a read, or a write, found it: its object's version, if there is one, which a
/// write of it after is conditional on, and what it holds.
#[derive(Clone, Debug)]
pub struct Read {
    version: Option<Version>,
    /// The head, if there is one; [`Error::Format`] if its object is of another format than this
    /// one, whose objects this reads none of.
    head: Result<Option<Head>, Error>,
    /// cladefs: whether a trusted read found it ([`crate::states::read_trusted`]): no take mid-way,
    /// a record of 39 read again after its states, unchanged (doc-33, Trusting a state).
    trusted: bool,
}

impl Read {
    /// No head: where a maker makes one.
    pub(crate) fn none() -> Self {
        Self { version: None, head: Ok(None), trusted: false }
    }

    /// Reconstructs a `Read` from a previously observed head and its exact object version, so a
    /// conditional CAS can be anchored to the pre-check version without retrying against newer
    /// states.
    pub(crate) fn from_observed(version: Version, head: Head) -> Self {
        Self { version: Some(version), head: Ok(Some(head)), trusted: false }
    }

    /// cladefs: what a trusted read found ([`crate::states::read_trusted`]): the head, and the
    /// version of its object, read twice unchanged if it is a record of 39; none if it has none.
    pub(crate) fn trusted(found: Option<(Version, Head)>) -> Self {
        let (version, head) = found.unzip();
        Self { version, head: Ok(head), trusted: true }
    }

    /// cladefs: whether a trusted read found it (doc-33, Trusting a state): a reader acting on its
    /// states may act on it as read, with no read of its own; a [`read`]'s may be a take mid-way,
    /// joined with a state of the epoch taken over that its taker never carries.
    pub fn is_trusted(&self) -> bool {
        self.trusted
    }

    /// The head read, if there was one: [`Error::Format`] if it is of another format than this
    /// one.
    pub fn head(&self) -> Result<Option<Head>, Error> {
        self.head.clone()
    }

    /// cladefs: whether it read the head as `held` left it, its object's version unchanged: no
    /// write of it came since, its taking still `held`'s (board 16305).
    pub fn left_by(&self, held: &Held) -> bool {
        self.version.as_ref() == Some(&held.version)
    }

    /// cladefs: the head as a write of it left it, held, which its writer's next swap is
    /// conditional on: none if there is no head (board 16305, a local fork's making, whose last
    /// write of its child's head is the child writer's taking).
    pub fn into_held(self) -> Result<Option<Held>, Error> {
        Ok(match (self.head?, self.version) {
            (Some(head), Some(version)) => Some(Held {
                head,
                version,
                #[cfg(feature = "full")]
                opens_later: false,
                #[cfg(feature = "full")]
                take_leftovers: std::collections::BTreeSet::new(),
                ordered_recovery_origin: None,
                prior_level: None,
            }),
            _ => None,
        })
    }

    /// The bucket object version observed when this head was read, if any.
    pub fn version(&self) -> Option<&Version> {
        self.version.as_ref()
    }
}

/// cladefs: how many times a read of a record of 39 reads it again, a take having landed between
/// its read of the record and its listing of the states ([`Joined::Behind`]), before it gives up,
/// [`Error::Raced`]: each time, another take landed in that window, the record changed.
const BEHIND_REREADS: u32 = 8;

/// cladefs: the longest BUGGIFY holds a read's listing of the states back after its read of the
/// record ([`read`]): past a take's claim, freeze, recovery and first state.
#[cfg(feature = "full")]
const BEHIND_HOLD: std::time::Duration = std::time::Duration::from_secs(2);

/// Reads `cell`'s head, one GET, for a taking of it after ([`take`]), as with other reads a taking
/// needs, at once (TASK-165.11). cladefs: refused, [`bucket::Refused`] (board 5861). Of a record of
/// 39, joined with its newest state, read after it (doc-33): the record read again while a take
/// landing between the two leaves a state past it ([`Joined::Behind`], board 16361). A state past
/// a record read again unchanged is no take's: corrupt, as no record before the claim of a state's
/// epoch stands after it.
pub async fn read(bucket: &impl Bucket, cell: CellId) -> Result<Read, bucket::Refused> {
    read_unless(bucket, cell, |_| Ok(())).await
}

/// [`read`], refused at once as `refused` says of what the head object alone holds: of a record of
/// 39, its taking, no state read (doc-33); a head of 38 or older whole. Its refusal is the read's
/// head ([`Read::head`]), after one GET: a take refused for what its record says (stale, deleted,
/// shredded, a fork not made, of another kind) reads none of the cell's states (board 14867).
pub async fn read_unless(
    bucket: &impl Bucket,
    cell: CellId,
    refused: impl Fn(&Head) -> Result<(), Error>,
) -> Result<Read, bucket::Refused> {
    // The version of the record last found behind its states, and how many times it was.
    let (mut behind, mut rereads) = (None, 0);
    loop {
        let Some(object) = bucket::get(bucket, &layout::head(cell)).await? else {
            return Ok(Read::none());
        };
        let version = object.meta.version.clone();
        let head = match of_object(bucket, cell, &object, &refused).await {
            Ok(Joined::Head(head)) => Ok(Some(head)),
            Ok(Joined::Behind) if behind.as_ref() == Some(&version) => Err(Error::Corrupt(
                format!("{cell}: a state of an epoch past its record, which no take changed"),
            )),
            Ok(Joined::Behind) if rereads < BEHIND_REREADS => {
                // Read again at once: the state found landed after its claim, which a read of the
                // record now finds. Behind again, another take landed between: paused first.
                if rereads > 0 {
                    bucket.pause(rereads).await;
                }
                (behind, rereads) = (Some(version), rereads + 1);
                continue;
            }
            Ok(Joined::Behind) => Err(Error::Raced),
            Err(Error::Refused(refused)) => return Err(refused),
            Err(error) => Err(error),
        };
        return Ok(Read { version: Some(version), head, trusted: false });
    }
}

/// What `object`, `cell`'s taking record, says of its head, joined with its newest state read now
/// ([`Head::joined`]), unless `refused` refuses what the record alone holds.
async fn of_object(
    bucket: &impl Bucket,
    cell: CellId,
    object: &bucket::Object,
    refused: impl Fn(&Head) -> Result<(), Error>,
) -> Result<Joined, Error> {
    let record = Record::decode(cell, &object.bytes)?;
    if let Joined::Head(taking) = Head::joined(cell, record.clone(), None)? {
        refused(&taking)?;
    }
    failpoint!("head::record_read");
    // cladefs: BUGGIFY (board 16361, doc-24): the states listed long after the record was
    // read, as a slow network or a paused process lists them, so that a take, its claim
    // and its taker's first state, lands between ([`Joined::Behind`]).
    #[cfg(feature = "full")]
    if crate::buggify!(0.3) {
        crate::buggify::hold(BEHIND_HOLD).await;
    }
    match crate::states::newest(bucket, cell, (&object.meta.version, &record)).await? {
        crate::states::Newest::Found(state) => Head::joined(cell, record, state),
        // A take landed while the states were read: read anew, as a state past the record.
        crate::states::Newest::Taken => Ok(Joined::Behind),
    }
}

/// `cell`'s head, if it has one: [`Error::Format`] if it is of another format than this one,
/// whose objects this reads none of.
pub async fn get(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    read(bucket, cell).await?.head()
}

/// `cell`'s head, if it says the cell is live: an operator's look, to compare with what hosts
/// hold (`cladefs-gc --cells`, TASK-395.4). A fork whose child has no head yet isn't live.
pub async fn live(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    Ok(get(bucket, cell).await?.filter(|head| !head.deleted()))
}

/// cladefs: [`live`], of what its taking record alone says: its making, its origin, its taking,
/// with no progress, reading none of its states (doc-33): one GET a cell, for a look over many
/// (`cladefs-gc --cells`, the Worker's `liveCell`).
pub async fn live_record(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    Ok(read_record(bucket, cell).await?.head()?.filter(|head| !head.deleted()))
}

/// cladefs: `cell`'s head as its taking record alone says it, one GET, joined with no state, its
/// progress none (doc-33). What a change the record alone decides and writes reads
/// ([`Start::ReadRecord`]), and a look at a cell's taking ([`live_record`]).
pub(crate) async fn read_record(bucket: &impl Bucket, cell: CellId) -> Result<Read, Error> {
    let Some(object) = bucket::get(bucket, &layout::head(cell)).await? else {
        return Ok(Read::none());
    };
    let head = Record::decode(cell, &object.bytes).and_then(|record| {
        match Head::joined(cell, record, None)? {
            Joined::Head(head) => Ok(head),
            // No state read: none past the record.
            Joined::Behind => Err(Error::Corrupt(format!("{cell}: a record behind none"))),
        }
    });
    // The record alone, no state read: never a trusted read ([`crate::states::read_trusted`]).
    Ok(Read { version: Some(object.meta.version), head: head.map(Some), trusted: false })
}

/// cladefs: whether `now`, a head read now, is still `was` as a recovery from `was` needs it
/// (doc-33): the same taking and the same newest state, as `was` may be a view walked past that
/// state's end, which a read of the head alone never is; and the same paths, an epoch moved since
/// to its own path changing the keys of what it names (doc-33, Keys; review 721).
pub fn unchanged(now: Option<&Head>, was: Option<&Head>) -> bool {
    let of = |head: &Head| {
        let taking = (head.epoch, head.holder, head.shredded);
        (taking, head.state, head.legacy.clone(), head.paths, head.origin_paths)
    };
    match (now, was) {
        (Some(now), Some(was)) => of(now) == of(was),
        (None, None) => true,
        _ => false,
    }
}

/// What a taking of a cell writes beside its epoch, holder and token: what the cell lacks, given
/// in the same write.
#[derive(Clone, Default)]
pub struct Taking {
    /// Who takes it: unique to each taking, so that a write of it is recognised.
    pub holder: u64,
    /// The fencing token of the taker's placement.
    pub token: u64,
    /// The kind the cell is of, given it if it has none: refused if it has another
    /// ([`Error::OtherKind`]), as a cell has one (doc-20).
    pub kind: Option<Kind>,
    /// cladefs: the keys given a head with none, as found when they were made
    /// ([`crate::keys::taking`]).
    pub keys: Option<Given>,
    /// cladefs: true only when taking an unpromoted ephemeral-promotion head
    /// (`head.promoting.is_some()`, board 14975 / review 231 finding 1171). Normal placements leave
    /// this `false` and are refused with [`Error::Stale`] until cutover atomically clears
    /// `promoting` and sets the real placement token.
    pub for_promotion: bool,
    /// cladefs (format 40, board 16717): RFC 9562 UUIDv7 of this host's POSIX WAL volume, if any.
    /// When the cell's head names `wal = Some(W)`, only a taker presenting `wal == Some(W)` (or
    /// setting [`Self::force_drop_wal`]) may take it over.
    pub wal: Option<[u8; 16]>,
    /// cladefs (format 40, board 16717): operator disaster-recovery override allowing takeover of
    /// a cell whose head names an unavailable POSIX WAL UUIDv7, clearing `Record::wal` to `None`
    /// and discarding any un-uploaded commits that only lived on that WAL.
    pub force_drop_wal: bool,
    /// cladefs (format 40, board 16717, review 932 #5402): when `Some(W)`, require that the head
    /// used on EVERY takeover CAS attempt still carries `head.wal == Some(W)`; if another host
    /// force-dropped or cleared `head.wal`, fail with [`Error::Fenced`] instead of taking over and
    /// fencing a live replacement writer.
    pub require_wal: Option<[u8; 16]>,
    /// cladefs (format 40, board 16717): optional explicit fsync durability level to record in
    /// `Head::level` on takeover (`None` preserves the existing head's `level`).
    pub level: Option<layout::Fsync>,
    /// Format 44 (`storage` v12, `docs/design/peer-wal.md`): true when this host supports
    /// process-scoped NVMe Peer WAL (`Fsync::Wal` without an attached `WalVolume`).
    pub peer_wal_enabled: bool,
    /// Format 44 (`storage` v12): when `Some(peer)`, require that EVERY takeover CAS attempt still
    /// carries `head.wal_peer == Some(peer)`, returning [`Error::Fenced`] otherwise (used by
    /// backup-side orphan self-drain so it never fences a live replacement writer).
    pub require_wal_peer: Option<layout::WalPeer>,
    /// cladefs (review 1068 #5759, review 1083 #5788): distinct `head_epoch` values present in this
    /// host's local POSIX WAL recovered entries for `cell` (empty when none). When non-empty and
    /// `wal` is `Some(W)`, each [`take`] CAS attempt checks whether the pre-take `<C>head` still
    /// matches one of these epochs via [`ordered_matching_origin`]; if so, `next.holder` is
    /// stamped with [`ordered_recovery_holder`] so a second crash before local framing remains
    /// recoverable on this host (including across an `Ordered -> Fsync::Wal` upgrade) while any
    /// foreign takeover breaks the lineage and causes stale entries to be discarded.
    pub ordered_recovery_epochs: Vec<u64>,
    /// cladefs (review 1086): recovery-only drainer guard for absent/unmade local Ordered cells;
    /// when `true`, require that EVERY takeover CAS attempt still matches an origin in
    /// `ordered_recovery_epochs` via [`ordered_matching_origin`], returning [`Error::Fenced`]
    /// instead of fencing a live replacement writer if another host already took `<C>head`.
    pub require_ordered_lineage: bool,
}

impl std::fmt::Debug for Taking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Taking")
            .field("holder", &self.holder)
            .field("token", &self.token)
            .field("kind", &self.kind)
            .field("keys", &self.keys)
            .field("for_promotion", &self.for_promotion)
            .field("wal", &self.wal.map(layout::format_wal_uuid))
            .field("force_drop_wal", &self.force_drop_wal)
            .field("require_wal", &self.require_wal.map(layout::format_wal_uuid))
            .field("level", &self.level)
            .field("peer_wal_enabled", &self.peer_wal_enabled)
            .field("require_wal_peer", &self.require_wal_peer)
            .field("ordered_recovery_epochs", &self.ordered_recovery_epochs)
            .field("require_ordered_lineage", &self.require_ordered_lineage)
            .finish()
    }
}

/// Domain tag for per-attempt nonced `head.holder` stamps carried across `Fsync::Ordered`
/// same-host POSIX WAL recovery takes (review 1068 #5759, review 1083).
const ORDERED_RECOVERY_HOLDER_DOMAIN: &[u8] = b"cladefs-ordered-wal-recovery-holder-v2";

/// Bit mask for the 24-bit per-attempt nonce packed into the low bits of an ordered recovery
/// `head.holder` so concurrent same-WAL takes never emit identical head bytes (which
/// `bucket::update` would mistake for its own landed write on `Precondition`; review 1083).
const ORDERED_RECOVERY_NONCE_MASK: u64 = 0x00ff_ffff;

/// Computes a non-zero `head.holder` stamped on `<C>head` when a same-host foreground recovery
/// take advances `<C>head.epoch` to `target_epoch` over pending recovered `Fsync::Ordered` POSIX
/// WAL entries originally written at `origin_epoch` on `wal_id`.
///
/// Layout: low 24 bits hold the non-zero per-attempt `nonce` (derived from `taking.holder`), and
/// high 40 bits hold a SHA-256 MAC bound to `(wal_id, cell, origin_epoch, target_epoch, nonce)`.
/// Distinct attempts on the same WAL therefore produce distinct serialized head bytes, while any
/// intervening foreign host take writes an unrelated `holder` and breaks the lineage with
/// probability `1 - 2^-40` (review 1068 #5759, review 1083).
pub fn ordered_recovery_holder(
    wal_id: [u8; 16],
    cell: CellId,
    origin_epoch: u64,
    target_epoch: u64,
    nonce: u32,
) -> u64 {
    use sha2::{Digest, Sha256};
    let nonce24 = (nonce & (ORDERED_RECOVERY_NONCE_MASK as u32)).max(1);
    let mut h = Sha256::new();
    h.update(ORDERED_RECOVERY_HOLDER_DOMAIN);
    h.update(wal_id);
    h.update(cell.tenant.to_le_bytes());
    h.update(cell.id.to_le_bytes());
    h.update(origin_epoch.to_le_bytes());
    h.update(target_epoch.to_le_bytes());
    h.update(nonce24.to_le_bytes());
    let digest = h.finalize();
    let mut mac_bytes = [0u8; 8];
    mac_bytes.copy_from_slice(&digest[..8]);
    let mac40 = u64::from_le_bytes(mac_bytes) & 0x00ff_ffff_ffff;
    (mac40 << 24) | u64::from(nonce24)
}

/// Returns whether `holder` is a valid [`ordered_recovery_holder`] proof for
/// `(wal_id, cell, origin_epoch, target_epoch)`.
pub fn is_ordered_recovery_holder(
    wal_id: [u8; 16],
    cell: CellId,
    origin_epoch: u64,
    target_epoch: u64,
    holder: u64,
) -> bool {
    let nonce24 = (holder & ORDERED_RECOVERY_NONCE_MASK) as u32;
    nonce24 != 0
        && holder == ordered_recovery_holder(wal_id, cell, origin_epoch, target_epoch, nonce24)
}

/// Returns the matching `origin_epoch` from `candidate_epochs` that `head` still proves unbroken
/// same-WAL `Fsync::Ordered` recovery lineage from on `wal_id`, or `None` if a foreign host took
/// `<C>head` or `head` is WAL-attached (review 1068 #5759, review 1083 #5788).
///
/// - When `head.wal.is_some()`, returns `None` (WAL-attached cells recover via `head.wal`).
/// - When `head.level != Some(Fsync::Wal)`, prefers a direct `head.epoch` match over an earlier
///   chained recovery epoch (any WAL entry stamped with `head.epoch` can only exist after
///   `head.epoch` finished opening and locally framing prior-epoch WAL entries).
/// - When `head.level == Some(Fsync::Wal)` and `head.wal.is_none()`, NEVER accepts a direct
///   `head.epoch` match (so un-acked pre-CAS `Fsync::Wal` writes at `head.epoch` are still
///   discarded per `replayOnlyIfHeadMatches`), and accepts ONLY a chained `origin < head.epoch`
///   matching [`is_ordered_recovery_holder`] left by a mid-take crash during an `Ordered -> Wal`
///   upgrade (review 1083 #5788).
pub fn ordered_matching_origin(
    wal_id: [u8; 16],
    cell: CellId,
    candidate_epochs: &[u64],
    head: &Head,
) -> Option<u64> {
    if head.wal.is_some() {
        return None;
    }
    if head.level != Some(layout::Fsync::Wal) && candidate_epochs.contains(&head.epoch) {
        return Some(head.epoch);
    }
    candidate_epochs
        .iter()
        .copied()
        .filter(|&origin| {
            head.epoch > origin
                && is_ordered_recovery_holder(wal_id, cell, origin, head.epoch, head.holder)
        })
        .max()
}

/// cladefs: keys a taking gives the head it takes, made for the head as found then
/// ([`crate::keys::taking`]): a KEK if it had none, and its first DEK, with those it inherits,
/// if it had none. Given only if the head is still without them: else the taking stops, its keys
/// to be made anew ([`Error::Raced`]).
#[derive(Clone, Debug)]
pub struct Given {
    pub kek: Option<Kek>,
    pub deks: Option<(Vec<Dek>, Vec<InheritedDek>)>,
}

impl Given {
    /// Whether these were made for `head`: its KEKs and DEKs as they found them.
    fn fits(&self, head: &Head) -> bool {
        self.kek.is_some() == head.keks.is_empty() && self.deks.is_some() == head.deks.is_empty()
    }
}

/// Checks whether `head` of `cell` may be taken by a placement with fencing `token` and `kind`
/// (`for_promotion` for ephemeral-to-bucket cutover) and returns the cell's resolved kind, without
/// writing to the bucket (board 14867): callers run this before creating local disk state or
/// recovering checkpoints and segments from object storage so stale, deleted, shredded, promoting,
/// or wrong-kind cells fail immediately after the single head read.
pub fn check_takeable(
    cell: CellId,
    head: &Head,
    token: u64,
    kind: Option<Kind>,
    for_promotion: bool,
) -> Result<Option<Kind>, Error> {
    check_takeable_for(cell, head, token, kind, for_promotion, None, false)
}

/// [`check_takeable`], checking POSIX WAL ownership (`head.wal`, board 16717) against the taking
/// host's `wal` UUIDv7 and `force_drop_wal` override.
pub fn check_takeable_for(
    cell: CellId,
    head: &Head,
    token: u64,
    kind: Option<Kind>,
    for_promotion: bool,
    wal: Option<[u8; 16]>,
    force_drop_wal: bool,
) -> Result<Option<Kind>, Error> {
    head.writable()?;
    if head.deleted() {
        return Err(Error::Deleted);
    }
    if head.shredded {
        return Err(crate::keys::shredded(cell));
    }
    if head.ephemeral_owner.is_some() {
        return Err(Error::Stale);
    }
    // cladefs: an unpromoted ephemeral-promotion record carries `promoting: Some(incarnation)`
    // (board 15005) so no remote placement can take or write to it before cutover,
    // without overloading `token == u64::MAX` (review 236 finding 1220).
    if head.promoting.is_some() && !for_promotion {
        return Err(Error::Stale);
    }
    if for_promotion && head.promoting.is_none() {
        return Err(Error::Stale);
    }
    if rules().tokens && head.token > token {
        return Err(Error::Stale);
    }
    if head.fast_wal.is_some() || head.level == Some(layout::Fsync::FastWal) {
        return Err(Error::Corrupt(format!(
            "{cell}: cell head names Fast WAL (doc-29, hotbed question 711), which has been \
             removed; refusing to open as a Standard cell because acknowledged commits may sit \
             in a fast WAL bucket alone"
        )));
    }
    // cladefs (format 40, board 16717): a cell whose head names a POSIX WAL UUIDv7 may hold
    // acknowledged commits not yet uploaded to object storage; refuse takeover from any host not
    // holding that WAL unless explicitly forced to drop it.
    if crate::rules().wal_refuse_foreign
        && let Some(held_wal) = head.wal
        && wal != Some(held_wal)
        && !force_drop_wal
    {
        return Err(Error::WalHeld { cell, wal: held_wal });
    }
    match (head.kind, kind) {
        (Some(had), Some(kind)) if had != kind => Err(Error::OtherKind(had.name())),
        (had, given) => Ok(had.or(given)),
    }
}

/// Only a declaration for the UUID in this particular read authorizes clearing
/// that attachment (either legacy `head.wal` or format-44 `head.wal_peer.incarnation`).
/// Never carry this decision over a failed conditional write.
pub async fn lost_attachment(
    bucket: &impl Bucket,
    head: &Head,
    local: Option<[u8; 16]>,
) -> Result<bool, Error> {
    if let Some(peer) = &head.wal_peer {
        return bucket.wal_lost(peer.incarnation).await;
    }
    match head.wal {
        Some(id) if Some(id) != local => bucket.wal_lost(id).await,
        _ => Ok(false),
    }
}

pub(crate) async fn race<T>(
    cancel: &mut Option<futures::future::BoxFuture<'static, ()>>,
    fut: impl std::future::Future<Output = T>,
) -> Option<T> {
    let Some(signal) = cancel.as_mut() else {
        return Some(fut.await);
    };
    let mut fut = std::pin::pin!(fut);
    match futures::future::select(signal.as_mut(), fut.as_mut()).await {
        futures::future::Either::Left(((), _)) => None,
        futures::future::Either::Right((value, _)) => Some(value),
    }
}

/// Takes `cell`'s head as [`Taking`] says, of the epoch after its last, starting from `read`,
/// what a read of it before found ([`read`]): its write is conditional on what `read` found, so
/// that another's taking since, which changed it, is read and gone on from. What it named, the
/// segments the cell holds and its newest checkpoint, kept. Refused for a cell with no head, which
/// its maker makes ([`crate::lifecycle::create`]) and a taking never ([`Error::NoCell`]): one being
/// made, or removed, too; for a deleted cell's ([`Error::Deleted`]), a shredded one's, a fork's not
/// made ([`Error::NoCell`]), one a later placement took, whose token is higher ([`Error::Stale`]),
/// one held by another host's POSIX WAL ([`Error::WalHeld`]), and one whose keys changed from those
/// [`Taking::keys`] were made for ([`Error::Raced`]).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub async fn take(
    bucket: &impl Bucket,
    cell: CellId,
    found: Read,
    taking: &Taking,
) -> Result<Held, Error> {
    take_cancellable(bucket, cell, found, taking, &mut None)
        .await
        .map(|held| held.expect("no cancellation signal"))
}

/// Stop during read-only preparation. Once a conditional write starts it must
/// resolve, including a read-back when its reply was lost.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) async fn take_cancellable(
    bucket: &impl Bucket,
    cell: CellId,
    found: Read,
    taking: &Taking,
    cancel: &mut Option<futures::future::BoxFuture<'static, ()>>,
) -> Result<Option<Held>, Error> {
    let (holder, token) = (taking.holder, taking.token);
    let mut found = found;
    loop {
        let Some(head) = found.head()? else { return Err(Error::NoCell) };
        let lost = if !taking.force_drop_wal && taking.require_wal.is_none() {
            let Some(answer) = race(cancel, lost_attachment(bucket, &head, taking.wal)).await
            else {
                return Ok(None);
            };
            answer?
        } else {
            false
        };
        let kind = check_takeable_for(
            cell,
            &head,
            token,
            taking.kind,
            taking.for_promotion,
            taking.wal,
            taking.force_drop_wal || lost,
        )?;
        // Recovery-only drainer takeovers must verify the expected WAL UUID on EVERY CAS attempt
        // (including retries after a conflict) so a stale drainer can never fence a replacement
        // writer that already force-dropped or cleared `head.wal` (review 932 #5402).
        if let Some(required_wal) = taking.require_wal
            && head.wal != Some(required_wal)
        {
            return Err(Error::Fenced);
        }
        // Recovery-only Peer WAL orphan drainer takeovers must verify on EVERY CAS attempt that
        // `<C>head` still belongs to the exact crashed writer epoch (`head.epoch == peer.epoch`)
        // with no handover in flight, so an orphan drainer can never fence a replacement writer or
        // handover receiver that took `<C>head` while preserving `head.wal_peer`.
        if let Some(required_peer) = &taking.require_wal_peer
            && (head.wal_peer.as_ref() != Some(required_peer)
                || head.epoch != required_peer.epoch
                || head.transfer.is_some())
        {
            return Err(Error::Fenced);
        }
        let epoch = head
            .epoch
            .checked_add(1)
            .filter(|&next_epoch| next_epoch < Head::FINAL)
            .ok_or_else(|| Error::Corrupt(format!("{cell}: head epoch exhausted")))?;
        let next_wal = if lost {
            None
        } else if taking.force_drop_wal {
            if let Some(dropped) = head.wal {
                log::warn!(
                    "cladefs: force-dropping legacy WAL {} from cell {cell} on takeover \
                     (epoch {} -> {epoch})",
                    layout::format_wal_uuid(dropped),
                    head.epoch
                );
            }
            None
        } else if !crate::rules().wal_refuse_foreign && head.wal.is_some() && taking.wal != head.wal
        {
            None
        } else if !crate::rules().wal_preserve_on_take {
            None
        } else {
            head.wal
        };
        let next_wal_peer = if lost {
            None
        } else if taking.force_drop_wal {
            if let Some(dropped) = &head.wal_peer {
                log::warn!(
                    "cladefs: force-dropping peer WAL {} ({}) from cell {cell} on takeover \
                     (epoch {} -> {epoch})",
                    dropped.addr,
                    layout::format_wal_uuid(dropped.incarnation),
                    head.epoch
                );
            }
            None
        } else if !crate::rules().wal_preserve_on_take {
            None
        } else {
            // Preserve `head.wal_peer` across takes (`preserve_peer_on_take`) until recovery
            // fences & reads the peer and uploads its tail to object storage.
            head.wal_peer.clone()
        };
        let level = taking.level.or(head.level);
        if level == Some(layout::Fsync::Wal) && taking.wal.is_none() && !taking.peer_wal_enabled {
            return Err(Error::WalUnavailable { cell });
        }
        let matched_ordered_origin = taking.wal.and_then(|wal_id| {
            if taking.ordered_recovery_epochs.is_empty() {
                None
            } else {
                ordered_matching_origin(wal_id, cell, &taking.ordered_recovery_epochs, &head)
            }
        });
        if taking.require_ordered_lineage && matched_ordered_origin.is_none() {
            return Err(Error::Fenced);
        }
        let take_holder = match (matched_ordered_origin, taking.wal) {
            (Some(origin), Some(wal_id)) => {
                // Mix low 24 bits of this taking's unique `holder` as a per-attempt nonce so
                // concurrent same-WAL takes never emit identical serialized head bytes (which
                // `bucket::update` treats as its own landed write; review 1083). Also stamp on
                // `Ordered -> Fsync::Wal` upgrades so a mid-upgrade crash before framing still
                // recovers pre-upgrade Ordered WAL entries (review 1083 #5788).
                let nonce = (holder & ORDERED_RECOVERY_NONCE_MASK) as u32;
                ordered_recovery_holder(wal_id, cell, origin, epoch, nonce)
            }
            _ => holder,
        };
        let mut next = Head {
            epoch,
            holder: take_holder,
            token,
            kind,
            wal: next_wal,
            wal_peer: next_wal_peer,
            level,
            ..head.clone()
        };
        let storage = bucket.ratchet().storage();
        formats::gates::check_writable_storage(storage)?;
        if level == Some(layout::Fsync::Wal) && storage < layout::STORAGE_PEER_WAL {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_PEER_WAL,
                gated: storage,
            });
        }
        // Whether its writer opens the taking lazily after the claim.
        #[cfg(feature = "full")]
        let mut opens_later = false;
        next.format = layout::format_for_storage(storage)?;
        if head.state.is_some() {
            next.legacy = None;
        }
        let first = head.opened_epoch().is_none() && !taking.for_promotion;
        // A record taken before names the epoch it opened, its legacy, or a state: none of
        // them, its states are gone, never a cell to open at its first segment (review 721).
        if first && head.epoch > 0 {
            return Err(Error::Corrupt(format!(
                "{cell}: a record of epoch {} naming no epoch opened, nor any state",
                head.epoch
            )));
        }
        if first {
            // A cell never opened, nothing to carry: its first claim opens it at once.
            next.opened = Some(epoch);
        } else {
            #[cfg(feature = "full")]
            {
                opens_later = !taking.for_promotion;
            }
        }
        // cladefs: naming what it named, its versions among them (rule `versions_carried`,
        // TASK-476); without the rule, as a test shows it needed, none.
        if !rules().versions_carried {
            next.versions.clear();
        }
        if let Some(given) = &taking.keys {
            if !given.fits(&next) {
                return Err(Error::Raced);
            }
            next.keks.extend(given.kek.clone());
            if let Some((deks, inherited)) = given.deks.clone() {
                (next.deks, next.inherited) = (deks, inherited);
            }
        }
        match write(bucket, cell, &found, next).await {
            Ok(held) => {
                if lost && let Some(id) = head.wal {
                    log::warn!(
                        "cladefs: cell {cell} recovered from bucket after declared loss of WAL volume {} (epoch {epoch}), unuploaded commits lost",
                        layout::format_wal_uuid(id)
                    );
                }
                #[cfg(feature = "full")]
                let held = Held {
                    opens_later,
                    ordered_recovery_origin: matched_ordered_origin,
                    prior_level: head.level,
                    ..held
                };
                #[cfg(not(feature = "full"))]
                let held = Held {
                    ordered_recovery_origin: matched_ordered_origin,
                    prior_level: head.level,
                    ..held
                };
                return Ok(Some(held));
            }
            Err(Unwritten::Changed) => {
                let Some(next) = race(cancel, read(bucket, cell)).await else { return Ok(None) };
                found = next?;
            }
            Err(Unwritten::Refused(refused)) => return Err(refused.into()),
            Err(Unwritten::FormatGated(err)) => return Err(err),
        }
    }
}

/// Swaps `cell`'s head from `held`, as its holder last wrote it, to `next`: with the condition
/// that it is still what that write left (rule `head_swap`), and so that taking still, which it
/// fails otherwise ([`Error::Fenced`]): another taking, or the cell's deletion or shredding,
/// swapped it since, or the collector removed it.
pub async fn swap(
    bucket: &impl Bucket,
    cell: CellId,
    held: &Held,
    next: Head,
) -> Result<Held, Error> {
    write(bucket, cell, &held.read(), next).await.map_err(swap_error)
}

fn swap_error(unwritten: Unwritten) -> Error {
    match unwritten {
        // cladefs: refused by the bucket, not fenced (board 5861).
        Unwritten::Refused(refused) => refused.into(),
        Unwritten::Changed => {
            #[cfg(feature = "full")]
            crate::buggify::probe("bucket_head_fenced");
            Error::Fenced
        }
        Unwritten::FormatGated(err) => err,
    }
}

/// Why a [`write`] wrote nothing.
#[derive(Debug)]
pub(crate) enum Unwritten {
    /// Another's write came first, or the head is no longer there, removed: no write but its
    /// maker's creates it.
    Changed,
    /// cladefs: the bucket refused the write, for good (board 5861).
    Refused(bucket::Refused),
    /// cladefs: writing this head requires a newer bucket storage-version ratchet (doc-28).
    FormatGated(Error),
}

impl From<bucket::Refused> for Unwritten {
    fn from(refused: bucket::Refused) -> Self {
        Self::Refused(refused)
    }
}

impl From<formats::gates::GateError> for Unwritten {
    fn from(err: formats::gates::GateError) -> Self {
        Self::FormatGated(err.into())
    }
}

/// Writes `next`, the head after the one `found` holds, conditional on it being still what
/// `found` saw (rule `head_swap`; without it, as a test shows it needed, whatever is there). A
/// write that landed though its answer was lost, its bytes read back, is its own.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn write(
    bucket: &impl Bucket,
    cell: CellId,
    found: &Read,
    next: Head,
) -> Result<Held, Unwritten> {
    write_record(bucket, cell, found, next, false).await
}

/// Conditionally ends an abandoned ephemeral/promoting record against the exact pre-check version
/// in `found` (`resolving: true` so a dead pending `transfer` can be cleared once all participating
/// incarnations are decommissioned). Returns `Ok(None)` if the head changed concurrently.
pub(crate) async fn abandon_record(
    bucket: &impl Bucket,
    cell: CellId,
    found: &Read,
    next: Head,
) -> Result<Option<Held>, Error> {
    match write_record(bucket, cell, found, next, true).await {
        Ok(held) => Ok(Some(held)),
        Err(Unwritten::Changed) => Ok(None),
        Err(Unwritten::Refused(refused)) => Err(refused.into()),
        Err(Unwritten::FormatGated(err)) => Err(err),
    }
}

// Only handover::publish, handover::recover, handover::resolve_single, and abandon_record may
// advance a decision or clear a transfer.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
async fn write_record(
    bucket: &impl Bucket,
    cell: CellId,
    found: &Read,
    next: Head,
    resolving: bool,
) -> Result<Held, Unwritten> {
    // One more than the head found's: bytes of its own ([`Head::swaps`]).
    let swaps = match found.head.as_ref().ok().and_then(Option::as_ref) {
        None => 0,
        Some(head) => head.swaps.checked_add(1).ok_or_else(|| {
            Unwritten::FormatGated(Error::Corrupt(format!("{cell}: head swaps exhausted")))
        })?,
    };
    let mut next = Head { swaps, ..next };
    let storage = bucket.ratchet().storage();
    // A head that failed to decode stopped its writer before ([`Read::head`]'s `?`): none here is
    // a head not there.
    let found_head = found.head.as_ref().ok().and_then(Option::as_ref);
    // Even a management operation that bypasses take (delete, promotion,
    // forced WAL recovery, key rotation) cannot erase a reservation. The
    // current writer can still publish states and attach/detach its WAL.
    if let Some(old) = found_head
        && (old.transfer.is_some() || next.transfer.is_some())
    {
        let peer_wal_transfer = next.wal_peer.is_some()
            || (next.level == Some(layout::Fsync::Wal)
                && next.wal.is_none()
                && next.transfer.as_ref().is_some_and(|t| t.target().2.is_none()));
        let needed = if peer_wal_transfer {
            layout::STORAGE_PEER_WAL
        } else if old.ephemeral_owner.is_some()
            || old.promoting.is_some()
            || next.ephemeral_owner.is_some()
            || next.promoting.is_some()
        {
            layout::STORAGE_EPHEMERAL_HEAD
        } else {
            layout::STORAGE_TRANSFER
        };
        layout::format_for_storage(storage)
            .map_err(|err| Unwritten::FormatGated(Error::from(err)))?;
        if storage < needed {
            return Err(Unwritten::FormatGated(Error::FormatGated {
                family: "storage",
                needed,
                gated: storage,
            }));
        }
        if let Some(transfer) = &next.transfer {
            transfer.check_cell(cell, swaps).map_err(Unwritten::FormatGated)?;
        }
        if !resolving
            && (old.epoch != next.epoch
                || old.holder != next.holder
                || old.token != next.token
                || old.kind != next.kind
                || old.ephemeral_owner != next.ephemeral_owner
                || old.promoting != next.promoting
                || next.shredded
                || (old.transfer.is_some() && old.transfer != next.transfer))
        {
            return Err(Unwritten::FormatGated(Error::Stale));
        }
    }
    // A claim's progress is its writer's to freeze and state, none of the record's.
    if let Some(found) = found_head
        && (found.epoch == next.epoch || next.deleted())
    {
        unprogressed(cell, found, &next).map_err(Unwritten::FormatGated)?;
    }
    // A record names the paths of its epochs; only an offline move of an epoch's objects lowers
    // them (board 16396), nothing raises them.
    let raised = found_head.is_some_and(|found| next.paths.from > found.paths.from);
    if next.paths == layout::Paths::FLAT || raised {
        return Err(Unwritten::FormatGated(Error::Corrupt(format!(
            "{cell}: a record naming no paths of its epochs (doc-33, Keys)"
        ))));
    }
    let (format, bytes) =
        Record::of(&next).encode_for_storage(storage).map_err(Unwritten::FormatGated)?;
    next.format = format;
    let key = layout::head(cell);
    let version = match rules().head_swap {
        true => {
            // A head found was found in an object: a write of none is a maker's ([`birth`]).
            let Some(seen) = &found.version else { return Err(Unwritten::Changed) };
            match bucket::update(bucket, &key, bytes, seen).await? {
                bucket::Updated::Updated(version) => version,
                bucket::Updated::Changed => return Err(Unwritten::Changed),
            }
        }
        false => overwrite(bucket, &key, Bytes::from(bytes)).await?,
    };
    Ok(Held {
        head: next,
        version,
        #[cfg(feature = "full")]
        opens_later: false,
        #[cfg(feature = "full")]
        take_leftovers: std::collections::BTreeSet::new(),
        ordered_recovery_origin: None,
        prior_level: None,
    })
}

/// cladefs: refuses a write of a taking record that changes progress, which states alone hold
/// (doc-33), except the versions a deletion gives up.
fn unprogressed(cell: CellId, found: &Head, next: &Head) -> Result<(), Error> {
    let progress = |head: &Head| {
        (head.end, head.runs.clone(), head.checkpoint, head.fast_wal.clone(), head.dropped.clone())
    };
    let versions = next.deleted() || found.versions == next.versions;
    match progress(found) == progress(next) && versions {
        true => Ok(()),
        false => Err(Error::Corrupt(format!(
            "{cell}: its head is a taking record, whose progress only its writer's states \
             change (doc-33)"
        ))),
    }
}

/// Makes `cell`'s head `head`, its maker's: one create, which decides whose the cell is, its swaps
/// none yet. One there already, another's, is what it fails with ([`Unwritten::Changed`]);
/// refused, [`Unwritten::Refused`].
pub(crate) async fn birth(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
) -> Result<Held, Unwritten> {
    let storage = bucket.ratchet().storage();
    let (head, bytes) = born(head, storage).map_err(Unwritten::FormatGated)?;
    match bucket::create(bucket, &layout::head(cell), bytes).await? {
        Created::Created(version) => Ok(Held {
            head,
            version,
            #[cfg(feature = "full")]
            opens_later: false,
            #[cfg(feature = "full")]
            take_leftovers: std::collections::BTreeSet::new(),
            ordered_recovery_origin: None,
            prior_level: None,
        }),
        Created::Exists(_) => Err(Unwritten::Changed),
    }
}

/// cladefs: `head` as its making at `storage` creates it ([`birth`]), and the bytes it creates: a
/// taking record ([`born_record_for_storage`]), its swaps none yet.
fn born(head: Head, storage: u32) -> Result<(Head, Vec<u8>), Error> {
    let mut head = as_made(Head { swaps: 0, ..head }, storage)?;
    let (format, bytes) = born_record_for_storage(&head, storage)?;
    head.format = format;
    Ok((head, bytes))
}

/// cladefs: `head` as a making at `storage` creates it, and its maker's writer keys its objects
/// (doc-33, Keys): every epoch's objects under its own path ([`layout::Paths::NEW`]). Its maker's
/// writer holds what its create writes, whether the create is this host's [`birth`] or a making's
/// behind it (board 16305): keyed otherwise, its objects are where no reader of its record looks.
pub fn as_made(head: Head, storage: u32) -> Result<Head, formats::gates::GateError> {
    Ok(Head { format: layout::format_for_storage(storage)?, paths: layout::Paths::NEW, ..head })
}

/// cladefs: the format and bytes of the record a cell's making creates of `head` at `storage`
/// ([`birth`]); every epoch's objects under its own path (doc-33, Keys).
pub fn born_record_for_storage(head: &Head, storage: u32) -> Result<(u32, Vec<u8>), Error> {
    Record::of(&Head { swaps: 0, paths: layout::Paths::NEW, ..head.clone() })
        .encode_for_storage(storage)
}

/// cladefs: `head`, a cell's head as its making plans it, encoded as its making creates it at
/// `storage` ([`born_record_for_storage`]): what the making record of a cell made on its host keeps
/// of it, for the next boot there to resume its making (board 18522). Read by [`planned_decode`].
pub fn planned_encode(head: &Head, storage: u32) -> Result<Vec<u8>, Error> {
    born(head.clone(), storage).map(|(_, bytes)| bytes)
}

/// cladefs: the planned head of `cell` that `bytes` encode, as [`planned_encode`] encoded it: as
/// a read of the record alone joins it ([`read_record`]), with no state, its progress none.
/// Refused as the bucket's object would be: a host's own record, but read back from its disk.
pub fn planned_decode(cell: CellId, bytes: &[u8]) -> Result<Head, Error> {
    match Head::joined(cell, Record::decode(cell, bytes)?, None)? {
        Joined::Head(head) => Ok(head),
        Joined::Behind => Err(Error::Corrupt(format!("{cell}: a record behind none"))),
    }
}

/// Changes `cell`'s head as `step` says of what is there, starting from `start`, until it writes
/// nothing or what it writes lands, read again whenever another's write came first: a head made
/// ([`birth`]) where none is, the next swap of one there ([`write`]). With the head as it left it.
pub(crate) async fn change_leaving<R>(
    bucket: &impl Bucket,
    cell: CellId,
    start: Start<Read>,
    mut step: impl FnMut(Option<Head>) -> Result<Step<Head, R>, Error>,
) -> Result<(R, Read), Error> {
    let record_only = matches!(start, Start::ReadRecord);
    let mut found = match start {
        Start::Read => read(bucket, cell).await?,
        Start::ReadRecord => read_record(bucket, cell).await?,
        Start::Create => Read::none(),
        Start::Found(found) => found,
    };
    loop {
        let current = found.head()?;
        let (next, result) = match step(current.clone())? {
            Step::Stop(result) => return Ok((result, found)),
            Step::Write(next, result) => (next, result),
        };
        let written = match &current {
            None => birth(bucket, cell, next).await,
            Some(_) => write(bucket, cell, &found, next).await,
        };
        match written {
            Ok(held) => return Ok((result, held.read())),
            Err(Unwritten::Changed) if record_only => found = read_record(bucket, cell).await?,
            Err(Unwritten::Changed) => found = read(bucket, cell).await?,
            Err(Unwritten::Refused(refused)) => return Err(refused.into()),
            Err(Unwritten::FormatGated(err)) => return Err(err),
        }
    }
}

/// Writes `bytes` at `key` whatever is there: its version; refused, [`bucket::Refused`].
async fn overwrite(
    bucket: &impl Bucket,
    key: &str,
    bytes: Bytes,
) -> Result<Version, bucket::Refused> {
    let mut failures = 0;
    loop {
        match bucket.put(key, bytes.clone(), PutMode::Overwrite).await {
            Ok(version) => return Ok(version),
            Err(bucket::Error::Refused(refusal)) => {
                return Err(bucket::Refused { key: key.to_owned(), refusal });
            }
            // Out of reach: asked again, as every request of a bucket is.
            Err(_) => {
                failures += 1;
                bucket.pause(failures).await;
            }
        }
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::lifecycle;
    use crate::object_bucket::ObjectBucket;
    use std::sync::Arc;

    fn memory_bucket() -> ObjectBucket {
        ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
    }

    #[tokio::test]
    async fn prepared_transfer_survives_restart_and_fences_recovery() {
        use formats::gates::{GateError, Gates, OLDEST_WRITABLE_STORAGE};
        let below = Gates { storage: OLDEST_WRITABLE_STORAGE - 1, ..Gates::current() };
        let ratchet = Arc::new(formats::Ratchet::from_gates(below).unwrap());
        let store = Arc::new(object_store::memory::InMemory::new());
        let open = || ObjectBucket::new(store.clone(), "").with_ratchet(ratchet.clone());
        let cell = layout::test_cell(111);
        let wal = layout::new_wal_uuid_v7();
        let target = layout::new_wal_uuid_v7();
        let bucket = open();
        assert!(matches!(
            lifecycle::create(&bucket, cell, 1).await,
            Err(Error::Gates(GateError::BelowWriteFloor { gated, floor }))
                if gated == OLDEST_WRITABLE_STORAGE - 1 && floor == OLDEST_WRITABLE_STORAGE
        ));
        ratchet.advance(Gates { storage: OLDEST_WRITABLE_STORAGE, ..below }).unwrap();
        lifecycle::create(&bucket, cell, 1).await.unwrap();
        assert!(matches!(
            take(
                &bucket,
                cell,
                read(&bucket, cell).await.unwrap(),
                &Taking {
                    holder: 1,
                    token: 8,
                    wal: Some(wal),
                    kind: Some(Kind::Disk),
                    level: Some(layout::Fsync::Wal),
                    ..Taking::default()
                },
            )
            .await,
            Err(Error::FormatGated { needed: layout::STORAGE_PEER_WAL, .. })
        ));
        ratchet.advance(Gates::current()).unwrap();
        let held = take(
            &bucket,
            cell,
            read(&bucket, cell).await.unwrap(),
            &Taking {
                holder: 1,
                token: 8,
                wal: Some(wal),
                kind: Some(Kind::Disk),
                level: Some(layout::Fsync::Wal),
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        let attached =
            swap(&bucket, cell, &held, Head { wal: Some(wal), ..held.head.clone() }).await.unwrap();
        assert_eq!(get(&bucket, cell).await.unwrap().unwrap().format, 44);
        let pending = layout::Transfer::new(
            [3; 16],
            vec![(cell.id, attached.head.swaps)],
            2,
            9,
            Some(target),
        );
        let next = Head { transfer: Some(pending.clone()), ..attached.head.clone() };
        drop(swap(&bucket, cell, &attached, next).await.unwrap());
        drop(bucket);
        let reopened = open();
        for (volume, force) in [(Some(wal), false), (Some(target), true), (None, true)] {
            let attempt = take(
                &reopened,
                cell,
                read(&reopened, cell).await.unwrap(),
                &Taking {
                    holder: 3,
                    token: u64::MAX,
                    wal: volume,
                    force_drop_wal: force,
                    ..Taking::default()
                },
            )
            .await;
            assert!(matches!(attempt, Err(Error::Stale)));
        }
        let saved = read(&reopened, cell).await.unwrap().into_held().unwrap().unwrap();
        assert_eq!(saved.head.transfer.as_ref(), Some(&pending));
        assert_eq!((saved.head.wal, saved.head.token), (Some(wal), 8));
        let bypass = Head { transfer: None, wal: None, ..saved.head.clone() };
        assert!(matches!(swap(&reopened, cell, &saved, bypass).await, Err(Error::Stale)));
    }

    #[test]
    fn ordered_matching_origin_edges() {
        let cell = layout::test_cell(42);
        let wal_a = [0x11; 16];
        let wal_b = [0x22; 16];

        // Direct epoch match beats an earlier chained lineage match on Ordered heads (once epoch 2
        // writes WAL entries, epoch 1 was already framed locally on open).
        let h_chain = Head {
            epoch: 2,
            holder: ordered_recovery_holder(wal_a, cell, 1, 2, 0x1234),
            ..Head::default()
        };
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1, 2], &h_chain), Some(2));
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1], &h_chain), Some(1));

        // Different WAL, foreign holder, or WAL-attached head never match.
        assert_eq!(ordered_matching_origin(wal_b, cell, &[1], &h_chain), None);
        let h_foreign = Head { epoch: 2, holder: 0xdead_beef, ..Head::default() };
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1], &h_foreign), None);
        let h_wal_attached = Head { wal: Some(wal_a), ..h_chain.clone() };
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1], &h_wal_attached), None);

        // On an unattached Fsync::Wal head (review 1083 #5788): NEVER direct-match head.epoch (so
        // un-acked pre-CAS Fsync::Wal entries at epoch 2 stay discarded), while STILL matching a
        // chained pre-upgrade Ordered origin (< head.epoch) proven by ordered_recovery_holder.
        let h_wal_upgrading = Head { level: Some(layout::Fsync::Wal), ..h_chain };
        assert_eq!(ordered_matching_origin(wal_a, cell, &[2], &h_wal_upgrading), None);
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1, 2], &h_wal_upgrading), Some(1));
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1], &h_wal_upgrading), Some(1));
        let h_wal_normal = Head {
            epoch: 2,
            holder: 0x1234_5678_9abc_def0,
            level: Some(layout::Fsync::Wal),
            ..Head::default()
        };
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1, 2], &h_wal_normal), None);
    }

    #[tokio::test]
    async fn cancellation_during_loss_lookup_preserves_the_attachment_and_epoch() {
        use crate::faults::{Fault, Faults, Faulty};
        use std::time::Duration;

        let faults = Faults::new(Duration::ZERO, None);
        let store = Faulty::new(Arc::new(object_store::memory::InMemory::new()), faults.clone());
        let root = Arc::new(ObjectBucket::new(Arc::new(store), ""));
        let bucket = (*root).clone();
        let id = layout::new_wal_uuid_v7();
        crate::wal_loss::declare(&*root, id, "lost").await.unwrap();
        let cell = layout::test_cell(101);
        lifecycle::create(&bucket, cell, 1).await.unwrap();
        let mut taking = Taking {
            holder: 10,
            token: 1,
            wal: Some(id),
            level: Some(layout::Fsync::Wal),
            ..Taking::default()
        };
        let held = take(&bucket, cell, read(&bucket, cell).await.unwrap(), &taking).await.unwrap();
        let mut next = held.head.clone();
        next.wal = Some(id);
        let attached = swap(&bucket, cell, &held, next).await.unwrap();
        taking.wal = Some(layout::new_wal_uuid_v7());
        taking.token = 2;
        faults.set(Fault { latency: Duration::from_secs(60), ..Default::default() });
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut cancel: Option<futures::future::BoxFuture<'static, ()>> =
            Some(Box::pin(async move { rx.await.unwrap() }));
        let mut attempt =
            Box::pin(take_cancellable(&bucket, cell, attached.read(), &taking, &mut cancel));
        assert!(futures::poll!(&mut attempt).is_pending());
        tx.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), attempt).await.unwrap().unwrap().is_none()
        );
        faults.set(Fault::default());
        let after = get(&bucket, cell).await.unwrap().unwrap();
        assert_eq!((after.epoch, after.wal), (attached.head.epoch, Some(id)));
    }

    #[tokio::test]
    async fn concurrent_same_wal_recovery_takes_never_emit_identical_head_bytes() {
        let bucket = memory_bucket();
        let cell = layout::test_cell(98);
        let wal_a = [0x55; 16];
        lifecycle::create(&bucket, cell, 1).await.unwrap();

        let r0 = read(&bucket, cell).await.unwrap();
        let h1 = take(
            &bucket,
            cell,
            r0,
            &Taking { holder: 10, token: 1, wal: Some(wal_a), ..Taking::default() },
        )
        .await
        .unwrap();
        assert_eq!(h1.head.epoch, 1);

        // Two distinct recovery attempts read the same epoch-1 head on the same WAL.
        let r_a = read(&bucket, cell).await.unwrap();
        let r_b = read(&bucket, cell).await.unwrap();
        let h_a = take(
            &bucket,
            cell,
            r_a,
            &Taking {
                holder: 100,
                token: 1,
                wal: Some(wal_a),
                ordered_recovery_epochs: vec![1],
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(h_a.head.epoch, 2);
        assert_eq!(h_a.ordered_recovery_origin, Some(1));

        // Attempt B starts from the stale epoch-1 read with a different taking.holder: because the
        // recovery holder embeds a per-attempt nonce, bucket::update must observe Changed (NOT
        // byte-equal Updated) and retry onto epoch 3 with a distinct holder while preserving
        // same-WAL lineage from origin 1!
        let h_b = take(
            &bucket,
            cell,
            r_b,
            &Taking {
                holder: 200,
                token: 1,
                wal: Some(wal_a),
                ordered_recovery_epochs: vec![1],
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(h_b.head.epoch, 3);
        assert_ne!(h_b.head.holder, h_a.head.holder);
        assert_eq!(h_b.ordered_recovery_origin, Some(1));
        assert!(is_ordered_recovery_holder(wal_a, cell, 1, 3, h_b.head.holder));
    }

    #[tokio::test]
    async fn take_cas_retry_drops_ordered_lineage_after_competing_foreign_take() {
        let bucket = memory_bucket();
        let cell = layout::test_cell(99);
        let wal_a = [0xaa; 16];
        let wal_b = [0xbb; 16];
        lifecycle::create(&bucket, cell, 1).await.unwrap();

        // Host A takes epoch 1 and simulates having pending Ordered WAL entries from epoch 1.
        let r0 = read(&bucket, cell).await.unwrap();
        let t1 = Taking { holder: 10, token: 1, wal: Some(wal_a), ..Taking::default() };
        let h1 = take(&bucket, cell, r0, &t1).await.unwrap();
        assert_eq!(h1.head.epoch, 1);

        // Host A reads epoch 1 preparing for recovery take, then Host B races in and takes epoch 2.
        let stale_read = read(&bucket, cell).await.unwrap();
        let r_foreign = read(&bucket, cell).await.unwrap();
        let t_foreign = Taking { holder: 777, token: 1, wal: Some(wal_b), ..Taking::default() };
        let h_foreign = take(&bucket, cell, r_foreign, &t_foreign).await.unwrap();
        assert_eq!(h_foreign.head.epoch, 2);

        // Host A's take retries on Unwritten::Changed against Host B's epoch 2: it must NOT stamp
        // ordered_recovery_holder and must return ordered_recovery_origin = None.
        let t_retry = Taking {
            holder: 20,
            token: 1,
            wal: Some(wal_a),
            ordered_recovery_epochs: vec![1],
            ..Taking::default()
        };
        let h_after = take(&bucket, cell, stale_read, &t_retry).await.unwrap();
        assert_eq!(h_after.head.epoch, 3);
        assert_eq!(h_after.head.holder, 20);
        assert_eq!(h_after.ordered_recovery_origin, None);
        assert_eq!(ordered_matching_origin(wal_a, cell, &[1], &h_after.head), None);
    }

    #[tokio::test]
    async fn require_ordered_lineage_fences_after_competing_foreign_take() {
        let bucket = memory_bucket();
        let cell = layout::test_cell(100);
        let wal_a = [0x12; 16];
        let wal_b = [0x34; 16];
        lifecycle::create(&bucket, cell, 1).await.unwrap();

        // Host A takes epoch 1 (Ordered), then upgrades to Fsync::Wal at epoch 2 with lineage.
        let r0 = read(&bucket, cell).await.unwrap();
        let h1 = take(
            &bucket,
            cell,
            r0,
            &Taking { holder: 10, token: 1, wal: Some(wal_a), ..Taking::default() },
        )
        .await
        .unwrap();
        assert_eq!(h1.head.epoch, 1);

        let r1 = read(&bucket, cell).await.unwrap();
        let h2 = take(
            &bucket,
            cell,
            r1,
            &Taking {
                holder: 11,
                token: 1,
                wal: Some(wal_a),
                level: Some(layout::Fsync::Wal),
                ordered_recovery_epochs: vec![1],
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(h2.head.epoch, 2);
        assert_eq!(h2.head.level, Some(layout::Fsync::Wal));
        assert_eq!(h2.ordered_recovery_origin, Some(1));

        // Drainer reads epoch 2 (lineage valid), then foreign Host B takes epoch 3 at the same
        // token (`token: 1`) before CAS so `check_takeable_for` stays satisfied and only
        // `require_ordered_lineage` blocks the drainer from fencing Host B.
        let stale_drainer_read = read(&bucket, cell).await.unwrap();
        let r_foreign = read(&bucket, cell).await.unwrap();
        let h_foreign = take(
            &bucket,
            cell,
            r_foreign,
            &Taking {
                holder: 999,
                token: 1,
                wal: Some(wal_b),
                level: Some(layout::Fsync::Wal),
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(h_foreign.head.epoch, 3);

        // Drainer with `require_ordered_lineage: true` retries against Host B's epoch 3 and must
        // fail with `Error::Fenced` WITHOUT clobbering Host B's head!
        let err = take(
            &bucket,
            cell,
            stale_drainer_read,
            &Taking {
                holder: 12,
                token: 1,
                wal: Some(wal_a),
                level: Some(layout::Fsync::Wal),
                ordered_recovery_epochs: vec![1],
                require_ordered_lineage: true,
                ..Taking::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Fenced), "expected Fenced, got {err:?}");
        let live = get(&bucket, cell).await.unwrap().unwrap();
        assert_eq!(live.epoch, 3, "drainer must not fence live foreign writer");
        assert_eq!(live.holder, 999);
    }
}
