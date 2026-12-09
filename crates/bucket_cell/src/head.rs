// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell's head (doc-7, The head; TASK-407, TASK-515): its one swapped object ([`Head`]),
//! what made it, its keys, its writer's taking and its commit. Every object of a cell's is written
//! once, at a key naming its writer's epoch, and is the cell's only once the head names it: a
//! writer acknowledges its segments by swapping the head to name them, with the condition that it
//! is still the version it last wrote, its own taking's. A takeover swaps it to the next epoch, so
//! that the writer before fails at its next swap: the head is the fence. A deletion swaps it to
//! [`Head::FINAL`], which no writer takes, and nothing swaps after.
//!
//! A taking is a host's placement of the cell and its writer's at once, one conditional write
//! ([`take`]): refused to a placement of a lower token than the one holding it ([`Error::Stale`]),
//! so that a placement cut off takes no cell back from the one after it (TASK-39.7). It gives the
//! cell what it lacks in the same write: a kind, a KEK, a DEK ([`Taking`]).
//!
//! Every swap is a conditional write of bytes unique to its writer, a head naming its holder, so
//! that one that landed though its answer was lost is recognised by reading it back.
//!
//! cladefs: the head is one object (doc-27 step 4): every swap writes it in place, conditional on
//! the version of it its writer last saw, and a making creates it, one create, so that it is never
//! half made. A writer that held a cell removed since fails its next swap: the condition is on an
//! object no longer there, which nothing but its maker's create makes. GCS takes about one write a
//! second of an object: its swaps are spaced so ([`crate::bucket::Bucket::rewritable`], TASK-690),
//! each naming all that landed since.
//!
//! cladefs: from bucket layout 39 on (doc-33, board 16319; [`layout::STORAGE_EPOCH_STATES`]), the
//! head object is the cell's taking record ([`layout::Record`]), written only by a take's claim, a
//! deletion, a shred, a key rotation and a promotion's cutover; its writer's progress is in its
//! states, and its commits are acknowledged by a GET of the record ([`crate::states`]). A read
//! here joins the record with its newest state ([`read`]). A take is then the claim alone
//! ([`take`]); its writer freezes, recovers and opens with its first state
//! ([`crate::Writer::holding`]). A cell's head of 38 is converted by its first claim since the
//! ratchet, its progress kept in the record ([`layout::Record::legacy`]); any other change of a
//! head keeps its format, nothing rewritten in place.

use crate::bucket::{self, Bucket, Created, PutMode, Version};
use crate::cell::Kind;
use crate::keys::{Dek, InheritedDek, Kek};
use crate::layout::{self, CellId, Head, Joined, Record};
use crate::lifecycle::{Start, Step};
use crate::{Error, rules};
use bytes::Bytes;

/// A head as its writer last swapped it, or a taking took it: what it holds, and the version of
/// its object, which its next swap is conditional on.
#[derive(Clone, Debug)]
pub struct Held {
    pub head: Head,
    version: Version,
    /// cladefs: whether this claim of a record of 39 has yet to be opened by its writer
    /// (doc-33, Take): false once open, for a head of 38, a first claim (which opens at once),
    /// and a promotion's claim (whose first state is its cutover's). The writer's alone
    /// ([`crate::Writer::holding`], of `full`): the browser client claims no record of 39
    /// (board 16378).
    #[cfg(feature = "full")]
    pub(crate) opens_later: bool,
}

/// cladefs: the keys of `cell`'s epochs, as its head object says (doc-33, Keys): format 38's flat
/// ones for a head of 38 or older, else its record's `paths_from`; one GET, its states read none.
/// What a reader of another cell's objects (a child's of its parent's version) keys them by.
/// [`Error::Lost`] if the cell has no head.
pub async fn paths(bucket: &impl Bucket, cell: CellId) -> Result<layout::Paths, Error> {
    let key = layout::head(cell);
    let Some(object) = bucket::get(bucket, &key).await? else { return Err(Error::Lost(key)) };
    match crate::states::format_of(&object.bytes).is_some_and(|format| format >= 39) {
        true => Ok(layout::Paths { from: Record::decode(cell, &object.bytes)?.paths_from }),
        false => Head::decode(cell, &object.bytes).map(|head| head.paths),
    }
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

/// What `bytes`, `cell`'s head object's, say of its head: of a record of 39, joined with its newest
/// state, read now ([`Head::joined`]); unless `refused` refuses what the object alone holds.
async fn of_object(
    bucket: &impl Bucket,
    cell: CellId,
    object: &bucket::Object,
    refused: impl Fn(&Head) -> Result<(), Error>,
) -> Result<Joined, Error> {
    let bytes = &object.bytes;
    match crate::states::format_of(bytes) {
        Some(format) if format >= 39 => {
            let record = Record::decode(cell, bytes)?;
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
        _ => {
            let head = Head::decode(cell, bytes)?;
            refused(&head)?;
            Ok(Joined::Head(head))
        }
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

/// cladefs: [`live`], of what its head object alone says: its making, its origin, its taking,
/// with no progress of a record of 39's, whose states it reads none of (doc-33): one GET a cell,
/// for a look over many (`cladefs-gc --cells`, the Worker's `liveCell`). A head of 38 whole.
pub async fn live_record(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    Ok(read_record(bucket, cell).await?.head()?.filter(|head| !head.deleted()))
}

/// cladefs: `cell`'s head as its object alone says it, one GET: of a taking record of 39, the
/// record, joined with no state, its progress none (doc-33); a head of 38 or older whole. What a
/// change the record alone decides and writes reads ([`Start::ReadRecord`]), and a look at a
/// cell's taking ([`live_record`]).
pub(crate) async fn read_record(bucket: &impl Bucket, cell: CellId) -> Result<Read, Error> {
    let Some(object) = bucket::get(bucket, &layout::head(cell)).await? else {
        return Ok(Read::none());
    };
    let head = match crate::states::format_of(&object.bytes).is_some_and(|format| format >= 39) {
        false => Head::decode(cell, &object.bytes),
        true => Record::decode(cell, &object.bytes).and_then(|record| {
            match Head::joined(cell, record, None)? {
                Joined::Head(head) => Ok(head),
                // No state read: none past the record.
                Joined::Behind => Err(Error::Corrupt(format!("{cell}: a record behind none"))),
            }
        }),
    };
    // The record alone, no state read: never a trusted read ([`crate::states::read_trusted`]).
    Ok(Read { version: Some(object.meta.version), head: head.map(Some), trusted: false })
}

/// cladefs: whether `now`, a head read now, is still `was` as a recovery from `was` needs it: the
/// same object, of a head of 38 or older; of a record of 39 (doc-33), the same taking and the same
/// newest state, as `was` may be a view walked past that state's end, which a read of the head
/// alone never is; and the same paths, an epoch moved since to its own path changing the keys of
/// what it names (doc-33, Keys; review 721).
pub fn unchanged(now: Option<&Head>, was: Option<&Head>) -> bool {
    let of = |head: &Head| {
        let taking = (head.epoch, head.holder, head.shredded);
        (taking, head.state, head.legacy.clone(), head.paths, head.origin_paths)
    };
    match (now, was) {
        (Some(now), Some(was)) if was.of_states() => of(now) == of(was),
        (now, was) => now == was,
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
    /// cladefs: true only when taking an unpromoted ephemeral-promotion head (`head.end == 0`,
    /// `head.token == u64::MAX`, board 14975 / review 231 finding 1171). Normal placements leave
    /// this `false` and are refused with [`Error::Stale`] until cutover atomically swaps `end > 0`
    /// and sets the real placement token.
    pub for_promotion: bool,
    /// cladefs: true for a taker that writes no states (the browser client, without `full`): a
    /// claim of a record of 39 is refused it, [`Error::Format`], on every attempt, its CAS retries
    /// included, before anything is written (board 16378, review 706).
    pub without_states: bool,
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
}

impl std::fmt::Debug for Taking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Taking")
            .field("holder", &self.holder)
            .field("token", &self.token)
            .field("kind", &self.kind)
            .field("keys", &self.keys)
            .field("for_promotion", &self.for_promotion)
            .field("without_states", &self.without_states)
            .field("wal", &self.wal.map(layout::format_wal_uuid))
            .field("force_drop_wal", &self.force_drop_wal)
            .field("require_wal", &self.require_wal.map(layout::format_wal_uuid))
            .field("level", &self.level)
            .finish()
    }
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
    // cladefs: an unpromoted ephemeral-promotion head carries `promoting: Some(incarnation)`
    // (v36, board 15005) so no remote placement can take or write to it before cutover,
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
    if head.replication.is_some() {
        return Err(Error::Corrupt(format!(
            "{cell}: cell head names peer replication (doc-21), which has been removed; \
             refusing to open as a Standard cell because acknowledged commits may sit on \
             peers alone"
        )));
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
    let Taking { holder, token, .. } = *taking;
    let mut found = found;
    loop {
        let Some(head) = found.head()? else { return Err(Error::NoCell) };
        let kind = check_takeable_for(
            cell,
            &head,
            token,
            taking.kind,
            taking.for_promotion,
            taking.wal,
            taking.force_drop_wal,
        )?;
        // Recovery-only drainer takeovers must verify the expected WAL UUID on EVERY CAS attempt
        // (including retries after a conflict) so a stale drainer can never fence a replacement
        // writer that already force-dropped or cleared `head.wal` (review 932 #5402).
        if let Some(required_wal) = taking.require_wal
            && head.wal != Some(required_wal)
        {
            return Err(Error::Fenced);
        }
        let epoch = head
            .epoch
            .checked_add(1)
            .filter(|&next_epoch| next_epoch < Head::FINAL)
            .ok_or_else(|| Error::Corrupt(format!("{cell}: head epoch exhausted")))?;
        let next_wal = if taking.force_drop_wal {
            if let Some(dropped) = head.wal {
                log::warn!(
                    "cladefs: force-dropping POSIX WAL {} from cell {cell} on takeover \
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
            // Preserve `head.wal` across takes on the host holding that WAL until recovery
            // uploads all WAL commits to object storage and detaches it via `Writer::set_wal(None)`.
            head.wal
        };
        let level = taking.level.or(head.level);
        if level == Some(layout::Fsync::Wal) && taking.wal.is_none() {
            return Err(Error::WalUnavailable { cell });
        }
        let mut next = Head { epoch, holder, token, kind, wal: next_wal, level, ..head.clone() };
        // cladefs: a claim of a record of 39+ (doc-33), the bucket ratcheted to it or the cell's
        // head one already.
        let storage = bucket.storage_for(cell).await?;
        if level == Some(layout::Fsync::Wal) && storage < layout::STORAGE_WAL {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_WAL,
                gated: storage,
            });
        }
        let claim = storage >= layout::STORAGE_EPOCH_STATES || head.of_states();
        if claim && taking.without_states {
            return Err(Error::Format { cell, format: layout::format_for_storage(storage) });
        }
        // Whether its writer opens the taking lazily after the claim.
        #[cfg(feature = "full")]
        let mut opens_later = false;
        if claim {
            next.format = layout::format_for_storage(storage.max(if head.format >= 40 {
                layout::STORAGE_WAL
            } else {
                layout::STORAGE_EPOCH_STATES
            }));
            // What a 38 head named, kept whole in the record until a state of 39 lands; its
            // epochs before the claim's keep their flat keys, the claim's on are under their own
            // paths (doc-33, Keys).
            if !head.of_states() {
                next.legacy =
                    head.opened_epoch().map(|opened| layout::EpochState::of(&head, opened, 0));
                next.paths = layout::Paths { from: epoch };
            } else if head.state.is_some() {
                next.legacy = None;
            }
            let first = head.opened_epoch().is_none() && !taking.for_promotion;
            // A record taken before names the epoch it opened, its legacy, or a state: none of
            // them, its states are gone, never a cell to open at its first segment (review 721).
            if first && head.of_states() && head.epoch > 0 {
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
                #[cfg(feature = "full")]
                let held = Held { opens_later, ..held };
                return Ok(held);
            }
            Err(Unwritten::Changed) => found = read(bucket, cell).await?,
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
    write(bucket, cell, &held.read(), next).await.map_err(|unwritten| match unwritten {
        // cladefs: refused by the bucket, not fenced (board 5861).
        Unwritten::Refused(refused) => refused.into(),
        Unwritten::Changed => {
            #[cfg(feature = "full")]
            crate::buggify::probe("bucket_head_fenced");
            Error::Fenced
        }
        Unwritten::FormatGated(err) => err,
    })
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
    // One more than the head found's: bytes of its own ([`Head::swaps`]).
    let swaps = match found.head.as_ref().ok().and_then(Option::as_ref) {
        None => 0,
        Some(head) => head.swaps.checked_add(1).ok_or_else(|| {
            Unwritten::FormatGated(Error::Corrupt(format!("{cell}: head swaps exhausted")))
        })?,
    };
    let mut next = Head { swaps, ..next };
    let storage = bucket.storage_for(cell).await.map_err(Unwritten::FormatGated)?;
    // A head that failed to decode stopped its writer before ([`Read::head`]'s `?`): none here is
    // a head not there.
    let found_head = found.head.as_ref().ok().and_then(Option::as_ref);
    let bytes = match as_record(&next, found_head, storage) {
        true => {
            // A claim's progress is its writer's to freeze and state, none of the record's.
            if let Some(found) = found_head.filter(|found| found.of_states())
                && (found.epoch == next.epoch || next.deleted())
            {
                unprogressed(cell, found, &next).map_err(Unwritten::FormatGated)?;
            }
            // A record names the paths of its epochs: a claim converting a head of 38 gave them;
            // only an offline move of an epoch's objects lowers them (board 16396), nothing
            // raises them.
            let raised = found_head
                .is_some_and(|found| found.of_states() && next.paths.from > found.paths.from);
            if next.paths == layout::Paths::FLAT || raised {
                return Err(Unwritten::FormatGated(Error::Corrupt(format!(
                    "{cell}: a record of 39 naming no paths of its epochs (doc-33, Keys)"
                ))));
            }
            let record_storage = if found_head.is_some_and(|found| found.format >= 40) {
                storage.max(layout::STORAGE_WAL)
            } else {
                storage.max(layout::STORAGE_EPOCH_STATES)
            };
            let (format, bytes) = Record::of(&next)
                .encode_for_storage(record_storage)
                .map_err(Unwritten::FormatGated)?;
            next.format = format;
            bytes
        }
        false => {
            let (format, bytes) =
                next.encode_for_storage(storage).map_err(Unwritten::FormatGated)?;
            next.format = format;
            bytes
        }
    };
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
    })
}

/// cladefs: whether `next`, written over `found`, if any, is a record of 39 (doc-33): a record
/// written over one of 39, or of a bucket ratcheted to it, unless it keeps a 38 head's format (a
/// change of a 38 head that is no claim, nothing rewritten in place; a host of a lower ratchet
/// writes no 39).
fn as_record(next: &Head, found: Option<&Head>, storage: u32) -> bool {
    found.is_some_and(Head::of_states)
        || (next.format >= 39 && storage >= layout::STORAGE_EPOCH_STATES)
}

/// cladefs: refuses a write of a record of 39 that changes progress, which states alone hold
/// (doc-33): what a swap of a 38 head's would have named, lost; but the versions a deletion gives
/// up.
fn unprogressed(cell: CellId, found: &Head, next: &Head) -> Result<(), Error> {
    let progress = |head: &Head| {
        (head.end, head.runs.clone(), head.checkpoint, head.fast_wal.clone(), head.dropped.clone())
    };
    let versions = next.deleted() || found.versions == next.versions;
    match progress(found) == progress(next) && versions {
        true => Ok(()),
        false => Err(Error::Corrupt(format!(
            "{cell}: its head is a record of layout 39, whose progress only its writer's states \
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
    let storage = bucket.storage_for(cell).await.map_err(Unwritten::FormatGated)?;
    let mut head = as_made(Head { swaps: 0, ..head }, storage);
    let bytes = match as_record(&head, None, storage) {
        true => {
            let (format, bytes) =
                born_record_for_storage(&head, storage).map_err(Unwritten::FormatGated)?;
            head.format = format;
            bytes
        }
        false => {
            let (format, bytes) =
                head.encode_for_storage(storage).map_err(Unwritten::FormatGated)?;
            head.format = format;
            bytes
        }
    };
    match bucket::create(bucket, &layout::head(cell), bytes).await? {
        Created::Created(version) => Ok(Held {
            head,
            version,
            #[cfg(feature = "full")]
            opens_later: false,
        }),
        Created::Exists(_) => Err(Unwritten::Changed),
    }
}

/// cladefs: `head` as a making at `storage` creates it, and its maker's writer keys its objects
/// (doc-33, Keys): a record of 39+, every epoch's objects under its own path
/// ([`layout::Paths::NEW`]); a head of 38 or older, as it is. Its maker's writer holds what its
/// create writes, whether the create is this host's [`birth`] or a making's behind it (board
/// 16305): keyed otherwise, its objects are where no reader of its record looks.
pub fn as_made(head: Head, storage: u32) -> Head {
    match as_record(&head, None, storage) {
        true => {
            Head { format: layout::format_for_storage(storage), paths: layout::Paths::NEW, ..head }
        }
        false => head,
    }
}

/// cladefs: the format and bytes of the record a cell's making creates of `head` at `storage`
/// ([`birth`]); every epoch's objects under its own path (doc-33, Keys).
pub fn born_record_for_storage(head: &Head, storage: u32) -> Result<(u32, Vec<u8>), Error> {
    Record::of(&Head { swaps: 0, paths: layout::Paths::NEW, ..head.clone() })
        .encode_for_storage(storage)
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
    use crate::layout::test_cell;
    use crate::testing::SimBucket;

    const CELL: CellId = test_cell(3);

    fn taking(holder: u64) -> Taking {
        Taking { holder, ..Taking::default() }
    }

    /// A bucket before the ratchet to layout 39 (storage 5), whose heads are swapped: what these
    /// tests of swaps are of (`writer::tests::epoch_states` has 39's).
    fn swapped() -> std::sync::Arc<SimBucket> {
        SimBucket::new().with_ratchet(crate::testing::ratchet_at(layout::STORAGE_SHARED_FAST_WAL))
    }

    /// doc-27 step 4 (board 6220's AC #1): a cell's making is one create of its head, a read of it
    /// one GET, a taking one conditional write of it, in place, and each swap after one more; a
    /// writer behind fails its swap.
    #[test]
    fn heads_are_one_object_made_read_and_swapped_in_place() {
        let bucket = swapped();
        let key = layout::head(CELL);
        let (made, asked) = bucket.served(crate::lifecycle::create(&*bucket, CELL, 7));
        assert_eq!((made, asked), (Ok(true), vec![format!("put {key}")]));
        let (found, asked) = bucket.served(read(&*bucket, CELL));
        assert_eq!(asked, [format!("get {key}")]);
        let found = found.unwrap();
        assert_eq!(found.head().unwrap().map(|head| (head.owner, head.epoch)), Some((7, 0)));

        let (held, asked) = bucket.served(take(&*bucket, CELL, found, &taking(1)));
        let mut held = held.unwrap();
        assert_eq!((held.head.epoch, asked), (1, vec![format!("put {key}")]));
        let behind = held.clone();
        for end in 1..=3 {
            let next = held.head.clone().holding(held.head.epoch, end);
            let (swapped, asked) = bucket.served(swap(&*bucket, CELL, &held, next));
            assert_eq!(asked, [format!("put {key}")]);
            held = swapped.unwrap();
        }
        let found = bucket.served(get(&*bucket, CELL)).0.unwrap().unwrap();
        assert_eq!((found.epoch, found.end), (1, 3));
        let stale = behind.head.clone().holding(behind.head.epoch, 99);
        let swapped = bucket.served(swap(&*bucket, CELL, &behind, stale)).0;
        assert_eq!(swapped.map(drop), Err(Error::Fenced));
        let keys: Vec<String> = bucket.keys().into_iter().collect();
        assert_eq!(keys, [key]);
    }

    /// Every swap writes bytes of its own, one more swap counted ([`Head::swaps`]): a change and
    /// its undoing leave the head as it was but for them, so that a write conditional on the ETag
    /// of the head of before, delayed, finds another (S3's ETags are of an object's bytes).
    #[test]
    fn swaps_back_to_what_a_head_held_write_other_bytes() {
        let bucket = swapped();
        bucket.served(crate::lifecycle::create(&*bucket, CELL, 7)).0.unwrap();
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let held = bucket.served(take(&*bucket, CELL, found, &taking(1))).0.unwrap();
        let before = layout::encode_head(&held.head);
        let changed = Head { shredded: true, ..held.head.clone() };
        let held = bucket.served(swap(&*bucket, CELL, &held, changed)).0.unwrap();
        let back = Head { shredded: false, ..held.head.clone() };
        let held = bucket.served(swap(&*bucket, CELL, &held, back)).0.unwrap();
        assert_eq!(held.head.swaps, 3, "a taking and two swaps after the making");
        assert_ne!(layout::encode_head(&held.head), before);
    }

    /// The writer of a cell deleted and removed since, its head deleted, swaps conditional on it,
    /// which is no longer there: it fails, and creates nothing (spec rule `swapsInPlace`).
    #[test]
    fn writers_of_removed_cells_create_no_head() {
        let bucket = swapped();
        bucket.served(crate::lifecycle::create(&*bucket, CELL, 7)).0.unwrap();
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let held = bucket.served(take(&*bucket, CELL, found, &taking(1))).0.unwrap();
        bucket.served(crate::lifecycle::delete(&*bucket, CELL, 2, 0)).0.unwrap();
        bucket.served(bucket::delete(&*bucket, &layout::head(CELL))).0.unwrap();
        let next = held.head.clone().holding(held.head.epoch, 5);
        let swapped = bucket.served(swap(&*bucket, CELL, &held, next)).0;
        assert_eq!(swapped.map(drop), Err(Error::Fenced));
        assert_eq!(bucket.served(get(&*bucket, CELL)).0, Ok(None));
    }

    /// A head of another format at the head's key is refused by name, never taken for none. (A
    /// bucket of 28's, its heads in slots, is refused by its identity's format first.)
    #[test]
    fn heads_of_other_formats_are_refused() {
        let bucket = SimBucket::new();
        let mut older = 28u32.to_le_bytes().to_vec();
        older.extend_from_slice(b"what format 28 held");
        bucket.served(bucket::create(&*bucket, &layout::head(CELL), older)).0.unwrap();
        let refused = Error::Format { cell: CELL, format: 28 };
        assert_eq!(bucket.served(get(&*bucket, CELL)).0, Err(refused.clone()));
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let taken = bucket.served(take(&*bucket, CELL, found, &taking(1))).0;
        assert_eq!(taken.map(drop), Err(refused));
    }

    /// board 14867: `check_takeable` rejects stale, deleted, shredded, promoting, forking, and
    /// wrong-kind heads before callers allocate local disk state or recover from object storage.
    #[test]
    fn check_takeable_rejects_unwritable_and_stale_heads() {
        let mut head = Head::of(crate::record::Made::Root, 1);
        head.token = 5;
        head.kind = Some(Kind::RemovedFxfs);
        assert_eq!(
            check_takeable(CELL, &head, 5, Some(Kind::RemovedFxfs), false),
            Ok(Some(Kind::RemovedFxfs))
        );
        assert_eq!(
            check_takeable(CELL, &head, 4, Some(Kind::RemovedFxfs), false),
            Err(Error::Stale)
        );
        assert_eq!(
            check_takeable(CELL, &head, 5, Some(Kind::Sqlite), false),
            Err(Error::OtherKind(Kind::RemovedFxfs.name()))
        );
        let deleted = Head { epoch: Head::FINAL, ..head.clone() };
        assert_eq!(
            check_takeable(CELL, &deleted, 10, Some(Kind::RemovedFxfs), false),
            Err(Error::Deleted)
        );
        let shredded = Head { shredded: true, ..head.clone() };
        assert!(matches!(
            check_takeable(CELL, &shredded, 10, Some(Kind::RemovedFxfs), false),
            Err(Error::Kms(_))
        ));
        let promoting = Head { promoting: Some(7), ..head.clone() };
        assert_eq!(
            check_takeable(CELL, &promoting, 10, Some(Kind::RemovedFxfs), false),
            Err(Error::Stale)
        );
        assert_eq!(
            check_takeable(CELL, &promoting, 10, Some(Kind::RemovedFxfs), true),
            Ok(Some(Kind::RemovedFxfs))
        );
        let forking = Head::of(
            crate::record::Made::Forking {
                origin: crate::layout::Origin { parent: CELL, at: 1, epoch: 1 },
                version: 1,
            },
            1,
        );
        assert_eq!(
            check_takeable(CELL, &forking, 10, Some(Kind::RemovedFxfs), false),
            Err(Error::NoCell)
        );
        let fast_wal_head = Head {
            fast_wal: Some(layout::FastWal { fsync: layout::Fsync::FastWal, active: None }),
            ..head.clone()
        };
        assert!(matches!(
            check_takeable(CELL, &fast_wal_head, 10, Some(Kind::RemovedFxfs), false),
            Err(Error::Corrupt(_))
        ));
        let fast_wal_level = Head { level: Some(layout::Fsync::FastWal), ..head.clone() };
        assert!(matches!(
            check_takeable(CELL, &fast_wal_level, 10, Some(Kind::RemovedFxfs), false),
            Err(Error::Corrupt(_))
        ));
    }

    /// Reproducer: `<C>head` is unauthenticated bincode decoded by `Head::decode` without bounding
    /// `epoch` below `Head::FINAL - 1`. When a live cell's head has `epoch == Head::FINAL - 1`,
    /// `check_takeable` / `head.writable()` succeeds (`epoch != Head::FINAL`) and `head::take`
    /// computes `epoch: head.epoch + 1 == Head::FINAL`, silently transitioning a live cell into
    /// permanently deleted (`head.deleted() == true`) in both debug and release builds so every
    /// subsequent open returns `Error::Deleted` and `cladefs-gc` destroys all of its data.
    #[test]
    fn take_must_not_transition_live_cell_at_final_minus_one_to_deleted() {
        let bucket = SimBucket::new();
        let crafted =
            Head { epoch: Head::FINAL - 1, swaps: 1, ..Head::of(crate::record::Made::Root, 7) };
        assert!(!crafted.deleted(), "head at FINAL - 1 starts live");
        bucket
            .served(bucket::create(&*bucket, &layout::head(CELL), layout::encode_head(&crafted)))
            .0
            .unwrap();

        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let taken = bucket.served(take(&*bucket, CELL, found, &taking(1))).0;
        assert!(
            taken.is_err(),
            "head::take on a live cell with epoch == Head::FINAL - 1 must refuse instead of \
             writing epoch == Head::FINAL (deleted={:?})",
            taken.as_ref().ok().map(|h| h.head.deleted())
        );
    }

    /// Reproducer: `head::write` computes `head.swaps + 1` unchecked on unauthenticated `<C>head`.
    /// When `head.swaps == u64::MAX`, every head mutation (`head::take`, `head::swap`,
    /// `lifecycle::delete`, and `lifecycle::shred`) panics with integer overflow in debug builds
    /// (permanently blocking even crypto-shredding of the cell) or wraps `swaps` to `0` in release
    /// builds.
    #[test]
    fn write_must_not_panic_when_untrusted_head_swaps_is_u64_max() {
        let bucket = SimBucket::new();
        let crafted = Head { epoch: 1, swaps: u64::MAX, ..Head::of(crate::record::Made::Root, 7) };
        bucket
            .served(bucket::create(&*bucket, &layout::head(CELL), layout::encode_head(&crafted)))
            .0
            .unwrap();

        // Even deleting a cell whose unauthenticated head has swaps == u64::MAX panics in
        // `head::write` (debug) or wraps `swaps` to 0 (release).
        if bucket.served(crate::lifecycle::delete(&*bucket, CELL, 2, 0)).0.is_ok() {
            let after = bucket.served(get(&*bucket, CELL)).0.unwrap().unwrap();
            assert_ne!(
                after.swaps, 0,
                "head::write wrapped swaps from u64::MAX to 0 instead of refusing or saturating"
            );
        }
    }

    /// Board 16717: POSIX WAL UUIDv7 ownership on `head::take` — foreign hosts without the WAL
    /// receive `Error::WalHeld { cell, wal }`, the host holding the matching WAL takes over and
    /// preserves `head.wal` until drained, `force_drop_wal` overrides and clears `head.wal`, and
    /// deletion/shredding clear `head.wal`.
    #[test]
    fn wal_held_refuses_foreign_take_preserves_on_same_wal_and_clears_on_force_drop() {
        let wal_a = layout::new_wal_uuid_v7();
        let wal_b = layout::new_wal_uuid_v7();
        assert_ne!(wal_a, wal_b);

        let bucket = SimBucket::new();
        bucket.served(crate::lifecycle::create(&*bucket, CELL, 7)).0.unwrap();
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let held = bucket.served(take(&*bucket, CELL, found, &taking(1))).0.unwrap();
        assert_eq!(held.head.wal, None);
        assert_eq!(held.head.format, layout::FORMAT.current);

        // Attach WAL A via conditional swap.
        let with_wal = Head { wal: Some(wal_a), ..held.head.clone() };
        let held = bucket.served(swap(&*bucket, CELL, &held, with_wal)).0.unwrap();
        assert_eq!(held.head.wal, Some(wal_a));

        // Foreign host with no WAL is refused with `WalHeld { cell, wal: wal_a }`.
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let err = bucket.served(take(&*bucket, CELL, found.clone(), &taking(2))).0.unwrap_err();
        assert_eq!(err, Error::WalHeld { cell: CELL, wal: wal_a });
        assert!(err.to_string().contains(&layout::format_wal_uuid(wal_a)));

        // Foreign host with a different WAL B is also refused.
        let take_b = Taking { holder: 2, wal: Some(wal_b), ..Taking::default() };
        let err = bucket.served(take(&*bucket, CELL, found.clone(), &take_b)).0.unwrap_err();
        assert_eq!(err, Error::WalHeld { cell: CELL, wal: wal_a });

        // Host holding WAL A succeeds and preserves `wal = Some(wal_a)` across the take.
        let take_a = Taking { holder: 3, wal: Some(wal_a), ..Taking::default() };
        let held = bucket.served(take(&*bucket, CELL, found, &take_a)).0.unwrap();
        assert_eq!(held.head.epoch, 2);
        assert_eq!(held.head.wal, Some(wal_a));

        // Foreign host with `force_drop_wal: true` succeeds and clears `wal` to `None`.
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let forced = Taking { holder: 4, force_drop_wal: true, ..Taking::default() };
        let held = bucket.served(take(&*bucket, CELL, found, &forced)).0.unwrap();
        assert_eq!(held.head.epoch, 3);
        assert_eq!(held.head.wal, None);

        // Re-attach WAL A, then delete the cell: deleted record must clear `wal = None` and decode.
        let with_wal = Head { wal: Some(wal_a), ..held.head.clone() };
        let _ = bucket.served(swap(&*bucket, CELL, &held, with_wal)).0.unwrap();
        bucket.served(crate::lifecycle::delete(&*bucket, CELL, 5, 0)).0.unwrap();
        let deleted = bucket.served(get(&*bucket, CELL)).0.unwrap().unwrap();
        assert!(deleted.deleted());
        assert_eq!(deleted.wal, None);
    }

    /// Board 16717: storage v6 buckets write frozen format 39 records (readable by v39 decoders)
    /// and refuse `Record::wal` with `Error::FormatGated` until ratcheted to storage v7.
    #[test]
    fn storage_v6_writes_v39_records_and_gates_wal_until_storage_v7() {
        let wal_a = layout::new_wal_uuid_v7();
        let ratchet = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES);
        let bucket = SimBucket::new().with_ratchet(ratchet.clone());
        bucket.served(crate::lifecycle::create(&*bucket, CELL, 7)).0.unwrap();
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let held = bucket.served(take(&*bucket, CELL, found, &taking(1))).0.unwrap();
        assert_eq!(held.head.format, layout::FORMAT_STORAGE_V6);
        // Raw bucket object decodes strictly as frozen `v39::Record`.
        let raw = bucket.served(bucket::get(&*bucket, &layout::head(CELL))).0.unwrap().unwrap();
        let v39_rec: layout::v39::Record = layout::decode(&raw.bytes).unwrap();
        assert_eq!(v39_rec.format, 39);

        // Attempting to attach a WAL before ratcheting to storage v7 fails with `FormatGated`.
        let with_wal = Head { wal: Some(wal_a), ..held.head.clone() };
        assert!(matches!(
            bucket.served(swap(&*bucket, CELL, &held, with_wal.clone())).0,
            Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_WAL,
                gated: layout::STORAGE_EPOCH_STATES,
            })
        ));

        // After ratcheting to current storage, attaching the WAL upgrades the record to current format.
        ratchet.advance(formats::Gates::current()).unwrap();
        let held = bucket.served(swap(&*bucket, CELL, &held, with_wal)).0.unwrap();
        assert_eq!(held.head.format, layout::FORMAT.current);
        assert_eq!(held.head.wal, Some(wal_a));
    }

    /// Review 899 #5291 & #5292: taking a converted legacy (layout 38) cell with `Fsync::Wal`
    /// after ratcheting to storage v7 writes a decodable layout-40 record (`legacy.is_some()` +
    /// `level == Some(Fsync::Wal)`), while taking a WAL-level cell without `taking.wal` fails with
    /// `Error::WalUnavailable` BEFORE CAS (never fencing or clearing `head.wal`).
    #[test]
    fn wal_take_on_legacy_cell_decodes_and_non_wal_host_fails_before_cas() {
        let wal_a = layout::new_wal_uuid_v7();
        let ratchet = crate::testing::ratchet_at(layout::STORAGE_EPOCH_STATES - 1);
        let bucket = SimBucket::new().with_ratchet(ratchet.clone());
        bucket.served(crate::lifecycle::create(&*bucket, CELL, 7)).0.unwrap();

        // Take once at layout 38 (epoch 1 -> opened = 1, no states), then ratchet to storage v7.
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let held = bucket.served(take(&*bucket, CELL, found, &taking(1))).0.unwrap();
        assert!(!held.head.of_states());
        ratchet.advance(formats::Gates::current()).unwrap();

        // Take with `Fsync::Wal` + `wal_a`: converts layout 38 -> layout 40 with `legacy: Some(_)`
        // AND `level: Some(Fsync::Wal)`; must round-trip cleanly through `head::get` / `decode`!
        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let wal_take = Taking {
            holder: 2,
            wal: Some(wal_a),
            level: Some(layout::Fsync::Wal),
            ..Taking::default()
        };
        let held = bucket.served(take(&*bucket, CELL, found, &wal_take)).0.unwrap();
        assert_eq!(held.head.format, layout::FORMAT.current);
        assert_eq!(held.head.level, Some(layout::Fsync::Wal));
        assert!(held.head.legacy.is_some());
        let reread = bucket.served(get(&*bucket, CELL)).0.unwrap().unwrap();
        assert_eq!(reread.level, Some(layout::Fsync::Wal));
        assert!(reread.legacy.is_some());

        // Attach WAL A, then have a non-WAL host attempt `take` (both normal and `force_drop_wal`):
        // must fail `Error::WalUnavailable` BEFORE CAS without mutating epoch or clearing `wal`!
        let with_wal = Head { wal: Some(wal_a), ..held.head.clone() };
        let held = bucket.served(swap(&*bucket, CELL, &held, with_wal)).0.unwrap();
        let epoch_before = held.head.epoch;

        let found = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let non_wal_forced = Taking { holder: 3, force_drop_wal: true, ..Taking::default() };
        let err = bucket.served(take(&*bucket, CELL, found, &non_wal_forced)).0.unwrap_err();
        assert_eq!(err, Error::WalUnavailable { cell: CELL });

        let after = bucket.served(get(&*bucket, CELL)).0.unwrap().unwrap();
        assert_eq!(after.epoch, epoch_before, "failed take must not fence prior writer");
        assert_eq!(after.wal, Some(wal_a), "failed take must not clear Record::wal");

        // Review 932 #5402: a recovery-only drainer (`require_wal: Some(wal_a)`) holding a stale
        // pre-force-drop `Read` MUST fail with `Error::Fenced` on CAS retry if a replacement host
        // already force-dropped `wal_a` (even at the same placement token) rather than fencing
        // the live replacement writer.
        let stale_drainer_read = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let replacement_read = bucket.served(read(&*bucket, CELL)).0.unwrap();
        let replacement_take = Taking {
            holder: 4,
            token: after.token,
            wal: Some(layout::new_wal_uuid_v7()),
            force_drop_wal: true,
            ..Taking::default()
        };
        let replacement_held =
            bucket.served(take(&*bucket, CELL, replacement_read, &replacement_take)).0.unwrap();
        assert_eq!(replacement_held.head.wal, None);
        let replacement_epoch = replacement_held.head.epoch;

        let drainer_take = Taking {
            holder: 5,
            token: after.token,
            wal: Some(wal_a),
            require_wal: Some(wal_a),
            ..Taking::default()
        };
        let err =
            bucket.served(take(&*bucket, CELL, stale_drainer_read, &drainer_take)).0.unwrap_err();
        assert_eq!(err, Error::Fenced, "stale drainer must not fence replacement writer");
        let final_head = bucket.served(get(&*bucket, CELL)).0.unwrap().unwrap();
        assert_eq!(final_head.epoch, replacement_epoch, "replacement writer must remain unfenced");
        assert_eq!(final_head.holder, 4);
    }
}
