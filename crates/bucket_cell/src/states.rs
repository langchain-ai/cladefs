// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell's per-epoch states, and the reads that count and trust them (doc-33, board
//! 16319; the spec is crates/spec_models/src/bucket.rs).
//!
//! A cell's head object is its taking record ([`Record`]), which no commit writes. What its writer
//! acknowledged is in its states ([`EpochState`], [`layout::state`]), each a create of a key of
//! its own epoch's, written once, never conditional on another object. A writer's write, a segment
//! or a state, **counts only once a GET of the record, sent after the write returned, finds the
//! record that writer's taking still** ([`count`]): its epoch and holder, not deleted, not
//! shredded. A take is a conditional write of the record to the next epoch ([`crate::head::take`]),
//! so that a writer taken over counts nothing after; the taker then freezes where the epoch it goes
//! on from ends ([`freeze`]): that epoch's newest state, then its segments walked past the state's
//! end to the first missing. What that writer wrote before the claim all returned before it, and
//! the walk finds it; anything after was never counted.
//!
//! Readers take the epoch opened last from the newest state, read after the record: a state of an
//! epoch past the record's is a take landed between the two, never corruption ([`Joined::Behind`]),
//! and the record is read again (board 16361). One acting on states (a fork
//! authorising a child, a pass deleting, a version given up as gone) reads them trusted
//! ([`trusted`]): the record, the newest state, the record again once the listing that placed
//! that state returned, and acts only when the record's epoch is the newest state's and nothing
//! changed between.

use crate::bucket::{self, Bucket};
use crate::keys::Ring;
use crate::layout::{self, CellId, EpochState, Head, Joined, Keys as _, Kind, Record};
use crate::recovery::Footers;
use crate::{Error, rules};
use std::collections::BTreeSet;

/// How many times a trusted read waits out a take mid-way ([`trusted_waiting`]) before it gives
/// up, [`Error::Raced`]: a taker that crashed before its first state leaves its cell mid-way until
/// the next take.
const MID_TAKE_WAITS: u32 = 8;

/// How many times a read of the newest state lists the states again, its newest gone between the
/// listing and the read (deleted with its cell, or by a pass once a newer one stood).
const RELISTS: u32 = 3;

/// What [`newest`] found of a cell's states, read under the record it was given.
#[derive(Debug)]
pub enum Newest {
    /// The newest state, if the cell has one.
    Found(Option<EpochState>),
    /// The record changed while its states were read: a take landed, and the record is read anew.
    Taken,
}

/// `cell`'s newest state, of any epoch, if it has one, its `record` read first, at its object's
/// `version`: none of a record never claimed (epoch 0, not deleted), as a state of an epoch is
/// written only after its claim, and a claim since changed the record, which every reader acting
/// on what it read reads again or writes conditionally on; else by every epoch ([`newest_listed`]).
/// A fork's child before its first open, and a cell made and never taken, so read with the record
/// alone (doc-33, Take: "a warm fork's open stays at today's two round trips").
pub async fn newest(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
) -> Result<Newest, Error> {
    if record.epoch == 0 && !record.deleted() {
        return Ok(Newest::Found(None));
    }
    newest_listed(bucket, cell, (version, record)).await
}

/// `cell`'s newest state, of any epoch, if it has one, its `record` read first, at its object's
/// `version`: placed by its listings ([`place_among`]), then read; listed again if it is gone
/// between (deleted with its cell, or by a pass once a newer one stood). What every reader of a
/// record ever claimed reads ([`newest`]), and a take's freeze.
pub async fn newest_listed(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
) -> Result<Newest, Error> {
    newest_listed_collecting(bucket, cell, (version, record), None).await
}

async fn newest_listed_collecting(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
    mut seen_states: Option<&mut BTreeSet<String>>,
) -> Result<Newest, Error> {
    for _ in 0..RELISTS {
        let epochs = crate::epochs::of(bucket, cell).await?;
        let at = match place_among(
            bucket,
            cell,
            (version, record),
            epochs,
            None,
            seen_states.as_deref_mut(),
        )
        .await?
        {
            Placed::Taken => return Ok(Newest::Taken),
            Placed::At(None) => return Ok(Newest::Found(None)),
            Placed::At(Some(at)) => at,
        };
        if let Some(state) = read_at(bucket, cell, at).await? {
            return Ok(Newest::Found(Some(state)));
        }
    }
    Err(listed_then_gone(cell))
}

/// A state's place among its cell's: its epoch, and its number in its epoch.
type Place = (u64, u64);

/// Where a cell's listings placed its newest state, under the record they were given
/// ([`place_among`]).
enum Placed {
    /// The newest state's place, listed, not read yet; none if the cell has no state.
    At(Option<Place>),
    /// The record changed while the states were listed: a take landed, and the record is read
    /// anew.
    Taken,
}

/// The place of `cell`'s newest state, of any epoch, `record` read first, at its object's
/// `version`, `epochs` its epochs with a path, listed; and, if `listed`, an epoch's newest state's
/// place, its states listed already, not listed again. cladefs: each epoch's states listed from
/// the newest epoch down, the first with any holding it: no order a listing gives is relied on
/// (doc-33, Keys). Listings alone: the state is read by its caller ([`read_at`]), at its place,
/// which a state written once and never again keeps.
///
/// No listing is a snapshot (unordered, paged, its objects coming and going between pages), and an
/// epoch read with none may write its first state just after, a pass then deleting the states of
/// the epochs read after it (`states_fates`): what those hold is then none, or older than any state
/// was (reviews 721, 728, 731, 734). A pass deletes a state only once a newer one stands, of a
/// later epoch or a later one of its own (which a listing of its epoch's states finds); and a state
/// of an epoch past the record's stands only after a claim, a write of the record. So where an
/// epoch above the one found showed none, every epoch above it through the record's (none before
/// its first path) is listed again, oldest first, the newest found kept, no listing of the epochs
/// between; then the record read again, by a GET: unchanged, no state past it was written, and
/// what the listings found is the newest; changed, [`Placed::Taken`].
///
/// The epochs listed beside a trusted read's first GET of the record may be listed before it
/// ([`epochs_beside`]), missing the epoch of a state the record's claim counted, its epoch's first
/// object landing after that listing. Elsewhere a state found older, or none, beside an epoch
/// opened (a take mid-way) is untrusted; but a record converting a cell of 38 names no epoch it
/// opened, and once a take after the conversion counted a state of 39 it keeps no legacy either.
/// Then a head of none such would read as trusted, naming no version (review 908). So where none
/// is found, the record's epoch was listed holding none and the record names no epoch opened nor
/// any legacy, that epoch counts as one showing none: the epochs from the record's first path
/// through its own are listed again. A record naming either reads as a take mid-way, or as a cell
/// its first claim opened with nothing to miss, and lists nothing more (review 911): a cell opened
/// and idle costs a pass no request more.
async fn place_among(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
    mut epochs: Vec<u64>,
    mut listed: Option<(u64, Option<Place>)>,
    mut seen_states: Option<&mut BTreeSet<String>>,
) -> Result<Placed, Error> {
    failpoint!("states::epochs_listed");
    // An epoch whose states were listed holding one has a path, listed or not: its first object
    // may have landed after the epochs were.
    if let Some((epoch, Some(_))) = &listed
        && let Err(at) = epochs.binary_search(epoch)
    {
        epochs.insert(at, *epoch);
    }
    // A record naming nothing opened: what a missed epoch would hold, none would.
    let unnamed =
        matches!(listed, Some((_, None))) && record.opened.is_none() && record.legacy.is_none();
    let (mut found, skipped) =
        place_down(bucket, cell, &epochs, &mut listed, seen_states.as_deref_mut()).await?;
    if !skipped && (found.is_some() || !unnamed) {
        return Ok(Placed::At(found));
    }
    // A deleted cell's record names no epoch: its last is the newest with a path.
    let through = match record.deleted() {
        true => epochs.last().copied().unwrap_or(0),
        false => record.epoch,
    };
    let above = found.map_or(0, |(epoch, _)| epoch.saturating_add(1));
    for epoch in above.max(record.paths_from)..=through {
        if let Some(at) = place_of(bucket, cell, epoch, seen_states.as_deref_mut()).await? {
            found = Some(at);
        }
    }
    match unchanged(bucket, cell, version).await? {
        true => Ok(Placed::At(found)),
        false => Ok(Placed::Taken),
    }
}

/// The place of `cell`'s newest state among `epochs`' ([`place_among`]): each epoch's states
/// listed from the newest epoch down, the first holding any, those of the epoch `listed` names as
/// it found them; and whether an epoch above it showed none.
async fn place_down(
    bucket: &impl Bucket,
    cell: CellId,
    epochs: &[u64],
    listed: &mut Option<(u64, Option<Place>)>,
    mut seen_states: Option<&mut BTreeSet<String>>,
) -> Result<(Option<Place>, bool), Error> {
    let mut skipped = false;
    for &epoch in epochs.iter().rev() {
        let newest = match listed.take_if(|(of, _)| *of == epoch) {
            Some((_, newest)) => newest,
            None => place_of(bucket, cell, epoch, seen_states.as_deref_mut()).await?,
        };
        match newest {
            Some(at) => return Ok((Some(at), skipped)),
            None => {
                skipped = true;
                failpoint!("states::epoch_read");
            }
        }
    }
    Ok((None, skipped))
}

/// Hard upper bound on in-memory inline-cleanup candidate keys accumulated during `freeze`,
/// recovery, handoff, or uploads (review 1430 #6255, review 1443 #6276). Any excess objects beyond
/// the cap are reclaimed by the backstop collector.
pub const MAX_CLEANUP_CANDIDATES: usize = 65_536;

/// The place of the newest state of `cell`'s writer of `epoch`, if it wrote one: its highest
/// numbered, listed. When `seen` is given, also records up to [`MAX_CLEANUP_CANDIDATES`] state
/// keys listed for `epoch`.
async fn place_of(
    bucket: &impl Bucket,
    cell: CellId,
    epoch: u64,
    mut seen: Option<&mut BTreeSet<String>>,
) -> Result<Option<Place>, Error> {
    let listed = bucket::list(bucket, &layout::states_of(cell, epoch)).await?;
    let mut max = None;
    for meta in &listed {
        if let Kind::State { cell: of, epoch: by, n } = layout::kind(&meta.key)
            && of == cell
        {
            if let Some(seen) = seen.as_deref_mut()
                && by == epoch
                && seen.len() < MAX_CLEANUP_CANDIDATES
            {
                seen.insert(meta.key.clone());
            }
            let place = (by, n);
            if max.is_none_or(|cur| place > cur) {
                max = Some(place);
            }
        }
    }
    Ok(max)
}

/// `cell`'s state at its place `at`, if it is still there.
async fn read_at(
    bucket: &impl Bucket,
    cell: CellId,
    (epoch, n): Place,
) -> Result<Option<EpochState>, Error> {
    match bucket::get(bucket, &layout::state(cell, epoch, n)).await? {
        Some(object) => EpochState::decode(cell, epoch, n, &object.bytes).map(Some),
        None => Ok(None),
    }
}

/// Whether `cell`'s record is still at `version`, read again by a live GET: no take, deletion nor
/// shred wrote it since it was read there.
/// Returns whether `cell`'s head object still carries `version` (used by trusted reads and
/// closed-cell inspection to confirm no take claimed the cell while walking an epoch; board
/// 16784).
pub async fn unchanged(
    bucket: &impl Bucket,
    cell: CellId,
    version: &bucket::Version,
) -> Result<bool, Error> {
    let again = bucket::get(bucket, &layout::head(cell)).await?;
    Ok(again.is_some_and(|again| again.meta.version == *version))
}

/// What a read finding its newest state gone since it was listed, each time it listed, gives up
/// with.
fn listed_then_gone(cell: CellId) -> Error {
    Error::Lost(format!("{cell}: its newest state, listed, then gone, {RELISTS} times"))
}

/// Creates `state`, `cell`'s, at its key: written once, one of its own landed though its answer
/// was lost found its own ([`bucket::create_refreshing`]); another's there, corrupt. Tolerates an
/// in-place format upgrade (e.g. `cladefsctl sweep-storage`) between a lost-response PUT and its
/// retry, and re-encodes on retry if the bucket's storage ratchet advanced during backoff. The
/// writer's alone ([`crate::Writer`], of `full`, board 16378).
#[cfg(feature = "full")]
pub(crate) async fn create(
    bucket: &impl Bucket,
    cell: CellId,
    state: &EpochState,
) -> Result<(), Error> {
    let mut storage = bucket.ratchet().storage();
    let (_, bytes) = state.encode_for_storage(storage)?;
    let key = layout::state(cell, state.epoch, state.n);
    match bucket::create_refreshing(bucket, &key, bytes::Bytes::from(bytes), |_| {
        let live = bucket.ratchet().storage();
        if live <= storage {
            return None;
        }
        // `storage` already passed `encode_for_storage`, and `Ratchet::advance` rejects values
        // above `CURRENT_STORAGE`, so `live > storage` is always writable.
        let (_, reencoded) = state
            .encode_for_storage(live)
            .expect("live ratchet advance above writable storage is always writable");
        storage = live;
        Some(bytes::Bytes::from(reencoded))
    })
    .await?
    {
        bucket::Created::Created(_) => Ok(()),
        bucket::Created::Exists(existing) => {
            if let Ok(found) = EpochState::decode(cell, state.epoch, state.n, &existing.bytes)
                && found == (EpochState { format: found.format, ..state.clone() })
            {
                let live = bucket.ratchet().storage();
                if let Ok((target_format, upgraded)) = state.encode_for_storage(live)
                    && found.format < target_format
                {
                    // Upgrade our own earlier-format landed state in place; `Updated::Changed`
                    // means `sweep-storage` already upgraded it concurrently.
                    let _ = bucket::update(bucket, &key, upgraded, &existing.meta.version).await?;
                }
                return Ok(());
            }
            Err(Error::Corrupt(format!("{key} holds another state")))
        }
    }
}

/// Whether `record` is still the taking of the writer of `epoch`, `holder`, whole: its epoch and
/// holder the writer's, not deleted, not shredded (a shred keeps the epoch). What a GET counting a
/// writer's write finds it so for (doc-33, Acknowledge).
pub fn still_taken(record: &Record, (epoch, holder): (u64, u64)) -> bool {
    record.epoch == epoch
        && record.holder == holder
        && !record.deleted()
        && !record.shredded
        && !record.transfer.as_ref().is_some_and(|t| t.decision() == Some(layout::Decision::Accept))
}

/// Counts what the writer of `epoch`, `holder`, of `cell`, wrote before this was called, every
/// write of it returned: one GET of the record, which must find it still that writer's taking
/// ([`still_taken`]); else [`Error::Fenced`], the writer taken over, its cell deleted or shredded,
/// or removed (rule `head_swap`: a write counts only by a GET after it; without it, whatever the
/// record says).
pub async fn count(bucket: &impl Bucket, cell: CellId, taking: (u64, u64)) -> Result<(), Error> {
    if !rules().head_swap {
        return Ok(());
    }
    let Some(object) = bucket::get(bucket, &layout::head(cell)).await? else {
        return Err(Error::Fenced);
    };
    let record = Record::decode(cell, &object.bytes)?;
    match still_taken(&record, taking) {
        true => {
            let Some(transfer) = &record.transfer else { return Ok(()) };
            // A decision fences the whole group at once. The coordinator is
            // cleared last, after every member has changed its own record.
            let &(id, _) = transfer.members().first().ok_or(Error::Fenced)?;
            if id == cell.id {
                return Ok(());
            }
            let anchor = CellId { id, ..cell };
            let current = crate::head::live_record(bucket, anchor).await?;
            if let Some(other) = current.as_ref().and_then(|head| head.transfer.as_ref())
                && other.group() == transfer.group()
                && other.members() == transfer.members()
            {
                return if other.decision() == Some(layout::Decision::Accept) {
                    Err(Error::Fenced)
                } else {
                    Ok(())
                };
            }
            // An abort might have been fully published between the two
            // reads. Only a fresh, unreserved taking can prove that.
            let now = bucket::get(bucket, &layout::head(cell)).await?.ok_or(Error::Fenced)?;
            let now = Record::decode(cell, &now.bytes)?;
            if now.transfer.is_none() && still_taken(&now, taking) {
                Ok(())
            } else {
                Err(Error::Fenced)
            }
        }
        false => {
            #[cfg(feature = "full")]
            crate::buggify::probe("bucket_head_fenced");
            Err(Error::Fenced)
        }
    }
}

/// `cell`'s head, as a reader that acts on its states reads it (doc-33, Trusting a state): the
/// record, the newest state, and the record again once the listing that placed that state returned
/// (rules `collector_reread`, `reread_after_listing`), read anew while the record changed between;
/// none if it has none. Three round trips in a row (board 16633): the record; the states of its
/// epoch, listed as soon as it is read ([`read_first`]); then the newest state and the record again
/// at once ([`newest_trusting`]). The cell's epochs' paths, which need nothing, are listed from
/// the start, beside the first two. What it returns may still be untrusted, a take mid-way
/// ([`Head::trusted`]): a reader acts on its states only if it is trusted; [`trusted_waiting`]
/// waits for one that is.
///
/// Its progress reaches the newest state's end, never segments landed past it (rule
/// `collector_to_state_end`): those may be uploaded and not yet acknowledged, relocating what the
/// writer's acknowledged state still reads.
pub async fn trusted(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    Ok(trusted_found(bucket, cell).await?.map(|(_, head)| head))
}

/// [`trusted`], with the version of the head object it read, read twice unchanged across the
/// listing of its states.
async fn trusted_found(
    bucket: &impl Bucket,
    cell: CellId,
) -> Result<Option<(bucket::Version, Head)>, Error> {
    let mut changed = 0;
    loop {
        let (epochs, first) =
            futures::future::join(crate::epochs::of(bucket, cell), read_first(bucket, cell)).await;
        let Some((version, record, of_record)) = first? else {
            return Ok(None);
        };
        let epochs = epochs?;
        match trusted_from(bucket, cell, (&version, record), epochs, of_record).await? {
            Some(head) => return Ok(Some((version, head))),
            None => {
                changed += 1;
                bucket.pause(changed).await;
            }
        }
    }
}

/// `cell`'s taking record read for a trusted read ([`trusted`]), and the states of its epoch
/// listed as soon as it is read ([`record_states`]).
async fn read_first(
    bucket: &impl Bucket,
    cell: CellId,
) -> Result<Option<(bucket::Version, Record, OfRecord)>, Error> {
    // Over a bucket of memory, the epochs listed beside it already.
    failpoint!("states::record_get");
    let Some(object) = bucket::get(bucket, &layout::head(cell)).await? else {
        return Ok(None);
    };
    let record = Record::decode(cell, &object.bytes)?;
    failpoint!("states::record_read");
    let of_record = record_states(bucket, cell, (&object.meta.version, &record)).await?;
    Ok(Some((object.meta.version, record, of_record)))
}

/// What a trusted read's listing of the states of its record's epoch found ([`record_states`]).
enum OfRecord {
    /// The record's epoch and the place of its newest state, if any; none listed of a record never
    /// claimed (epoch 0), whose epoch has none, nor of a deleted one, which names no epoch.
    Listed(Option<(u64, Option<Place>)>),
    /// The record, read again before the listing, changed (rule `reread_after_listing` off).
    Taken,
}

/// The states of `record`'s epoch listed for a trusted read, `record` read at its object's
/// `version`: the place of their newest, if any. Without rule `reread_after_listing` (a mutation),
/// the record read again first, before the listing: [`OfRecord::Taken`] if it changed.
async fn record_states(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
) -> Result<OfRecord, Error> {
    let in_force = rules();
    if !in_force.reread_after_listing {
        if in_force.collector_reread && !unchanged(bucket, cell, version).await? {
            return Ok(OfRecord::Taken);
        }
        failpoint!("states::between_listing_and_reread");
    }
    let Some(epoch) = (record.epoch > 0 && !record.deleted()).then_some(record.epoch) else {
        return Ok(OfRecord::Listed(None));
    };
    Ok(OfRecord::Listed(Some((epoch, place_of(bucket, cell, epoch, None).await?))))
}

/// `cell`'s head, its record `record` read first, at its object's `version`, as one trusted read
/// finds it (doc-33, Trusting a state): the newest state, and the record again, a live GET, after
/// the listing that placed that state (rules `collector_reread`, `reread_after_listing`); none if
/// the record changed between, which a reader then reads anew, or, the collector's pass, gives up
/// on ([`crate::Left::Reread`]). The record's epoch's states and the cell's epochs' paths listed at
/// once. Its progress reaches the newest state's end alone (rule `collector_to_state_end`).
pub(crate) async fn trusted_after(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, Record),
) -> Result<Option<Head>, Error> {
    failpoint!("states::record_read");
    let (epochs, of_record) = futures::future::join(
        crate::epochs::of(bucket, cell),
        record_states(bucket, cell, (version, &record)),
    )
    .await;
    trusted_from(bucket, cell, (version, record), epochs?, of_record?).await
}

/// [`trusted_after`], `epochs` the cell's epochs with a path and `of_record` its record's epoch's
/// states, listed.
async fn trusted_from(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, Record),
    epochs: Vec<u64>,
    of_record: OfRecord,
) -> Result<Option<Head>, Error> {
    let newest = newest_trusting(bucket, cell, (version, &record), epochs, of_record).await?;
    let Newest::Found(state) = newest else {
        return Ok(None);
    };
    let head = match Head::joined(cell, record, state)? {
        Joined::Head(head) => head,
        // The record read again unchanged across the states: a state past it is no take's, as no
        // record before the claim of a state's epoch stands after it.
        Joined::Behind if rules().collector_reread => {
            return Err(Error::Corrupt(format!(
                "{cell}: a state of an epoch past its record, which no take changed"
            )));
        }
        // The record read once (rule `collector_reread` off): a take may have landed between.
        Joined::Behind => return Ok(None),
    };
    if !rules().collector_to_state_end {
        return past_state_end(bucket, cell, head).await.map(Some);
    }
    Ok(Some(head))
}

/// `cell`'s newest state for a trusted read ([`trusted_after`]), `record` read first, at its
/// object's `version`, then read again (rule `collector_reread`): [`Newest::Taken`] if it changed.
/// Placed by the listings, `epochs` the cell's epochs with a path and `of_record` its record's
/// epoch's states ([`place_among`]); then the state read there and the record read again at once
/// (board 16633). The record's second read follows the listing that placed the state, not the
/// state's read (rule `reread_after_listing`): unchanged, no claim came between the record's two
/// reads, nor so between the first and the listing, which found the states as they stood under
/// that record; and a state is written once at its place, never again (`Writer::numbered`), so
/// that whenever it is read it reads as it stood when listed. Without the rule, the record read
/// again before the listing, a take landing between the two, then a late state of the writer taken
/// over (a drop never counted), is read as the cell's. A state gone by its read (deleted by a pass,
/// a newer one standing) is listed again.
async fn newest_trusting(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
    mut epochs: Vec<u64>,
    mut of_record: OfRecord,
) -> Result<Newest, Error> {
    let in_force = rules();
    let reread = in_force.collector_reread && in_force.reread_after_listing;
    for _ in 0..RELISTS {
        let OfRecord::Listed(listed) = of_record else { return Ok(Newest::Taken) };
        let at = match place_among(bucket, cell, (version, record), epochs, listed, None).await? {
            Placed::Taken => return Ok(Newest::Taken),
            Placed::At(at) => at,
        };
        // Without rule `reread_after_listing`, its failpoint was where the record was read again,
        // before the listing ([`record_states`]).
        failpoint!("states::between_listing_and_reread");
        let state = async {
            match at {
                Some(at) => read_at(bucket, cell, at).await,
                None => Ok(None),
            }
        };
        let kept = async {
            match reread {
                true => unchanged(bucket, cell, version).await,
                false => Ok(true),
            }
        };
        let (state, kept) = futures::future::join(state, kept).await;
        if !kept? {
            return Ok(Newest::Taken);
        }
        match (at, state?) {
            (None, _) => return Ok(Newest::Found(None)),
            (Some(_), Some(state)) => return Ok(Newest::Found(Some(state))),
            // Gone since it was listed: listed again.
            (Some(_), None) => {}
        }
        let (listed_epochs, listed_record) = futures::future::join(
            crate::epochs::of(bucket, cell),
            record_states(bucket, cell, (version, record)),
        )
        .await;
        (epochs, of_record) = (listed_epochs?, listed_record?);
    }
    Err(listed_then_gone(cell))
}

/// [`trusted`], waiting out a take mid-way, a few times: a version is not gone while its cell is
/// mid-take, nor named for sure. Gives up with [`Error::Raced`], the take mid-way still.
pub async fn trusted_waiting(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    read_trusted(bucket, cell).await?.head()
}

/// [`trusted_waiting`], as a [`head::Read`](crate::head::Read) marked trusted
/// ([`crate::head::Read::is_trusted`]), with the version of the head object: what one reader read
/// trusted and passes on to another, which then acts on it with no read of its own (a version
/// opened for a fork after its ForkCell read it, board 16615).
pub async fn read_trusted(bucket: &impl Bucket, cell: CellId) -> Result<crate::head::Read, Error> {
    let mut waits = 0;
    loop {
        let found = trusted_found(bucket, cell).await?;
        if found.as_ref().is_none_or(|(_, head)| head.trusted()) {
            return Ok(crate::head::Read::trusted(found));
        }
        waits += 1;
        if waits > MID_TAKE_WAITS {
            return Err(Error::Raced);
        }
        wait_out_take(bucket, waits).await?;
    }
}

/// cladefs: waits before a take mid-way is read again, the `waits`th time, as `bucket` pauses
/// ([`Bucket::pause`]); [`Error::Raced`] at once, the answer a reader gives once its waits are
/// spent, if `bucket`'s host stops first ([`Bucket::stopping`], board 18482). Another host's take
/// is nothing this host's work ends: a draining daemon waited out a taker that had crashed, its
/// first state never to come, for the ~11 s of [`MID_TAKE_WAITS`], a fork's call held so long.
pub async fn wait_out_take(bucket: &impl Bucket, waits: u32) -> Result<(), Error> {
    let stopping = std::pin::pin!(bucket.stopping());
    let pause = std::pin::pin!(bucket.pause(waits));
    match futures::future::select(stopping, pause).await {
        futures::future::Either::Left(((), _)) => Err(Error::Raced),
        futures::future::Either::Right(((), _)) => Ok(()),
    }
}

/// `head` with the segments of its opened epoch landed past its end named too, as far as they
/// run on with none missing: what a reader without rule `collector_to_state_end` takes for the
/// cell's, though none is acknowledged.
async fn past_state_end(bucket: &impl Bucket, cell: CellId, head: Head) -> Result<Head, Error> {
    let Some(opened) = head.opened_epoch() else { return Ok(head) };
    let listed = bucket::list(bucket, &head.paths.segments(cell, opened)).await?;
    let landed: std::collections::BTreeSet<u64> = (listed.iter())
        .filter_map(|meta| match layout::kind(&meta.key) {
            Kind::Segment { cell: of, segment, epoch } if of == cell && epoch == opened => {
                Some(segment)
            }
            _ => None,
        })
        .collect();
    let mut end = head.end;
    while landed.contains(&end) {
        end = end.saturating_add(1);
    }
    Ok(head.holding(opened, end))
}

/// `cell`'s head as a reader of what the cell holds finds it (doc-33; the spec's `ViewFor`): the
/// record and its newest state ([`crate::head::get`]), and the segments of the opened epoch past
/// that state's end, walked ([`walked`]). What a recovery of the cell's newest state reads; the
/// collector goes by the state's end alone (rule `collector_to_state_end`).
pub async fn view(bucket: &impl Bucket, cell: CellId, keys: &Ring) -> Result<Option<Head>, Error> {
    match crate::head::get(bucket, cell).await? {
        None => Ok(None),
        Some(head) => walked(bucket, cell, head, keys).await.map(Some),
    }
}

/// `cell`'s head as a reader of its segment `at` finds it: [`view`], walked only if `at` is past
/// its newest state's end. A version's or a fork's origin, named by a state, needs no walk.
pub async fn view_to(
    bucket: &impl Bucket,
    cell: CellId,
    at: u64,
    keys: &Ring,
) -> Result<Option<Head>, Error> {
    match crate::head::get(bucket, cell).await? {
        Some(head) => walked_to(bucket, cell, head, at, keys).await.map(Some),
        None => Ok(None),
    }
}

/// `head`, read before, as a reader of its segment `at` finds it ([`view_to`]): walked only if
/// `at` is past its newest state's end. Also walks a deleted record via [`Head::opened_epoch`] so
/// pinned historical origins (such as a live `ReaderPin` acquired over `acknowledge_by_get`
/// segments before deletion) remain resolvable without reopening the cell to writers (board 17158).
pub(crate) async fn walked_to(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
    at: u64,
    keys: &Ring,
) -> Result<Head, Error> {
    match at >= head.end {
        true => Ok(walked_reading(bucket, cell, head, keys, true, None).await?.0),
        false => Ok(head),
    }
}

/// `head`, with the segments of its opened epoch past its newest state's end named too: walked in
/// order to the first one missing (rule `contiguous_prefix`), cut back to the last ending a commit
/// (a commit begun is never acknowledged), with the versions their footers cut, but those the
/// state says were dropped. None walked past [`Record::legacy`] (whose end is frozen), nor past a
/// deleted cell's. `keys`, the cell's ring, checks each footer's MAC, if it holds any.
pub async fn walked(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
    keys: &Ring,
) -> Result<Head, Error> {
    Ok(walked_reading(bucket, cell, head, keys, false, None).await?.0)
}

/// [`walked`], with the footers it read. When `walk_deleted` is `true` (used by [`walked_to`] /
/// [`view_to`] for pinned historical origins), walks a deleted record via its immutable
/// [`Head::opened_epoch`] without repopulating `versions`. When `seen_segments` is given, also
/// records every segment key listed for the walked epoch (board 18874, step 4).
async fn walked_reading(
    bucket: &impl Bucket,
    cell: CellId,
    mut head: Head,
    keys: &Ring,
    walk_deleted: bool,
    seen_segments: Option<&mut BTreeSet<String>>,
) -> Result<(Head, Footers), Error> {
    if (head.deleted() && !walk_deleted) || (head.state.is_none() && head.legacy.is_some()) {
        return Ok((head, Footers::new()));
    }
    let Some(from) = head.opened_epoch() else { return Ok((head, Footers::new())) };
    let walked = walk(bucket, cell, (from, head.end), head.paths, keys, seen_segments).await?;
    let Walked { end, cuts, footers } = walked;
    let end = end.max(head.end);
    if head.deleted() {
        // A deleted cell's versions are gone with it (`Head::joined`), so only advance the segment
        // runs needed to resolve pinned historical origins (board 17158).
        return Ok((head.holding(from, end), footers));
    }
    let kept: Vec<_> = (cuts.iter())
        .filter(|(_, cut)| !head.dropped.contains(&cut.id))
        .map(|(at, cut)| (*at, cut))
        .collect();
    // Any dropped ID whose cutting segment was just walked is now below `end` and can no longer be
    // replayed from either the bucket or a rebased local WAL (review 855 #5003).
    head.dropped.retain(|id| !cuts.iter().any(|(_, cut)| cut.id == *id));
    Ok((head.holding(from, end).naming(kept), footers))
}

/// What [`freeze`] found: the frozen head, the footers its walk read, and any predecessor-epoch
/// state and segment keys its listings already observed (board 18874, step 4).
pub struct Frozen {
    pub head: Head,
    pub footers: Footers,
    pub leftovers: BTreeSet<String>,
}

/// Where the epoch a take goes on from, F, ends, frozen once, before anything else reads F
/// (doc-33, Take step 2): `claimed`, the head as the take's claim left it, with the progress of
/// F's newest state, read now, walked past its end ([`walked`]). F is the newest epoch with a
/// state; else that of the 38 head the claim converted, with no walk; else the epoch the cell's
/// first claim opened, from its first segment. [`Error::Fenced`] if a state of an epoch past the
/// claim's stands, or the record names another taking: another's take since, whose taker opened
/// with it (board 16361). The record written meanwhile but its taking the claim's, the states are
/// read again under it. With the footers its walk read, which the take's recovery reads no more
/// ([`crate::recovery::recover_on_with`]), and any predecessor-epoch states and segments its
/// listings already saw (board 18874, step 4).
pub async fn freeze(
    bucket: &impl Bucket,
    cell: CellId,
    claimed: &crate::head::Held,
    keys: &Ring,
    collect_leftovers: bool,
) -> Result<Frozen, Error> {
    let taking = |record: &Record| (record.epoch, record.holder);
    let (mut version, mut record) = (claimed.version().clone(), Record::of(&claimed.head));
    let claimed_epoch = record.epoch;
    for _ in 0..RELISTS {
        let mut leftovers = BTreeSet::new();
        let newest = match newest_listed_collecting(
            bucket,
            cell,
            (&version, &record),
            collect_leftovers.then_some(&mut leftovers),
        )
        .await?
        {
            Newest::Found(newest) => newest,
            Newest::Taken => {
                let object = bucket::get(bucket, &layout::head(cell)).await?;
                let Some(object) = object else { return Err(Error::Fenced) };
                let now = Record::decode(cell, &object.bytes)?;
                if taking(&now) != taking(&record) {
                    return Err(Error::Fenced);
                }
                (version, record) = (object.meta.version, now);
                continue;
            }
        };
        let Joined::Head(base) = Head::joined(cell, record, newest)? else {
            return Err(Error::Fenced);
        };
        let (head, footers) = walked_reading(
            bucket,
            cell,
            base,
            keys,
            false,
            collect_leftovers.then_some(&mut leftovers),
        )
        .await?;
        // Keep only predecessor-epoch (`epoch < claimed_epoch`) states and segments.
        leftovers.retain(|key| match layout::kind(key) {
            Kind::State { cell: of, epoch, .. } | Kind::Segment { cell: of, epoch, .. } => {
                of == cell && epoch < claimed_epoch
            }
            _ => false,
        });
        return Ok(Frozen { head, footers, leftovers });
    }
    Err(Error::Raced)
}

/// What a walk of an epoch's segments found ([`walk`]).
struct Walked {
    /// Where the segments with none missing end, cut back to the last ending a commit.
    end: u64,
    /// The versions those cut, by the segments cutting them.
    cuts: Vec<(u64, layout::NewVersion)>,
    /// The footers it read, by their segments' keys.
    footers: Footers,
}

/// The end of `cell`'s segments of `epoch` from `start` on, and the versions those cut: walked by
/// their footers in order to the first one missing, cut back to the last ending a commit. Its
/// segments those a listing of them names: a strongly consistent listing after the claim names
/// every segment that returned before it, and so every one acknowledged (doc-33, The rule), and no
/// footer is read of one not there (doc-33, Take step 2: "or from the same LIST"). Without rule
/// `contiguous_prefix`, as spec_models::bucket's NoContiguousPrefix shows it needed: as far as the
/// epoch's segments listed reach, past any gap.
async fn walk(
    bucket: &impl Bucket,
    cell: CellId,
    (epoch, start): (u64, u64),
    paths: layout::Paths,
    keys: &Ring,
    mut seen_segments: Option<&mut BTreeSet<String>>,
) -> Result<Walked, Error> {
    let metas = bucket::list(bucket, &paths.segments(cell, epoch)).await?;
    let mut listed = BTreeSet::new();
    for meta in &metas {
        if let Kind::Segment { cell: of, segment, epoch: by } = layout::kind(&meta.key)
            && of == cell
            && by == epoch
        {
            if let Some(seen) = seen_segments.as_deref_mut()
                && paths.per_epoch(epoch)
                && seen.len() < MAX_CLEANUP_CANDIDATES
            {
                seen.insert(meta.key.clone());
            }
            listed.insert(segment);
        }
    }
    if rules().contiguous_prefix {
        return walk_contiguous(bucket, cell, (epoch, start), paths, keys, &listed).await;
    }
    let last = listed.range(start..).next_back();
    let end = last.map_or(start, |last| last.saturating_add(1));
    Ok(Walked { end, cuts: Vec::new(), footers: Footers::new() })
}

/// How many footers a walk reads at once.
const WALK_AT_ONCE: usize = 16;

/// The end of `cell`'s segments of `epoch` from `start` on, those of `listed`, walked by their
/// footers in order to the first one missing, cut back to the last ending a commit, the versions
/// those cut, and the footers it read.
#[deny(clippy::arithmetic_side_effects)]
async fn walk_contiguous(
    bucket: &impl Bucket,
    cell: CellId,
    (epoch, start): (u64, u64),
    paths: layout::Paths,
    keys: &Ring,
    listed: &BTreeSet<u64>,
) -> Result<Walked, Error> {
    use futures::StreamExt as _;
    // The listed run from `start` with none missing.
    let run = (listed.range(start..).copied().zip(start..)).take_while(|(at, next)| at == next);
    let mut read = futures::stream::iter(run.map(|(at, _)| at))
        .map(|at| async move {
            let footer = crate::recovery::segment_footer((bucket, keys), cell, (at, epoch), paths);
            Ok::<_, Error>((paths.segment(cell, at, epoch), footer.await?))
        })
        .buffered(WALK_AT_ONCE);
    let mut walked = Walked { end: start, cuts: Vec::new(), footers: Footers::new() };
    let mut begun = Vec::new();
    while let Some(read) = read.next().await {
        // Gone since it was listed: the walk ends there, as at one missing.
        let (key, Some((footer, len))) = read? else { break };
        let segment = footer.segment;
        begun.extend(footer.contents.versions.iter().map(|cut| (segment, *cut)));
        let next = segment
            .checked_add(1)
            .ok_or_else(|| Error::Corrupt(format!("{cell}: segment numbers exhausted")))?;
        let commit_ends = footer.contents.continued.is_none();
        walked.footers.insert(key, (footer, len));
        if commit_ends {
            walked.end = next;
            walked.cuts.append(&mut begun);
        }
    }
    Ok(walked)
}
