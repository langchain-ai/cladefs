// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a cell's per-epoch states, and the reads that count and trust them (doc-33, board
//! 16319; the spec is specs/bucket's Bucket.tla).
//!
//! From bucket layout 39 on ([`layout::STORAGE_EPOCH_STATES`]), a cell's head object is its taking
//! record ([`Record`]), which no commit writes. What its writer acknowledged is in its states
//! ([`EpochState`], [`layout::state`]), each a create of a key of its own epoch's, written once,
//! never conditional on another object. A writer's write, a segment or a state, **counts only
//! once a GET of the record, sent after the write returned, finds the record that writer's
//! taking still** ([`count`]): its epoch and holder, not deleted, not shredded. A take is a
//! conditional write of the record to the next epoch ([`crate::head::take`]), so that a writer
//! taken over counts nothing after; the taker then freezes where the epoch it goes on from ends
//! ([`freeze`]): that epoch's newest state, then its segments walked past the state's end to the
//! first missing. What that writer wrote before the claim all returned before it, and the walk
//! finds it; anything after was never counted.
//!
//! Readers take the epoch opened last from the newest state, read after the record: a state of an
//! epoch past the record's is a take landed between the two, never corruption ([`Joined::Behind`]),
//! and the record is read again (board 16361). One acting on states (a fork
//! authorising a child, a pass deleting, a version given up as gone) reads them trusted
//! ([`trusted`]): the record, the newest state, the record again, and acts only when the record's
//! epoch is the newest state's and nothing changed between.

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

/// The format a head object's first bytes say it is of, if they say one.
pub(crate) fn format_of(bytes: &[u8]) -> Option<u32> {
    let format = bytes.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*format))
}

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
/// `version`. cladefs: its epochs' paths listed, then each epoch's states from the newest epoch
/// down, the first with any holding it: no order a listing gives is relied on (doc-33, Keys). What
/// every reader of a record ever claimed reads ([`newest`]), and a take's freeze.
///
/// No listing is a snapshot (unordered, paged, its objects coming and going between pages), and an
/// epoch read with none may write its first state just after, a pass then deleting the states of
/// the epochs read after it (`states_fates`): what those hold is then none, or older than any state
/// was (reviews 721, 728, 731, 734). A pass deletes a state only once a newer one stands, of a
/// later epoch or a later one of its own (which a read of its epoch's states finds); and a state
/// of an epoch past the record's stands only after a claim, a write of the record. So where an
/// epoch above the one found showed none, every epoch above it through the record's (none before
/// its first path) is read again by its key, oldest first, the newest found kept, no listing
/// between; then the record again, by a GET: unchanged, no state past it was written, and what
/// the pass found is the newest; changed, [`Newest::Taken`].
pub async fn newest_listed(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
) -> Result<Newest, Error> {
    let epochs = crate::epochs::of(bucket, cell).await?;
    newest_among(bucket, cell, (version, record), epochs, None).await
}

/// [`newest`], `epochs` the cell's epochs with a path, listed; and, if `listed`, the newest state
/// of one of them, listed already, its epoch's states not listed again ([`newest_trusting`]).
async fn newest_among(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
    mut epochs: Vec<u64>,
    mut listed: Option<(u64, Option<EpochState>)>,
) -> Result<Newest, Error> {
    failpoint!("states::epochs_listed");
    // An epoch whose states were listed holding one has a path, listed or not: its first object
    // may have landed after the epochs were.
    if let Some((epoch, Some(_))) = &listed
        && let Err(at) = epochs.binary_search(epoch)
    {
        epochs.insert(at, *epoch);
    }
    let (mut found, skipped) = newest_down(bucket, cell, &epochs, &mut listed).await?;
    if !skipped {
        return Ok(Newest::Found(found));
    }
    // A deleted cell's record names no epoch: its last is the newest with a path.
    let through = match record.deleted() {
        true => epochs.last().copied().unwrap_or(0),
        false => record.epoch,
    };
    let above = found.as_ref().map_or(0, |state| state.epoch.saturating_add(1));
    for epoch in above.max(record.paths_from)..=through {
        if let Some(state) = newest_of(bucket, cell, epoch).await? {
            found = Some(state);
        }
    }
    let again = bucket::get(bucket, &layout::head(cell)).await?;
    if again.is_none_or(|again| again.meta.version != *version) {
        return Ok(Newest::Taken);
    }
    Ok(Newest::Found(found))
}

/// `cell`'s newest state among `epochs`' ([`newest`]): each epoch's states read from the newest
/// epoch down, the first holding any, those of the epoch `listed` names as it found them; and
/// whether an epoch above it showed none.
async fn newest_down(
    bucket: &impl Bucket,
    cell: CellId,
    epochs: &[u64],
    listed: &mut Option<(u64, Option<EpochState>)>,
) -> Result<(Option<EpochState>, bool), Error> {
    let mut skipped = false;
    for &epoch in epochs.iter().rev() {
        let newest = match listed.take_if(|(of, _)| *of == epoch) {
            Some((_, newest)) => newest,
            None => newest_of(bucket, cell, epoch).await?,
        };
        match newest {
            Some(state) => return Ok((Some(state), skipped)),
            None => {
                skipped = true;
                failpoint!("states::epoch_read");
            }
        }
    }
    Ok((None, skipped))
}

/// The newest state of `cell`'s writer of `epoch`, if it wrote one.
pub async fn newest_of(
    bucket: &impl Bucket,
    cell: CellId,
    epoch: u64,
) -> Result<Option<EpochState>, Error> {
    newest_under(bucket, cell, &layout::states_of(cell, epoch)).await
}

async fn newest_under(
    bucket: &impl Bucket,
    cell: CellId,
    prefix: &str,
) -> Result<Option<EpochState>, Error> {
    for _ in 0..RELISTS {
        let listed = bucket::list(bucket, prefix).await?;
        let newest = (listed.iter())
            .filter_map(|meta| match layout::kind(&meta.key) {
                Kind::State { cell: of, epoch, n } if of == cell => Some((epoch, n)),
                _ => None,
            })
            .max();
        let Some((epoch, n)) = newest else { return Ok(None) };
        // Gone since it was listed: listed again.
        if let Some(object) = bucket::get(bucket, &layout::state(cell, epoch, n)).await? {
            return EpochState::decode(cell, epoch, n, &object.bytes).map(Some);
        }
    }
    Err(Error::Lost(format!("{cell}: its newest state, listed, then gone, {RELISTS} times")))
}

/// Creates `state`, `cell`'s, at its key: written once, one of its own landed though its answer
/// was lost found its own ([`bucket::create`]); another's there, corrupt. The writer's alone
/// ([`crate::Writer`], of `full`): the browser client writes no state (board 16378).
#[cfg(feature = "full")]
pub(crate) async fn create(
    bucket: &impl Bucket,
    cell: CellId,
    state: &EpochState,
) -> Result<(), Error> {
    let key = layout::state(cell, state.epoch, state.n);
    match bucket::create(bucket, &key, state.encode()).await? {
        bucket::Created::Created(_) => Ok(()),
        bucket::Created::Exists(_) => Err(Error::Corrupt(format!("{key} holds another state"))),
    }
}

/// Whether `record` is still the taking of the writer of `epoch`, `holder`, whole: its epoch and
/// holder the writer's, not deleted, not shredded (a shred keeps the epoch). What a GET counting a
/// writer's write finds it so for (doc-33, Acknowledge).
pub fn still_taken(record: &Record, (epoch, holder): (u64, u64)) -> bool {
    record.epoch == epoch && record.holder == holder && !record.deleted() && !record.shredded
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
        true => Ok(()),
        false => {
            #[cfg(feature = "full")]
            crate::buggify::probe("bucket_head_fenced");
            Err(Error::Fenced)
        }
    }
}

/// `cell`'s head, as a reader that acts on its states reads it (doc-33, Trusting a state): the
/// record, the newest state, then the record again (rule `collector_reread`), read anew while the
/// record changed between; none if it has none. A head of format 38 or older is one object, read
/// once. What it returns may still be untrusted, a take mid-way ([`Head::trusted`]): a reader acts
/// on its states only if it is trusted; [`trusted_waiting`] waits for one that is.
///
/// Its progress reaches the newest state's end, never segments landed past it (rule
/// `collector_to_state_end`): those may be uploaded and not yet acknowledged, relocating what the
/// writer's acknowledged state still reads.
pub async fn trusted(bucket: &impl Bucket, cell: CellId) -> Result<Option<Head>, Error> {
    Ok(trusted_found(bucket, cell).await?.map(|(_, head)| head))
}

/// [`trusted`], with the version of the head object it read: of a record of 39, read twice,
/// unchanged across its states.
async fn trusted_found(
    bucket: &impl Bucket,
    cell: CellId,
) -> Result<Option<(bucket::Version, Head)>, Error> {
    let mut changed = 0;
    loop {
        let Some(first) = bucket::get(bucket, &layout::head(cell)).await? else {
            return Ok(None);
        };
        if format_of(&first.bytes).is_none_or(|format| format < 39) {
            return Ok(Some((first.meta.version, Head::decode(cell, &first.bytes)?)));
        }
        let record = Record::decode(cell, &first.bytes)?;
        match trusted_after(bucket, cell, (&first.meta.version, record)).await? {
            Some(head) => return Ok(Some((first.meta.version, head))),
            None => {
                changed += 1;
                bucket.pause(changed).await;
            }
        }
    }
}

/// `cell`'s head, its record `record` read first, at its object's `version`, as one trusted read
/// finds it (doc-33, Trusting a state): the newest state, then the record again, a live GET (rule
/// `collector_reread`); none if the record changed between, which a reader then reads anew, or,
/// the collector's pass, gives up on ([`crate::Left::Reread`]). Its progress reaches the newest
/// state's end alone (rule `collector_to_state_end`).
pub(crate) async fn trusted_after(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, Record),
) -> Result<Option<Head>, Error> {
    failpoint!("states::record_read");
    let reread = rules().collector_reread;
    let newest = match reread {
        true => newest_trusting(bucket, cell, (version, &record)).await?,
        false => newest(bucket, cell, (version, &record)).await?,
    };
    let Newest::Found(state) = newest else {
        return Ok(None);
    };
    if reread {
        let again = bucket::get(bucket, &layout::head(cell)).await?;
        if again.is_none_or(|again| again.meta.version != *version) {
            return Ok(None);
        }
    }
    let head = match Head::joined(cell, record, state)? {
        Joined::Head(head) => head,
        // The record read again unchanged across the states: a state past it is no take's, as no
        // record before the claim of a state's epoch stands after it.
        Joined::Behind if reread => {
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

/// `cell`'s newest state for a trusted read ([`trusted_after`]), which reads the record again
/// after it: [`newest`], the record's epoch E's states listed beside the epochs' paths rather than
/// after them, so that the read waits for doc-33's four round trips in a row (Readers: GET record,
/// LIST `<C>e/E/state/`, GET newest state, GET record), not five. Each waits for the one before:
/// the states are listed after the record, which says E and which they are joined to; the newest
/// is read once listed; the record is read again after it. The epochs' listing, beside E's, is
/// what finds a state of an epoch past E (a take landed, or corruption, board 16361) and, E
/// holding none, the newest of an epoch below it (a take mid-way). Listed in either order: while
/// the record read again is unchanged, no claim came between, and a state of an epoch past E is
/// written only after one; E's walk, its states listed once, is [`newest`]'s.
async fn newest_trusting(
    bucket: &impl Bucket,
    cell: CellId,
    (version, record): (&bucket::Version, &Record),
) -> Result<Newest, Error> {
    if record.deleted() {
        return newest(bucket, cell, (version, record)).await;
    }
    let (epochs, of_record) = futures::future::join(
        crate::epochs::of(bucket, cell),
        newest_of(bucket, cell, record.epoch),
    )
    .await;
    let listed = Some((record.epoch, of_record?));
    newest_among(bucket, cell, (version, record), epochs?, listed).await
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
        bucket.pause(waits).await;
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

/// `head`, read before, as a reader of its segment `at` finds it ([`view_to`]): walked only if it
/// is a record of 39 and `at` is past its newest state's end.
pub(crate) async fn walked_to(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
    at: u64,
    keys: &Ring,
) -> Result<Head, Error> {
    match head.of_states() && at >= head.end {
        true => walked(bucket, cell, head, keys).await,
        false => Ok(head),
    }
}

/// `head`, of a record of 39, with the segments of its opened epoch past its newest state's end
/// named too: walked in order to the first one missing (rule `contiguous_prefix`), cut back to the
/// last ending a commit (a commit begun is never acknowledged), with the versions their footers
/// cut, but those the state says were dropped. None walked past the progress of a 38 head a claim
/// converted ([`Record::legacy`]), whose end is the 38 head's exactly (38's commits count only
/// once a head names them), nor past a deleted cell's. `keys`, the cell's ring, checks each
/// footer's MAC, if it holds any.
pub async fn walked(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
    keys: &Ring,
) -> Result<Head, Error> {
    Ok(walked_reading(bucket, cell, head, keys).await?.0)
}

/// [`walked`], with the footers it read.
async fn walked_reading(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
    keys: &Ring,
) -> Result<(Head, Footers), Error> {
    if !head.of_states() || head.deleted() || (head.state.is_none() && head.legacy.is_some()) {
        return Ok((head, Footers::new()));
    }
    let Some(from) = head.opened_epoch() else { return Ok((head, Footers::new())) };
    let walked = walk(bucket, cell, (from, head.end), head.paths, keys).await?;
    let Walked { end, cuts, footers } = walked;
    let kept: Vec<_> = (cuts.iter())
        .filter(|(_, cut)| !head.dropped.contains(&cut.id))
        .map(|(at, cut)| (*at, cut))
        .collect();
    let end = end.max(head.end);
    Ok((head.holding(from, end).naming(kept), footers))
}

/// Where the epoch a take goes on from, F, ends, frozen once, before anything else reads F
/// (doc-33, Take step 2): `claimed`, the head as the take's claim left it, with the progress of
/// F's newest state, read now, walked past its end ([`walked`]). F is the newest epoch with a
/// state; else that of the 38 head the claim converted, with no walk; else the epoch the cell's
/// first claim opened, from its first segment. [`Error::Fenced`] if a state of an epoch past the
/// claim's stands, or the record names another taking: another's take since, whose taker opened
/// with it (board 16361). The record written meanwhile but its taking the claim's, the states are
/// read again under it. With the footers its walk read, which the take's recovery reads no more
/// ([`crate::recovery::recover_on_with`]).
pub async fn freeze(
    bucket: &impl Bucket,
    cell: CellId,
    claimed: &crate::head::Held,
    keys: &Ring,
) -> Result<(Head, Footers), Error> {
    let taking = |record: &Record| (record.epoch, record.holder);
    let (mut version, mut record) = (claimed.version().clone(), Record::of(&claimed.head));
    for _ in 0..RELISTS {
        let newest = match newest_listed(bucket, cell, (&version, &record)).await? {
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
        return walked_reading(bucket, cell, base, keys).await;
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
/// `contiguous_prefix`, as specs/bucket's NoContiguousPrefix shows it needed: as far as the
/// epoch's segments listed reach, past any gap.
async fn walk(
    bucket: &impl Bucket,
    cell: CellId,
    (epoch, start): (u64, u64),
    paths: layout::Paths,
    keys: &Ring,
) -> Result<Walked, Error> {
    let metas = bucket::list(bucket, &paths.segments(cell, epoch)).await?;
    let listed: BTreeSet<u64> = (metas.iter())
        .filter_map(|meta| match layout::kind(&meta.key) {
            Kind::Segment { cell: of, segment, epoch: by } if of == cell && by == epoch => {
                Some(segment)
            }
            _ => None,
        })
        .collect();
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
