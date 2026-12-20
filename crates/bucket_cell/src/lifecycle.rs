// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cells' lives, as their heads say them ([`Head`], TASK-515): creating a cell, forking one,
//! deleting one. A taking is [`crate::head::take`]'s.
//!
//! A fork is of a version: its child's head alone, which writes nothing of the version's cell's,
//! so that any number of hosts fork one at once ([`fork_version`]).
//!
//! cladefs: every change of a head but a taking's and its writer's swaps, and of a collector lease,
//! is a [`transition`], one compare-and-swap loop, of what it found to what it writes
//! (TASK-160.14).

#[cfg(feature = "full")]
use crate::State;
use crate::bucket::{self, Bucket, Created, Object, Updated};
use crate::head::{self, Read};
#[cfg(feature = "full")]
use crate::keys::Parents;
#[cfg(feature = "full")]
use crate::layout::Origin;
use crate::layout::{self, CellId, Head};
#[cfg(feature = "full")]
use crate::record::Made;
#[cfg(feature = "full")]
use crate::recovery;
use crate::{Error, rules};
use futures::StreamExt as _;
use serde::Serialize;
#[cfg(feature = "full")]
use std::collections::BTreeSet;
#[cfg(feature = "full")]
use std::sync::Arc;

/// What a [`transition`] makes of the object it found.
pub(crate) enum Step<T, R> {
    /// Writes `T` in place of what it found, if that is still there, and gives `R`.
    Write(T, R),
    /// Writes nothing, and gives `R`.
    Stop(R),
}

/// What a [`transition`] starts from: of an object, or of a cell's head ([`head::Read`]).
pub enum Start<F = Option<Object>> {
    /// What a read finds.
    Read,
    /// cladefs: of a cell's head, what a read of its object alone finds: of a taking record of 39,
    /// the record with no state read (doc-33, [`head::read_record`]), for a change the record alone
    /// decides and writes, a deletion's CAS ("DeleteCell is one CAS"). Of any other object, as
    /// [`Start::Read`].
    ReadRecord,
    /// Nothing, as a create expects: one that finds something there reads it from its answer.
    Create,
    /// What a read before found: a write after it finds the object changed, if another's write
    /// came between, and reads it again, as it does after its own read.
    Found(F),
}

/// Changes the object at `key`, which `decode` reads, as `step` says of what is there, if anything,
/// starting from `start`: by a create where nothing is, and a conditional update otherwise, given
/// to `step` again, from what is there then, whenever another's write came first, until it writes
/// nothing or what it writes lands. A write of it that landed though its answer was lost is taken
/// for its own ([`bucket::create`], [`bucket::update`]), so that what `step` writes must differ
/// from every other writer's: a head names its owner and holder, a lease its holder.
pub(crate) async fn transition<T: Serialize, R>(
    bucket: &impl Bucket,
    key: &str,
    start: Start,
    decode: impl Fn(&[u8]) -> Result<T, Error>,
    step: impl FnMut(Option<T>) -> Result<Step<T, R>, Error>,
) -> Result<R, Error> {
    Ok(transition_leaving(bucket, key, start, decode, step).await?.0)
}

/// [`transition`], with the object it left at `key`: what it wrote, of the version its write
/// made, or what it found and stopped at, none if nothing was there (TASK-449). A later
/// transition of the object starts from it ([`Start::Found`]), a read less, its write conditional
/// on that version as on one a read found.
pub(crate) async fn transition_leaving<T: Serialize, R>(
    bucket: &impl Bucket,
    key: &str,
    start: Start,
    decode: impl Fn(&[u8]) -> Result<T, Error>,
    mut step: impl FnMut(Option<T>) -> Result<Step<T, R>, Error>,
) -> Result<(R, Option<Object>), Error> {
    let mut found = match start {
        Start::Read | Start::ReadRecord => bucket::get(bucket, key).await?,
        Start::Create => None,
        Start::Found(found) => found,
    };
    loop {
        let current = found.as_ref().map(|object| decode(&object.bytes)).transpose()?;
        let (next, result) = match step(current)? {
            Step::Stop(result) => return Ok((result, found)),
            Step::Write(next, result) => (next, result),
        };
        let bytes = layout::encode(&next);
        let written = |version| Object::written(key, bytes.clone(), version, bucket.now());
        found = match found {
            None => match bucket::create(bucket, key, bytes.clone()).await? {
                Created::Created(version) => return Ok((result, Some(written(version)))),
                Created::Exists(object) => Some(object),
            },
            Some(object) => {
                match bucket::update(bucket, key, bytes.clone(), &object.meta.version).await? {
                    Updated::Updated(version) => return Ok((result, Some(written(version)))),
                    Updated::Changed => bucket::get(bucket, key).await?,
                }
            }
        };
    }
}

/// Changes `cell`'s head as `step` says ([`head::change_leaving`]).
pub(crate) async fn change<R>(
    bucket: &impl Bucket,
    cell: CellId,
    start: Start<Read>,
    step: impl FnMut(Option<Head>) -> Result<Step<Head, R>, Error>,
) -> Result<R, Error> {
    Ok(change_leaving(bucket, cell, start, step).await?.0)
}

/// Changes `cell`'s head as [`change`] does, with the head it left.
async fn change_leaving<R>(
    bucket: &impl Bucket,
    cell: CellId,
    start: Start<Read>,
    step: impl FnMut(Option<Head>) -> Result<Step<Head, R>, Error>,
) -> Result<(R, Read), Error> {
    head::change_leaving(bucket, cell, start, step).await
}

/// Creates `cell`, of no parent, of `owner`, which its maker chose at random, never taken: its
/// first taking gives it its keys and kind ([`head::take`]). Returns whether it made it: a head
/// there already, whoever's, being made or not, is left as it is.
#[cfg(feature = "full")]
pub async fn create(bucket: &impl Bucket, cell: CellId, owner: u64) -> Result<bool, Error> {
    let head = Head::of(Made::Root, owner);
    change(bucket, cell, Start::Create, |found| match found {
        None => Ok(Step::Write(head.clone(), true)),
        Some(_) => Ok(Step::Stop(false)),
    })
    .await
}

/// cladefs: creates `cell`'s head `head` in its final form, already taken by its first writer
/// (board 16305, doc-33 "Cells made off the bucket path"): one create of a new key, which no bucket
/// spaces as it spaces a key's rewrites, and its own write landed though its answer was lost is
/// its own ([`bucket::create`]). A head there already, another's, is [`Error::IdTaken`]. Returns
/// the head as held, which its writer's next swap is conditional on.
#[cfg(feature = "full")]
pub async fn create_taken(
    bucket: &impl Bucket,
    cell: CellId,
    head: Head,
) -> Result<head::Held, Error> {
    head::birth(bucket, cell, head).await.map_err(|unwritten| match unwritten {
        head::Unwritten::Changed => Error::IdTaken(cell),
        head::Unwritten::Refused(refused) => refused.into(),
        head::Unwritten::FormatGated(err) => err,
    })
}

/// cladefs: writes the reference of the fork of `origin` to `child`, whose owner is `owner`, under
/// the parent's cell ([`layout::reference`], TASK-395.3): create-only, its bytes the fork's alone
/// ([`layout::Reference`]), so that every writer of it, and a write landed though its answer was
/// lost, writes the same. One there already stands, whatever its bytes: a pass keeps by its key.
///
/// cladefs: in the child's bucket, if the version's mirror is marked there; else in the parent's
/// (doc-23, Forks; TASK-633.8). Where it went, by a making `again` or not ([`Referred`]).
#[cfg(feature = "full")]
async fn refer(
    bucket: &impl Bucket,
    origin: Origin,
    child: CellId,
    owner: u64,
    again: bool,
) -> Result<Referred, Error> {
    let key = layout::reference(origin.parent, origin.at, child);
    if let Some(here) = bucket.mirrors()
        && here.marked(origin.parent, origin.at).await?
    {
        let format = layout::format_for_storage(bucket.ratchet().storage())?;
        let bytes = layout::encode(&layout::Reference::of_format(owner, format));
        here.create(&key, bytes).await?;
        return Ok(Referred { owner, here: true, again });
    }
    // A fork stopped here read no marker, and refers in the parent's bucket once it goes on, its
    // version's mirror marked meanwhile or not (a test's). Encode using the parent bucket's own
    // storage gate rather than home's (board 15151).
    failpoint!("version::unmarked");
    let format = layout::format_for_storage(bucket.storage_for(origin.parent).await?)?;
    let bytes = layout::encode(&layout::Reference::of_format(owner, format));
    bucket::create(bucket, &key, bytes).await?;
    Ok(Referred { owner, here: false, again })
}

/// cladefs: where a fork's reference went ([`refer`]): `here`, in the child's bucket, its version's
/// mirror marked there; else in the parent's. `again`: its making found the child's head there
/// already being made, its own, so that a making before it may have referred in the parent's
/// bucket and stopped (a crash or a try that raced its parent's take). A making can't tell
/// that head from its own create whose answer was lost, so `again` says only that one may have.
#[cfg(feature = "full")]
#[derive(Clone, Copy, Debug)]
struct Referred {
    owner: u64,
    here: bool,
    again: bool,
}

/// cladefs: what a fork that `referred` does, once it read its version named in the parent's head,
/// to leave the parent's bucket (doc-23, Forks; TASK-633.8): referring there, the version's mirror
/// marked in the child's bucket since, read again (`forksRecheck`), its reference written here
/// too; then, the head read again naming the version still (`forksRereadBeforeLeaving`), its own
/// there retired (`forksLeaveA`), which no mirror's listing may have found, and which would keep
/// the version there as long as the child lives. Read again, the head says that the mirror's
/// bucket's collector, which reads it before it lists the references here, keeps the copy, or
/// finds the reference here: a version dropped by then, the reference there stays.
///
/// A making `again` that referred here leaves the parent's bucket as well, if a making before it
/// referred there: its reference there found, and the head read again as above (board 18947).
/// Before it, a making stopped after referring there, and finished by its child's opening once the
/// mirror was marked, left its child referring in both buckets, which kept the version in the
/// parent's as long as the child lived (`MirroredChildrenOnB`). The read there is a making begun
/// again's alone: a first making referring here refers nowhere else.
#[cfg(feature = "full")]
async fn leave_parents(
    bucket: &impl Bucket,
    origin: Origin,
    version: u64,
    child: CellId,
    referred: Referred,
) -> Result<(), Error> {
    let Some(here) = bucket.mirrors() else { return Ok(()) };
    let key = layout::reference(origin.parent, origin.at, child);
    match referred {
        Referred { owner, here: false, .. } => {
            if !here.marked(origin.parent, origin.at).await? {
                return Ok(());
            }
            let format = layout::format_for_storage(bucket.ratchet().storage())?;
            here.create(&key, layout::encode(&layout::Reference::of_format(owner, format))).await?;
            failpoint!("version::rechecked");
        }
        Referred { here: true, again: true, .. } => {
            if bucket::head(bucket, &key).await?.is_none() {
                return Ok(());
            }
        }
        Referred { here: true, again: false, .. } => return Ok(()),
    }
    let head = head::get(bucket, origin.parent).await?;
    let named = head.as_ref().filter(|head| !head.deleted()).and_then(|head| head.version(version));
    if named.is_some_and(|named| named.at == origin.at) {
        retire_one(bucket, &key).await?;
    }
    Ok(())
}

/// cladefs: retires the references at `keys` ([`layout::reference`]), garbage for good, under any
/// cells: marks each ([`layout::retired`]) encoded at the destination bucket's storage format
/// (board 15151), then deletes them, many at once (TASK-395.13, TASK-395.14). One a writer whose
/// read of its child's head came before writes again after, the pass over its parent's cell
/// deletes, by its mark. Without the rule, as a test shows it needed, deleted alone.
pub(crate) async fn retire(bucket: &impl Bucket, keys: &[&str]) -> Result<(), Error> {
    if rules().retirements_marked {
        let mut marks: Vec<(String, u32)> = Vec::with_capacity(keys.len());
        let mut by_parent: std::collections::BTreeMap<CellId, u32> =
            std::collections::BTreeMap::new();
        for &key in keys {
            let Some(mark) = layout::retired_of(key) else { continue };
            let storage = match layout::kind(key) {
                layout::Kind::Reference { parent, .. } => match by_parent.get(&parent) {
                    Some(&storage) => storage,
                    None => {
                        let storage = bucket.storage_for(parent).await?;
                        by_parent.insert(parent, storage);
                        storage
                    }
                },
                _ => bucket.ratchet().storage(),
            };
            marks.push((mark, layout::format_for_storage(storage)?));
        }
        // The creates' futures made first, as `bucket::delete_all`'s batches are: a stream mapping
        // them in holds the closure in its type, which a future awaiting this one is then not seen
        // to be `Send` with.
        let marking: Vec<_> =
            marks.iter().map(|(mark, format)| mark_retired_as(bucket, mark, *format)).collect();
        let marked: Vec<Result<(), bucket::Refused>> =
            futures::stream::iter(marking).buffer_unordered(MARKS_AT_ONCE).collect().await;
        marked.into_iter().collect::<Result<(), _>>()?;
    }
    bucket::delete_all(bucket, keys).await?;
    Ok(())
}

/// [`retire`] on a single already-resolved non-routed bucket (`self.home` or a reached member in
/// `RoutedBucket::retire`), using that bucket's own loaded ratchet directly (board 15151).
#[cfg(feature = "full")]
pub(crate) async fn retire_direct(bucket: &impl Bucket, keys: &[&str]) -> Result<(), Error> {
    if rules().retirements_marked {
        let format = layout::format_for_storage(bucket.ratchet().storage())?;
        let marks: Vec<String> = keys.iter().filter_map(|key| layout::retired_of(key)).collect();
        let marking: Vec<_> =
            marks.iter().map(|mark| mark_retired_as(bucket, mark, format)).collect();
        let marked: Vec<Result<(), bucket::Refused>> =
            futures::stream::iter(marking).buffer_unordered(MARKS_AT_ONCE).collect().await;
        marked.into_iter().collect::<Result<(), _>>()?;
    }
    bucket::delete_all(bucket, keys).await?;
    Ok(())
}

/// How many references' marks [`retire`] writes at once.
const MARKS_AT_ONCE: usize = 16;

/// Writes the mark `key` ([`layout::retired`]) encoded at `format`: there already, it stands, its
/// bytes everyone's.
async fn mark_retired_as(
    bucket: &impl Bucket,
    key: &str,
    format: u32,
) -> Result<(), bucket::Refused> {
    bucket::create(bucket, key, layout::encode(&layout::Retired::of_format(format))).await.map(drop)
}

/// [`retire`]s the reference at `key` alone, a request a step, with no stream of batches, so that a
/// writer's future, which the uploader's runtime needs `Send`, may await it (TASK-395.10).
#[cfg(feature = "full")]
async fn retire_one(bucket: &impl Bucket, key: &str) -> Result<(), Error> {
    if rules().retirements_marked
        && let Some(mark) = layout::retired_of(key)
    {
        let storage = match layout::kind(key) {
            layout::Kind::Reference { parent, .. } => bucket.storage_for(parent).await?,
            _ => bucket.ratchet().storage(),
        };
        mark_retired_as(bucket, &mark, layout::format_for_storage(storage)?).await?;
    }
    bucket::delete(bucket, key).await?;
    Ok(())
}

/// cladefs: whether the host of incarnation `incarnation` was decommissioned, as the bucket of
/// `parent`, where its ephemeral cells forked from `parent` have their references, says: its
/// tombstone there ([`layout::decommissioned`], board 8519). Its decommissioning writes one in
/// every bucket before it retires anything, and buckets added later copy the root's tombstones
/// before their identity is written (board 9966, hotbed question 543).
pub async fn decommissioned(
    bucket: &impl Bucket,
    incarnation: u64,
    parent: CellId,
) -> Result<bool, bucket::Refused> {
    let tombstone = layout::decommissioned(layout::ephemeral_bucket(parent), incarnation);
    Ok(bucket::head(bucket, &tombstone).await?.is_some())
}

#[cfg(feature = "full")]
mod full_ops {
    use super::*;

    /// cladefs: retires the reference of the fork of `origin` to `child`, whose head, `found`, names
    /// another origin than the fork's, or none (TASK-395.10): the fork made no cell, and no head will
    /// name it, so that no pass would retire it ([`crate::collector`] retires a reference by the origin
    /// its child's deleted head names). Marked ([`retire`]).
    async fn take_back(
        bucket: &impl Bucket,
        origin: Origin,
        child: CellId,
        found: &Head,
    ) -> Result<(), Error> {
        if rules().references && found.origin() != Some(origin) {
            retire_one(bucket, &layout::reference(origin.parent, origin.at, child)).await?;
        }
        Ok(())
    }

    /// cladefs: a fork of the version `version` of the cell `origin` names, at the segment it names, to
    /// `child`, an ephemeral cell kept on the host of incarnation `incarnation` alone (doc-25,
    /// TASK-698.3; spec_models::ephemeral): its reference's index entry, then its reference, written before
    /// the cell's head is read (`forksReferFirst`), which must name the version there
    /// ([`Error::Deleted`] otherwise), shared if `child` is another tenant's ([`Error::NotShared`]);
    /// refused, or the head not to be read, its reference goes again. Then the cell's checkpoint at the
    /// version's segment, made if none is there, sealed under `keys`, as a fork into another cell's is
    /// (`recovery::checkpoint_at`): the child's openings recover its parent's state from there, one
    /// decoded state for all of them (TASK-698.8), not from an earlier one, replaying the segments
    /// between each time. No head of the child's: its host keeps its state. A host crashing part way
    /// leaves the reference, which it retires starting again, or its decommissioning does.
    /// Caller hint for [`recovery::checkpoint_at_with`] during version forks (board 15702).
    #[derive(Clone, Copy)]
    pub enum CheckpointHint<'a> {
        /// Probe the exact checkpoint key and recover+write it if missing.
        Ensure,
        /// Probe the exact checkpoint key; if missing, encode this already-authenticated state
        /// (at `origin.at`) directly instead of re-running recovery.
        State(&'a Arc<State>),
        /// The caller already observed or created `layout::checkpoint(origin.parent, origin.at,
        /// origin.epoch)` in the bucket; once a trusted read of the parent confirms the version is still
        /// live at `(origin.at, origin.epoch)`, the collector retains that checkpoint, so no extra
        /// checkpoint probe is needed.
        Confirmed,
    }

    async fn incarnation_decommissioned(
        bucket: &impl Bucket,
        incarnation: u64,
        child: CellId,
        origin: Option<Origin>,
    ) -> Result<bool, Error> {
        if decommissioned(bucket, incarnation, child).await? {
            return Ok(true);
        }
        if let Some(origin) = origin
            && layout::ephemeral_bucket(origin.parent) != layout::ephemeral_bucket(child)
            && decommissioned(bucket, incarnation, origin.parent).await?
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Creates a standalone ephemeral cell `<child>head` (`PutMode::Create`, `Made::Root`,
    /// `ephemeral_owner: Some(incarnation)`, `end: 0`), gated on `storage >= 11`
    /// (`STORAGE_EPHEMERAL_HEAD`), with a Dekker barrier against `decommission`.
    /// When `given` is supplied, embeds the cell's wrapped KEK and initial DEK(s) in `<child>head`
    /// so bucket encryption audits and subsequent operations see the tenant's keys from birth
    /// (board 19189).
    pub async fn create_ephemeral(
        bucket: &impl Bucket,
        child: CellId,
        owner: u64,
        kind: crate::cell::Kind,
        incarnation: u64,
        given: Option<head::Given>,
    ) -> Result<Head, Error> {
        if incarnation == 0 {
            return Err(Error::Corrupt(format!(
                "cell {child}: ephemeral_owner incarnation must be non-zero"
            )));
        }
        let storage = bucket.storage_for(child).await?;
        layout::format_for_storage(storage)?;
        if storage < layout::STORAGE_EPHEMERAL_HEAD {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_EPHEMERAL_HEAD,
                gated: storage,
            });
        }
        if decommissioned(bucket, incarnation, child).await? {
            return Err(Error::Decommissioned(incarnation));
        }
        let mut head = Head::of(Made::Root, owner);
        head.kind = Some(kind);
        head.ephemeral_owner = Some(incarnation);
        if let Some(given) = given {
            head.keks.extend(given.kek);
            (head.deks, head.inherited) = given.deks.unwrap_or_default();
        }
        let held = head::birth(bucket, child, head).await.map_err(|unwritten| match unwritten {
            head::Unwritten::Changed => Error::IdTaken(child),
            head::Unwritten::Refused(refused) => refused.into(),
            head::Unwritten::FormatGated(err) => err,
        })?;
        if decommissioned(bucket, incarnation, child).await? {
            if let Err(err) = delete_ephemeral(bucket, child, incarnation, owner).await {
                log::warn!("cladefs: undoing standalone ephemeral head {child}: {err}");
            }
            return Err(Error::Decommissioned(incarnation));
        }
        Ok(held.head)
    }

    pub async fn fork_ephemeral(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        owner: u64,
        kind: crate::cell::Kind,
        (incarnation, keys): (u64, Parents<'_>),
    ) -> Result<Head, Error> {
        fork_ephemeral_with(
            bucket,
            child,
            version,
            origin,
            (owner, None),
            kind,
            (incarnation, keys),
            CheckpointHint::Ensure,
        )
        .await
    }

    /// Forks version `version` of `origin` into an ephemeral child cell owned by `incarnation`
    /// (`storage` v11 / `bucket layout` v43):
    /// 1. Create `<child>head` with `Made::Forking`, `ephemeral_owner: Some(incarnation)`, and
    ///    the child's wrapped KEK, DEK, and inherited parent DEKs from `inheriting` when supplied
    ///    (board 19189).
    /// 2. Write ONE permanent `<parent>refs/<at>/<child>` reference (never moved or deleted on
    ///    migration or promotion).
    /// 3. Verify the parent version via a trusted read and check `decommissioned` (Dekker barrier).
    /// 4. Ensure the parent's checkpoint at `origin.at`.
    /// 5. CAS `<child>head` from `Made::Forking` to `Made::Clone(origin)` with
    ///    `ephemeral_owner: Some(incarnation)` and `end: 0`.
    #[allow(clippy::too_many_arguments)]
    pub async fn fork_ephemeral_with(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        (owner, mut inheriting): (u64, Option<&mut crate::keys::Inheriting>),
        kind: crate::cell::Kind,
        (incarnation, keys): (u64, Parents<'_>),
        checkpoint: CheckpointHint<'_>,
    ) -> Result<Head, Error> {
        if incarnation == 0 {
            return Err(Error::Corrupt(format!(
                "cell {child}: ephemeral_owner incarnation must be non-zero"
            )));
        }
        check_child_writable(bucket, child, Some(origin)).await?;
        let storage = bucket.storage_for(child).await?;
        if storage < layout::STORAGE_EPHEMERAL_HEAD {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_EPHEMERAL_HEAD,
                gated: storage,
            });
        }
        if incarnation_decommissioned(bucket, incarnation, child, Some(origin)).await? {
            return Err(Error::Decommissioned(incarnation));
        }
        let cell = origin.parent;
        let crosses = layout::crosses(cell, child.tenant);
        if crosses {
            let parent = crate::states::trusted_waiting(bucket, cell).await?;
            if parent.as_ref().is_some_and(|head| head.shredded) {
                return Err(crate::keys::shredded(cell));
            }
            let named = parent
                .as_ref()
                .and_then(|head| head.version(version))
                .filter(|named| named.at == origin.at && named.epoch == origin.epoch);
            if rules().forks_check_versions && named.is_none() {
                return Err(Error::Deleted);
            }
            if !named.is_some_and(|named| named.shared) {
                return Err(Error::NotShared(cell));
            }
        }
        let made = match rules().forks_pending {
            true => Made::Forking { origin, version },
            false => Made::Clone(origin),
        };
        let mut head = Head::of(made, owner);
        head.kind = Some(kind);
        head.ephemeral_owner = Some(incarnation);
        // Spend the child's keys before writing `<child>head`: a revoked ring makes nothing
        // (board 14744, board 19189).
        if let Some(inheriting) = &inheriting {
            let given = inheriting.spend()?;
            head.keks.extend(given.kek);
            (head.deks, head.inherited) = given.deks.unwrap_or_default();
        }
        let mut left_keks = Vec::new();
        // Taken as begun again (matching `fork_version_keyed_with`, review 1461): a retried call
        // with the same `(child, owner)` may match its own `Start::Create` bytes after an earlier
        // attempt already wrote a parent-bucket reference before a mirror was marked (board 19197).
        let mut again = true;
        let (making, left) = change_leaving(bucket, child, Start::Create, |found| match found {
            None => {
                left_keks.clone_from(&head.keks);
                Ok(Step::Write(head.clone(), true))
            }
            Some(found) if !found.is_child_of(owner) => Err(Error::IdTaken(child)),
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found) => {
                left_keks.clone_from(&found.keks);
                let forking = found.forking().is_some();
                again |= forking;
                Ok(Step::Stop(forking))
            }
        })
        .await?;
        if let Some(inheriting) = inheriting.as_deref_mut() {
            inheriting.left(&left_keks);
        }
        let referred = if rules().references {
            match refer(bucket, origin, child, owner, again).await {
                Ok(referred) => Some(referred),
                Err(error) => {
                    if let Err(err) = delete_ephemeral(bucket, child, incarnation, owner).await {
                        log::warn!("cladefs: undoing ephemeral fork {child}: {err}");
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        failpoint!("ephemeral::referred");
        let mut parent_head = None;
        let (decomm, trusted) = futures::join!(
            incarnation_decommissioned(bucket, incarnation, child, Some(origin)),
            crate::states::trusted_waiting(bucket, cell),
        );
        let refused = match decomm {
            Err(error) => Some(error),
            Ok(true) => Some(Error::Decommissioned(incarnation)),
            Ok(false) => match trusted {
                Err(error) => Some(error),
                Ok(Some(head)) if head.shredded => Some(crate::keys::shredded(cell)),
                Ok(head) => {
                    let named = head.as_ref().and_then(|head| head.version(version));
                    match named.filter(|named| named.at == origin.at && named.epoch == origin.epoch)
                    {
                        None if rules().forks_check_versions => Some(Error::Deleted),
                        Some(named) if crosses && !named.shared => Some(Error::NotShared(cell)),
                        _ => {
                            parent_head = head;
                            None
                        }
                    }
                }
            },
        };
        let refused = match refused {
            None => {
                if let Some(referred) = referred
                    && let Err(err) = leave_parents(bucket, origin, version, child, referred).await
                {
                    Some(err)
                } else {
                    match checkpoint {
                        CheckpointHint::Confirmed if parent_head.is_some() => None,
                        CheckpointHint::State(state) => recovery::checkpoint_at_with(
                            bucket,
                            cell,
                            origin.at,
                            keys,
                            parent_head.as_ref(),
                            Some(state),
                        )
                        .await
                        .err(),
                        CheckpointHint::Ensure | CheckpointHint::Confirmed => {
                            recovery::checkpoint_at_with(
                                bucket,
                                cell,
                                origin.at,
                                keys,
                                parent_head.as_ref(),
                                None,
                            )
                            .await
                            .err()
                        }
                    }
                }
            }
            refused => refused,
        };
        if let Some(error) = refused {
            // End our unfinished `Made::Forking` head so GC retires the reference with a mark.
            if let Err(err) = delete_ephemeral(bucket, child, incarnation, owner).await {
                log::warn!("cladefs: undoing ephemeral fork {child}: {err}");
            }
            return Err(error);
        }
        let origin_paths = parent_head.as_ref().map(|head| head.paths);
        if !making {
            return left.head()?.ok_or(Error::NoCell);
        }
        let (_, left) = change_leaving(bucket, child, Start::Found(left), |found| match found {
            None => Err(Error::NoCell),
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found @ Head { made: Made::Forking { origin, .. }, .. })
                if found.ephemeral_owner == Some(incarnation) =>
            {
                let clone = Head { made: Made::Clone(origin), origin_paths, ..found };
                Ok(Step::Write(clone, ()))
            }
            Some(found) if found.ephemeral_owner == Some(incarnation) => Ok(Step::Stop(())),
            Some(_) => Err(Error::Stale),
        })
        .await?;
        left.head()?.ok_or(Error::NoCell)
    }

    /// cladefs: wrapped encryption keys carried from an ephemeral cell's local checkpoint into its
    /// bucket [`Head`] during promotion ([`promote_ephemeral`], board 14975).
    #[derive(Clone, Debug)]
    pub struct PromoteKeys {
        pub owner: u64,
        pub kek: Option<crate::keys::Kek>,
        pub deks: Vec<crate::keys::Dek>,
        pub inherited: Vec<crate::keys::InheritedDek>,
    }

    /// cladefs: outcome of preparing an ephemeral cell's bucket [`Head`] for promotion
    /// ([`promote_ephemeral`], storage v11).
    #[derive(Clone, Debug)]
    pub enum Promoted {
        /// The cell's taking record carries `promoting: Some(incarnation)` at `end == 0`; a
        /// [`crate::Writer`] may now upload the cell's live extents and complete cutover.
        Ready(Head),
        /// A prior promotion attempt already completed cutover past `end == 0`; the caller only
        /// needs to finish flipping the local cell directory.
        AlreadyUploaded(Head),
    }

    /// Refuses the making of `child` in the bucket (a fork of `origin`) before anything of it is
    /// written there or on its host, if a bucket it writes to is below this build's write floor
    /// ([`layout::format_for_storage`]): `child`'s own, which takes its head, or its parent's,
    /// which takes its reference once that head has landed. Refused only at the reference, a
    /// making across buckets left the head it had just made (review 1488).
    ///
    /// A fork whose version's mirror is marked in the child's bucket refers there ([`refer`]), and
    /// is refused all the same: telling it apart costs every fork across buckets a read of the
    /// mark, for a parent's bucket its operator has yet to ratchet.
    pub async fn check_child_writable(
        bucket: &impl Bucket,
        child: CellId,
        origin: Option<Origin>,
    ) -> Result<(), Error> {
        layout::format_for_storage(bucket.storage_for(child).await?)?;
        if let Some(origin) = origin {
            layout::format_for_storage(bucket.storage_for(origin.parent).await?)?;
        }
        Ok(())
    }

    /// Transitions an ephemeral cell's `<child>head` in ONE CAS from
    /// `ephemeral_owner: Some(incarnation)` to `ephemeral_owner: None, promoting: Some(incarnation)`
    /// (refusing if `transfer.is_some()` or owned by a different incarnation).
    ///
    /// For forked cells, the permanent `<parent>refs/<at>/<child>` written at fork creation stays
    /// in place untouched.
    pub async fn promote_ephemeral(
        bucket: &impl Bucket,
        child: CellId,
        kind: crate::cell::Kind,
        origin: Option<Origin>,
        incarnation: u64,
        keys: &PromoteKeys,
    ) -> Result<Promoted, Error> {
        if incarnation == 0 {
            return Err(Error::Corrupt(format!(
                "cell {child}: promote_ephemeral incarnation must be non-zero"
            )));
        }
        let storage = bucket.storage_for(child).await?;
        layout::format_for_storage(storage)?;
        if storage < layout::STORAGE_EPHEMERAL_HEAD {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_EPHEMERAL_HEAD,
                gated: storage,
            });
        }
        if incarnation_decommissioned(bucket, incarnation, child, origin).await? {
            return Err(Error::Decommissioned(incarnation));
        }
        let mut fallback_origin_paths = None;
        if let Some(origin) = origin
            && let Some(parent) = head::get(bucket, origin.parent).await?
        {
            if parent.shredded {
                return Err(crate::keys::shredded(origin.parent));
            }
            fallback_origin_paths = Some(parent.paths);
        }
        let promoted = change(bucket, child, Start::Read, |found| match found {
            None => Err(Error::NoCell),
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found) if found.shredded => Err(crate::keys::shredded(child)),
            Some(found) if found.transfer.is_some() => Err(Error::Stale),
            Some(found)
                if found.end > 0
                    && found.promoting.is_none()
                    && found.ephemeral_owner.is_none() =>
            {
                Ok(Step::Stop(Promoted::AlreadyUploaded(found)))
            }
            Some(found) if found.promoting == Some(incarnation) => {
                Ok(Step::Stop(Promoted::Ready(found)))
            }
            Some(mut found) if found.ephemeral_owner == Some(incarnation) => {
                if found.origin() != origin {
                    return Err(Error::IdTaken(child));
                }
                if let Some(existing) = found.kind
                    && existing != kind
                {
                    return Err(Error::OtherKind(existing.name()));
                }
                found.ephemeral_owner = None;
                found.promoting = Some(incarnation);
                found.kind = Some(kind);
                if found.keks.is_empty() {
                    found.keks.extend(keys.kek.clone());
                }
                if found.deks.is_empty() {
                    found.deks = keys.deks.clone();
                }
                if found.inherited.is_empty() {
                    found.inherited = keys.inherited.clone();
                }
                if found.origin_paths.is_none() {
                    found.origin_paths = fallback_origin_paths;
                }
                Ok(Step::Write(found.clone(), Promoted::Ready(found)))
            }
            Some(_) => Err(Error::Stale),
        })
        .await?;
        failpoint!("ephemeral::promote_head");
        if matches!(promoted, Promoted::Ready(_))
            && incarnation_decommissioned(bucket, incarnation, child, origin).await?
        {
            return Err(Error::Decommissioned(incarnation));
        }
        Ok(promoted)
    }

    /// Ends an ephemeral (or unpromoted-promotion) cell `<child>head` via ONE CAS to `Head::FINAL`
    /// iff it is currently owned by `incarnation` with no pending `transfer`.
    pub async fn delete_ephemeral(
        bucket: &impl Bucket,
        child: CellId,
        incarnation: u64,
        holder: u64,
    ) -> Result<bool, Error> {
        if incarnation == 0 {
            return Err(Error::Corrupt(format!(
                "cell {child}: delete_ephemeral incarnation must be non-zero"
            )));
        }
        let storage = bucket.storage_for(child).await?;
        layout::format_for_storage(storage)?;
        if storage < layout::STORAGE_EPHEMERAL_HEAD {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_EPHEMERAL_HEAD,
                gated: storage,
            });
        }
        let deleted = change(bucket, child, Start::Read, |found| match found {
            None => Ok(Step::Stop(false)),
            Some(found) if found.deleted() => Ok(Step::Stop(true)),
            Some(found) if found.transfer.is_some() => Err(Error::Stale),
            Some(found)
                if found.ephemeral_owner == Some(incarnation)
                    || (found.promoting == Some(incarnation) && found.end == 0) =>
            {
                Ok(Step::Write(ended(found, holder), true))
            }
            Some(_) => Err(Error::Stale),
        })
        .await?;
        if deleted {
            failpoint!("lifecycle::head_ended");
        }
        Ok(deleted)
    }

    /// Legacy ephemeral reference deletion retained while `cladefsd/src/versions.rs` (Delegate 2)
    /// still retires reader references.
    pub async fn unrefer_ephemeral(
        bucket: &impl Bucket,
        origin: Origin,
        incarnation: u64,
        child: CellId,
    ) -> Result<(), bucket::Refused> {
        let reference = layout::ephemeral_reference(origin.parent, origin.at, incarnation, child);
        bucket::delete(bucket, &reference).await?;
        let index = layout::ephemeral_index(incarnation, origin.parent, origin.at, child);
        bucket::delete(bucket, &index).await
    }

    /// cladefs: the numbers of the buckets an ephemeral cell's reference may be in, as `bucket`'s
    /// root says (board 8517): every bucket its copy of the registry records, its own, and
    /// [`crate::identity::NAMED`], the number of the cells tests name, which stay in the bucket asked.
    /// `crate::routed::RoutedBucket::ephemeral_buckets` adds those the root's registry records.
    pub async fn ephemeral_buckets(bucket: &impl Bucket) -> Result<BTreeSet<u16>, Error> {
        let mut numbers = BTreeSet::from([crate::identity::NAMED]);
        numbers.extend(crate::identity::get(bucket).await?.map(|identity| identity.number));
        let registry = crate::identity::registry(bucket).await?;
        numbers.extend(
            registry.iter().flat_map(|registry| &registry.buckets).map(|entry| entry.number),
        );
        Ok(numbers)
    }

    /// cladefs: the references of the ephemeral cells of the host of incarnation `incarnation`, by
    /// their index in each of the buckets numbered `buckets` (doc-25, board 8517): each child, with
    /// its origin. One listing a bucket.
    /// cladefs: refused, [`bucket::Refused`] (board 5861).
    pub async fn ephemeral_references(
        bucket: &impl Bucket,
        buckets: &BTreeSet<u16>,
        incarnation: u64,
    ) -> Result<Vec<(Origin, CellId)>, bucket::Refused> {
        let mut references = Vec::new();
        for &number in buckets {
            let listed =
                bucket::list(bucket, &layout::ephemeral_indexes(number, incarnation)).await?;
            references.extend(
                (listed.iter())
                    .filter_map(|meta| layout::ephemeral_indexed(&meta.key))
                    .filter(|&(of, ..)| of == incarnation)
                    .map(|(_, parent, at, child)| (Origin { parent, at, epoch: 0 }, child)),
            );
        }
        Ok(references)
    }

    /// cladefs: what the buckets numbered `buckets` hold of a host's ephemeral cells (board 8521).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct EphemeralHost {
        /// How many references of its ephemeral cells their index names.
        pub references: usize,
        /// Whether it was decommissioned, as any of those buckets' tombstones says.
        pub decommissioned: bool,
    }

    /// cladefs: every incarnation of a host whose ephemeral cells have references in the buckets
    /// numbered `buckets`, or that was decommissioned there, by their index and tombstones (board
    /// 8521): for its operator, without the host's disk or log, to find the incarnation of a host lost
    /// and decommission it. One listing a bucket.
    pub async fn ephemeral_hosts(
        bucket: &impl Bucket,
        buckets: &BTreeSet<u16>,
    ) -> Result<std::collections::BTreeMap<u64, EphemeralHost>, bucket::Refused> {
        let mut hosts = std::collections::BTreeMap::<u64, EphemeralHost>::new();
        for &number in buckets {
            for meta in bucket::list(bucket, &layout::ephemeral_hosts(number)).await? {
                if let Some((incarnation, ..)) = layout::ephemeral_indexed(&meta.key) {
                    hosts.entry(incarnation).or_default().references += 1;
                } else if let Some((_, incarnation)) = layout::decommissioned_of(&meta.key) {
                    hosts.entry(incarnation).or_default().decommissioned = true;
                }
            }
        }
        Ok(hosts)
    }

    /// cladefs: what a call of [`decommission`] did, and left.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Decommissioned {
        /// The references it retired, each with its index entry.
        pub retired: usize,
        /// The references it found and left, past the most it was asked to retire: a call again
        /// retires them.
        pub left: usize,
    }

    /// cladefs: re-reads the authoritative set of buckets recorded in the registry: through
    /// `Bucket::ephemeral_buckets` when routed (which reads the root bucket's registry directly),
    /// else [`ephemeral_buckets`].
    async fn reread_ephemeral_buckets(bucket: &impl Bucket) -> Result<BTreeSet<u16>, Error> {
        match bucket.ephemeral_buckets() {
            Some(fut) => fut.await,
            None => ephemeral_buckets(bucket).await,
        }
    }

    /// cladefs: decommissions the host of incarnation `incarnation`, gone for good, its disk lost
    /// (doc-25, TASK-698.3; spec_models::ephemeral), in the buckets numbered `buckets`, every bucket a
    /// reference of its may be in ([`ephemeral_buckets`], board 8517): its tombstone written in each
    /// first ([`layout::decommissioned`], board 8519), so that no host of it refers to anything there
    /// from then on; then the root registry re-read so any bucket added concurrently (whose
    /// `identity::add` listed root tombstones before our root write) gets its tombstone and is
    /// listed too (board 9966, hotbed question 543); then the references of its ephemeral cells,
    /// which no host holds any more, `most` of them at most, deleted in batches
    /// ([`bucket::delete_all`], board 8523), then their index entries: stopped between, the entries
    /// left find the references a call again deletes, as deleting what is gone is no error. Any
    /// in-flight reference PUT from the lost host that lands after its index entry is deleted here
    /// is retired by the collector by this tombstone (board 9968, hotbed question 544). Returns how
    /// many it retired, and left. Its operator's to call, for an incarnation no host has: a host of
    /// it still holding its cells would read what it no longer keeps, and refuses to start, or fork,
    /// once it reads the tombstone.
    pub async fn decommission(
        bucket: &impl Bucket,
        buckets: &BTreeSet<u16>,
        incarnation: u64,
        most: usize,
    ) -> Result<Decommissioned, Error> {
        let mut all = buckets.clone();
        for &number in &all {
            bucket::create(bucket, &layout::decommissioned(number, incarnation), Vec::new())
                .await?;
        }
        // cladefs: Dekker barrier with `identity::add` on the root bucket (board 9966, hotbed
        // question 543): `identity::add` writes `root/buckets` then lists `root`'s tombstones,
        // while we write `root`'s tombstone then re-read `root/buckets`. If `ROOT` was absent from
        // the caller's initial set and appears now, write `ROOT`'s tombstone and re-read once more
        // so the barrier holds for every concurrent addition.
        let mut reread = reread_ephemeral_buckets(bucket).await?;
        if !all.contains(&crate::identity::ROOT) && reread.contains(&crate::identity::ROOT) {
            bucket::create(
                bucket,
                &layout::decommissioned(crate::identity::ROOT, incarnation),
                Vec::new(),
            )
            .await?;
            all.insert(crate::identity::ROOT);
            reread = reread_ephemeral_buckets(bucket).await?;
        }
        for number in reread.into_iter().filter(|&number| crate::identity::given(number)) {
            if all.insert(number) {
                bucket::create(bucket, &layout::decommissioned(number, incarnation), Vec::new())
                    .await?;
            }
        }
        let references = ephemeral_references(bucket, &all, incarnation).await?;
        let (retiring, left) = references.split_at(most.min(references.len()));
        // Stranded unpromoted promotion heads (`head.promoting == Some(incarnation)`) are reaped
        // directly by the collector once the tombstone above is written (board 15005, review 236
        // findings 1217-1219), so `decommission` needs no per-cell head GETs and works for forks
        // (even if parent GC deletes the ephemeral index first) and standalone cells alike.
        let referred: Vec<String> = (retiring.iter())
            .map(|(origin, child)| {
                layout::ephemeral_reference(origin.parent, origin.at, incarnation, *child)
            })
            .collect();
        bucket::delete_all(bucket, &referred.iter().map(String::as_str).collect::<Vec<_>>())
            .await?;
        failpoint!("ephemeral::decommission_unreferred");
        let indexed: Vec<String> = (retiring.iter())
            .map(|(origin, child)| {
                layout::ephemeral_index(incarnation, origin.parent, origin.at, *child)
            })
            .collect();
        bucket::delete_all(bucket, &indexed.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        Ok(Decommissioned { retired: retiring.len(), left: left.len() })
    }

    /// cladefs: the longest a fork's record is held back by BUGGIFY ([`fork_version_keyed`]): past
    /// a pass of the collector or two.
    #[cfg(feature = "full")]
    const FORK_HOLD: std::time::Duration = std::time::Duration::from_secs(4);

    /// cladefs: a restore of the version `version` of the cell `origin` names, at the segment it
    /// names, to `child`, whose owner is `owner` (doc-18, TASK-476): the child's head made, being
    /// made ([`Made::Forking`]), then its reference to its origin, then the cell's head read, which
    /// must name the version there ([`Error::Deleted`] otherwise, the version dropped or the cell
    /// deleted), shared if `child` is of another tenant's cell ([`Error::NotShared`]), then the fork
    /// made, a clone ([`Made::Clone`]). Forked again, its head being made, it resumes the fork as
    /// another would ([`resume_version_fork`]). For a child of another cell than the cell's, the
    /// cell's checkpoint at the version's segment too, before the fork is made, made if none is
    /// there, sealed under `keys` (`recovery::checkpoint_at`): the child's recovery reads its parent
    /// across cells by that key alone, and only the first restore into another cell writes it.
    pub async fn fork_version(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        owner: u64,
        keys: Parents<'_>,
    ) -> Result<(), Error> {
        fork_version_keyed(bucket, child, version, origin, (owner, None), keys).await.map(drop)
    }

    /// cladefs: [`fork_version`], the child's head made with `inheriting`, if any: a KEK for the
    /// child's cell, its first DEK and those it inherits, rewrapped under that KEK
    /// ([`crate::keys::Inheriting::spend`], TASK-411.4), so that its first taking gives it none.
    pub async fn fork_version_keyed(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        (owner, inheriting): (u64, Option<&mut crate::keys::Inheriting>),
        keys: Parents<'_>,
    ) -> Result<(), Error> {
        fork_version_keyed_with(
            bucket,
            child,
            version,
            origin,
            (owner, inheriting),
            keys,
            CheckpointHint::Ensure,
        )
        .await
    }

    /// Like [`fork_version_keyed`], using `checkpoint` to reuse the already-fetched parent head
    /// and authenticated state (or skip redundant probes once confirmed) in [`finish_fork`]
    /// (board 15702).
    pub async fn fork_version_keyed_with(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        (owner, inheriting): (u64, Option<&mut crate::keys::Inheriting>),
        keys: Parents<'_>,
        checkpoint: CheckpointHint<'_>,
    ) -> Result<(), Error> {
        let made = match rules().forks_pending {
            true => Made::Forking { origin, version },
            false => Made::Clone(origin),
        };
        let head = Head::of(made, owner);
        let forking = (child, version, origin, head);
        // Taken as begun again, always: a pending fork may be tried again by its caller with the
        // same arguments ([`fork_version`]), whose create then finds its own head's bytes and takes
        // them for this write's (`bucket::create`), so that nothing else would say that a making
        // before it may have referred (hotbed review 1461). Its cost: a HEAD in the parent's bucket
        // of a fork referring here, beside the checkpoint its finishing reads there unless its
        // caller says it confirmed it ([`CheckpointHint::Confirmed`]; [`fork_version`] never does).
        let start = (Start::Create, true);
        fork_version_from(bucket, forking, inheriting, keys, checkpoint, start).await.map(drop)
    }

    /// cladefs: raises `cell`'s bucket head placement token to at least `token` (doc-33, boards
    /// 16432, 16433, review 859 findings 5027, 5028): one conditional CAS if the record exists
    /// with a lower token (fencing any lower-token holder rather than returning [`Error::Fenced`]
    /// when another writer changed `(epoch, holder)`), zero writes if it already carries
    /// `>= token`, [`Error::Deleted`] if deleted, [`Error::NoCell`] if absent. When `hint` is
    /// provided, starts from its read (avoiding an extra GET on a warm taking) and retries on ETag
    /// mismatch; returns `(held, same_holder)` where `same_holder` is `true` only when `hint` was
    /// provided and the resulting head still carries `hint`'s `(epoch, holder)`.
    pub async fn place_token(
        bucket: &impl Bucket,
        cell: CellId,
        hint: Option<head::Held>,
        token: u64,
    ) -> Result<(head::Held, bool), Error> {
        let expected = hint.as_ref().map(|h| (h.head.epoch, h.head.holder));
        let mut start = match hint {
            Some(held) => Start::Found(held.read()),
            None => Start::ReadRecord,
        };
        let mut record_only = matches!(start, Start::ReadRecord);
        let left = loop {
            enum Outcome {
                Done,
                NeedStateRead,
            }
            let (outcome, left) = change_leaving(bucket, cell, start, |found| match found {
                None => Err(Error::NoCell),
                Some(found) if found.deleted() => Err(Error::Deleted),
                Some(found) if found.token >= token => Ok(Step::Stop(Outcome::Done)),
                Some(found) => {
                    // Keep `(epoch, holder)` only when raising our own cached taking (`hint`) or
                    // an unclaimed head (`epoch == 0`). For a foreign holder (`epoch > 0 &&
                    // !same`), use takeover semantics: advance `epoch` by 1 and rotate `holder`
                    // while leaving `opened` unchanged so both the fenced writer's GET-only
                    // `acknowledge()` fails with `Fenced` (review 862 finding 5062) AND layout-39
                    // readers see `mid_take() == true` (`trusted() == false`), never acting on
                    // any late state written by the fenced writer until the next claim opens its
                    // epoch (review 866 finding 5090).
                    let same = expected == Some((found.epoch, found.holder));
                    let (epoch, holder) = if same || found.epoch == 0 {
                        (found.epoch, found.holder)
                    } else {
                        if found.opened_epoch().is_none() {
                            if record_only {
                                // A cell whose record has `opened == None` and `legacy == None`
                                // after an external epoch state landed needs a state-aware
                                // `Start::Read` before declaring the record corrupt (review 869
                                // finding 5099).
                                return Ok(Step::Stop(Outcome::NeedStateRead));
                            }
                            return Err(Error::Corrupt(format!(
                                "{cell}: a record of epoch {} naming no epoch opened, nor any \
                                 state",
                                found.epoch
                            )));
                        }
                        let next_epoch =
                            found.epoch.checked_add(1).filter(|&e| e < Head::FINAL).ok_or_else(
                                || Error::Corrupt(format!("{cell}: head epoch exhausted")),
                            )?;
                        let next_holder = bucket.random_u64();
                        let next_holder = if next_holder == found.holder {
                            found.holder.wrapping_add(1)
                        } else {
                            next_holder
                        };
                        (next_epoch, next_holder)
                    };
                    Ok(Step::Write(Head { epoch, token, holder, ..found }, Outcome::Done))
                }
            })
            .await?;
            match outcome {
                Outcome::Done => break left,
                Outcome::NeedStateRead => {
                    start = Start::Read;
                    record_only = false;
                }
            }
        };
        let held = left.into_held()?.ok_or(Error::NoCell)?;
        let same_holder =
            expected.is_some_and(|(e, h)| held.head.epoch == e && held.head.holder == h);
        Ok((held, same_holder))
    }

    /// [`fork_version_keyed_with`] of `head`, the child's head as created, given its keys by
    /// `inheriting` if any: returns the child's head as the fork left it. The child's head created
    /// from `start` ([`Start::Create`]), or gone on from as a read of it found it
    /// ([`resume_fork`]); begun again if `start` says so, a making before it perhaps stopped
    /// after referring ([`Referred`]).
    #[allow(clippy::too_many_arguments)]
    async fn fork_version_from(
        bucket: &impl Bucket,
        (child, version, origin, mut head): (CellId, u64, Origin, Head),
        mut inheriting: Option<&mut crate::keys::Inheriting>,
        keys: Parents<'_>,
        checkpoint: CheckpointHint<'_>,
        (start, begun_again): (Start<Read>, bool),
    ) -> Result<Read, Error> {
        let owner = head.owner;
        failpoint!("version::record");
        // cladefs: BUGGIFY (board 14567, doc-24): the record made long after its caller looked the
        // version up, as a slow network or a paused process makes it, so that the version is
        // dropped, and a pass of the collector deletes what it alone kept, before the child's
        // record lands (the rule `forks_check_versions` exists for it).
        #[cfg(feature = "full")]
        if crate::buggify!(0.3) {
            crate::buggify::hold(FORK_HOLD).await;
        }
        // cladefs: before creating a child head (which would embed parent DEKs wrapped under the
        // child's KEK), verify that a cross-tenant fork targets an existing, unshredded, shared
        // version (TASK-544, board 2484). Same-tenant forks still write `Made::Forking` before reading
        // the parent head so they linearize with concurrent `drop_versions` (doc-18); `finish_fork`
        // re-checks after the head and reference land.
        let crosses = layout::crosses(origin.parent, child.tenant);
        if crosses {
            // cladefs: a trusted read (doc-33): a late share of a writer taken over, never
            // counted, authorises no child of another tenant's.
            let parent = crate::states::trusted_waiting(bucket, origin.parent).await?;
            if parent.as_ref().is_some_and(|head| head.shredded) {
                return Err(crate::keys::shredded(origin.parent));
            }
            let named = parent
                .as_ref()
                .and_then(|head| head.version(version))
                .filter(|named| named.at == origin.at && named.epoch == origin.epoch);
            if rules().forks_check_versions && named.is_none() {
                return Err(Error::Deleted);
            }
            if !named.is_some_and(|named| named.shared) {
                return Err(Error::NotShared(origin.parent));
            }
        }
        check_child_writable(bucket, child, Some(origin)).await?;
        // The child's head, with its keys, before anything of the fork is made: a refusal of them
        // makes nothing (board 14744).
        if let Some(inheriting) = &inheriting {
            let given = inheriting.spend()?;
            head.keks.extend(given.kek);
            (head.deks, head.inherited) = given.deks.unwrap_or_default();
        }
        let refers = rules().references && rules().clones_refer_first;
        // Without the rule, as a test shows it needed: the reference before the head.
        let refers_first = refers && !rules().clones_record_first;
        let mut referred = None;
        if refers_first {
            // Before the head, as the rule's absence has it: no head read yet says if again.
            referred = Some(refer(bucket, origin, child, owner, false).await?);
            failpoint!("version::referred");
        }
        // A head found that refused the fork.
        let mut refused = None;
        // Begun again, or the child's head found being made, ours: a making before this one's may
        // have referred.
        let mut again = begun_again;
        // The KEKs of the child's head as the fork leaves it: its own write's, or, resumed, an
        // earlier attempt's, made under another KEK of the pool's (board 14773).
        let mut left_keks = Vec::new();
        let making = change_leaving(bucket, child, start, |found| match found {
            None => {
                left_keks.clone_from(&head.keks);
                Ok(Step::Write(head.clone(), true))
            }
            // Another's, deleted or not: its ID taken, as a read of the head before found.
            Some(found) if !found.is_child_of(head.owner) => {
                refused = Some(found);
                Err(Error::IdTaken(child))
            }
            // Ours, given up on, its version dropped.
            Some(found) if found.deleted() => {
                refused = Some(found);
                Err(Error::Deleted)
            }
            Some(found) => {
                left_keks.clone_from(&found.keks);
                let forking = found.forking().is_some();
                again |= forking;
                Ok(Step::Stop(forking))
            }
        })
        .await;
        if let Some(found) = refused.filter(|_| refers_first) {
            take_back(bucket, origin, child, &found).await?;
        }
        let (making, left) = making?;
        if let Some(inheriting) = inheriting.as_deref_mut() {
            inheriting.left(&left_keks);
        }
        let mut left = left;
        if making {
            failpoint!("version::recorded");
            // cladefs: BUGGIFY (board 17659): the rest of the fork long after its child's head
            // landed being made, as its parent's take mid-way holds a local fork's (board 17464),
            // so that its host's death, or a drain that times out on it, lands with its child's
            // head being made: the child's next opening, on its host's next daemon, finishes it.
            #[cfg(feature = "full")]
            if crate::buggify!(0.3) {
                crate::buggify::hold(FORK_HOLD).await;
            }
            if refers && !refers_first {
                referred = Some(refer(bucket, origin, child, owner, again).await?);
                failpoint!("version::referred");
            }
            let start = Start::Found(left);
            left = finish_fork(bucket, child, version, origin, keys, start, referred, checkpoint)
                .await?;
        }
        // Without the rule, as a test shows it needed: once made.
        if rules().references && !rules().clones_refer_first {
            refer(bucket, origin, child, owner, again).await?;
        }
        Ok(left)
    }

    /// The fork being made of the version `version`, of `origin`, to `child`, made, the child's head's
    /// update starting from `start`: the head as its create left it, a read less, its update
    /// conditional on that version as on one a read found, so that its deletion or its giving up since
    /// makes it read the head anew. The version's cell's head read first, and for a child of another
    /// cell, the cell's checkpoint at the version made, sealed under `keys` (TASK-476).
    ///
    /// cladefs: having `referred`, what leaves the parent's bucket, after the head's read
    /// ([`leave_parents`]).
    #[allow(clippy::too_many_arguments)]
    async fn finish_fork(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        keys: Parents<'_>,
        start: Start<Read>,
        referred: Option<Referred>,
        checkpoint: CheckpointHint<'_>,
    ) -> Result<Read, Error> {
        let cell = origin.parent;
        // Into another tenant's cell, a version of the default tenant's, or one shared.
        let crosses = layout::crosses(cell, child.tenant);
        let mut parent_head = None;
        // A protected reader can keep the bytes available even after an
        // invalid fork. Record the trusted observation in simulation so we
        // can also check the permission to make the child at publication.
        #[cfg(madsim)]
        let mut authorized = false;
        if rules().forks_check_versions || crosses || cfg!(madsim) {
            // cladefs: a trusted read (doc-33): the version named by the cell's history, not by a
            // late state of a writer taken over.
            let head = crate::states::trusted_waiting(bucket, cell).await?;
            // cladefs: a shredded cell's versions can never be forked into new cells, even on a host
            // that was never told of the shred (TASK-545, board 2486, board 2704).
            if head.as_ref().is_some_and(|head| head.shredded) {
                return Err(crate::keys::shredded(cell));
            }
            let named = head.as_ref().and_then(|head| head.version(version));
            let named = named.filter(|named| named.at == origin.at && named.epoch == origin.epoch);
            if rules().forks_check_versions && named.is_none() {
                return Err(Error::Deleted);
            }
            if crosses && !named.is_some_and(|named| named.shared) {
                return Err(Error::NotShared(cell));
            }
            #[cfg(madsim)]
            {
                authorized = named.is_some();
            }
            parent_head = head;
        }
        if let Some(referred) = referred {
            leave_parents(bucket, origin, version, child, referred).await?;
        }
        if cell != child
            && !(matches!(checkpoint, CheckpointHint::Confirmed) && parent_head.is_some())
        {
            let known_state = match checkpoint {
                CheckpointHint::State(state) => Some(state),
                CheckpointHint::Ensure | CheckpointHint::Confirmed => None,
            };
            match recovery::checkpoint_at_with(
                bucket,
                cell,
                origin.at,
                keys,
                parent_head.as_ref(),
                known_state,
            )
            .await
            {
                Ok(()) => {}
                // cladefs: given up on meanwhile ([`abandon`]), its maker slow, and its version
                // dropped: nothing keeps what it would read, which the collector may have deleted
                // since, its cell's writer relocating out of it (doc-27). Failed as the fork given up
                // on is, not as the version's state lost.
                // Only so: given up on, and its version no longer named, else what it reads is kept
                // (the verifying review of d33a6c360).
                Err(lost @ Error::Lost(_)) => {
                    let given_up =
                        head::get(bucket, child).await?.is_none_or(|head| head.deleted());
                    let parent = crate::states::trusted_waiting(bucket, cell).await?;
                    let named = parent.as_ref().and_then(|head| head.version(version)).is_some();
                    return Err(if given_up && !named { Error::Deleted } else { lost });
                }
                Err(error) => return Err(error),
            }
        }
        failpoint!("version::checked");
        // cladefs: the keys its parent's record gives its epochs, as read for the version, which
        // the child's names, so that its recovery reads nothing of its parent's but the version's
        // checkpoint (doc-33, Keys; hotbed question 694). Read none (rules off), none known: its
        // recovery tries either layout's key.
        let origin_paths = parent_head.as_ref().map(|head| head.paths);
        let parent_kind = parent_head.as_ref().and_then(|head| head.kind);
        // Conditional, against its being deleted, or given up on ([`abandon`]). A head's bytes
        // repeat only for the same change, which is then made.
        let (made, left) = change_leaving(bucket, child, start, |found| match found {
            None => Err(Error::NoCell),
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found @ Head { made: Made::Forking { origin, .. }, .. }) => {
                let kind = found.kind.or(parent_kind);
                let clone = Head { made: Made::Clone(origin), origin_paths, kind, ..found };
                Ok(Step::Write(clone, true))
            }
            Some(_) => Ok(Step::Stop(false)),
        })
        .await?;
        if made {
            #[cfg(madsim)]
            if !authorized {
                crate::buggify::violated(|| {
                    format!("{child} made from dropped version {version} of {cell}")
                });
            }
            failpoint!("version::made");
        }
        Ok(left)
    }
}

#[cfg(feature = "full")]
pub use full_ops::{
    CheckpointHint, Decommissioned, EphemeralHost, PromoteKeys, Promoted, check_child_writable,
    create_ephemeral, decommission, delete_ephemeral, ephemeral_buckets, ephemeral_hosts,
    ephemeral_references, fork_ephemeral, fork_ephemeral_with, fork_version, fork_version_keyed,
    fork_version_keyed_with, place_token, promote_ephemeral, unrefer_ephemeral,
};

/// Gives up on `child`, a fork being made of a version that was deleted ([`Made::Forking`]), so
/// that nothing keeps what it names, unless the fork was made first: returns its head as it then
/// stands. Its fork, which fails then, wrote nothing: a cell that holds nothing and that nothing
/// relies on, what it names perhaps gone, which recovering it would stop the collector on.
pub(crate) async fn abandon(bucket: &impl Bucket, child: CellId) -> Result<Head, Error> {
    change(bucket, child, Start::Read, |found| match found {
        None => Err(Error::NoCell),
        Some(found) if found.deleted() || found.forking().is_none() => Ok(Step::Stop(found)),
        Some(found) => {
            let holder = found.holder;
            let abandoned = ended(found, holder);
            Ok(Step::Write(abandoned.clone(), abandoned))
        }
    })
    .await
}

/// Ends `cell`'s ephemeral or unpromoted-promotion head conditional on the exact pre-check
/// `version` observed before consulting `decommissioned`, using `resolving: true` so a dead
/// pending `transfer` (whose source and target are both decommissioned) can also be cleared.
/// Returns `Ok(None)` if `<cell>head` changed concurrently (caller must re-read).
pub(crate) async fn abandon_ephemeral_at(
    bucket: &impl Bucket,
    cell: CellId,
    observed: &Head,
    version: &bucket::Version,
) -> Result<Option<Head>, Error> {
    let found = head::Read::from_observed(version.clone(), observed.clone());
    let abandoned = ended(observed.clone(), observed.holder);
    Ok(head::abandon_record(bucket, cell, &found, abandoned).await?.map(|held| held.head))
}

/// Preview of `ended(head)` for dry-run collector surveys (`Writes::None`).
pub(crate) fn ended_ephemeral_preview(head: &Head) -> Head {
    ended(head.clone(), head.holder)
}

/// `head`, ended: its final epoch, which no writer takes, as `holder` ended it. What it names, it
/// keeps: the head the collector recovers the cell from, which nothing swaps after, so that every
/// deletion of the cell finds the same forks (TASK-183); but its versions, which go with the cell
/// (doc-18, TASK-476), and for a `Made::Forking` head that never became a clone, its DEKs and
/// inherited DEKs (TASK-544, board 2484).
fn ended(mut head: Head, holder: u64) -> Head {
    let unuploaded_ephemeral = head.promoting.is_some() || head.ephemeral_owner.is_some();
    if unuploaded_ephemeral && let crate::record::Made::Clone(origin) = head.made {
        head.made = crate::record::Made::Forking { origin, version: 0 };
    }
    let (deks, inherited) = match head.forking() {
        Some(_) => (Vec::new(), Vec::new()),
        None => (head.deks, head.inherited),
    };
    Head {
        epoch: Head::FINAL,
        holder,
        token: u64::MAX,
        versions: Vec::new(),
        deks,
        inherited,
        promoting: None,
        ephemeral_owner: None,
        transfer: None,
        wal: None,
        ..head
    }
}

/// Deletes `cell`, as `holder`, of the placement whose fencing token is `token`: one swap of its
/// head to its final epoch, which no writer takes again, the one it has stopping at its next swap,
/// and the collector reclaims what no other cell inherited from it. Deleting it again does
/// nothing, though the collector reclaimed that since. A cell with no head, a fork's child before
/// its head or no cell, gets one deleted from the first ([`Made::Own`]), its owner the deletion's,
/// which no other's is. Fails for a cell a later placement took, whose token is higher
/// ([`Error::Stale`]), leaving it as it was: a placement cut off deletes no cell from under the one
/// after it (TASK-45.1).
#[cfg(feature = "full")]
pub async fn delete(
    bucket: &impl Bucket,
    cell: CellId,
    holder: u64,
    token: u64,
) -> Result<(), Error> {
    let none = ended(Head::of(Made::Own, holder), holder);
    delete_if(bucket, cell, (holder, token), none, |_| true).await.map(drop)
}

/// cladefs: operator force-deletion of `cell` (used by `cladefs-gc --delete-cell`, board 15127,
/// review 243 finding 1273): bypasses fencing-token and `Head::promoting` guards so stranded
/// standalone staged heads (`promoting == Some(0)` after local disk loss) can always be explicitly
/// reaped.
#[cfg(feature = "full")]
pub async fn force_delete(bucket: &impl Bucket, cell: CellId, holder: u64) -> Result<(), Error> {
    let none = ended(Head::of(Made::Own, holder), holder);
    change(bucket, cell, Start::Read, |found| match found {
        None => Ok(Step::Write(none.clone(), ())),
        Some(found) if found.deleted() => Ok(Step::Stop(())),
        Some(found) => Ok(Step::Write(ended(found, holder), ())),
    })
    .await?;
    failpoint!("lifecycle::head_ended");
    Ok(())
}

/// Expected bucket head state an abandoned unmade directory is permitted to retire via
/// [`delete_unmade_child`] (board 15718, review 439 #2793, review 444 #2812/#2813).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmadeHead {
    /// Newly minted root or forked child whose creator published an untaken head (`epoch == 0`)
    /// and has not yet taken it: refuses any head taken by any writer (`epoch > 0`), committed to
    /// (`end > 0`), checkpointed, versioned, or using Fast WAL.
    Untaken,
    /// Newly created head (root or fork) that is either still untaken (`epoch == 0, end == 0`) or
    /// taken solely by this creator's pre-persisted `holder` (`epoch == 1, head.holder == holder`),
    /// refusing any head taken by another writer even under the same host fencing token (review
    /// 439 #2793, review 444 #2812/#2813).
    OwnedBy { holder: u64 },
}

fn unmade_head_matches(found: &Head, expected: UnmadeHead) -> bool {
    let untaken = found.epoch == 0
        && found.end == 0
        && found.checkpoint.is_none()
        && found.versions.is_empty()
        && found.fast_wal.is_none()
        && found.wal.is_none();
    match expected {
        UnmadeHead::Untaken => untaken,
        UnmadeHead::OwnedBy { holder } => {
            untaken
                || (holder != 0
                    && found.epoch == 1
                    && found.holder == holder
                    && found.versions.is_empty())
        }
    }
}

/// cladefs: ends an unmade newly-minted/forked bucket child's head if it currently exists, is live,
/// and still matches `expected`, returning `true` if this call transitioned it to deleted
/// (`Head::FINAL`). Never creates a head for a missing cell and — unlike [`delete_existing`]
/// (which is used for tenant reaping) — refuses heads with `promoting.is_some()` or heads taken by
/// another writer (`!unmade_head_matches`) with [`Error::Stale`] (board 15718, review 439 #2793).
pub async fn delete_unmade_child(
    bucket: &impl Bucket,
    cell: CellId,
    holder: u64,
    token: u64,
    expected: UnmadeHead,
) -> Result<bool, Error> {
    let deleted = change(bucket, cell, Start::Read, |found| match found {
        None => Ok(Step::Stop(false)),
        Some(found) if found.deleted() => Ok(Step::Stop(false)),
        Some(found) if found.promoting.is_some() || found.ephemeral_owner.is_some() => {
            Err(Error::Stale)
        }
        Some(found) if rules().delete_tokens && found.token > token => Err(Error::Stale),
        Some(found) if !unmade_head_matches(&found, expected) => Err(Error::Stale),
        Some(found) => Ok(Step::Write(ended(found, holder), true)),
    })
    .await?;
    if deleted {
        failpoint!("lifecycle::head_ended");
    }
    Ok(deleted)
}

/// cladefs: ends `cell`'s head if it currently exists and is live, returning `true` if this call
/// transitioned it to deleted (`Head::FINAL`). Never creates a head for a missing cell (board
/// 8511), making it safe for collector-driven tenant reaping and `--delete-tenant`.
pub async fn delete_existing(
    bucket: &impl Bucket,
    cell: CellId,
    holder: u64,
    token: u64,
) -> Result<bool, Error> {
    let deleted = change(bucket, cell, Start::Read, |found| match found {
        None => Ok(Step::Stop(false)),
        Some(found) if found.deleted() => Ok(Step::Stop(false)),
        Some(found) if rules().delete_tokens && found.token > token => Err(Error::Stale),
        Some(found) => Ok(Step::Write(ended(found, holder), true)),
    })
    .await?;
    if deleted {
        failpoint!("lifecycle::head_ended");
    }
    Ok(deleted)
}

/// Deletes `cell` as [`delete`] does, if `ours` says its head is one to delete, one with none
/// getting `none`, ended: returns whether it is deleted, now or before, whoever's; `false` for a
/// head left as it is.
#[cfg(feature = "full")]
async fn delete_if(
    bucket: &impl Bucket,
    cell: CellId,
    (holder, token): (u64, u64),
    none: Head,
    ours: impl Fn(&Head) -> bool,
) -> Result<bool, Error> {
    // The record alone read: what decides, and what the CAS writes (doc-33, Cells made off the
    // bucket path: "DeleteCell is one CAS"), a closed cell's deletion two round trips.
    let deleted = change(bucket, cell, Start::ReadRecord, |found| match found {
        None => Ok(Step::Write(none.clone(), true)),
        Some(found) if found.deleted() => Ok(Step::Stop(true)),
        Some(found) if !ours(&found) => Ok(Step::Stop(false)),
        Some(found) if found.promoting.is_some() || found.ephemeral_owner.is_some() => {
            Err(Error::Stale)
        }
        Some(found) if rules().delete_tokens && found.token > token => Err(Error::Stale),
        Some(found) => Ok(Step::Write(ended(found, holder), true)),
    })
    .await?;
    failpoint!("lifecycle::head_ended");
    Ok(deleted)
}

/// Deletes `child`, the child of a fork of a version, as [`delete`] does, but only if its cell is
/// the one the fork made: its head names the fork's `owner`, or it has none yet, which gets one
/// deleted from the first, for good, so that a create of its head landing late, a dead host's,
/// finds it so. A cell of another's, whose ID the child was given, is left as it is (TASK-79.82);
/// so is a cell deleted already, whoever's. Returns whether the fork's cell is gone, deleted now
/// or before: `false` for another's.
#[cfg(feature = "full")]
pub async fn delete_fork(
    bucket: &impl Bucket,
    child: CellId,
    owner: u64,
    (holder, token): (u64, u64),
) -> Result<bool, Error> {
    let ours = |found: &Head| found.is_child_of(owner);
    let none = ended(Head::of(Made::Own, owner), holder);
    delete_if(bucket, child, (holder, token), none, ours).await
}
#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::object_bucket::ObjectBucket;
    use crate::routed::{Resolve, RoutedBucket};
    use formats::gates::{
        CURRENT_REMOVED_FXFS, CURRENT_STORAGE, GateError, Gates, OLDEST_WRITABLE_STORAGE,
    };
    use futures::executor::block_on;
    use std::sync::Arc;

    /// Minimal resolver simulating a parent bucket (bucket 1) that was unreachable at boot so
    /// boot's check never saw it and it is first resolved on demand when forking or promoting.
    struct ParentResolver(Arc<ObjectBucket>);

    impl Resolve<ObjectBucket> for ParentResolver {
        fn open<'a>(
            &'a self,
            _: &'a ObjectBucket,
            number: u16,
        ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, Error>> {
            assert_eq!(number, 1, "unexpected bucket number {number}");
            let parent = self.0.clone();
            Box::pin(async move {
                crate::gates::load_once_for_host(&*parent, parent.ratchet()).await?;
                Ok(parent)
            })
        }

        fn loads_gates(&self) -> bool {
            true
        }
    }

    /// Sets up `parent` (bucket 1, storage `below` — below floor) with a live parent cell that has
    /// a version at `(at = 1, epoch = 1)`, and `home` (bucket 2, storage `home_storage`) routed to
    /// `parent` on demand. Returns `(routed_home, parent_raw, ring, origin)`.
    async fn home_routed_to_below_floor_parent(
        home_storage: u32,
    ) -> (RoutedBucket<ObjectBucket>, Arc<ObjectBucket>, Arc<crate::keys::Ring>, Origin) {
        let below = OLDEST_WRITABLE_STORAGE - 1;
        let parent =
            Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));
        let home = Arc::new(ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""));

        // Format bucket 1 and bucket 2 in the registry, create a parent cell with a version, then
        // pin bucket 1's stored metadata to `below` and bucket 2's to `home_storage` as if bucket
        // 1 stayed below the write floor and was unreachable at boot.
        crate::identity::format(&*parent, &crate::identity::Details::default()).await.unwrap();
        crate::identity::add(
            &*parent,
            &crate::identity::Details::default(),
            &*home,
            crate::identity::Details::default(),
        )
        .await
        .unwrap();

        let parent_cell = layout::test_cell((1u64 << 48) | 1);
        create(&*parent, parent_cell, 100).await.unwrap();
        let found = head::read(&*parent, parent_cell).await.unwrap();
        let held = head::take(
            &*parent,
            parent_cell,
            found,
            &head::Taking {
                holder: 10,
                token: 1,
                kind: Some(crate::cell::Kind::Disk),
                ..head::Taking::default()
            },
        )
        .await
        .unwrap();
        let ring = crate::keys::Ring::writing_under(
            parent_cell,
            extent_keys::Secret::from_bytes(&[7u8; 32]),
        );
        let writer =
            crate::writer::Writer::holding(parent.clone(), parent_cell, held, None, ring.clone())
                .await
                .unwrap();
        let ext = extent_device::ExtentId::new(parent_cell.id, 1);
        let builder = crate::batch::SegmentBuilder::from(crate::batch::Commit {
            tag: 1,
            extents: vec![(ext, b"parent-v1".to_vec())],
            ..crate::batch::Commit::default()
        });
        let seg = builder
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut writer.chain())
            .frame_as(writer.keys().encrypting(), writer.framing());
        let at = writer.add_segment(seg).unwrap();
        writer.upload(at).await.unwrap();
        writer.acknowledge().await.unwrap();
        writer.state_now().await.unwrap();

        // Overwrite stored metadata in parent -> `below`, home -> `home_storage`.
        let parent_gates = Gates { storage: below, removed_fxfs: CURRENT_REMOVED_FXFS };
        let parent_meta = crate::metadata::Metadata::new(
            parent_gates,
            (formats::gates::OLDEST_STORAGE..=below).collect(),
        );
        bucket::overwrite(&*parent, layout::METADATA, parent_meta.encode().into()).await.unwrap();
        parent.ratchet().load(parent_gates).unwrap();

        let home_gates = Gates { storage: home_storage, removed_fxfs: CURRENT_REMOVED_FXFS };
        let home_meta = crate::metadata::Metadata::new(
            home_gates,
            (formats::gates::OLDEST_STORAGE..=home_storage).collect(),
        );
        bucket::overwrite(&*home, layout::METADATA, home_meta.encode().into()).await.unwrap();
        home.ratchet().load(home_gates).unwrap();

        let routed = RoutedBucket::new(home, Arc::new(ParentResolver(parent.clone())));
        let version = writer.versions()[0];
        let origin = Origin { parent: parent_cell, at: version.at, epoch: version.epoch };
        (routed, parent, ring, origin)
    }

    async fn object_keys(bucket: &ObjectBucket) -> Vec<String> {
        let mut keys: Vec<String> =
            bucket.list("").await.unwrap().into_iter().map(|m| m.key).collect();
        keys.sort();
        keys
    }

    #[test]
    fn fork_version_refuses_parent_bucket_below_write_floor_without_writing() {
        block_on(async {
            let (routed, parent, ring, origin) =
                home_routed_to_below_floor_parent(OLDEST_WRITABLE_STORAGE).await;
            let before = object_keys(&parent).await;
            let home_before = object_keys(&routed.own()).await;
            let child = layout::test_cell((2u64 << 48) | 1);
            let err = fork_version(&routed, child, 1, origin, 200, Parents::Held(&ring))
                .await
                .expect_err("fork against parent below write floor must refuse");
            assert!(
                matches!(
                    err,
                    Error::Gates(GateError::BelowWriteFloor { gated, floor })
                        if gated == OLDEST_WRITABLE_STORAGE - 1 && floor == OLDEST_WRITABLE_STORAGE
                ),
                "expected BelowWriteFloor, got {err:?}"
            );
            assert_eq!(
                object_keys(&parent).await,
                before,
                "refused fork must write nothing into the parent bucket"
            );
            assert_eq!(
                object_keys(&routed.own()).await,
                home_before,
                "refused fork must write nothing into the child's bucket either"
            );
        });
    }

    #[test]
    fn fork_ephemeral_refuses_parent_bucket_below_write_floor_without_writing() {
        block_on(async {
            let (routed, parent, ring, origin) =
                home_routed_to_below_floor_parent(CURRENT_STORAGE).await;
            let before = object_keys(&parent).await;
            let home_before = object_keys(&routed.own()).await;
            let child = layout::test_cell((2u64 << 48) | 2);
            let err = fork_ephemeral(
                &routed,
                child,
                1,
                origin,
                200,
                crate::cell::Kind::Disk,
                (42, Parents::Held(&ring)),
            )
            .await
            .expect_err("ephemeral fork against parent below write floor must refuse");
            assert!(
                matches!(
                    err,
                    Error::Gates(GateError::BelowWriteFloor { gated, floor })
                        if gated == OLDEST_WRITABLE_STORAGE - 1 && floor == OLDEST_WRITABLE_STORAGE
                ),
                "expected BelowWriteFloor, got {err:?}"
            );
            assert_eq!(
                object_keys(&parent).await,
                before,
                "refused ephemeral fork must write nothing into the parent bucket"
            );
            assert_eq!(
                object_keys(&routed.own()).await,
                home_before,
                "refused ephemeral fork must write nothing into the child's bucket either"
            );
        });
    }

    #[test]
    fn promote_ephemeral_refuses_child_bucket_below_floor_and_before_v11() {
        block_on(async {
            let (routed_below, parent_below, _ring, origin) =
                home_routed_to_below_floor_parent(OLDEST_WRITABLE_STORAGE - 1).await;
            let before = object_keys(&parent_below).await;
            let home_before = object_keys(&routed_below.own()).await;
            let child = layout::test_cell((2u64 << 48) | 3);
            let keys =
                PromoteKeys { owner: 300, kek: None, deks: Vec::new(), inherited: Vec::new() };
            let err = promote_ephemeral(
                &routed_below,
                child,
                crate::cell::Kind::Disk,
                Some(origin),
                42,
                &keys,
            )
            .await
            .expect_err("promotion in child bucket below write floor must refuse");
            assert!(
                matches!(
                    err,
                    Error::Gates(GateError::BelowWriteFloor { gated, floor })
                        if gated == OLDEST_WRITABLE_STORAGE - 1 && floor == OLDEST_WRITABLE_STORAGE
                ),
                "expected BelowWriteFloor, got {err:?}"
            );
            assert_eq!(object_keys(&parent_below).await, before);
            assert_eq!(object_keys(&routed_below.own()).await, home_before);

            let (routed_floor, parent_floor, _ring, origin_floor) =
                home_routed_to_below_floor_parent(OLDEST_WRITABLE_STORAGE).await;
            let before_floor = object_keys(&parent_floor).await;
            let home_before_floor = object_keys(&routed_floor.own()).await;
            let err = promote_ephemeral(
                &routed_floor,
                child,
                crate::cell::Kind::Disk,
                Some(origin_floor),
                42,
                &keys,
            )
            .await
            .expect_err("promotion in child bucket at storage 10 must be FormatGated for v11");
            assert!(
                matches!(
                    err,
                    Error::FormatGated {
                        family: "storage",
                        needed: layout::STORAGE_EPHEMERAL_HEAD,
                        gated,
                    } if gated == OLDEST_WRITABLE_STORAGE
                ),
                "expected FormatGated for STORAGE_EPHEMERAL_HEAD, got {err:?}"
            );
            assert_eq!(object_keys(&parent_floor).await, before_floor);
            assert_eq!(object_keys(&routed_floor.own()).await, home_before_floor);
        });
    }
}
