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
#[cfg(any(feature = "full", feature = "wasm-client"))]
use crate::layout::Origin;
use crate::layout::{self, CellId, Head};
#[cfg(any(feature = "full", feature = "wasm-client"))]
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
#[cfg(any(feature = "full", feature = "wasm-client"))]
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

/// cladefs: creates `child` as a fork of `origin` (`parent`'s `version` at segment `at` / `epoch`)
/// using pre-built `keks`, `deks`, `inherited` DEKs, and `kind` (for `wasm-client` browser/Worker
/// callers that wrap keys via a remote KMS proxy; board 15939, review 514 #3254).
///
/// Follows the native pending-fork protocol:
/// 1. For cross-tenant forks (`layout::crosses`), verifies `origin.parent` is not shredded and
///    names `version` at `(origin.at, origin.epoch)` with `shared == true` before writing keys.
/// 2. Creates `child`'s head in `Made::Forking { origin, version }` (failing with `Error::IdTaken`
///    without leaving an orphan reference if another cell occupies `child`).
/// 3. Writes the clone reference `layout::reference(origin.parent, origin.at, child)`.
/// 4. Re-reads `origin.parent`'s head AFTER the reference lands and re-verifies that `version`
///    still exists at `(origin.at, origin.epoch)`, is unshredded/undeleted, and (if cross-tenant)
///    still `shared == true`. On refusal, deletes the pending `Forking` head and retires the
///    reference.
/// 5. Transitions `child`'s head from `Made::Forking` to `Made::Clone(origin)` via CAS.
#[cfg(any(feature = "full", feature = "wasm-client"))]
#[allow(clippy::too_many_arguments)]
pub async fn create_fork_head(
    bucket: &impl Bucket,
    origin: Origin,
    version: u64,
    child: CellId,
    owner: u64,
    kind: crate::cell::Kind,
    keks: Vec<crate::keys::Kek>,
    deks: Vec<crate::keys::Dek>,
    inherited: Vec<crate::keys::InheritedDek>,
) -> Result<Head, Error> {
    let crosses = layout::crosses(origin.parent, child.tenant);
    let check_parent = |parent: Option<&Head>| -> Result<(), Error> {
        let Some(p) = parent else {
            return Err(Error::Deleted);
        };
        if p.shredded {
            return Err(Error::Kms(format!("cell {} was shredded", origin.parent)));
        }
        if p.deleted() {
            return Err(Error::Deleted);
        }
        let named = p.version(version).filter(|v| v.at == origin.at && v.epoch == origin.epoch);
        if rules().forks_check_versions && named.is_none() {
            return Err(Error::Deleted);
        }
        if crosses && !named.is_some_and(|v| v.shared) {
            return Err(Error::NotShared(origin.parent));
        }
        Ok(())
    };

    // cladefs: read trusted (doc-33, Readers): of a parent of 39, a late state of a writer taken
    // over, never counted, may name a version or a share its cell no longer has (review 706).
    if crosses {
        let parent = crate::states::trusted_waiting(bucket, origin.parent).await?;
        check_parent(parent.as_ref())?;
    }

    let made = match rules().forks_pending {
        true => Made::Forking { origin, version },
        false => Made::Clone(origin),
    };
    let mut initial = Head::of(made, owner);
    initial.kind = Some(kind);
    initial.keks = keks;
    initial.deks = deks;
    initial.inherited = inherited;

    let (making, left) = change_leaving(bucket, child, Start::Create, |found| match found {
        None => Ok(Step::Write(initial.clone(), true)),
        Some(found) if !found.is_child_of(owner) => Err(Error::IdTaken(child)),
        Some(found) if found.deleted() => Err(Error::Deleted),
        Some(found) => Ok(Step::Stop(found.forking().is_some())),
    })
    .await?;

    if !making {
        return left.head()?.ok_or(Error::NoCell);
    }

    let ref_key = layout::reference(origin.parent, origin.at, child);
    let mut ref_written = false;
    let ref_err: Option<Error> = if rules().references {
        match bucket.storage_for(origin.parent).await {
            Ok(storage) => {
                let format = layout::format_for_storage(storage);
                let bytes = layout::encode(&layout::Reference::of_format(owner, format));
                match bucket::create(bucket, &ref_key, bytes).await {
                    Ok(_) => {
                        ref_written = true;
                        None
                    }
                    Err(err) => Some(err.into()),
                }
            }
            Err(err) => Some(err),
        }
    } else {
        None
    };

    // Re-read parent head AFTER the reference is durable to linearize with concurrent
    // drop_versions / unshare / delete / shred (or abandon cleanly if reference creation itself
    // failed so `child` is never left stranded in `Made::Forking`; review 522 #3343).
    // cladefs: and the keys its epochs have, which the child's record names (doc-33, Keys).
    let mut origin_paths = None;
    let refused = match ref_err {
        Some(err) => Some(err),
        None => match crate::states::trusted_waiting(bucket, origin.parent).await {
            Ok(parent) => {
                origin_paths = parent.as_ref().map(|parent| parent.paths);
                check_parent(parent.as_ref()).err()
            }
            Err(err) => Some(err),
        },
    };
    if let Some(err) = refused {
        // Abandon the Forking head; retire the reference ONLY when abandonment confirms the child
        // is deleted (NEVER when a concurrent retry already finalized `Made::Clone` or when the
        // abandonment CAS itself fails; review 533 #3422).
        let abandoned = change(bucket, child, Start::Found(left), |found| match found {
            Some(h) if !h.deleted() && h.forking().is_some() => Ok(Step::Write(
                Head { epoch: Head::FINAL, holder: 0, token: u64::MAX, versions: Vec::new(), ..h },
                true,
            )),
            Some(h) if h.deleted() => Ok(Step::Stop(true)),
            _ => Ok(Step::Stop(false)),
        })
        .await;
        if ref_written && rules().references && matches!(abandoned, Ok(true)) {
            // Best-effort cleanup of the confirmed-abandoned fork's reference; GC reaps any remnant.
            let _ = retire_one(bucket, &ref_key).await;
        }
        return Err(err);
    }

    // Promote Forking -> Clone atomically via CAS.
    let (_, final_head) = change_leaving(bucket, child, Start::Found(left), |found| match found {
        Some(h) if h.deleted() => Err(Error::Deleted),
        Some(mut h) if h.forking().is_some() => {
            h.made = Made::Clone(origin);
            h.origin_paths = origin_paths;
            Ok(Step::Write(h, ()))
        }
        Some(_) => Ok(Step::Stop(())),
        None => Err(Error::NoCell),
    })
    .await?;

    final_head.head()?.ok_or(Error::NoCell)
}

/// cladefs: writes the reference of the fork of `origin` to `child`, whose owner is `owner`, under
/// the parent's cell ([`layout::reference`], TASK-395.3): create-only, its bytes the fork's alone
/// ([`layout::Reference`]), so that every writer of it, and a write landed though its answer was
/// lost, writes the same. One there already stands, whatever its bytes: a pass keeps by its key.
///
/// cladefs: in the child's bucket, if the version's mirror is marked there; else in the parent's
/// (doc-23, Forks; TASK-633.8). Where it went.
#[cfg(feature = "full")]
async fn refer(
    bucket: &impl Bucket,
    origin: Origin,
    child: CellId,
    owner: u64,
) -> Result<Referred, Error> {
    let key = layout::reference(origin.parent, origin.at, child);
    if let Some(here) = bucket.mirrors()
        && here.marked(origin.parent, origin.at).await?
    {
        let format = layout::format_for_storage(bucket.ratchet().storage());
        let bytes = layout::encode(&layout::Reference::of_format(owner, format));
        here.create(&key, bytes).await?;
        return Ok(Referred { owner, here: true });
    }
    // A fork stopped here read no marker, and refers in the parent's bucket once it goes on, its
    // version's mirror marked meanwhile or not (a test's). Encode using the parent bucket's own
    // storage gate rather than home's (board 15151).
    failpoint!("version::unmarked");
    let format = layout::format_for_storage(bucket.storage_for(origin.parent).await?);
    let bytes = layout::encode(&layout::Reference::of_format(owner, format));
    bucket::create(bucket, &key, bytes).await?;
    Ok(Referred { owner, here: false })
}

/// cladefs: writes the regular clone reference of `child` to `origin` directly in `origin.parent`'s
/// bucket (skipping any marked mirror in `child`'s bucket, board 14975 / review 231 finding 1172).
/// Used when promoting an ephemeral fork whose parent version may already be dropped: a concurrent
/// `collect_copy` pass in `child`'s bucket could already have listed a marked mirror as unreferenced
/// and delete its mirror hold + copy, whereas writing directly in `origin.parent`'s bucket shares
/// the same prefix as the live ephemeral reference so GC in the parent's bucket sees no gap.
#[cfg(feature = "full")]
async fn refer_in_parent(
    bucket: &impl Bucket,
    origin: Origin,
    child: CellId,
    owner: u64,
) -> Result<(), Error> {
    let key = layout::reference(origin.parent, origin.at, child);
    // Use `origin.parent`'s bucket gate rather than `child`'s home bucket gate so cross-bucket
    // promotion into a storage-2 child never writes a v36 reference into a storage-1 parent bucket
    // (board 15163, review 246 finding 1325).
    let storage = bucket.storage_for(origin.parent).await?;
    let format = layout::format_for_storage(storage);
    let bytes = layout::encode(&layout::Reference::of_format(owner, format));
    bucket::create(bucket, &key, bytes).await?;
    Ok(())
}

/// cladefs: where a fork's reference went ([`refer`]): `here`, in the child's bucket, its version's
/// mirror marked there; else in the parent's.
#[cfg(feature = "full")]
#[derive(Clone, Copy, Debug)]
struct Referred {
    owner: u64,
    here: bool,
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
/// A fork made again after one of its makings referred there and stopped, referring here this
/// time, leaves that reference there: a making begun again writes its head's bytes as the first
/// did, and can't tell it from its own write whose answer was lost. The mirror's hold keeps the
/// version there as long, and the child's deletion retires it.
#[cfg(feature = "full")]
async fn leave_parents(
    bucket: &impl Bucket,
    origin: Origin,
    version: u64,
    child: CellId,
    referred: Referred,
) -> Result<(), Error> {
    let Referred { owner, here: false } = referred else { return Ok(()) };
    let Some(here) = bucket.mirrors() else { return Ok(()) };
    if !here.marked(origin.parent, origin.at).await? {
        return Ok(());
    }
    let key = layout::reference(origin.parent, origin.at, child);
    let format = layout::format_for_storage(bucket.ratchet().storage());
    here.create(&key, layout::encode(&layout::Reference::of_format(owner, format))).await?;
    failpoint!("version::rechecked");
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
            marks.push((mark, layout::format_for_storage(storage)));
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
pub(crate) async fn retire_direct(
    bucket: &impl Bucket,
    keys: &[&str],
) -> Result<(), bucket::Refused> {
    if rules().retirements_marked {
        let format = layout::format_for_storage(bucket.ratchet().storage());
        let marks: Vec<String> = keys.iter().filter_map(|key| layout::retired_of(key)).collect();
        let marking: Vec<_> =
            marks.iter().map(|mark| mark_retired_as(bucket, mark, format)).collect();
        let marked: Vec<Result<(), bucket::Refused>> =
            futures::stream::iter(marking).buffer_unordered(MARKS_AT_ONCE).collect().await;
        marked.into_iter().collect::<Result<(), _>>()?;
    }
    bucket::delete_all(bucket, keys).await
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
#[cfg(any(feature = "full", feature = "wasm-client"))]
async fn retire_one(bucket: &impl Bucket, key: &str) -> Result<(), Error> {
    if rules().retirements_marked
        && let Some(mark) = layout::retired_of(key)
    {
        let storage = match layout::kind(key) {
            layout::Kind::Reference { parent, .. } => bucket.storage_for(parent).await?,
            _ => bucket.ratchet().storage(),
        };
        mark_retired_as(bucket, &mark, layout::format_for_storage(storage)).await?;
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
    /// TASK-698.3; specs/ephemeral): its reference's index entry, then its reference, written before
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
        /// origin.epoch)` in the bucket; once `head::get(parent)` confirms the version is still
        /// live at `(origin.at, origin.epoch)`, the collector retains that checkpoint, so no extra
        /// checkpoint probe is needed.
        Confirmed,
    }

    pub async fn fork_ephemeral(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        (incarnation, keys): (u64, Parents<'_>),
    ) -> Result<(), Error> {
        fork_ephemeral_with(
            bucket,
            child,
            version,
            origin,
            (incarnation, keys),
            CheckpointHint::Ensure,
        )
        .await
    }

    /// Like [`fork_ephemeral`], reusing the already-fetched parent head and optional
    /// [`CheckpointHint`] when ensuring the parent's version checkpoint (board 15702).
    pub async fn fork_ephemeral_with(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        (incarnation, keys): (u64, Parents<'_>),
        checkpoint: CheckpointHint<'_>,
    ) -> Result<(), Error> {
        refer_ephemeral(bucket, origin, incarnation, child).await?;
        failpoint!("ephemeral::referred");
        let cell = origin.parent;
        let crosses = layout::crosses(cell, child.tenant);
        let mut parent_head = None;
        let refused = match head::get(bucket, cell).await {
            Err(error) => Some(error),
            // cladefs: a shredded cell's versions can never be forked into new cells, ephemeral or
            // bucket-backed, even on a host not yet told of the shred (board 14739).
            Ok(Some(head)) if head.shredded => Some(crate::keys::shredded(cell)),
            Ok(head) => {
                let named = head.as_ref().and_then(|head| head.version(version));
                match named.filter(|named| named.at == origin.at && named.epoch == origin.epoch) {
                    None => Some(Error::Deleted),
                    Some(named) if crosses && !named.shared => Some(Error::NotShared(cell)),
                    Some(_) => {
                        parent_head = head;
                        None
                    }
                }
            }
        };
        let refused = match refused {
            None => check_fork_root_storage(bucket, child, version, origin, keys, checkpoint)
                .await
                .err(),
            refused => refused,
        };
        let refused = match refused {
            None => match checkpoint {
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
                CheckpointHint::Ensure | CheckpointHint::Confirmed => recovery::checkpoint_at_with(
                    bucket,
                    cell,
                    origin.at,
                    keys,
                    parent_head.as_ref(),
                    None,
                )
                .await
                .err(),
            },
            refused => refused,
        };
        match refused {
            None => Ok(()),
            Some(error) => {
                // cladefs: the fork's failure what it fails with, whatever undoing it came to.
                if let Err(refused) = unrefer_ephemeral(bucket, origin, incarnation, child).await {
                    log::warn!("cladefs: undoing the ephemeral fork {child}: {refused}");
                }
                Err(error)
            }
        }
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

    /// cladefs: outcome of preparing an ephemeral cell's bucket [`Head`] and clone reference
    /// ([`promote_ephemeral`], board 14975).
    #[derive(Clone, Debug)]
    pub enum Promoted {
        /// The cell's head exists at `end == 0` and its clone reference (if forked) is in place;
        /// a [`crate::Writer`] may now upload the cell's live extents and swap the head.
        Ready(Head),
        /// A prior promotion attempt already swapped the head past `end == 0`; the caller only
        /// needs to finish flipping the local cell directory and retiring the ephemeral reference.
        AlreadyUploaded(Head),
    }

    /// cladefs: prepares `child`, an ephemeral cell of kind `kind` and wrapped `keys`, to live in
    /// its home bucket (board 14975, board 15005 / review 236):
    ///
    /// - Requires `bucket.ratchet().storage() >= layout::STORAGE_PROMOTING_HEAD` (`2`), failing
    ///   hard with [`Error::FormatGated`] until the bucket is ratcheted.
    /// - Records `promoting: Some(incarnation)` on `child`'s [`Head`] (v36) for both forked and
    ///   standalone cells, fencing non-promotion takes/deletes without overloading
    ///   `token == u64::MAX` and allowing the collector to reap stranded prepared heads (forks and
    ///   standalone cells alike) once `incarnation` is decommissioned.
    /// - Checks `decommissioned` before creating/updating `Head` and again after `Head` + clone
    ///   reference land (Dekker barrier against concurrent [`decommission`]), rolling back via
    ///   [`abandon_promotion`] if the second check sees the tombstone.
    /// - If a prior unpromoted head already exists under another host's incarnation (e.g. prepared,
    ///   aborted, and live-migrated before re-preparing on a new host), transfers `promoting` to
    ///   `Some(incarnation)` via CAS.
    pub async fn promote_ephemeral(
        bucket: &impl Bucket,
        child: CellId,
        kind: crate::cell::Kind,
        origin: Option<Origin>,
        incarnation: u64,
        keys: &PromoteKeys,
    ) -> Result<Promoted, Error> {
        let storage = bucket.storage_for(child).await?;
        if storage < layout::STORAGE_PROMOTING_HEAD {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_PROMOTING_HEAD,
                gated: storage,
            });
        }
        let check_decommissioned = async || -> Result<bool, Error> {
            // `incarnation == 0` marks a standalone ephemeral cell promoted from a daemon without
            // `CLADEFSD_EPHEMERAL` configured (board 15048, review 241 finding 1247).
            if incarnation == 0 {
                return Ok(false);
            }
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
        };
        if check_decommissioned().await? {
            return Err(Error::Decommissioned(incarnation));
        }
        // cladefs: and the keys its parent's epochs have, which the child's record names (doc-33,
        // Keys).
        let mut origin_paths = None;
        if let Some(origin) = origin
            && let Some(parent) = head::get(bucket, origin.parent).await?
        {
            if parent.shredded {
                return Err(crate::keys::shredded(origin.parent));
            }
            origin_paths = Some(parent.paths);
        }
        let made = match origin {
            Some(origin) => Made::Clone(origin),
            None => Made::Root,
        };
        let mut head = Head { origin_paths, ..Head::of(made, keys.owner) };
        head.promoting = Some(incarnation);
        head.kind = Some(kind);
        head.keks.extend(keys.kek.clone());
        head.deks = keys.deks.clone();
        head.inherited = keys.inherited.clone();
        let promoted = change(bucket, child, Start::Create, |found| match found {
            None => Ok(Step::Write(head.clone(), Promoted::Ready(head.clone()))),
            Some(found) if found.owner != keys.owner || found.origin() != origin => {
                Err(Error::IdTaken(child))
            }
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found) if found.shredded => Err(crate::keys::shredded(child)),
            // Only a non-empty committed head (`end > 0`) with `promoting == None` is genuinely
            // already uploaded; an empty v35 staged head (`end == 0 && token == u64::MAX`) from
            // before storage v2 is upgraded in place to `promoting = Some(incarnation)` rather
            // than mistaken for a completed upload (board 15048, review 241 finding 1238).
            Some(found) if found.end > 0 && found.promoting.is_none() => {
                Ok(Step::Stop(Promoted::AlreadyUploaded(found)))
            }
            Some(found) if found.promoting == Some(incarnation) => {
                Ok(Step::Stop(Promoted::Ready(found)))
            }
            Some(mut found)
                if found.promoting.is_some()
                    || (found.end == 0
                        && found.format <= layout::FORMAT_STORAGE_V1
                        && found.token == u64::MAX) =>
            {
                found.promoting = Some(incarnation);
                found.token = 0;
                Ok(Step::Write(found.clone(), Promoted::Ready(found)))
            }
            Some(_) => Err(Error::IdTaken(child)),
        })
        .await?;
        failpoint!("ephemeral::promote_head");
        if let Some(origin) = origin {
            refer_in_parent(bucket, origin, child, keys.owner).await?;
            failpoint!("ephemeral::promote_referred");
        }
        if matches!(promoted, Promoted::Ready(_)) && check_decommissioned().await? {
            // Only retire the parent clone reference if this rollback actually ended `child`'s
            // unpromoted head; if another host took over promotion or already promoted `child`,
            // retiring `refs/` would let GC delete the live promoted cell's inherited extents
            // (board 15250).
            let abandoned = match abandon_promotion(bucket, child, incarnation).await {
                Ok((_, ended_here)) => ended_here,
                Err(err) => {
                    log::warn!("cladefs: undoing promoted head for {child}: {err}");
                    false
                }
            };
            if abandoned && let Some(origin) = origin {
                let key = layout::reference(origin.parent, origin.at, child);
                if let Err(err) = retire_one(bucket, &key).await {
                    log::warn!("cladefs: undoing promoted clone ref for {child}: {err}");
                }
            }
            return Err(Error::Decommissioned(incarnation));
        }
        Ok(promoted)
    }

    /// cladefs: ends `child`'s head if it belongs to `owner` and is still an unpromoted
    /// ephemeral-promotion head (`head.promoting.is_some()`), or creates a `Made::Own` deleted
    /// tombstone when no head is visible yet so a delayed create-only Head PUT from a crashed
    /// `prepare` cannot resurrect a deleted cell (board 14975, board 15005, board 15163 / review
    /// 246 finding 1319).
    pub async fn delete_unpromoted(
        bucket: &impl Bucket,
        child: CellId,
        owner: u64,
        holder: u64,
    ) -> Result<bool, Error> {
        let none = ended(Head::of(Made::Own, owner), holder);
        change(bucket, child, Start::Read, |found| match found {
            None => Ok(Step::Write(none.clone(), true)),
            Some(found) if found.deleted() || found.end != 0 => Ok(Step::Stop(false)),
            Some(found)
                if found.owner != owner
                    || (found.promoting.is_none()
                        && !(found.format <= layout::FORMAT_STORAGE_V1
                            && found.token == u64::MAX)) =>
            {
                Ok(Step::Stop(false))
            }
            Some(found) => Ok(Step::Write(ended(found, holder), true)),
        })
        .await
    }

    /// cladefs: writes the reference of `child`, an ephemeral cell of the host of incarnation
    /// `incarnation`, to `origin` ([`layout::ephemeral_reference`]), its index entry first
    /// ([`layout::ephemeral_index`]), both in the bucket of `origin`'s parent, so that decommissioning
    /// the incarnation finds every reference of its; then reads the incarnation's tombstone there
    /// ([`decommissioned`], board 8519): found, the incarnation decommissioned, both are deleted again
    /// and the reference refused ([`Error::Decommissioned`]), so that no reference stands of an
    /// incarnation decommissioned, which nothing would retire. A decommissioning writes the tombstone
    /// before it lists the entries: a reference whose reading misses it was written before that
    /// listing, which finds it.
    pub async fn refer_ephemeral(
        bucket: &impl Bucket,
        origin: Origin,
        incarnation: u64,
        child: CellId,
    ) -> Result<(), Error> {
        let index = layout::ephemeral_index(incarnation, origin.parent, origin.at, child);
        bucket::create(bucket, &index, Vec::new()).await?;
        let reference = layout::ephemeral_reference(origin.parent, origin.at, incarnation, child);
        bucket::create(bucket, &reference, Vec::new()).await?;
        if decommissioned(bucket, incarnation, origin.parent).await? {
            unrefer_ephemeral(bucket, origin, incarnation, child).await?;
            return Err(Error::Decommissioned(incarnation));
        }
        Ok(())
    }

    /// cladefs: deletes the reference of `child`, an ephemeral cell of the host of incarnation
    /// `incarnation`, to `origin`, then its index entry: its cell gone, or never made, or its host
    /// gone for good ([`decommission`]). Both in the bucket of `origin`'s parent, as
    /// [`refer_ephemeral`] wrote them, whichever bucket `bucket` is the home of.
    pub async fn unrefer_ephemeral(
        bucket: &impl Bucket,
        origin: Origin,
        incarnation: u64,
        child: CellId,
    ) -> Result<(), bucket::Refused> {
        let ambiguous = std::sync::atomic::AtomicBool::new(false);
        unrefer_ephemeral_tracked(bucket, origin, incarnation, child, &ambiguous).await
    }

    /// cladefs: like [`unrefer_ephemeral`], recording in `ambiguous` whether either the reference
    /// or index `DELETE` suffered any failed/retried attempt (review 477 #3011).
    pub async fn unrefer_ephemeral_tracked(
        bucket: &impl Bucket,
        origin: Origin,
        incarnation: u64,
        child: CellId,
        ambiguous: &std::sync::atomic::AtomicBool,
    ) -> Result<(), bucket::Refused> {
        let reference = layout::ephemeral_reference(origin.parent, origin.at, incarnation, child);
        bucket::delete_tracked(bucket, &reference, ambiguous).await?;
        let index = layout::ephemeral_index(incarnation, origin.parent, origin.at, child);
        bucket::delete_tracked(bucket, &index, ambiguous).await
    }

    /// cladefs: whether any host incarnation currently holds an ephemeral GC reference in `bucket`
    /// for `child` forked from `origin`, streaming bounded pages on cloud backends and single-pass
    /// streaming on file/memory backends while stopping at the first match (review 341 #2029,
    /// review 342 #2050, review 344 #2058).
    pub async fn has_ephemeral_reference(
        bucket: &impl Bucket,
        origin: Origin,
        child: CellId,
    ) -> Result<bool, bucket::Refused> {
        let prefix = layout::origin(origin.parent, origin.at);
        let matches = |key: &str| {
            matches!(
                layout::kind(key),
                layout::Kind::Ephemeral { parent, at, child: found, .. }
                    if parent == origin.parent && at == origin.at && found == child
            )
        };
        bucket::list_any(bucket, &prefix, &matches).await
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

    /// cladefs: the segments of `cell` that what refers to it under its prefix refers to
    /// ([`layout::references`]): forks', ephemeral cells', and mirrors' pins and holds, each a state
    /// of the cell another cell may read, which its writer relocates nothing of (doc-27, Choosing
    /// what to relocate). One LIST.
    /// cladefs: refused, [`bucket::Refused`] (board 5861).
    pub async fn referenced_at(
        bucket: &impl Bucket,
        cell: CellId,
    ) -> Result<BTreeSet<u64>, bucket::Refused> {
        let listed = bucket::list(bucket, &layout::references(cell)).await?;
        Ok((listed.iter())
            .filter_map(|meta| match layout::kind(&meta.key) {
                layout::Kind::Reference { parent, at, .. }
                | layout::Kind::Ephemeral { parent, at, .. }
                | layout::Kind::Pin { parent, at }
                | layout::Kind::Hold { parent, at, .. }
                    if parent == cell =>
                {
                    Some(at)
                }
                _ => None,
            })
            .collect())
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
    /// (doc-25, TASK-698.3; specs/ephemeral), in the buckets numbered `buckets`, every bucket a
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
        fork_version_from(bucket, forking, inheriting, keys, checkpoint, Start::Create)
            .await
            .map(drop)
    }

    /// cladefs: a local fork's protocol (board 16305, doc-33 "Cells made off the bucket path", the
    /// spec's `"localFork"`), run in the background of the child's writer, which opened at once on
    /// the version's state as its host holds it: as [`fork_version_keyed_with`], the child's head
    /// `head` created being made ([`Made::Forking`]) and already claimed by that writer (its epoch,
    /// holder, token and kind, and the keys [`crate::keys::Inheriting`] gave), then its reference
    /// to its origin, then the version read again after the reference, then the fork made, a clone,
    /// the claim kept through the make. Returns the head as that last write left it, held, which
    /// the child's writer goes on from with no taking; nothing of the child is uploaded before
    /// (the spec's `recordBeforeUpload`).
    ///
    /// cladefs: a head found there of another claim ([`Error::Fenced`]), whose fork this one made
    /// if it was being made still: of a child made at the Fast WAL level, a taker's going by its
    /// zonal made record ([`claim_made`], board 16393); the maker can't tell it from a create of its
    /// own whose answer was lost, and is fenced either way.
    pub async fn fork_claimed(
        bucket: &impl Bucket,
        (child, version, origin): (CellId, u64, Origin),
        head: Head,
        keys: Parents<'_>,
        checkpoint: CheckpointHint<'_>,
    ) -> Result<head::Held, Error> {
        // Being made, unless the rule `forks_pending` is off, as [`fork_version_keyed_with`] has it.
        let made_as_asked = !rules().forks_pending || head.forking() == Some(version);
        if !made_as_asked || head.epoch == 0 {
            return Err(Error::Corrupt(format!(
                "cell {child}: a local fork's head is created being made, claimed"
            )));
        }
        let claim = (head.epoch, head.holder);
        let forking = (child, version, origin, head);
        let left =
            fork_version_from(bucket, forking, None, keys, checkpoint, Start::Create).await?;
        let held = left.into_held()?.ok_or(Error::NoCell)?;
        match (held.head.epoch, held.head.holder) == claim {
            true => Ok(held),
            false => Err(Error::Fenced),
        }
    }

    /// cladefs: claims `cell`, which has no cold record, as its zonal made record `made` says it was
    /// made, its WAL `wal` (doc-33, "Cells made off the bucket path"; [`head::claim_made`]). Of a
    /// fork's child being made (ForkCell at the Fast WAL level, board 16393; specs/fast-wal's
    /// `takeMadeFork`), the fork is made first, as its maker would make it ([`fork_claimed`], the
    /// keys of its parent's from `keys`), the record created being made and claimed by this taker:
    /// no writer serves a child its fork's failure would give up. None if a record is there, the
    /// maker's or another taker's, whose fork this claim made if it was being made still, which a
    /// [`head::take`] then claims as any. A fork that can't be made (its version dropped) gives its
    /// child up ([`give_up_fork`]), and fails.
    #[cfg(feature = "full")]
    pub async fn claim_made(
        bucket: &impl Bucket,
        cell: CellId,
        made: Head,
        taking: &head::Taking,
        wal: layout::ActiveWal,
        keys: Parents<'_>,
    ) -> Result<Option<head::Held>, Error> {
        let (Some(version), Some(origin)) = (made.forking(), made.origin()) else {
            return head::claim_made(bucket, cell, made, taking, wal).await;
        };
        let owner = made.owner;
        let (next, opening) = head::made_claim(bucket, cell, made, taking, wal).await?;
        let claimed = (taking.holder, taking.token);
        let hint = CheckpointHint::Ensure;
        match fork_claimed(bucket, (cell, version, origin), next, keys, hint).await {
            Ok(held) => Ok(Some(held.opening(opening))),
            Err(Error::Fenced) => Ok(None),
            Err(err) if fork_unmakeable(&err) => {
                give_up_fork(bucket, cell, owner, version, claimed).await?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// cladefs: makes the fork of `cell`, a fork's child being made whose record `found` read, of
    /// another's claim (its maker's or a taker's, lost before its fork was made): as that claim's
    /// would ([`fork_claimed`]), the claim kept, so that a take of the cell goes on from it as any
    /// (specs/fast-wal's `takeMadeFork`, board 16393). A fork that can't be made (its version
    /// dropped) gives the child up ([`give_up_fork`], as `holder`), and fails.
    pub async fn resume_fork(
        bucket: &impl Bucket,
        cell: CellId,
        found: Read,
        keys: Parents<'_>,
        holder: u64,
    ) -> Result<(), Error> {
        let head = found.head()?.ok_or(Error::NoCell)?;
        let (Some(version), Some(origin)) = (head.forking(), head.origin()) else {
            return Ok(());
        };
        let (owner, token) = (head.owner, head.token);
        let forking = (cell, version, origin, head);
        let hint = CheckpointHint::Ensure;
        match fork_version_from(bucket, forking, None, keys, hint, Start::Found(found)).await {
            Ok(_) => Ok(()),
            Err(err) if fork_unmakeable(&err) => {
                give_up_fork(bucket, cell, owner, version, (holder, token)).await?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// cladefs: the placement token of `held`, `cell`'s head as its writer's last write of it left
    /// it, raised to `token`, its claim kept (board 16305, doc-33: PlaceCell sets the token the
    /// cell's head is created or next claimed with): for a cell made here, placed again before its
    /// head's making was done, so that the head carries the later placement's token before anything
    /// of the cell is uploaded, and no taker of a lower token claims it. One conditional write,
    /// none if the head carries the token already; [`Error::Fenced`] if another's taking came
    /// since, [`Error::Deleted`] once deleted. Returns the head as held after.
    pub async fn raise_token(
        bucket: &impl Bucket,
        cell: CellId,
        held: head::Held,
        token: u64,
    ) -> Result<head::Held, Error> {
        let (epoch, holder) = (held.head.epoch, held.head.holder);
        let start = Start::Found(held.read());
        let (_, left) = change_leaving(bucket, cell, start, |found| match found {
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found) if found.epoch == epoch && found.holder == holder => match found.token {
                claimed if claimed >= token => Ok(Step::Stop(())),
                _ => Ok(Step::Write(Head { token, ..found }, ())),
            },
            _ => Err(Error::Fenced),
        })
        .await?;
        left.into_held()?.ok_or(Error::NoCell)
    }

    /// [`fork_version_keyed_with`] of `head`, the child's head as created, given its keys by
    /// `inheriting` if any: returns the child's head as the fork left it. The child's head created
    /// from `start` ([`Start::Create`]), or gone on from as a read of it found it
    /// ([`resume_fork`]).
    async fn fork_version_from(
        bucket: &impl Bucket,
        (child, version, origin, mut head): (CellId, u64, Origin, Head),
        mut inheriting: Option<&mut crate::keys::Inheriting>,
        keys: Parents<'_>,
        checkpoint: CheckpointHint<'_>,
        start: Start<Read>,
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
        check_fork_root_storage(bucket, child, version, origin, keys, checkpoint).await?;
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
            referred = Some(refer(bucket, origin, child, owner).await?);
            failpoint!("version::referred");
        }
        // A head found that refused the fork.
        let mut refused = None;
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
                Ok(Step::Stop(found.forking().is_some()))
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
            if refers && !refers_first {
                referred = Some(refer(bucket, origin, child, owner).await?);
                failpoint!("version::referred");
            }
            let start = Start::Found(left);
            left = finish_fork(bucket, child, version, origin, keys, start, referred, checkpoint)
                .await?;
        }
        // Without the rule, as a test shows it needed: once made.
        if rules().references && !rules().clones_refer_first {
            refer(bucket, origin, child, owner).await?;
        }
        Ok(left)
    }

    /// Refuses forks whose inherited `root` requires a higher `storage` ratchet version than
    /// `child`'s owning bucket currently allows (doc-28, review 452 #2886, review 453
    /// #2895/#2896/#2902).
    ///
    /// Never trusts a cached parent ratchet (another host may already have written v3), only
    /// accepts `CheckpointHint::State(state)` when bound to `(origin.parent, origin.at)`, and
    /// never authorizes a fork on `Error::Lost` unless the parent head confirms the version was
    /// genuinely deleted or shredded.
    async fn check_fork_root_storage(
        bucket: &impl Bucket,
        child: CellId,
        version: u64,
        origin: Origin,
        keys: Parents<'_>,
        checkpoint: CheckpointHint<'_>,
    ) -> Result<(), Error> {
        let child_storage = bucket.storage_for(child).await?;
        if child_storage >= layout::STORAGE_BLOCK_DEVICE_JOURNAL {
            return Ok(());
        }
        if let CheckpointHint::State(state) = checkpoint
            && state.cell == origin.parent
            && state.through == Some(origin.at)
        {
            let needed = layout::root_required_storage(state.root.as_deref());
            if needed > child_storage {
                return Err(Error::FormatGated { family: "storage", needed, gated: child_storage });
            }
            return Ok(());
        }
        let classify_lost = async |lost: Error| -> Error {
            match crate::states::trusted_waiting(bucket, origin.parent).await {
                Ok(Some(head)) if head.shredded => crate::keys::shredded(origin.parent),
                Ok(head) => {
                    let named = head
                        .as_ref()
                        .and_then(|h| h.version(version))
                        .filter(|v| v.at == origin.at && v.epoch == origin.epoch);
                    if named.is_none() { Error::Deleted } else { lost }
                }
                Err(err) => err,
            }
        };
        let ring = match keys.ring(bucket, origin.parent).await {
            Ok(ring) => ring,
            Err(lost @ Error::Lost(_)) => return Err(classify_lost(lost).await),
            Err(err) => return Err(err),
        };
        let recovered =
            match recovery::recover_version(bucket, origin.parent, origin.at, &ring).await {
                Ok(recovered) => recovered,
                Err(lost @ Error::Lost(_)) => return Err(classify_lost(lost).await),
                Err(err) => return Err(err),
            };
        let needed = layout::root_required_storage(recovered.state.root.as_deref());
        if needed > child_storage {
            return Err(Error::FormatGated { family: "storage", needed, gated: child_storage });
        }
        Ok(())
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
        if rules().forks_check_versions || crosses {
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
        // Conditional, against its being deleted, or given up on ([`abandon`]). A head's bytes
        // repeat only for the same change, which is then made.
        let (made, left) = change_leaving(bucket, child, start, |found| match found {
            None => Err(Error::NoCell),
            Some(found) if found.deleted() => Err(Error::Deleted),
            Some(found @ Head { made: Made::Forking { origin, .. }, .. }) => {
                let clone = Head { made: Made::Clone(origin), origin_paths, ..found };
                Ok(Step::Write(clone, true))
            }
            Some(_) => Ok(Step::Stop(false)),
        })
        .await?;
        if made {
            failpoint!("version::made");
        }
        Ok(left)
    }
    /// Transfers ownership of an existing unpromoted ephemeral-promotion head (`!deleted() &&
    /// end == 0 && promoting.is_some()`) to `new_incarnation` during live migration hand-over
    /// (`MigrateHandOver`) so decommissioning the source host cannot cause child GC to retire a
    /// live migrated fork before the destination calls `prepare` (board 15127, review 243 #1272).
    /// No-op if the cell has no head, is already deleted, or has already completed cutover.
    pub async fn transfer_promotion(
        bucket: &impl Bucket,
        child: CellId,
        new_incarnation: u64,
    ) -> Result<(), Error> {
        change(bucket, child, Start::Read, |found| match found {
            None => Ok(Step::Stop(())),
            Some(found) if found.deleted() || found.end != 0 || found.promoting.is_none() => {
                Ok(Step::Stop(()))
            }
            Some(found) if found.promoting == Some(new_incarnation) => Ok(Step::Stop(())),
            Some(mut found) => {
                found.promoting = Some(new_incarnation);
                Ok(Step::Write(found, ()))
            }
        })
        .await
    }
}

#[cfg(feature = "full")]
pub use full_ops::{
    CheckpointHint, Decommissioned, EphemeralHost, PromoteKeys, Promoted, claim_made, decommission,
    delete_unpromoted, ephemeral_buckets, ephemeral_hosts, ephemeral_references, fork_claimed,
    fork_ephemeral, fork_ephemeral_with, fork_version, fork_version_keyed, fork_version_keyed_with,
    has_ephemeral_reference, promote_ephemeral, raise_token, refer_ephemeral, referenced_at,
    resume_fork, transfer_promotion, unrefer_ephemeral, unrefer_ephemeral_tracked,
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

/// cladefs: ends `child`'s unpromoted ephemeral-promotion head if and only if it is still staged
/// empty by `incarnation` (`!deleted && end == 0 && promoting == Some(incarnation)`, board 15005 /
/// review 236, board 15048 / review 241 findings 1254 & 1258).
/// Called by the collector once `incarnation` is decommissioned and by [`promote_ephemeral`]'s
/// post-write decommission rollback; if cutover already cleared `promoting` or another host took
/// over after migration, leaves the head untouched and returns it.
pub(crate) async fn abandon_promotion(
    bucket: &impl Bucket,
    child: CellId,
    incarnation: u64,
) -> Result<(Head, bool), Error> {
    change(bucket, child, Start::Read, |found| match found {
        None => Err(Error::NoCell),
        Some(found)
            if found.deleted() || found.end != 0 || found.promoting != Some(incarnation) =>
        {
            Ok(Step::Stop((found, false)))
        }
        Some(found) => {
            let holder = found.holder;
            let abandoned = ended(found, holder);
            Ok(Step::Write(abandoned.clone(), (abandoned, true)))
        }
    })
    .await
}

/// `head`, ended: its final epoch, which no writer takes, as `holder` ended it. What it names, it
/// keeps: the head the collector recovers the cell from, which nothing swaps after, so that every
/// deletion of the cell finds the same forks (TASK-183); but its versions, which go with the cell
/// (doc-18, TASK-476), and for a `Made::Forking` head that never became a clone, its DEKs and
/// inherited DEKs (TASK-544, board 2484).
///
/// For any unpromoted staged promotion of a forked cell (`Made::Clone(origin)` with
/// `promoting.is_some()` or legacy v35 `end == 0 && token == u64::MAX`), downgrades `made` to
/// `Made::Forking { origin, version: 0 }` so child GC ALWAYS retires its parent clone reference
/// **with a retirement mark**, preventing a delayed `refer_in_parent` PUT from pinning parent data
/// after child GC finishes on ANY deletion path (abandon, delete_unpromoted, tenant reaping, or
/// operator force-delete; board 15048 #1254, board 15127 #1275).
fn ended(mut head: Head, holder: u64) -> Head {
    let staged_promotion = head.promoting.is_some()
        || (head.end == 0 && head.format <= layout::FORMAT_STORAGE_V1 && head.token == u64::MAX);
    if staged_promotion && let crate::record::Made::Clone(origin) = head.made {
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
        // Keep `head.fast_wal` on the ended head so the collector knows which fast WAL bucket URL
        // the cell last used and can reclaim its `<cell>wal/` objects before removing the head
        // (board 14460).
        promoting: None,
        ..head
    }
}

/// cladefs: completes the making of `cell`, made at a fast WAL level, as its maker would (doc-33,
/// "Collector and readers"; the user's decision, 2026-12-06; specs/fast-wal's `madeCompleted`,
/// board 16393): `made` the bytes of its zonal made record ([`layout::made`]), found in the zonal
/// bucket at `url`, whose per-cell WAL of the maker's epoch is the cell's. Its cold record created
/// of those bytes, create-if-absent; then, the record its maker's taking still, its fork made if it
/// is a fork's child, its maker's first state, naming that WAL at the level it was made at,
/// create-if-absent. Safe though its maker lives: its create finds the record, its own bytes or
/// another's, and it goes on or is fenced as by a take, and a state there is the one it writes.
/// Returns whether the made record may go: a state of the cell exists, or the cell is deleted
/// (`madeKeptForState`). A fork's child whose fork no one made yet keeps it, for its taker to make
/// the fork (`takeMadeFork`) or the collector to give it up; a take mid-way, for its taker's state.
#[cfg(feature = "full")]
pub async fn complete_made(
    bucket: &impl Bucket,
    cell: CellId,
    made: &[u8],
    url: &str,
) -> Result<bool, Error> {
    let record = layout::Record::decode(cell, made)?;
    let layout::Joined::Head(maker) = Head::joined(cell, record, None)? else {
        return Err(Error::Corrupt(format!("{cell}: its zonal made record past itself")));
    };
    if maker.deleted() || maker.opened != Some(maker.epoch) {
        return Err(Error::Corrupt(format!(
            "{cell}'s zonal made record: opened {:?} at epoch {}",
            maker.opened, maker.epoch
        )));
    }
    let storage = bucket.storage_for(cell).await?;
    if storage < layout::STORAGE_EPOCH_STATES {
        return Err(Error::FormatGated {
            family: "storage",
            needed: layout::STORAGE_EPOCH_STATES,
            gated: storage,
        });
    }
    let mut found = head::get(bucket, cell).await?;
    if found.is_none() {
        // Created, or found there: its maker's, a taker's, or a deleted one's.
        bucket::create(bucket, &layout::head(cell), made.to_vec()).await?;
        found = head::get(bucket, cell).await?;
    }
    // Created, then gone: a cell deleted and removed whole, which its collector does only once its
    // zonal made records are gone, as this one is to go.
    let Some(head) = found else { return Ok(true) };
    if head.deleted() || head.state.is_some() || head.legacy.is_some() {
        return Ok(true);
    }
    let maker_taking =
        (head.epoch, head.holder, head.owner) == (maker.epoch, maker.holder, maker.owner);
    if !maker_taking || head.forking().is_some() || head.shredded {
        return Ok(false);
    }
    let active = layout::ActiveWal { epoch: maker.epoch, bucket: url.to_owned(), shared: None };
    let fast_wal = Some(layout::FastWal { fsync: head.made_level(), active: Some(active) });
    let state = layout::EpochState::of(&Head { fast_wal, ..head }, maker.epoch, 0);
    // A state there already, the maker's, landed since the record was read: the one it writes.
    let key = layout::state(cell, maker.epoch, 0);
    bucket::create(bucket, &key, state.encode()).await?;
    Ok(true)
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

/// cladefs: deletes `cell`, made on its host as `made` plans its record, as [`delete`] does, but a
/// cell with no record, its making not done or failed, gets `made`'s, ended (board 16492): of a
/// cell made at a fast WAL level, it names that level, with no state, so that its collector keeps
/// it while its zonal made record may be in a zonal bucket still, which a taker would make the cell
/// again by, finding no record ([`layout::Head::unstated_level`]; specs/fast-wal's `ForgetMade`).
#[cfg(feature = "full")]
pub async fn delete_as_made(
    bucket: &impl Bucket,
    cell: CellId,
    (holder, token): (u64, u64),
    made: &Head,
) -> Result<(), Error> {
    let none = ended(made.clone(), holder);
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
        && found.fast_wal.is_none();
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
        Some(found) if found.promoting.is_some() => Err(Error::Stale),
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
        Some(found) if found.promoting.is_some() => Err(Error::Stale),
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

/// cladefs: gives up `child`, the child of a fork of `version` whose fork failed (board 16393;
/// specs/fast-wal's `giveUpUnmadeOnly`), as [`delete_fork`] deletes it, but only while its record
/// is still being made of that version, or there is none: a fork made since, by another (a taker
/// going by its zonal made record, which may serve it), is left as it is, though the check that
/// failed read the record being made before. Returns whether the child is gone.
#[cfg(feature = "full")]
pub async fn give_up_fork(
    bucket: &impl Bucket,
    child: CellId,
    owner: u64,
    version: u64,
    (holder, token): (u64, u64),
) -> Result<bool, Error> {
    let ours = |found: &Head| found.is_child_of(owner) && found.forking() == Some(version);
    let none = ended(Head::of(Made::Own, owner), holder);
    delete_if(bucket, child, (holder, token), none, ours).await
}

/// cladefs: whether a fork's protocol failing with `err` can never make it, its child to be given
/// up ([`give_up_fork`]): its version dropped or its child deleted, not shared with the child's
/// tenant, its root past the bucket's storage ratchet, the child's ID another cell's. Any other
/// failure (the bucket's refusal, a KMS's, a fence) may pass, a later attempt making it: a child
/// made at the Fast WAL level, told made, is left for its taker or the sweep (board 16393).
#[cfg(feature = "full")]
pub fn fork_unmakeable(err: &Error) -> bool {
    matches!(
        err,
        Error::Deleted | Error::NotShared(_) | Error::FormatGated { .. } | Error::IdTaken(_)
    )
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::test_cell;
    use crate::testing::{Direct, SimBucket};
    use futures::executor::block_on;

    /// `cell`'s head, if it has one.
    fn read(bucket: &impl Bucket, cell: CellId) -> Option<Head> {
        block_on(head::get(bucket, cell)).unwrap()
    }

    /// Takes `cell`'s head as `holder`, of token 0, giving it nothing.
    fn take(bucket: &impl Bucket, cell: CellId, holder: u64) -> Result<head::Held, Error> {
        let taking = head::Taking { holder, ..head::Taking::default() };
        block_on(async {
            head::take(bucket, cell, head::read(bucket, cell).await.unwrap(), &taking).await
        })
    }

    /// TASK-79.82: a fork's child is deleted only if its cell is the fork's: one whose head names
    /// the fork's owner, or one with none, which gets a head deleted from the first. One whose
    /// head names another owner is left as it is. One deleted is gone already.
    #[test]
    fn forks_delete_only_their_own_cells() {
        let bucket = Direct(SimBucket::new());
        let live = |cell| read(&bucket, cell).map(|head| !head.deleted());
        let unfork = |cell, owner| block_on(delete_fork(&bucket, cell, owner, (9, 0)));
        // A clone's, made.
        let origin = Origin { parent: test_cell(1), at: 7, epoch: 1 };
        let made = Head::of(Made::Clone(origin), 0x33);
        block_on(crate::testing::make_head(&bucket, test_cell(3), made)).unwrap();
        assert_eq!(unfork(test_cell(3), 0x33), Ok(true));
        assert_eq!(live(test_cell(3)), Some(false));
        assert_eq!(unfork(test_cell(3), 0x33), Ok(true), "gone already");
        // One with no head yet.
        assert_eq!(unfork(test_cell(4), 0x44), Ok(true));
        assert_eq!(live(test_cell(4)), Some(false));
        // Another's.
        block_on(create(&bucket, test_cell(5), 0x55)).unwrap();
        assert_eq!(unfork(test_cell(5), 0x50), Ok(false));
        assert_eq!(live(test_cell(5)), Some(true));
        let taken = take(&bucket, test_cell(5), 15);
        assert_eq!(taken.map(|held| held.head.epoch), Ok(1));
    }

    /// TASK-476: a restore of a version is made while its cell's head names it there, into a cell
    /// of its tenant's or, shared, of any; refused once it is dropped, or its cell deleted, its
    /// child's head then deleted by its host. Into another cell than its cell's, it writes the
    /// cell's checkpoint at the version first, which the child recovers through by its key; into
    /// its own, none.
    #[test]
    fn restores_of_versions_need_them_named() {
        use crate::batch::{Commit, SegmentBuilder};
        use crate::layout::NewVersion;
        use crate::writer::Writer;
        let memory = std::sync::Arc::new(object_store::memory::InMemory::new());
        let bucket = std::sync::Arc::new(crate::object_bucket::ObjectBucket::new(memory, ""));
        let cell = test_cell(1);
        let writer = block_on(async {
            create(&*bucket, cell, 0).await.unwrap();
            Writer::open(bucket.clone(), cell, 10, 0).await.unwrap()
        });
        let cut = NewVersion { id: 0xa, keep_last: None };
        let batch = SegmentBuilder::from(Commit { tag: 1, ..Commit::default() });
        let at = writer
            .add_segment(
                batch
                    .cut(cut, &mut writer.chain())
                    .frame_as(writer.keys().encrypting(), writer.framing()),
            )
            .unwrap();
        block_on(writer.upload(at)).unwrap();
        block_on(writer.acknowledge()).unwrap();
        let origin = Origin { parent: cell, at, epoch: writer.epoch() };
        let celled = |tenant, id| CellId { tenant, id };
        let restore = |child: CellId, id| {
            let kms = crate::keys::testing::host_kms();
            block_on(fork_version(&*bucket, child, id, origin, child.id, Parents::Kms(&kms, None)))
        };
        let record = |cell| read(&*bucket, cell);
        let checkpoint = writer.paths().checkpoint(cell, at, writer.epoch());
        let checkpointed = || block_on(bucket::get(&*bucket, &checkpoint)).unwrap().is_some();

        assert_eq!(restore(celled(1, 3), 0xb), Err(Error::Deleted), "no such version");
        assert_eq!(restore(celled(1, 4), 0xa), Ok(()));
        assert!(checkpointed(), "a restore into another cell writes the checkpoint at the version");
        let recovered = block_on(recovery::recover(&*bucket, celled(1, 4), Some(origin)));
        assert_eq!(recovered.map(drop), Ok(()), "recovered through the checkpoint, by its key");

        assert_eq!(restore(celled(2, 5), 0xa), Err(Error::NotShared(cell)));
        block_on(writer.share_version(0xa, true)).unwrap();
        assert_eq!(restore(celled(2, 6), 0xa), Ok(()));
        block_on(writer.drop_versions(&std::collections::BTreeSet::from([0xa]))).unwrap();
        assert_eq!(restore(celled(1, 7), 0xa), Err(Error::Deleted), "dropped");
        assert_eq!(
            record(celled(1, 7)).map(|head| head.made),
            Some(Made::Forking { origin, version: 0xa })
        );
        let made = record(celled(2, 6)).map(|head| (head.made, head.epoch, head.owner));
        assert_eq!(made, Some((Made::Clone(origin), 0, 6)), "made, it stays");
    }

    /// TASK-160.14: whatever made a cell's head, whatever else makes one for its ID, of
    /// another owner, finds it another's, and changes nothing of it: a create, a restore of a
    /// version, and deleting a fork.
    #[test]
    fn makers_of_one_id_take_nothing_of_each_others() {
        use crate::testing::{VERSION, fork_version, versioned};
        // A bucket whose cell 1 names a version, which a restore forks.
        let bucket = || {
            let bucket = std::sync::Arc::new(Direct(SimBucket::new()));
            let (_, origin) = block_on(versioned(&bucket, test_cell(1), Vec::new()));
            (bucket, origin)
        };
        let (origin, child) = (bucket().1, 2);
        let said = |result: &dyn std::fmt::Debug| format!("{result:?}");
        let unfork =
            |bucket: &Direct, owner| block_on(delete_fork(bucket, test_cell(child), owner, (9, 0)));
        // Each maker, of the owner it is given, and what it gives, in words, finding another's
        // head, live: a create leaves it as it is, a fork finds its ID taken, deleting a fork
        // finds it another's. The first two make live heads.
        type Maker<'a> = (&'a str, &'a dyn Fn(&Direct, u64) -> String, &'a str);
        let taken = "Err(IdTaken(CellId { tenant: 1, id: 2 }))";
        let makers: [Maker; 3] = [
            (
                "create",
                &|bucket, owner| said(&block_on(create(bucket, test_cell(child), owner)).map(drop)),
                "Ok(())",
            ),
            (
                "fork_version",
                &|bucket, owner| {
                    said(&block_on(fork_version(bucket, test_cell(child), VERSION, origin, owner)))
                },
                taken,
            ),
            ("delete_fork", &|bucket, owner| said(&unfork(bucket, owner)), "Ok(false)"),
        ];
        for (first, make, _) in &makers[..2] {
            for (second, again, another) in &makers {
                let (bucket, _) = bucket();
                assert_eq!(make(&bucket, 0x11), "Ok(())", "{first}");
                let made = |bucket: &Direct| read(bucket, test_cell(child));
                let before = made(&bucket);
                assert_eq!(again(&bucket, 0x12), *another, "{second} after {first}");
                assert_eq!(made(&bucket), before, "{second} after {first}");
            }
        }
    }

    /// cladefs: board 16393 (specs/fast-wal's `takeMadeFork`, `giveUpUnmadeOnly`): a fork's child
    /// made at the Fast WAL level, its record being made named by its zonal made record, its maker
    /// lost before or during its fork's protocol. A taker finding no cold record makes the fork
    /// itself, its record at its own epoch, and the maker, late, finds it another's: fenced, its
    /// give-up after a check gone stale leaving the made fork as it is. A taker finding the maker's
    /// record being made makes the maker's fork, its claim kept, and another claim finds it there.
    /// A fork whose version was dropped first can't be made: the claim gives the child up.
    #[test]
    fn takers_make_the_forks_of_children_made_zonally() {
        use crate::testing::{VERSION, ratchet_at, versioned};
        let kms = crate::keys::testing::host_kms();
        let parents = || Parents::Kms(&kms, None);
        let (owner, child) = (0x77, test_cell(2));
        let wal = || layout::ActiveWal { epoch: 1, bucket: "memory:///fast".into(), shared: None };
        // What the maker planned, claimed at epoch 1 by holder 10: what its zonal record holds.
        let planned = |origin| Head {
            epoch: 1,
            holder: 10,
            token: 1,
            opened: Some(1),
            fast_wal: Some(layout::FastWal { fsync: layout::Fsync::FastWal, active: Some(wal()) }),
            ..Head::of(Made::Forking { origin, version: VERSION }, owner)
        };
        let taking = |holder| head::Taking { holder, token: 2, ..head::Taking::default() };
        let referred = |bucket: &Direct, origin: Origin| {
            let reference = layout::reference(origin.parent, origin.at, child);
            block_on(crate::bucket::get(bucket, &reference)).unwrap().is_some()
        };
        for round in ["no record", "the maker's record being made", "version dropped"] {
            let ratchet = ratchet_at(layout::STORAGE_EPOCH_STATES);
            let bucket = std::sync::Arc::new(Direct(SimBucket::new().with_ratchet(ratchet)));
            let (writer, origin) = block_on(versioned(&bucket, test_cell(1), Vec::new()));
            match round {
                "no record" => {
                    let taker = taking(20);
                    let claim =
                        claim_made(&*bucket, child, planned(origin), &taker, wal(), parents());
                    let held = block_on(claim).unwrap().expect("no record there: the claim's");
                    let made = (held.head.made, held.head.epoch, held.head.holder);
                    assert_eq!(made, (Made::Clone(origin), 2, 20), "{round}: made, the taker's");
                    let opening =
                        held.opening.as_ref().and_then(|opening| opening.made_wal.clone());
                    assert_eq!(opening, Some(wal()), "{round}: opened from the maker's WAL");
                    assert!(referred(&bucket, origin), "{round}: its reference stands");
                    // The maker, late: its fork found made, another's claim.
                    let hint = CheckpointHint::Ensure;
                    let forking = (child, VERSION, origin);
                    let late = fork_claimed(&*bucket, forking, planned(origin), parents(), hint);
                    assert!(matches!(block_on(late), Err(Error::Fenced)), "{round}");
                    // A check of the version gone stale (dropped since the taker made the fork),
                    // of the taker's placement, whose token fences nothing: its give-up leaves the
                    // made fork.
                    block_on(writer.drop_versions(&BTreeSet::from([VERSION]))).unwrap();
                    let given_up = give_up_fork(&*bucket, child, owner, VERSION, (30, 2));
                    assert_eq!(block_on(given_up), Ok(false), "{round}");
                    let left = read(&*bucket, child).map(|head| (head.made, head.epoch));
                    assert_eq!(left, Some((Made::Clone(origin), 2)), "{round}: left made");
                }
                "the maker's record being made" => {
                    // Its record created, claimed, being made; its protocol lost after.
                    block_on(head::birth(&*bucket, child, planned(origin))).unwrap();
                    let found = block_on(head::read(&*bucket, child)).unwrap();
                    block_on(resume_fork(&*bucket, child, found, parents(), 20)).unwrap();
                    let made =
                        read(&*bucket, child).map(|head| (head.made, head.epoch, head.holder));
                    assert_eq!(made, Some((Made::Clone(origin), 1, 10)), "{round}: claim kept");
                    assert!(referred(&bucket, origin), "{round}: its reference stands");
                    // A claim going by the zonal record finds the record there: taken as any.
                    let taker = taking(30);
                    let claim =
                        claim_made(&*bucket, child, planned(origin), &taker, wal(), parents());
                    assert!(block_on(claim).unwrap().is_none(), "{round}");
                }
                _ => {
                    block_on(writer.drop_versions(&BTreeSet::from([VERSION]))).unwrap();
                    let taker = taking(20);
                    let claim =
                        claim_made(&*bucket, child, planned(origin), &taker, wal(), parents());
                    assert!(matches!(block_on(claim), Err(Error::Deleted)), "{round}");
                    let left = read(&*bucket, child).map(|head| head.deleted());
                    assert_eq!(left, Some(true), "{round}: the child given up");
                }
            }
        }
    }

    /// A cell deleted is taken no more: one with a head, ended, keeping what it was made as; one
    /// with none, given a head deleted from the first, of the deletion's owner, its holder's, which
    /// no other's is. A deletion of a cell a later placement took, of a higher token, is refused.
    #[test]
    fn deleted_cells_take_no_head() {
        let bucket = Direct(SimBucket::new());
        block_on(create(&bucket, test_cell(3), 0x33)).unwrap();
        assert_eq!(take(&bucket, test_cell(3), 1).map(|held| held.head.epoch), Ok(1));
        block_on(delete(&bucket, test_cell(3), 2, 0)).unwrap();
        let ended = read(&bucket, test_cell(3)).unwrap();
        assert_eq!((ended.epoch, ended.made, ended.owner), (Head::FINAL, Made::Root, 0x33));
        assert!(matches!(take(&bucket, test_cell(3), 3), Err(Error::Deleted)));
        block_on(delete(&bucket, test_cell(4), 2, 0)).unwrap();
        // Of the format its bucket's gate writes: a record of 39 once ratcheted, 38 before
        // (board 16382).
        let format = layout::format_for_storage(bucket.ratchet().storage());
        let paths = match format >= 39 {
            true => layout::Paths::NEW,
            false => layout::Paths::FLAT,
        };
        let deleted = Head {
            format,
            paths,
            epoch: Head::FINAL,
            holder: 2,
            token: u64::MAX,
            ..Head::of(Made::Own, 2)
        };
        assert_eq!(read(&bucket, test_cell(4)), Some(deleted));
        let taking = head::Taking { holder: 5, token: 7, ..head::Taking::default() };
        block_on(create(&bucket, test_cell(5), 0x55)).unwrap();
        block_on(async {
            head::take(
                &bucket,
                test_cell(5),
                head::read(&bucket, test_cell(5)).await.unwrap(),
                &taking,
            )
            .await
        })
        .unwrap();
        assert_eq!(block_on(delete(&bucket, test_cell(5), 6, 6)), Err(Error::Stale));
        assert_eq!(block_on(delete(&bucket, test_cell(5), 6, 7)), Ok(()));
    }

    /// The counts of the ephemeral cells' references, index entries and tombstones `bucket` holds.
    fn ephemeral_kinds(bucket: &impl Bucket) -> (usize, usize, usize) {
        let listed = block_on(bucket::list(bucket, "")).unwrap();
        let count = |of: fn(&layout::Kind) -> bool| {
            listed.iter().filter(|meta| of(&layout::kind(&meta.key))).count()
        };
        (
            count(|kind| matches!(kind, layout::Kind::Ephemeral { .. })),
            count(|kind| matches!(kind, layout::Kind::EphemeralIndex { .. })),
            count(|kind| matches!(kind, layout::Kind::Decommissioned { .. })),
        )
    }

    /// Board 8523: a decommissioning retires its `most` references in batches, references first,
    /// then their index entries: stopped between (its failpoint), it leaves the entries, which a
    /// call again finds and finishes, deleting what is gone being no error; each call retires its
    /// most, the rest left and said. Board 8519: its tombstone, written first, stays, and a host
    /// of the incarnation refers to nothing from then on: its reference taken back, refused.
    #[test]
    fn decommissionings_stopped_part_way_are_finished_again() {
        let scenario = fail::FailScenario::setup();
        let bucket = Direct(SimBucket::new());
        let buckets = block_on(ephemeral_buckets(&bucket)).unwrap();
        assert_eq!(buckets, BTreeSet::from([crate::identity::NAMED]));
        let (origin, incarnation) = (Origin { parent: test_cell(1), at: 7, epoch: 1 }, 0x2b);
        for child in 10..15 {
            block_on(refer_ephemeral(&bucket, origin, incarnation, test_cell(child))).unwrap();
        }
        assert_eq!(ephemeral_kinds(&bucket), (5, 5, 0));

        fail::cfg("ephemeral::decommission_unreferred", "return").unwrap();
        let stopped = block_on(decommission(&bucket, &buckets, incarnation, 3));
        let failpoint = "failpoint ephemeral::decommission_unreferred".to_owned();
        assert_eq!(stopped, Err(Error::Read(failpoint)));
        assert_eq!(ephemeral_kinds(&bucket), (2, 5, 1), "its references gone, their entries left");
        fail::remove("ephemeral::decommission_unreferred");
        let again = block_on(decommission(&bucket, &buckets, incarnation, 3));
        assert_eq!(again, Ok(Decommissioned { retired: 3, left: 2 }));
        assert_eq!(ephemeral_kinds(&bucket), (2, 2, 1));
        let rest = block_on(decommission(&bucket, &buckets, incarnation, 3));
        assert_eq!(rest, Ok(Decommissioned { retired: 2, left: 0 }));
        assert_eq!(ephemeral_kinds(&bucket), (0, 0, 1));

        let late = block_on(refer_ephemeral(&bucket, origin, incarnation, test_cell(20)));
        assert_eq!(late, Err(Error::Decommissioned(incarnation)));
        assert_eq!(ephemeral_kinds(&bucket), (0, 0, 1), "taken back");
        let other = block_on(refer_ephemeral(&bucket, origin, incarnation + 2, test_cell(20)));
        assert_eq!(other, Ok(()), "another incarnation's refers on");
        scenario.teardown();
    }

    /// Board 8523's measurement: 2,000 ephemeral references of a host decommissioned against a
    /// bucket whose every request waits 25 ms (its faults' latency), on tokio's paused clock, so
    /// that what is measured is the requests' latency alone: deleted a request pair a reference,
    /// in series, as decommissioning did, and batched, as it does. Printed for the task's reply,
    /// and the batched at least twenty times the faster.
    #[tokio::test(start_paused = true)]
    async fn decommissionings_delete_in_batches() {
        use crate::faults::{Faults, Faulty};
        use futures::StreamExt as _;
        const REFERENCES: u64 = 2_000;
        let faults = Faults::new(std::time::Duration::from_millis(25), None);
        let objects = std::sync::Arc::new(object_store::memory::InMemory::new());
        let faulty = std::sync::Arc::new(Faulty::new(objects, faults));
        let bucket = crate::object_bucket::ObjectBucket::new(faulty, "");
        let buckets = BTreeSet::from([crate::identity::NAMED]);
        let origin = Origin { parent: test_cell(1), at: 7, epoch: 1 };
        let (serial, batched) = (0x2b, 0x2d);
        for incarnation in [serial, batched] {
            let referring = (0..REFERENCES)
                .map(|child| refer_ephemeral(&bucket, origin, incarnation, test_cell(100 + child)));
            let referred: Vec<Result<(), Error>> =
                futures::stream::iter(referring).buffer_unordered(64).collect().await;
            referred.into_iter().collect::<Result<Vec<()>, Error>>().unwrap();
        }

        let start = tokio::time::Instant::now();
        let references = ephemeral_references(&bucket, &buckets, serial).await.unwrap();
        for (origin, child) in references {
            unrefer_ephemeral(&bucket, origin, serial, child).await.unwrap();
        }
        let one_by_one = start.elapsed();
        let start = tokio::time::Instant::now();
        let decommissioned = decommission(&bucket, &buckets, batched, usize::MAX).await;
        let in_batches = start.elapsed();
        assert_eq!(decommissioned, Ok(Decommissioned { retired: REFERENCES as usize, left: 0 }));
        println!(
            "{REFERENCES} references at 25 ms a request: one by one {one_by_one:?}, in batches \
             {in_batches:?}"
        );
        assert!(in_batches * 20 < one_by_one, "{in_batches:?} against {one_by_one:?}");
    }

    /// Board 14975: promoting an ephemeral fork survives a dropped parent version and collector
    /// passes across the reference handoff, preserves `spent` in the initial checkpoint, refuses
    /// decommissioned hosts and shredded parents, and `delete_unpromoted` cleans aborted heads
    /// without touching promoted ones.
    #[test]
    fn promote_ephemeral_protocol_gc_and_refusals() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::cell::Kind;
        use crate::collector::Collector;
        use crate::keys::testing as test_keys;
        use crate::layout::NewVersion;
        use crate::object_bucket::ObjectBucket;
        use extent_frame::spent::Spent;
        use object_store::memory::InMemory;
        use std::sync::Arc;
        use storage_device::ExtentId;

        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
        let parent = test_cell(1);
        let child = test_cell(2);
        let incarnation = 0x55u64;
        let owner = 0xdead_beefu64;

        block_on(async {
            // Create parent, write 2 extents, cut version 0x10.
            create(&*bucket, parent, 11).await.unwrap();
            let pwriter = Writer::open(bucket.clone(), parent, 10, 1).await.unwrap();
            let p_keep = ExtentId::new(parent.id, 1 << crate::EPOCH_SHIFT);
            let p_free = ExtentId::new(parent.id, (1 << crate::EPOCH_SHIFT) + 1);
            let mut batch = SegmentBuilder::default();
            batch.commit(Commit {
                tag: 1,
                extents: vec![(p_keep, b"parent-keep".to_vec()), (p_free, b"parent-free".to_vec())],
                root: Some(b"proot".to_vec()),
                capacity: Some(1 << 20),
                ..Commit::default()
            });
            let objects = batch
                .cut(NewVersion { id: 0x10, keep_last: None }, &mut pwriter.chain())
                .frame_as(pwriter.keys().encrypting(), pwriter.framing());
            let seg = pwriter.add_segment(objects).unwrap();
            pwriter.upload(seg).await.unwrap();
            pwriter.acknowledge().await.unwrap();
            let origin = Origin { parent, at: seg, epoch: pwriter.epoch() };

            // Ephemeral fork + drop parent version + GC pass: ephemeral ref keeps origin alive.
            let pkeys = crate::keys::Parents::Held(pwriter.keys());
            fork_ephemeral(&*bucket, child, 0x10, origin, (incarnation, pkeys)).await.unwrap();
            pwriter.drop_versions(&BTreeSet::from([0x10])).await.unwrap();
            let collector = Collector::new();
            collector.collect_cell(&*bucket, parent, 100).await.unwrap();

            // Build child's PromoteKeys inheriting parent's DEKs.
            let kms = test_keys::host_kms();
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, child).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                child,
                1,
                &extent_frame::Secret::random(),
            );
            let inherited =
                crate::keys::inherit(pwriter.keys(), child, (&kek_secret, kek.generation));
            let pkeys_child = PromoteKeys { owner, kek: Some(kek), deks: vec![dek], inherited };

            // Promote head + clone ref (succeeds even though version 0x10 was dropped!).
            let promoted = promote_ephemeral(
                &*bucket,
                child,
                Kind::RemovedFxfs,
                Some(origin),
                incarnation,
                &pkeys_child,
            )
            .await
            .unwrap();
            assert!(matches!(promoted, Promoted::Ready(_)));

            // Review 231 #1171 & review 236 #1220: a remote host cannot take or delete the
            // prepared head before cutover (`head.promoting == Some(incarnation)`).
            assert_eq!(
                Writer::open(bucket.clone(), child, 99, 100).await.err(),
                Some(Error::Stale),
                "remote Writer::open must be refused before cutover"
            );
            assert_eq!(
                Writer::open(bucket.clone(), child, 99, u64::MAX).await.err(),
                Some(Error::Stale),
                "remote Writer::open even with u64::MAX must be refused before cutover"
            );
            assert_eq!(
                delete(&*bucket, child, 99, u64::MAX).await.err(),
                Some(Error::Stale),
                "remote delete must be refused before cutover"
            );

            // Take child head for promotion, upload multi-segment continued commit + checkpoint.
            let cwriter = Writer::open_for_promotion(bucket.clone(), child, 20).await.unwrap();
            let mut chain = cwriter.chain();
            let ctag = chain.tag(1);
            let c_ext1 = ExtentId::new(child.id, 1);
            let c_ext2 = ExtentId::new(child.id, 2);
            let c_precopied_freed = ExtentId::new(child.id, 3);
            let seg0 = SegmentBuilder::continued(
                ctag,
                vec![(c_ext1, b"own-1".to_vec()), (c_precopied_freed, b"gone".to_vec())],
                &mut chain,
            )
            .frame_as(cwriter.keys().encrypting(), cwriter.framing());
            let s0 = cwriter.add_segment(seg0).unwrap();
            cwriter.upload(s0).await.unwrap();
            // Head has not advanced yet while commit is continued.
            assert_eq!(cwriter.acknowledge().await.unwrap(), None);

            let seg1 = SegmentBuilder::from(Commit {
                tag: ctag,
                extents: vec![(c_ext2, b"own-2".to_vec())],
                frees: vec![p_free, c_precopied_freed],
                root: Some(b"croot".to_vec()),
                capacity: Some(2 << 20),
                next_sequence: 10,
                ..Commit::default()
            })
            .close(&mut chain)
            .frame_as(cwriter.keys().encrypting(), cwriter.framing());
            let s1 = cwriter.add_segment(seg1).unwrap();
            cwriter.upload(s1).await.unwrap();
            let mut extra_spent = Spent::default();
            extra_spent.insert_run(4, 9);
            assert_eq!(
                cwriter.acknowledge_with_checkpoint(&extra_spent, 5).await.unwrap(),
                Some(s1)
            );
            // After cutover, Head.promoting is cleared and Head.token is atomically set to 5 so
            // normal takeovers with token >= 5 succeed while stale tokens < 5 are refused.
            let chead = head::get(&*bucket, child).await.unwrap().unwrap();
            assert_eq!(chead.token, 5);
            assert_eq!(chead.promoting, None);
            assert_eq!(Writer::open(bucket.clone(), child, 99, 4).await.err(), Some(Error::Stale));

            // Retire ephemeral reference; clone reference must now keep parent origin alive across GC.
            unrefer_ephemeral(&*bucket, origin, incarnation, child).await.unwrap();
            collector.collect_cell(&*bucket, parent, 101).await.unwrap();
            collector.collect_cell(&*bucket, child, 102).await.unwrap();

            // Retry promote_ephemeral sees AlreadyUploaded; delete_unpromoted leaves promoted head alone.
            let retry = promote_ephemeral(
                &*bucket,
                child,
                Kind::RemovedFxfs,
                Some(origin),
                incarnation,
                &pkeys_child,
            )
            .await
            .unwrap();
            assert!(matches!(retry, Promoted::AlreadyUploaded(_)));
            assert!(!delete_unpromoted(&*bucket, child, owner, 99).await.unwrap());

            // Recover promoted child from bucket and verify exact state & spent set.
            let chead = head::get(&*bucket, child).await.unwrap().unwrap();
            assert_eq!(chead.end, 2);
            assert_eq!(chead.checkpoint, Some((s1, cwriter.epoch())));
            let recovered = crate::recovery::recover_from(
                &*bucket,
                child,
                chead.origin(),
                Some(chead),
                cwriter.keys(),
            )
            .await
            .unwrap();
            assert!(recovered.state.extents.contains_key(&p_keep));
            assert!(!recovered.state.extents.contains_key(&p_free));
            assert!(recovered.state.extents.contains_key(&c_ext1));
            assert!(recovered.state.extents.contains_key(&c_ext2));
            assert!(!recovered.state.extents.contains_key(&c_precopied_freed));
            assert_eq!(recovered.state.root.as_deref(), Some(b"croot".as_slice()));
            assert_eq!(recovered.state.capacity, Some(2 << 20));
            for seq in 3..9 {
                assert!(recovered.state.spent.contains(seq), "spent missing {seq}");
            }

            // Aborted promotion (`promoting.is_some()`) is cleaned up by `delete_unpromoted`.
            let aborted = test_cell(3);
            let pkeys_aborted = PromoteKeys { owner: 0x1234, ..pkeys_child.clone() };
            let prep = promote_ephemeral(
                &*bucket,
                aborted,
                Kind::RemovedFxfs,
                None,
                incarnation,
                &pkeys_aborted,
            )
            .await
            .unwrap();
            assert!(matches!(prep, Promoted::Ready(_)));
            assert!(delete_unpromoted(&*bucket, aborted, 0x1234, 88).await.unwrap());
            assert!(head::get(&*bucket, aborted).await.unwrap().unwrap().deleted());

            // Review 231 #1175 & review 236 #1218: a prepared fork whose host loses its disk and
            // is decommissioned has its unpromoted head ended and reaped by GC (even when parent
            // GC deletes the ephemeral ref + index before `decommission` enumerates them).
            let stranded = test_cell(5);
            let stranded_inc = 0xBEEF_u64;
            refer_ephemeral(&*bucket, origin, stranded_inc, stranded).await.unwrap();
            let pkeys_stranded = PromoteKeys { owner: 0x5678, ..pkeys_child.clone() };
            let prep = promote_ephemeral(
                &*bucket,
                stranded,
                Kind::RemovedFxfs,
                Some(origin),
                stranded_inc,
                &pkeys_stranded,
            )
            .await
            .unwrap();
            assert!(matches!(prep, Promoted::Ready(_)));
            // Run an initial child GC pass while `stranded_inc` is still live so the collector
            // records a lease (`settled == false` because `promoting.is_some()`), then write the
            // tombstone and run parent GC FIRST (deleting the ephemeral ref + index) before
            // running child GC (review 236 finding 1218).
            collector.collect_cell(&*bucket, stranded, 103).await.unwrap();
            let buckets = BTreeSet::from([crate::identity::NAMED]);
            bucket::create(
                &*bucket,
                &layout::decommissioned(crate::identity::NAMED, stranded_inc),
                Vec::new(),
            )
            .await
            .unwrap();
            collector.collect_cell(&*bucket, parent, 104).await.unwrap();
            // Even with the ephemeral index already deleted by parent GC, `decommission` finds 0
            // entries and child GC still abandons and removes `stranded`'s prepared head!
            assert_eq!(
                decommission(&*bucket, &buckets, stranded_inc, 100).await.unwrap(),
                Decommissioned { retired: 0, left: 0 }
            );
            collector.collect_cell(&*bucket, stranded, 105).await.unwrap();
            let stranded_head = head::get(&*bucket, stranded)
                .await
                .unwrap()
                .expect("abandoned promoting fork head stays as Made::Forking tombstone (#1254)");
            assert!(
                stranded_head.deleted() && stranded_head.forking().is_some(),
                "child GC must end stranded prepared fork as Made::Forking so its ref retires \
                 marked (review 236 #1218, review 241 #1254): {stranded_head:?}"
            );
            let stranded_ref = layout::reference(origin.parent, origin.at, stranded);
            assert!(
                bucket::head(&*bucket, &stranded_ref).await.unwrap().is_none(),
                "child GC must retire stranded prepared clone reference"
            );
            let stranded_mark = layout::retired_of(&stranded_ref).unwrap();
            assert!(
                bucket::head(&*bucket, &stranded_mark).await.unwrap().is_some(),
                "abandoned promoting fork must leave a retirement mark so delayed refer_in_parent \
                 PUTs cannot pin parent data (review 241 #1254)"
            );

            // Promoted child (`promoting == None`) must NOT be affected by decommissioning its old
            // incarnation, and a decommissioned incarnation is refused on new promotions.
            let decomm_child = test_cell(4);
            decommission(&*bucket, &buckets, incarnation, 100).await.unwrap();
            collector.collect_cell(&*bucket, child, 106).await.unwrap();
            assert!(!head::get(&*bucket, child).await.unwrap().unwrap().deleted());
            let err = promote_ephemeral(
                &*bucket,
                decomm_child,
                Kind::RemovedFxfs,
                Some(origin),
                incarnation,
                &pkeys_child,
            )
            .await
            .unwrap_err();
            assert_eq!(err, Error::Decommissioned(incarnation));
        });
    }

    /// Board 15005 (review 236 findings 1217, 1219, 1220, and storage v1/v2 ratchet gating):
    /// - Finding 1217: decommissioning host B (with a stale ephemeral index entry for a migrated
    ///   cell) must NOT touch host A's active `promoting: Some(inc_a)` head.
    /// - Finding 1219: a standalone ephemeral cell prepared with staged pre-copy segments is
    ///   completely reaped by GC after source disk loss + decommissioning its incarnation.
    /// - Finding 1220: promoting with `token == u64::MAX` (and taking ordinary `u64::MAX` heads)
    ///   allows subsequent reopen/take with `u64::MAX`.
    /// - Storage ratchet gating: a `storage == 1` bucket writes v35 heads for ordinary cells and
    ///   refuses `promote_ephemeral` with `Error::FormatGated` until ratcheted to `storage == 2`.
    #[test]
    fn promote_ephemeral_review_236_decommission_standalone_max_token_and_ratchet() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::cell::Kind;
        use crate::collector::Collector;
        use crate::keys::testing as test_keys;
        use crate::object_bucket::ObjectBucket;
        use extent_frame::spent::Spent;
        use object_store::memory::InMemory;
        use std::sync::Arc;
        use storage_device::ExtentId;

        futures::executor::block_on(async {
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let kms = test_keys::host_kms();
            let collector = Collector::new();
            let buckets = BTreeSet::from([crate::identity::NAMED]);

            // Create parent cell + version.
            let parent = test_cell(10);
            create(&*bucket, parent, 1).await.unwrap();
            let pwriter = Writer::open(bucket.clone(), parent, 1, 0).await.unwrap();
            let mut pchain = pwriter.chain();
            let pseg = SegmentBuilder::from(Commit {
                tag: pchain.tag(1),
                extents: vec![(ExtentId::new(parent.id, 1), b"parent-v1".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut pchain)
            .frame_as(pwriter.keys().encrypting(), pwriter.framing());
            let s = pwriter.add_segment(pseg).unwrap();
            pwriter.upload(s).await.unwrap();
            pwriter.acknowledge().await.unwrap();
            pwriter.checkpoint().await.unwrap();
            let origin = Origin { parent, at: s, epoch: pwriter.epoch() };

            let make_pkeys = |cell: CellId, owner: u64, inherit_parent: bool| {
                let kms = kms.clone();
                let pring = pwriter.keys().clone();
                async move {
                    let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, cell).await.unwrap();
                    let dek = crate::keys::wrap_dek(
                        (&kek_secret, kek.generation),
                        cell,
                        1,
                        &extent_frame::Secret::random(),
                    );
                    let inherited = if inherit_parent {
                        crate::keys::inherit(&pring, cell, (&kek_secret, kek.generation))
                    } else {
                        Vec::new()
                    };
                    PromoteKeys { owner, kek: Some(kek), deks: vec![dek], inherited }
                }
            };

            // 1. Finding 1217: host A holds the cell (`inc_a`), host B had a stale ephemeral index
            // entry from an aborted/former migration (`inc_b`). Host A prepares promotion, then
            // host B is decommissioned and GC sweeps: host A's prepared head must survive and
            // complete cutover cleanly.
            let child_a = test_cell(11);
            let (inc_a, inc_b) = (0xA001_u64, 0xB002_u64);
            refer_ephemeral(&*bucket, origin, inc_a, child_a).await.unwrap();
            refer_ephemeral(&*bucket, origin, inc_b, child_a).await.unwrap();
            let pkeys_a = make_pkeys(child_a, 0xAA, true).await;
            let prep = promote_ephemeral(
                &*bucket,
                child_a,
                Kind::RemovedFxfs,
                Some(origin),
                inc_a,
                &pkeys_a,
            )
            .await
            .unwrap();
            assert!(matches!(prep, Promoted::Ready(_)));
            decommission(&*bucket, &buckets, inc_b, 100).await.unwrap();
            collector.collect_cell(&*bucket, child_a, 200).await.unwrap();
            let head_after_b = head::get(&*bucket, child_a).await.unwrap().unwrap();
            assert!(!head_after_b.deleted(), "decommissioning B must not end A's prepared head");
            assert_eq!(head_after_b.promoting, Some(inc_a));

            // 2. Finding 1220: cutover of `child_a` with `token == u64::MAX`, then reopen with
            // `u64::MAX` must succeed.
            let w_a = Writer::open_for_promotion(bucket.clone(), child_a, 30).await.unwrap();
            let mut chain_a = w_a.chain();
            let seg_a = SegmentBuilder::from(Commit {
                tag: chain_a.tag(1),
                extents: vec![(ExtentId::new(child_a.id, 1), b"max-tok".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .close(&mut chain_a)
            .frame_as(w_a.keys().encrypting(), w_a.framing());
            let sa = w_a.add_segment(seg_a).unwrap();
            w_a.upload(sa).await.unwrap();
            w_a.acknowledge_with_checkpoint(&Spent::default(), u64::MAX).await.unwrap();
            let reopened = Writer::open(bucket.clone(), child_a, 31, u64::MAX).await.unwrap();
            assert_eq!(reopened.head().await.token, u64::MAX);
            assert_eq!(reopened.head().await.promoting, None);

            // Ordinary bucket cell taken with `u64::MAX` at `end == 0` must also remain reopenable
            // with `u64::MAX`.
            let ordinary = test_cell(12);
            create(&*bucket, ordinary, 77).await.unwrap();
            let _w_ord1 = Writer::open(bucket.clone(), ordinary, 40, u64::MAX).await.unwrap();
            let w_ord2 = Writer::open(bucket.clone(), ordinary, 41, u64::MAX).await.unwrap();
            assert_eq!(w_ord2.head().await.token, u64::MAX);

            // 3. Finding 1219: standalone ephemeral cell prepared with a staged pre-copy segment;
            // source loses disk and its incarnation is decommissioned -> collector reaps both the
            // prepared root head and the staged segment despite having no ephemeral index entry.
            let solo = test_cell(13);
            let inc_solo = 0x5010_u64;
            let pkeys_solo = make_pkeys(solo, 0x55, false).await;
            promote_ephemeral(&*bucket, solo, Kind::RemovedFxfs, None, inc_solo, &pkeys_solo)
                .await
                .unwrap();
            let w_solo = Writer::open_for_promotion(bucket.clone(), solo, 50).await.unwrap();
            let mut chain_solo = w_solo.chain();
            let staged = SegmentBuilder::continued(
                chain_solo.tag(1),
                vec![(ExtentId::new(solo.id, 1), b"staged-solo".to_vec())],
                &mut chain_solo,
            )
            .frame_as(w_solo.keys().encrypting(), w_solo.framing());
            let seg_solo = w_solo.add_segment(staged).unwrap();
            w_solo.upload(seg_solo).await.unwrap();
            let seg_key = w_solo.paths().segment(solo, seg_solo, w_solo.epoch());
            assert!(bucket::head(&*bucket, &seg_key).await.unwrap().is_some());
            // Collector sweep before decommission keeps the staged segment and leaves cell unsettled.
            collector.collect_cell(&*bucket, solo, 201).await.unwrap();
            assert!(bucket::head(&*bucket, &seg_key).await.unwrap().is_some());
            // Decommission `inc_solo` and sweep `solo` -> both head and staged segment are reaped!
            decommission(&*bucket, &buckets, inc_solo, 100).await.unwrap();
            collector.collect_cell(&*bucket, solo, 202).await.unwrap();
            assert!(
                head::get(&*bucket, solo).await.unwrap().is_none(),
                "standalone prepared head must be reaped after decommission (review 236 #1219)"
            );
            assert!(
                bucket::head(&*bucket, &seg_key).await.unwrap().is_none(),
                "standalone staged segment must be reaped after decommission (review 236 #1219)"
            );

            // 4. Storage ratchet v1 -> v2 gating: on a `storage == 1` bucket, ordinary cells write
            // v35 heads and `promote_ephemeral` fails with `Error::FormatGated`; once ratcheted to
            // `storage == 2`, promotion succeeds and writes v36 heads.
            let ratchet = Arc::new(
                formats::Ratchet::from_gates(formats::Gates {
                    storage: 1,
                    removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                })
                .unwrap(),
            );
            let gated_bucket = Arc::new(
                ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
                    .with_ratchet(ratchet.clone()),
            );
            let normal_v1 = test_cell(20);
            create(&*gated_bucket, normal_v1, 1).await.unwrap();
            let raw = bucket::get(&*gated_bucket, &layout::head(normal_v1)).await.unwrap().unwrap();
            let fmt = u32::from_le_bytes(raw.bytes[..4].try_into().unwrap());
            assert_eq!(fmt, layout::FORMAT_STORAGE_V1, "storage=1 must write v35 Head");
            assert_eq!(
                Head::decode(normal_v1, &raw.bytes).unwrap().promoting,
                None,
                "v35 Head decodes cleanly with promoting=None"
            );
            let gated_solo = test_cell(21);
            let pkeys_gated = make_pkeys(gated_solo, 0x99, false).await;
            let err = promote_ephemeral(
                &*gated_bucket,
                gated_solo,
                Kind::RemovedFxfs,
                None,
                0x777,
                &pkeys_gated,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err,
                Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_PROMOTING_HEAD,
                    gated: 1,
                }
            );
            // Ratchet to storage 2 -> promotion succeeds and writes v36 Head, while `Kind::Disk`
            // stays gated until storage 3.
            ratchet
                .advance(formats::Gates {
                    storage: layout::STORAGE_PROMOTING_HEAD,
                    removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                })
                .unwrap();
            promote_ephemeral(
                &*gated_bucket,
                gated_solo,
                Kind::RemovedFxfs,
                None,
                0x777,
                &pkeys_gated,
            )
            .await
            .unwrap();
            let raw_v2 =
                bucket::get(&*gated_bucket, &layout::head(gated_solo)).await.unwrap().unwrap();
            let fmt_v2 = u32::from_le_bytes(raw_v2.bytes[..4].try_into().unwrap());
            assert_eq!(fmt_v2, layout::FORMAT_STORAGE_V2, "storage=2 must write v36 Head");
            assert_eq!(Head::decode(gated_solo, &raw_v2.bytes).unwrap().promoting, Some(0x777));

            let gated_disk = test_cell(22);
            let pkeys_disk = make_pkeys(gated_disk, 0xaa, false).await;
            let disk_err =
                promote_ephemeral(&*gated_bucket, gated_disk, Kind::Disk, None, 0x778, &pkeys_disk)
                    .await
                    .unwrap_err();
            assert_eq!(
                disk_err,
                Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_DISK_KIND,
                    gated: layout::STORAGE_PROMOTING_HEAD,
                }
            );
            // Ratchet to storage 3 -> `Kind::Disk` promotion succeeds and writes v37 Head.
            ratchet
                .advance(formats::Gates {
                    storage: layout::STORAGE_DISK_KIND,
                    removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                })
                .unwrap();
            promote_ephemeral(&*gated_bucket, gated_disk, Kind::Disk, None, 0x778, &pkeys_disk)
                .await
                .unwrap();
            let raw_v3 =
                bucket::get(&*gated_bucket, &layout::head(gated_disk)).await.unwrap().unwrap();
            let fmt_v3 = u32::from_le_bytes(raw_v3.bytes[..4].try_into().unwrap());
            assert_eq!(fmt_v3, layout::FORMAT_STORAGE_V3, "storage=3 must write v37 Head");
            let decoded_v3 = Head::decode(gated_disk, &raw_v3.bytes).unwrap();
            assert_eq!(decoded_v3.kind, Some(Kind::Disk));
            assert_eq!(decoded_v3.promoting, Some(0x778));
        });
    }

    /// Board 15005 (review 236 finding 1226): real two-bucket `RoutedBucket` regression test for
    /// cross-bucket promotion + marked mirror GC (`collect_copy`). Parent lives in bucket A (1)
    /// and child lives in bucket B (2), which holds a marked mirror of parent's version. Even if
    /// B's collector removes the mirror copy and its hold in A while promotion runs after the
    /// parent dropped the version and retired the ephemeral reference, `promote_ephemeral` writes
    /// its regular clone reference directly in bucket A (`refer_in_parent`), so sweeping A keeps
    /// the inherited block readable.
    #[test]
    fn promote_ephemeral_cross_bucket_mirror_gc_preserves_inherited_data() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::cell::Kind;
        use crate::collector::Collector;
        use crate::keys::testing as test_keys;
        use crate::object_bucket::ObjectBucket;
        use crate::routed::{Resolve, RoutedBucket};
        use extent_frame::spent::Spent;
        use object_store::memory::InMemory;
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use storage_device::ExtentId;

        struct MapResolver(BTreeMap<u16, Arc<ObjectBucket>>);
        impl Resolve<ObjectBucket> for MapResolver {
            fn open<'a>(
                &'a self,
                _: &'a ObjectBucket,
                number: u16,
            ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, Error>> {
                let found = self.0.get(&number).cloned().ok_or(Error::NoBucket(number));
                Box::pin(std::future::ready(found))
            }
        }

        futures::executor::block_on(async {
            let bucket_a = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let bucket_b = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let details_a = crate::identity::Details {
                url: Some("memory:///bucket-a".into()),
                ..Default::default()
            };
            let details_b = crate::identity::Details {
                url: Some("memory:///bucket-b".into()),
                ..Default::default()
            };
            let id_a = crate::identity::format(&*bucket_a, &details_a).await.unwrap();
            let (id_b, registry) =
                crate::identity::add(&*bucket_a, &details_a, &*bucket_b, details_b).await.unwrap();
            crate::identity::spread(&registry, &*bucket_b).await.unwrap();

            let members =
                BTreeMap::from([(id_a.number, bucket_a.clone()), (id_b.number, bucket_b.clone())]);
            let resolver = Arc::new(MapResolver(members));
            let routed_a = Arc::new(RoutedBucket::new(bucket_a.clone(), resolver.clone()));
            let routed_b = Arc::new(RoutedBucket::new(bucket_b.clone(), resolver));

            // Create parent cell in bucket A and cut version 1 containing `p_ext`.
            let parent = CellId { tenant: 0, id: (u64::from(id_a.number) << 48) | 1 };
            let child = CellId { tenant: 0, id: (u64::from(id_b.number) << 48) | 2 };
            create(&*routed_a, parent, 1).await.unwrap();
            let pwriter = Writer::open(routed_a.clone(), parent, 1, 0).await.unwrap();
            let mut pchain = pwriter.chain();
            let p_ext = ExtentId::new(parent.id, 1);
            let pseg = SegmentBuilder::from(Commit {
                tag: pchain.tag(1),
                extents: vec![(p_ext, b"cross-bucket-parent-data".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut pchain)
            .frame_as(pwriter.keys().encrypting(), pwriter.framing());
            let s = pwriter.add_segment(pseg).unwrap();
            pwriter.upload(s).await.unwrap();
            pwriter.acknowledge().await.unwrap();
            pwriter.checkpoint().await.unwrap();
            let origin = Origin { parent, at: s, epoch: pwriter.epoch() };

            // Fork ephemeral child in bucket B (writes ephemeral reference in bucket A), install a
            // marked mirror of parent's version in bucket B (with a hold in bucket A), then drop
            // version 1 from parent A.
            let inc = 0xC055_u64;
            let pkeys = crate::keys::Parents::Held(pwriter.keys());
            fork_ephemeral(&*routed_b, child, 1, origin, (inc, pkeys)).await.unwrap();
            let mirrored =
                crate::mirror::mirror(&*routed_b, &*bucket_b, id_b.number, parent, origin.at)
                    .await
                    .unwrap();
            assert!(matches!(mirrored, crate::mirror::Mirrored::Done { .. }));
            pwriter.drop_versions(&BTreeSet::from([1])).await.unwrap();
            delete(&*routed_a, parent, 99, 10).await.unwrap();

            // Promote `child` from bucket B while B still holds the marked mirror.
            let kms = test_keys::host_kms();
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, child).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                child,
                1,
                &extent_frame::Secret::random(),
            );
            let inherited =
                crate::keys::inherit(pwriter.keys(), child, (&kek_secret, kek.generation));
            let pkeys_child =
                PromoteKeys { owner: 0xCC, kek: Some(kek), deks: vec![dek], inherited };
            let promoted = promote_ephemeral(
                &*routed_b,
                child,
                Kind::RemovedFxfs,
                Some(origin),
                inc,
                &pkeys_child,
            )
            .await
            .unwrap();
            assert!(matches!(promoted, Promoted::Ready(_)));

            // Verify regular clone reference landed directly in bucket A (NOT only in B's mirror).
            let ref_key = layout::reference(parent, origin.at, child);
            assert!(
                bucket::head(&*bucket_a, &ref_key).await.unwrap().is_some(),
                "promoted cross-bucket fork must write regular clone ref in parent bucket A"
            );
            assert!(
                bucket::head(&*bucket_b, &ref_key).await.unwrap().is_none(),
                "promoted cross-bucket fork must not rely on bucket B's marked mirror"
            );

            // Finish cutover and retire the ephemeral reference in A.
            let cwriter = Writer::open_for_promotion(routed_b.clone(), child, 20).await.unwrap();
            let mut cchain = cwriter.chain();
            let cseg = SegmentBuilder::from(Commit {
                tag: cchain.tag(1),
                extents: vec![(ExtentId::new(child.id, 1), b"child-own".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .close(&mut cchain)
            .frame_as(cwriter.keys().encrypting(), cwriter.framing());
            let cs = cwriter.add_segment(cseg).unwrap();
            cwriter.upload(cs).await.unwrap();
            cwriter.acknowledge_with_checkpoint(&Spent::default(), 5).await.unwrap();
            unrefer_ephemeral(&*routed_b, origin, inc, child).await.unwrap();

            // Sweep bucket B's mirror copy (deletes B's mirror copy and its hold in A because
            // parent is deleted and B's mirror has zero references!), then sweep parent A: A's
            // collector MUST still keep `parent`'s inherited segment because `ref_key` lives in A.
            let collector = Collector::new();
            collector.collect_copy(&*routed_b, &*bucket_b, id_b.number, parent).await.unwrap();
            assert!(
                bucket::head(&*bucket_b, &layout::mirror(parent, origin.at))
                    .await
                    .unwrap()
                    .is_none(),
                "bucket B's unreferenced mirror copy should be collected"
            );
            collector.collect_cell(&*routed_a, parent, 301).await.unwrap();

            // Fresh reader on `routed_b` recovers `child` and reads the inherited extent from A.
            let chead = head::get(&*routed_b, child).await.unwrap().unwrap();
            let recovered = crate::recovery::recover_from(
                &*routed_b,
                child,
                chead.origin(),
                Some(chead),
                cwriter.keys(),
            )
            .await
            .unwrap();
            let loc = recovered.state.extents.get(&p_ext).expect("inherited extent must remain");
            let data = crate::fetch::read(&routed_b, cwriter.keys(), p_ext, loc).await.unwrap();
            assert_eq!(data, b"cross-bucket-parent-data");
        });
    }

    /// Board 15048 (review 241 findings 1238, 1239, 1240, 1243, 1244, 1245, 1246, 1253, 1254,
    /// 1256, 1258): storage v1 ratchet completeness, v35 interrupted-promotion upgrade safety,
    /// malformed promoting head rejection, delayed clone-ref GC safety, and v35 head reporting.
    #[test]
    fn promote_ephemeral_review_241_regressions() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::cell::Kind;
        use crate::collector::Collector;
        use crate::gc_metrics::{Shared, SweepReport};
        use crate::keys::testing as test_keys;
        use crate::object_bucket::ObjectBucket;
        use crate::sweep::{Limits, Sweep};
        use object_store::memory::InMemory;
        use std::sync::Arc;
        use storage_device::ExtentId;

        futures::executor::block_on(async {
            // 1. Finding 1238: an interrupted v35 staged promotion head (`format == 35, end == 0,
            // token == u64::MAX`) must be upgraded in place to `Promoted::Ready` (`promoting =
            // Some(inc), token = 0`) instead of mistaken for `AlreadyUploaded`.
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let kms = test_keys::host_kms();
            let v35_cell = test_cell(60);
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, v35_cell).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                v35_cell,
                1,
                &extent_frame::Secret::random(),
            );
            let pkeys = PromoteKeys {
                owner: 0x3535,
                kek: Some(kek.clone()),
                deks: vec![dek],
                inherited: Vec::new(),
            };
            let mut legacy = Head::of(Made::Root, 0x3535);
            legacy.kind = Some(Kind::RemovedFxfs);
            legacy.token = u64::MAX;
            legacy.keks.push(kek);
            legacy.deks = pkeys.deks.clone();
            let (_, v35_bytes) = legacy.encode_for_storage(1).unwrap();
            bucket::create(&*bucket, &layout::head(v35_cell), v35_bytes.clone()).await.unwrap();

            // Finding 1256: decoding the on-disk v35 head preserves `format == 35`, so GC metrics
            // report it in `head_versions[35]` and `lagging_heads[35]`.
            let decoded_v35 = head::get(&*bucket, v35_cell).await.unwrap().unwrap();
            assert_eq!(decoded_v35.format, layout::FORMAT_STORAGE_V1);
            let metrics_shared = Arc::new(Shared::<SweepReport>::default());
            Collector::new()
                .observer(Some(metrics_shared.clone()))
                .collect_cell(&*bucket, v35_cell, 1)
                .await
                .unwrap();
            let report = metrics_shared.take();
            assert_eq!(report.formats.head_versions.get(&layout::FORMAT_STORAGE_V1), Some(&1));
            assert_eq!(
                report.formats.lagging_heads.get(&layout::FORMAT_STORAGE_V1).map(Vec::len),
                Some(1)
            );

            // Upgrading the legacy v35 staged head must yield `Promoted::Ready` (never
            // `AlreadyUploaded`), upgrading it to v36 with `promoting = Some(inc), token = 0`.
            let upgraded =
                promote_ephemeral(&*bucket, v35_cell, Kind::RemovedFxfs, None, 0x777, &pkeys)
                    .await
                    .unwrap();
            assert!(
                matches!(upgraded, Promoted::Ready(ref h) if h.promoting == Some(0x777) && h.token == 0),
                "interrupted v35 staged head must upgrade to Ready, got {upgraded:?} (#1238)"
            );

            // 2. Finding 1258: malformed v36 head with `promoting = Some(_)` and `end > 0` is
            // rejected by `Head::decode` as `Corrupt`, and GC refuses the pass without modifying
            // or deleting committed segments.
            let corrupt_cell = test_cell(61);
            create(&*bucket, corrupt_cell, 1).await.unwrap();
            let cw = Writer::open(bucket.clone(), corrupt_cell, 1, 0).await.unwrap();
            let mut cchain = cw.chain();
            let cseg = SegmentBuilder::from(Commit {
                tag: cchain.tag(1),
                extents: vec![(ExtentId::new(corrupt_cell.id, 1), b"keep-me".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .close(&mut cchain)
            .frame_as(cw.keys().encrypting(), cw.framing());
            let cs = cw.add_segment(cseg).unwrap();
            cw.upload(cs).await.unwrap();
            cw.acknowledge().await.unwrap();
            let mut bad_head = cw.head().await;
            bad_head.promoting = Some(0xDEAD);
            let bad_bytes = layout::encode_head(&bad_head);
            assert!(
                matches!(Head::decode(corrupt_cell, &bad_bytes), Err(Error::Corrupt(_))),
                "Head::decode must reject promoting=Some with end>0 (#1258)"
            );
            bucket::create(
                &*bucket,
                &layout::decommissioned(crate::identity::NAMED, 0xDEAD),
                Vec::new(),
            )
            .await
            .unwrap();
            let seg_key = cw.paths().segment(corrupt_cell, cs, cw.epoch());
            bucket
                .put(&layout::head(corrupt_cell), bad_bytes.into(), bucket::PutMode::Overwrite)
                .await
                .unwrap();
            let gc_err =
                Collector::new().collect_cell(&*bucket, corrupt_cell, 2).await.unwrap_err();
            assert!(matches!(gc_err, Error::Corrupt(_)));
            assert!(
                bucket::head(&*bucket, &seg_key).await.unwrap().is_some(),
                "committed segment must not be deleted on malformed promoting head (#1258)"
            );

            // 3. Finding 1239 & 1240 & 1243: at storage 1, `Unframed::frame_as(..., 35)` writes a
            // v35 segment footer, `recovery::checkpoint_at` writes a v35 checkpoint, and `Sweep`
            // (wrapping `Counted<B>`) writes a v35 collector lease.
            let v1_store = Arc::new(InMemory::new());
            let v1_ratchet = Arc::new(
                formats::Ratchet::from_gates(formats::Gates {
                    storage: 1,
                    removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
                })
                .unwrap(),
            );
            let v1_bucket =
                Arc::new(ObjectBucket::new(v1_store.clone(), "").with_ratchet(v1_ratchet));
            let v1_cell = test_cell(62);
            create(&*v1_bucket, v1_cell, 1).await.unwrap();
            let w1 = Writer::open(v1_bucket.clone(), v1_cell, 1, 0).await.unwrap();
            let mut ch1 = w1.chain();
            let obj1 = SegmentBuilder::from(Commit {
                tag: ch1.tag(1),
                extents: vec![(ExtentId::new(v1_cell.id, 1), b"v1-data".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut ch1)
            .frame_as(w1.keys().encrypting(), layout::Framing::flat(layout::FORMAT_STORAGE_V1));
            let seg_bytes = obj1.segment.read().unwrap();
            let footer_raw = extent_frame::footer(&seg_bytes, &extent_frame::NoKeys).unwrap();
            let footer_ver: u32 = layout::decode(&footer_raw[..4]).unwrap();
            assert_eq!(footer_ver, layout::FORMAT_STORAGE_V1, "segment footer must be v35 (#1239)");
            let s1 = w1.add_segment(obj1).unwrap();
            w1.upload(s1).await.unwrap();
            w1.acknowledge().await.unwrap();
            crate::recovery::checkpoint_at(
                &*v1_bucket,
                v1_cell,
                s1,
                crate::keys::Parents::Held(w1.keys()),
            )
            .await
            .unwrap();
            let cp_key = w1.paths().checkpoint(v1_cell, s1, w1.epoch());
            let cp_obj = bucket::get(&*v1_bucket, &cp_key).await.unwrap().unwrap();
            let cp_decoded = extent_frame::table::decode(
                &cp_obj.bytes,
                &extent_frame::NoKeys,
                formats::Format { name: "bucket layout (v35)", oldest: 31, current: 35 },
            );
            assert!(
                cp_decoded.is_ok(),
                "fork-created checkpoint at storage 1 must be readable by v35 (#1240): {cp_decoded:?}"
            );
            let sweep = Sweep {
                mode: crate::sweep::Mode::Delete,
                at_once: 1,
                lease: 60_000,
                slowest: 0,
                spawned: false,
            };
            sweep
                .run_limited(
                    &v1_bucket,
                    Option::<&Arc<ObjectBucket>>::None,
                    None,
                    &Limits::default(),
                    |_| {},
                )
                .await;
            let lease_obj =
                bucket::get(&*v1_bucket, &layout::collector_lease(v1_cell)).await.unwrap().unwrap();
            let lease_ver: u32 = layout::decode(&lease_obj.bytes[..4]).unwrap();
            assert_eq!(
                lease_ver,
                layout::FORMAT_STORAGE_V1,
                "Sweep/Counted must write v35 lease (#1243)"
            );

            // 4. Finding 1244 & 1245: interrupted format retry on a storage-1 bucket writes v35
            // Identity and Registry even from a default-ratchet CLI handle, and `record_master_key`
            // keeps the Registry at v35.
            let fmt_bucket = ObjectBucket::new(Arc::new(InMemory::new()), "");
            let v1_gates =
                formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            bucket::create(&fmt_bucket, layout::FORMATS, v1_gates.encode()).await.unwrap();
            let id = crate::identity::format(
                &fmt_bucket,
                &crate::identity::Details {
                    master_key_id: Some("k1".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(
                id.format,
                layout::FORMAT_STORAGE_V1,
                "format retry must write v35 identity (#1244)"
            );
            let reg_obj = bucket::get(&fmt_bucket, layout::BUCKETS).await.unwrap().unwrap();
            let reg_ver: u32 = layout::decode(&reg_obj.bytes[..4]).unwrap();
            assert_eq!(
                reg_ver,
                layout::FORMAT_STORAGE_V1,
                "format retry must write v35 registry (#1244)"
            );
            let rotated = crate::identity::record_master_key(&fmt_bucket, id.number, "k2")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                rotated.format,
                layout::FORMAT_STORAGE_V1,
                "record_master_key must write v35 registry at storage 1 (#1245)"
            );

            // 5. Finding 1246: pre-ratchet non-empty bucket with no `formats` object pins host
            // ratchet to `OLDEST_STORAGE` (1) instead of silently enabling v36.
            let pre_ratchet = ObjectBucket::new(Arc::new(InMemory::new()), "");
            bucket::create(&pre_ratchet, &layout::head(test_cell(63)), v35_bytes).await.unwrap();
            let host_ratchet = formats::Ratchet::current();
            assert_eq!(
                crate::gates::load_for_host(&pre_ratchet, &host_ratchet).await.unwrap(),
                None
            );
            assert_eq!(
                host_ratchet.storage(),
                formats::gates::OLDEST_STORAGE,
                "non-empty pre-ratchet bucket without formats must stay at OLDEST_STORAGE (#1246)"
            );

            // 6. Finding 1254: even if a delayed `refer_in_parent` PUT lands AFTER child GC has
            // abandoned and swept a promoting fork, the retirement mark stays and parent GC still
            // reclaims the dropped parent version's data.
            let p54 = test_cell(64);
            let c54 = test_cell(65);
            create(&*bucket, p54, 1).await.unwrap();
            let pw54 = Writer::open(bucket.clone(), p54, 1, 0).await.unwrap();
            let mut pch54 = pw54.chain();
            let pseg54 = SegmentBuilder::from(Commit {
                tag: pch54.tag(1),
                extents: vec![(ExtentId::new(p54.id, 1), b"p54-data".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut pch54)
            .frame_as(pw54.keys().encrypting(), pw54.framing());
            let ps54 = pw54.add_segment(pseg54).unwrap();
            pw54.upload(ps54).await.unwrap();
            pw54.acknowledge().await.unwrap();
            pw54.checkpoint().await.unwrap();
            let origin54 = Origin { parent: p54, at: ps54, epoch: pw54.epoch() };
            let inc54 = 0x5454_u64;
            let (ks54, kek54) = crate::keys::new_cell_kek(&kms, c54).await.unwrap();
            let dek54 = crate::keys::wrap_dek(
                (&ks54, kek54.generation),
                c54,
                1,
                &extent_frame::Secret::random(),
            );
            let inh54 = crate::keys::inherit(pw54.keys(), c54, (&ks54, kek54.generation));
            let pk54 =
                PromoteKeys { owner: 0x54, kek: Some(kek54), deks: vec![dek54], inherited: inh54 };
            promote_ephemeral(&*bucket, c54, Kind::RemovedFxfs, Some(origin54), inc54, &pk54)
                .await
                .unwrap();
            pw54.drop_versions(&BTreeSet::from([1])).await.unwrap();
            // Decommission inc54 and sweep child c54 -> retires ref WITH mark.
            bucket::create(
                &*bucket,
                &layout::decommissioned(crate::identity::NAMED, inc54),
                Vec::new(),
            )
            .await
            .unwrap();
            Collector::new().collect_cell(&*bucket, c54, 10).await.unwrap();
            let late_ref = layout::reference(p54, origin54.at, c54);
            let mark_key = layout::retired_of(&late_ref).unwrap();
            assert!(
                bucket::head(&*bucket, &mark_key).await.unwrap().is_some(),
                "abandoned promoting fork must leave a retirement mark (#1254)"
            );
            // Deliver a delayed `refer_in_parent` PUT AFTER child GC completed.
            bucket::create(&*bucket, &late_ref, layout::encode(&layout::Reference::of(0x54)))
                .await
                .unwrap();
            // Delete parent and sweep parent: pass 1 reaps the stale delayed reference via the
            // retirement mark, and pass 2 reclaims parent's data.
            delete(&*bucket, p54, 99, 10).await.unwrap();
            Collector::new().collect_cell(&*bucket, p54, 11).await.unwrap();
            assert!(
                bucket::head(&*bucket, &late_ref).await.unwrap().is_none(),
                "parent GC pass 1 must reap delayed reference marked retired (#1254)"
            );
            Collector::new().collect_cell(&*bucket, p54, 12).await.unwrap();
            assert!(
                bucket::head(&*bucket, &pw54.paths().segment(p54, ps54, pw54.epoch()))
                    .await
                    .unwrap()
                    .is_none(),
                "parent data must be collected despite delayed refer_in_parent PUT (#1254)"
            );
        });
    }

    /// Board 15127 (review 243 findings 1267, 1270, 1271, 1272, 1273, 1275, 1278):
    /// pre-ratchet ID allocation, storage-1 registry spread, add-bucket v35 retry, promotion
    /// ownership transfer across migration, operator force_delete of standalone promoting heads,
    /// tenant-reap retirement marks, and stopped-writer upload errors.
    #[test]
    fn promote_ephemeral_review_243_regressions() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::cell::Kind;
        use crate::collector::Collector;
        use crate::keys::testing as test_keys;
        use crate::object_bucket::ObjectBucket;
        use object_store::memory::InMemory;
        use std::sync::Arc;
        use storage_device::ExtentId;

        futures::executor::block_on(async {
            // 1. Finding 1267: first ID allocation on a non-empty pre-ratchet root without
            // `formats` must NOT create `formats` at storage 2.
            let pre_root = ObjectBucket::new(Arc::new(InMemory::new()), "");
            let v35_id = crate::identity::Identity {
                format: layout::FORMAT_STORAGE_V1,
                number: crate::identity::ROOT,
                id: 0x1267,
            };
            bucket::create(&pre_root, layout::IDENTITY, layout::encode(&v35_id)).await.unwrap();
            let v35_reg = crate::identity::Registry {
                format: layout::FORMAT_STORAGE_V1,
                version: 1,
                buckets: vec![crate::identity::Entry {
                    number: crate::identity::ROOT,
                    id: 0x1267,
                    details: Default::default(),
                }],
            };
            bucket::create(&pre_root, layout::BUCKETS, layout::encode(&v35_reg)).await.unwrap();
            let allocator = crate::objectid::Allocator::new();
            let allocated = allocator.next(&pre_root).await.unwrap();
            assert_eq!(
                crate::gates::get(&pre_root).await.unwrap(),
                None,
                "ID allocation on pre-ratchet root must not silently create formats (#1267)"
            );
            // Finding 1321: the permanent objectid block object on a pre-ratchet root must be
            // encoded as v35 even from a default-ratchet handle.
            let block = allocated / crate::objectid::ID_BLOCK;
            let block_obj =
                bucket::get(&pre_root, &layout::objectid_block(block)).await.unwrap().unwrap();
            let block_ver: u32 = layout::decode(&block_obj.bytes[..4]).unwrap();
            assert_eq!(
                block_ver,
                layout::FORMAT_STORAGE_V1,
                "objectid block on pre-ratchet root must be v35 (#1321)"
            );
            // Finding 1321: an existing readable identity with an incompatible future `formats`
            // gate must refuse ID allocation.
            let future_root = ObjectBucket::new(Arc::new(InMemory::new()), "");
            bucket::create(&future_root, layout::IDENTITY, layout::encode(&v35_id)).await.unwrap();
            let future_gates = formats::Gates {
                storage: formats::gates::CURRENT_STORAGE + 1,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            bucket::create(&future_root, layout::FORMATS, future_gates.encode()).await.unwrap();
            let err = crate::objectid::Allocator::new().next(&future_root).await.unwrap_err();
            assert!(
                matches!(err, Error::Gates(formats::GateError::IncompatibleGate { .. })),
                "allocator must refuse incompatible persisted formats gate (#1321): {err:?}"
            );
            // Finding 1322: an interrupted root format (identity present, buckets missing) must
            // finish creating the buckets registry on first allocation.
            let half_root = ObjectBucket::new(Arc::new(InMemory::new()), "");
            bucket::create(&half_root, layout::IDENTITY, layout::encode(&v35_id)).await.unwrap();
            let _ = crate::objectid::Allocator::new().next(&half_root).await.unwrap();
            assert!(
                crate::identity::registry(&half_root).await.unwrap().is_some(),
                "first allocation must recover missing root registry after interrupted format (#1322)"
            );

            // 2. Findings 1270 & 1271: add member at storage 1, ratchet root to 2 (leaving member
            // lagging at 1). Retrying `identity::add` accepts the member's v35 identity (#1271),
            // and `identity::spread` encodes the registry at v35 for the storage-1 member (#1270).
            let root = ObjectBucket::new(Arc::new(InMemory::new()), "");
            let member = ObjectBucket::new(Arc::new(InMemory::new()), "");
            let v1_gates =
                formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
            bucket::create(&root, layout::FORMATS, v1_gates.encode()).await.unwrap();
            let _ = crate::identity::format(&root, &Default::default()).await.unwrap();
            let member_details = crate::identity::Details {
                url: Some("memory:///member-1271".into()),
                master_key_id: Some("k1".into()),
                ..Default::default()
            };
            let (m_id, _) =
                crate::identity::add(&root, &Default::default(), &member, member_details.clone())
                    .await
                    .unwrap();
            assert_eq!(m_id.format, layout::FORMAT_STORAGE_V1);
            // Ratchet ONLY root to storage 2; member stays at storage 1.
            crate::gates::ratchet(&root, Some(2), None).await.unwrap();
            let (retry_id, _) =
                crate::identity::add(&root, &Default::default(), &member, member_details)
                    .await
                    .unwrap();
            assert_eq!(
                (retry_id.number, retry_id.id),
                (m_id.number, m_id.id),
                "add-bucket retry must accept existing v35 member identity after ratchet (#1271)"
            );
            let rotated = crate::identity::record_master_key(&root, m_id.number, "k2")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rotated.format, layout::FORMAT_STORAGE_V2);
            // Re-pin member to storage 1 (simulating interrupted ratchet) and spread.
            let m_ver = bucket::get(&member, layout::FORMATS).await.unwrap().unwrap().meta.version;
            bucket::update(&member, layout::FORMATS, v1_gates.encode(), &m_ver).await.unwrap();
            crate::identity::spread(&rotated, &member).await.unwrap();
            let spread_obj = bucket::get(&member, layout::BUCKETS).await.unwrap().unwrap();
            let spread_ver: u32 = layout::decode(&spread_obj.bytes[..4]).unwrap();
            assert_eq!(
                spread_ver,
                layout::FORMAT_STORAGE_V1,
                "identity::spread must encode v35 for a storage-1 member bucket (#1270)"
            );

            // 3. Finding 1272: transferring a staged promotion head during migration protects it
            // when the source host incarnation is subsequently decommissioned.
            let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let kms = test_keys::host_kms();
            let c72 = test_cell(72);
            let (ks72, kek72) = crate::keys::new_cell_kek(&kms, c72).await.unwrap();
            let dek72 = crate::keys::wrap_dek(
                (&ks72, kek72.generation),
                c72,
                1,
                &extent_frame::Secret::random(),
            );
            let pk72 = PromoteKeys {
                owner: 0x72,
                kek: Some(kek72),
                deks: vec![dek72],
                inherited: Vec::new(),
            };
            promote_ephemeral(&*bucket, c72, Kind::RemovedFxfs, None, 101, &pk72).await.unwrap();
            transfer_promotion(&*bucket, c72, 202).await.unwrap();
            bucket::create(
                &*bucket,
                &layout::decommissioned(crate::identity::NAMED, 101),
                Vec::new(),
            )
            .await
            .unwrap();
            Collector::new().collect_cell(&*bucket, c72, 10).await.unwrap();
            let h72 = head::get(&*bucket, c72).await.unwrap().unwrap();
            assert!(!h72.deleted(), "migrated promoting head must survive source decomm (#1272)");
            assert_eq!(h72.promoting, Some(202));

            // 4. Finding 1273: standalone `promoting = Some(0)` refuses normal `delete`, but
            // operator `force_delete` ends it cleanly.
            let c73 = test_cell(73);
            let (ks73, kek73) = crate::keys::new_cell_kek(&kms, c73).await.unwrap();
            let dek73 = crate::keys::wrap_dek(
                (&ks73, kek73.generation),
                c73,
                1,
                &extent_frame::Secret::random(),
            );
            let pk73 = PromoteKeys {
                owner: 0x73,
                kek: Some(kek73),
                deks: vec![dek73],
                inherited: Vec::new(),
            };
            promote_ephemeral(&*bucket, c73, Kind::RemovedFxfs, None, 0, &pk73).await.unwrap();
            assert_eq!(delete(&*bucket, c73, 1, 1).await, Err(Error::Stale));
            force_delete(&*bucket, c73, 2).await.unwrap();
            assert!(head::get(&*bucket, c73).await.unwrap().unwrap().deleted());

            // 5. Finding 1275: tenant reaping (`delete_existing`) on a promoting clone head
            // downgrades `made` to `Made::Forking` so child GC writes a retirement mark.
            let p75 = test_cell(74);
            let c75 = test_cell(75);
            create(&*bucket, p75, 1).await.unwrap();
            let pw75 = Writer::open(bucket.clone(), p75, 1, 0).await.unwrap();
            let mut pch75 = pw75.chain();
            let pseg75 = SegmentBuilder::from(Commit {
                tag: pch75.tag(1),
                extents: vec![(ExtentId::new(p75.id, 1), b"p75".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut pch75)
            .frame_as(pw75.keys().encrypting(), pw75.framing());
            let ps75 = pw75.add_segment(pseg75).unwrap();
            pw75.upload(ps75).await.unwrap();
            pw75.acknowledge().await.unwrap();
            pw75.checkpoint().await.unwrap();
            let origin75 = Origin { parent: p75, at: ps75, epoch: pw75.epoch() };
            let (ks75, kek75) = crate::keys::new_cell_kek(&kms, c75).await.unwrap();
            let dek75 = crate::keys::wrap_dek(
                (&ks75, kek75.generation),
                c75,
                1,
                &extent_frame::Secret::random(),
            );
            let inh75 = crate::keys::inherit(pw75.keys(), c75, (&ks75, kek75.generation));
            let pk75 =
                PromoteKeys { owner: 0x75, kek: Some(kek75), deks: vec![dek75], inherited: inh75 };
            promote_ephemeral(&*bucket, c75, Kind::RemovedFxfs, Some(origin75), 303, &pk75)
                .await
                .unwrap();
            assert!(
                matches!(
                    delete_unmade_child(&*bucket, c75, 99, u64::MAX, UnmadeHead::Untaken).await,
                    Err(Error::Stale)
                ),
                "delete_unmade_child must refuse promoting heads with Error::Stale (board 15718)"
            );
            // Review 439 #2793, review 444 #2812/#2813: Untaken / mismatched OwnedBy must refuse
            // a head already taken by another writer even under the same host fencing token, while
            // OwnedBy { holder } retires both untaken heads and epoch-1 heads of that holder.
            let c93 = test_cell(2793);
            assert!(crate::keys::make(&*bucket, &kms, c93, 1).await.unwrap());
            let read93 = head::read(&*bucket, c93).await.unwrap();
            let _ = head::take(
                &*bucket,
                c93,
                read93,
                &head::Taking {
                    holder: 777,
                    token: 50,
                    kind: None,
                    keys: None,
                    fast_wal: None,
                    fast_wal_allowed: None,
                    for_promotion: false,
                    without_states: false,
                },
            )
            .await
            .unwrap();
            assert!(
                matches!(
                    delete_unmade_child(&*bucket, c93, 99, 50, UnmadeHead::Untaken).await,
                    Err(Error::Stale)
                ),
                "Untaken must refuse a head already taken by another writer with the same token"
            );
            assert!(
                matches!(
                    delete_unmade_child(&*bucket, c93, 99, 50, UnmadeHead::OwnedBy { holder: 888 })
                        .await,
                    Err(Error::Stale)
                ),
                "OwnedBy must refuse a head held by a different holder with the same token"
            );
            assert!(
                matches!(
                    delete_unmade_child(&*bucket, c93, 99, 50, UnmadeHead::OwnedBy { holder: 0 })
                        .await,
                    Err(Error::Stale)
                ),
                "OwnedBy with zero holder must refuse an already-taken head"
            );
            assert!(
                delete_unmade_child(&*bucket, c93, 99, 50, UnmadeHead::OwnedBy { holder: 777 })
                    .await
                    .unwrap(),
                "OwnedBy with matching holder and epoch 1 must retire the abandoned head"
            );
            // Untaken head retired by OwnedBy (crash before head::take; review 444 #2813).
            let c94 = test_cell(2813);
            assert!(crate::keys::make(&*bucket, &kms, c94, 1).await.unwrap());
            assert!(
                delete_unmade_child(&*bucket, c94, 99, 50, UnmadeHead::OwnedBy { holder: 777 })
                    .await
                    .unwrap(),
                "OwnedBy must also retire an untaken (epoch 0) head if crash occurred before take"
            );
            assert!(delete_existing(&*bucket, c75, 99, u64::MAX).await.unwrap());
            let h75 = head::get(&*bucket, c75).await.unwrap().unwrap();
            assert!(
                h75.forking().is_some(),
                "delete_existing on promoting clone must downgrade to Made::Forking (#1275)"
            );
            Collector::new().collect_cell(&*bucket, c75, 11).await.unwrap();
            let mark75 = layout::retired(p75, origin75.at, c75);
            assert!(
                bucket::head(&*bucket, &mark75).await.unwrap().is_some(),
                "tenant-reaped promoting fork must leave a retirement mark (#1275)"
            );

            // 6. Finding 1278: after a permanent upload failure stops a Writer and clears pending
            // segment bodies, uploading a second staged segment must return `Err`, not `Ok(())`.
            let c78 = test_cell(78);
            create(&*bucket, c78, 1).await.unwrap();
            let w78 = Writer::open(bucket.clone(), c78, 1, 0).await.unwrap();
            let mut ch78 = w78.chain();
            let obj78_a = SegmentBuilder::from(Commit {
                tag: ch78.tag(1),
                extents: vec![(ExtentId::new(c78.id, 1), b"a".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .close(&mut ch78)
            .frame_as(w78.keys().encrypting(), w78.framing());
            let obj78_b = SegmentBuilder::from(Commit {
                tag: ch78.tag(2),
                extents: vec![(ExtentId::new(c78.id, 2), b"b".to_vec())],
                capacity: Some(1 << 20),
                next_sequence: 3,
                ..Commit::default()
            })
            .close(&mut ch78)
            .frame_as(w78.keys().encrypting(), w78.framing());
            let s78_a = w78.add_segment(obj78_a).unwrap();
            let s78_b = w78.add_segment(obj78_b).unwrap();
            // Pre-populate segment 0 with corrupt bytes so uploading `s78_a` stops the writer.
            let conflict_key = w78.paths().segment(c78, s78_a, w78.epoch());
            bucket::create(&*bucket, &conflict_key, b"corrupt".to_vec()).await.unwrap();
            assert!(w78.upload(s78_a).await.is_err());
            assert!(
                w78.upload(s78_b).await.is_err(),
                "stopped writer must return Err for discarded second segment, not Ok(()) (#1278)"
            );

            // 7. Findings 1318 & 1319: even if a staged promoting fork head still names a
            // decommissioned source incarnation (e.g. delayed Head PUT), child GC must NOT retire
            // it while another non-decommissioned host incarnation holds a live ephemeral
            // reference; and `delete_unpromoted` when no head exists yet writes a `Made::Own`
            // tombstone fencing any delayed create-only Head PUT.
            let c19 = test_cell(79);
            let (ks19, kek19) = crate::keys::new_cell_kek(&kms, c19).await.unwrap();
            let dek19 = crate::keys::wrap_dek(
                (&ks19, kek19.generation),
                c19,
                1,
                &extent_frame::Secret::random(),
            );
            let inh19 = crate::keys::inherit(pw75.keys(), c19, (&ks19, kek19.generation));
            let pk19 =
                PromoteKeys { owner: 0x79, kek: Some(kek19), deks: vec![dek19], inherited: inh19 };
            // Destination incarnation 404 holds a live ephemeral reference on p75.
            refer_ephemeral(&*bucket, origin75, 404, c19).await.unwrap();
            // Source incarnation 101 (already decommissioned above!) lands a staged promoting head.
            let mut late_head = Head::of(Made::Clone(origin75), 0x79);
            late_head.kind = Some(Kind::RemovedFxfs);
            late_head.promoting = Some(101);
            late_head.keks = pk19.kek.clone().into_iter().collect();
            late_head.deks = pk19.deks.clone();
            late_head.inherited = pk19.inherited.clone();
            let (_, late_bytes) = late_head.encode_for_storage(2).unwrap();
            bucket::create(&*bucket, &layout::head(c19), late_bytes).await.unwrap();
            Collector::new().collect_cell(&*bucket, c19, 12).await.unwrap();
            assert!(
                !head::get(&*bucket, c19).await.unwrap().unwrap().deleted(),
                "GC must not retire promoting fork while live destination holds ephemeral ref (#1318/#1319)"
            );
            // `delete_unpromoted` on a cell with no visible head yet creates a deleted tombstone
            // so a delayed `promote_ephemeral` create-only PUT is fenced as `Error::Deleted`.
            let c20 = test_cell(80);
            assert!(delete_unpromoted(&*bucket, c20, 0x80, 99).await.unwrap());
            assert!(head::get(&*bucket, c20).await.unwrap().unwrap().deleted());
        });
    }

    #[test]
    fn promote_ephemeral_stale_decommission_rollback_must_not_retire_live_promoted_ref() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::cell::Kind;
        use crate::collector::Collector;
        use crate::keys::testing as test_keys;
        use crate::testing::Fault;
        use std::future::Future;
        use std::sync::Arc;
        use std::task::Context;
        use storage_device::ExtentId;

        let sim = SimBucket::new();
        let direct = Arc::new(Direct(sim.clone()));
        let kms = test_keys::host_kms();

        block_on(async {
            let parent = test_cell(90);
            let child = test_cell(91);
            let inc1 = 0x101u64;
            let inc2 = 0x202u64;
            let owner = 0x91u64;
            let ver = 1u64;

            // 1. Parent commits a live extent and cuts version 1 at segment 0.
            create(&*direct, parent, 1).await.unwrap();
            let pwriter = Writer::open(direct.clone(), parent, 1, 0).await.unwrap();
            let mut pchain = pwriter.chain();
            let p_ext = ExtentId::new(parent.id, 1);
            let p_payload = b"inherited-live-payload";
            let pseg = SegmentBuilder::from(Commit {
                tag: pchain.tag(1),
                extents: vec![(p_ext, p_payload.to_vec())],
                root: Some(b"proot".to_vec()),
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: ver, keep_last: None }, &mut pchain)
            .frame_as(pwriter.keys().encrypting(), pwriter.framing());
            let ps0 = pwriter.add_segment(pseg).unwrap();
            pwriter.upload(ps0).await.unwrap();
            pwriter.acknowledge().await.unwrap();
            pwriter.checkpoint().await.unwrap();
            let origin = Origin { parent, at: ps0, epoch: pwriter.epoch() };

            // 2. Host 1 (inc1) forks `child` ephemerally from `(parent, ver)`.
            refer_ephemeral(&*direct, origin, inc1, child).await.unwrap();
            let (kek_secret, kek) = crate::keys::new_cell_kek(&kms, child).await.unwrap();
            let dek = crate::keys::wrap_dek(
                (&kek_secret, kek.generation),
                child,
                1,
                &extent_frame::Secret::random(),
            );
            let inherited =
                crate::keys::inherit(pwriter.keys(), child, (&kek_secret, kek.generation));
            let pkeys = PromoteKeys { owner, kek: Some(kek), deks: vec![dek], inherited };

            // 3. Host 1 starts `promote_ephemeral` and pauses right after `refer_in_parent` PUTs
            //    `refs/<at>/<child>`, just as the post-write `check_decommissioned()` HEAD is queued.
            let ref_key = layout::reference(parent, origin.at, child);
            let tombstone_key = layout::decommissioned(layout::ephemeral_bucket(child), inc1);
            let mut stalled = std::pin::pin!(promote_ephemeral(
                &*sim,
                child,
                Kind::RemovedFxfs,
                Some(origin),
                inc1,
                &pkeys,
            ));
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            let mut saw_ref_put = false;
            loop {
                assert!(
                    stalled.as_mut().poll(&mut cx).is_pending(),
                    "stalled promote_ephemeral finished before post-write decommission check"
                );
                assert!(sim.waiting() > 0, "stalled promote_ephemeral has no pending bucket op");
                let desc = sim.describe(0);
                if saw_ref_put && desc.contains(&tombstone_key) {
                    break;
                }
                if desc.contains(&ref_key) {
                    saw_ref_put = true;
                }
                sim.complete(0, Fault::None);
            }

            // 4. Meanwhile, `child` is live-migrated to Host 2 (inc2), Host 1 is decommissioned,
            //    and Host 2 completes promotion cutover and retires its ephemeral reference.
            refer_ephemeral(&*direct, origin, inc2, child).await.unwrap();
            transfer_promotion(&*direct, child, inc2).await.unwrap();
            let buckets = BTreeSet::from([crate::identity::NAMED]);
            decommission(&*direct, &buckets, inc1, 100).await.unwrap();

            let ready =
                promote_ephemeral(&*direct, child, Kind::RemovedFxfs, Some(origin), inc2, &pkeys)
                    .await
                    .unwrap();
            assert!(matches!(ready, Promoted::Ready(_)));
            let cwriter = Writer::open_for_promotion(direct.clone(), child, 20).await.unwrap();
            let mut cchain = cwriter.chain();
            let cseg = SegmentBuilder::from(Commit {
                tag: cchain.tag(1),
                root: Some(b"croot".to_vec()),
                capacity: Some(1 << 20),
                next_sequence: 2,
                ..Commit::default()
            })
            .close(&mut cchain)
            .frame_as(cwriter.keys().encrypting(), cwriter.framing());
            let cs0 = cwriter.add_segment(cseg).unwrap();
            cwriter.upload(cs0).await.unwrap();
            assert_eq!(
                cwriter
                    .acknowledge_with_checkpoint(&extent_frame::spent::Spent::default(), 5)
                    .await
                    .unwrap(),
                Some(cs0)
            );
            unrefer_ephemeral(&*direct, origin, inc2, child).await.unwrap();

            // Parent drops version `ver` (and is deleted): `child`'s clone reference is now the
            // sole root keeping `(parent, ps0)` and `p_ext` alive.
            pwriter.drop_versions(&BTreeSet::from([ver])).await.unwrap();
            delete(&*direct, parent, 99, u64::MAX).await.unwrap();

            // 5. Host 1's stalled `promote_ephemeral` now resumes its post-write decommission check.
            //    `abandon_promotion` sees `child` already completed cutover (`end > 0, promoting == None`)
            //    and leaves `child`'s head alive, so rollback MUST NOT retire `child`'s parent clone ref!
            let (stalled_res, _) = sim.served(stalled);
            assert_eq!(stalled_res.err(), Some(Error::Decommissioned(inc1)));

            // 6. Parent GC runs: live promoted `child` must still have its clone reference intact,
            //    no permanent retirement mark, and its inherited extent `p_ext` must remain in the
            //    bucket.
            Collector::new().collect_cell(&*direct, parent, 77).await.unwrap();

            let chead = head::get(&*direct, child).await.unwrap().unwrap();
            let recovered = crate::recovery::recover_from(
                &*direct,
                child,
                chead.origin(),
                Some(chead),
                cwriter.keys(),
            )
            .await
            .unwrap();
            let loc = recovered
                .state
                .extents
                .get(&p_ext)
                .expect("live promoted cell must still map inherited extent");
            let ext_alive = bucket::head(&*direct, &loc.key).await.unwrap().is_some();
            let mark_key = layout::retired(parent, origin.at, child);
            let has_mark = bucket::head(&*direct, &mark_key).await.unwrap().is_some();
            assert!(
                !has_mark && ext_alive,
                "stale decommission rollback retired live promoted cell's parent clone ref \
                 (retirement_mark={has_mark}, inherited_extent_alive={ext_alive}, key={})",
                loc.key
            );
        });
    }

    /// Review 452 #2886: forking a cell whose version carries a `CLADEBLK` v3 root from a
    /// `storage = 4` bucket into a `storage = 3` bucket must fail hard with
    /// `Error::FormatGated { family: "storage", needed: 4, gated: 3 }` (for both bucket-backed and
    /// ephemeral forks) without leaving a child head or reference behind, whereas a `CLADEBLK` v2
    /// root still forks cleanly and ratcheting the target bucket to `storage = 4` unblocks v3.
    #[test]
    fn cross_bucket_fork_refuses_block_device_v3_root_into_storage_3_bucket() {
        use crate::Writer;
        use crate::batch::{Commit, SegmentBuilder};
        use crate::object_bucket::ObjectBucket;
        use crate::routed::{Resolve, RoutedBucket};
        use object_store::memory::InMemory;
        use std::collections::BTreeMap;
        use std::sync::Arc;

        struct MapResolver(BTreeMap<u16, Arc<ObjectBucket>>);
        impl Resolve<ObjectBucket> for MapResolver {
            fn open<'a>(
                &'a self,
                _: &'a ObjectBucket,
                number: u16,
            ) -> futures::future::BoxFuture<'a, Result<Arc<ObjectBucket>, Error>> {
                let found = self.0.get(&number).cloned().ok_or(Error::NoBucket(number));
                Box::pin(std::future::ready(found))
            }
        }

        let make_root = |ver: u32| {
            let mut bytes = Vec::with_capacity(16);
            bytes.extend_from_slice(b"CLADEBLK");
            bytes.extend_from_slice(&ver.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes
        };

        futures::executor::block_on(async {
            let bucket_a = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let bucket_b = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), ""));
            let details_a = crate::identity::Details {
                url: Some("memory:///bucket-v4".into()),
                ..Default::default()
            };
            let details_b = crate::identity::Details {
                url: Some("memory:///bucket-v3".into()),
                ..Default::default()
            };
            let id_a = crate::identity::format(&*bucket_a, &details_a).await.unwrap();
            let (id_b, registry) =
                crate::identity::add(&*bucket_a, &details_a, &*bucket_b, details_b).await.unwrap();
            crate::identity::spread(&registry, &*bucket_b).await.unwrap();

            // Pin bucket B to storage = 3 while bucket A remains at CURRENT_STORAGE (4).
            let v3_gates = formats::Gates {
                storage: layout::STORAGE_DISK_KIND,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            bucket_b
                .put(layout::FORMATS, v3_gates.encode().into(), bucket::PutMode::Overwrite)
                .await
                .unwrap();

            let members =
                BTreeMap::from([(id_a.number, bucket_a.clone()), (id_b.number, bucket_b.clone())]);
            let resolver = Arc::new(MapResolver(members));
            let routed_a = Arc::new(RoutedBucket::new(bucket_a.clone(), resolver));

            let parent = CellId { tenant: 0, id: (u64::from(id_a.number) << 48) | 1 };
            let child_v3 = CellId { tenant: 0, id: (u64::from(id_b.number) << 48) | 2 };
            let child_v2 = CellId { tenant: 0, id: (u64::from(id_b.number) << 48) | 3 };
            let child_eph = CellId { tenant: 0, id: (u64::from(id_b.number) << 48) | 4 };

            create(&*routed_a, parent, 1).await.unwrap();
            let pwriter = Writer::open(routed_a.clone(), parent, 1, 0).await.unwrap();
            let mut pchain = pwriter.chain();

            // Version 1: CLADEBLK v2 root.
            let s0 = SegmentBuilder::from(Commit {
                tag: pchain.tag(1),
                root: Some(make_root(2)),
                capacity: Some(1 << 20),
                next_sequence: 1,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 1, keep_last: None }, &mut pchain)
            .frame_as(pwriter.keys().encrypting(), pwriter.framing());
            let seg0 = pwriter.add_segment(s0).unwrap();
            pwriter.upload(seg0).await.unwrap();
            pwriter.acknowledge().await.unwrap();

            // Version 2: CLADEBLK v3 root.
            let s1 = SegmentBuilder::from(Commit {
                tag: pchain.tag(2),
                root: Some(make_root(3)),
                next_sequence: 2,
                ..Commit::default()
            })
            .cut(layout::NewVersion { id: 2, keep_last: None }, &mut pchain)
            .frame_as(pwriter.keys().encrypting(), pwriter.framing());
            let seg1 = pwriter.add_segment(s1).unwrap();
            pwriter.upload(seg1).await.unwrap();
            pwriter.acknowledge().await.unwrap();

            let origin_v2 = Origin { parent, at: seg0, epoch: pwriter.epoch() };
            let origin_v3 = Origin { parent, at: seg1, epoch: pwriter.epoch() };
            let keys = Parents::Held(pwriter.keys());

            // 1. Forking v2 root into storage-3 bucket B succeeds.
            fork_version(&*routed_a, child_v2, 1, origin_v2, 1, keys).await.unwrap();

            // 2. Forking v3 root into storage-3 bucket B fails hard with FormatGated (no head left).
            let err = fork_version(&*routed_a, child_v3, 2, origin_v3, 1, keys).await.unwrap_err();
            assert_eq!(
                err,
                Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_BLOCK_DEVICE_JOURNAL,
                    gated: layout::STORAGE_DISK_KIND,
                }
            );
            assert!(
                head::get(&*routed_a, child_v3).await.unwrap().is_none(),
                "refused cross-bucket v3 fork must not leave a child head"
            );

            // 2b. Review 453 #2902: a stale `CheckpointHint::State` for an older v2 segment must
            //     NOT authorize forking the newer v3 segment into storage-3 bucket B.
            let stale_v2_state = Arc::new(
                crate::recovery::recover_version(&*routed_a, parent, seg0, pwriter.keys())
                    .await
                    .unwrap()
                    .state,
            );
            let stale_err = fork_version_keyed_with(
                &*routed_a,
                child_v3,
                2,
                origin_v3,
                (1, None),
                keys,
                CheckpointHint::State(&stale_v2_state),
            )
            .await
            .unwrap_err();
            assert_eq!(
                stale_err,
                Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_BLOCK_DEVICE_JOURNAL,
                    gated: layout::STORAGE_DISK_KIND,
                }
            );

            // 3. Ephemeral fork of v3 root into storage-3 bucket B also fails with FormatGated.
            let eph_err =
                fork_ephemeral(&*routed_a, child_eph, 2, origin_v3, (99, keys)).await.unwrap_err();
            assert_eq!(
                eph_err,
                Error::FormatGated {
                    family: "storage",
                    needed: layout::STORAGE_BLOCK_DEVICE_JOURNAL,
                    gated: layout::STORAGE_DISK_KIND,
                }
            );

            // 4. Ratcheting bucket B to storage = 4 allows the v3 fork to succeed. Also verify
            //    review 458 #2919: passing a wrong-cell `CheckpointHint::State` at the same
            //    segment `seg1` is ignored by `checkpoint_at_with`, writing a valid parent
            //    checkpoint that recovery accepts.
            let v4_gates = formats::Gates {
                storage: layout::STORAGE_BLOCK_DEVICE_JOURNAL,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            bucket_b
                .put(layout::FORMATS, v4_gates.encode().into(), bucket::PutMode::Overwrite)
                .await
                .unwrap();
            let mut wrong_cell_state = (*stale_v2_state).clone();
            wrong_cell_state.cell = CellId { tenant: 0, id: (u64::from(id_a.number) << 48) | 99 };
            wrong_cell_state.through = Some(seg1);
            let wrong_cell_state = Arc::new(wrong_cell_state);
            fork_version_keyed_with(
                &*routed_a,
                child_v3,
                2,
                origin_v3,
                (1, None),
                keys,
                CheckpointHint::State(&wrong_cell_state),
            )
            .await
            .unwrap();
            let chead = head::get(&*routed_a, child_v3).await.unwrap().unwrap();
            let recovered_child = crate::recovery::recover_from(
                &*routed_a,
                child_v3,
                chead.origin(),
                Some(chead),
                pwriter.keys(),
            )
            .await
            .unwrap();
            assert_eq!(recovered_child.state.root.as_deref(), Some(make_root(3).as_slice()));
        });
    }
}
