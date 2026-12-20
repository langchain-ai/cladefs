// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bucket-stored storage-version upgrade ratchets (doc-28), and the storage versions a bucket holds
//! objects of (board 17383).
//!
//! Every formatted bucket keeps its [`Gates`] (`storage`, and the retired `fxfs`) in its metadata
//! ([`layout::METADATA`], [`Metadata`]), with every storage version its gates have been at:
//! written at format time (`identity::format`) with this build's current versions, or copied from
//! the root bucket's (`identity::add`). Operators advance them monotonically ([`ratchet`]) once all
//! nodes run the new build, keeping partial upgrades and rollbacks safe while mixed builds run side
//! by side; a host may at its boot (`[bucket] ratchet = "latest"`).
//!
//! A bucket of a build before [`layout::METADATA`] keeps its gates in [`layout::FORMATS`] (format
//! gates v1), or none, pre-ratchet. This build reads them there until it writes the bucket's gates
//! (every write is [`update`]'s), which moves the bucket: `formats` written as format gates v2,
//! which those builds refuse by name, then its metadata. From then on its metadata alone is read;
//! a move cut short between the two leaves `formats` v2, read until the metadata is written.

use crate::bucket::{self, Bucket, Created, IfChanged, Updated, Version};
pub use crate::metadata::Metadata;
use crate::{Error, layout};
use formats::gates::{MOVED, OLDEST_STORAGE};
pub use formats::{Gates, Ratchet};
use std::collections::BTreeSet;

/// Returns `true` if `bucket` already holds any objects or prefixes (i.e., a pre-ratchet bucket
/// that predates its gates rather than a brand-new empty bucket; board 15048, review 241 finding
/// 1246).
async fn has_objects(bucket: &impl Bucket) -> Result<bool, Error> {
    let listed = bucket::list_delimited(bucket, "").await?;
    Ok(!listed.objects.is_empty() || !listed.prefixes.is_empty())
}

/// Where a bucket keeps its gates, as this build reads them.
enum Stored {
    /// In its metadata, at this version of its object.
    Metadata(Metadata, Version),
    /// In its `formats` alone: a build's before [`layout::METADATA`], or, `moved`, a move to it
    /// cut short; at this version of its object.
    Formats { gates: Gates, moved: bool, version: Version },
}

impl Stored {
    fn gates(&self) -> Gates {
        match self {
            Self::Metadata(metadata, _) => metadata.gates(),
            Self::Formats { gates, .. } => *gates,
        }
    }

    /// Its metadata, or what a move will make of its `formats`: every storage version up to its
    /// gates', its history unknown. Validates legacy `formats` bounds before materializing the
    /// synthetic `storage_versions` set so an out-of-range storage version (up to `u32::MAX`)
    /// cannot exhaust memory.
    fn metadata(self) -> Result<Metadata, Error> {
        match self {
            Self::Metadata(metadata, _) => Ok(metadata),
            Self::Formats { gates, .. } => {
                gates.validate()?;
                Ok(Metadata::new(gates, (OLDEST_STORAGE..=gates.storage).collect()))
            }
        }
    }

    /// Validates both the bucket's active gates and its `storage_versions` against this build's
    /// readable range (`OLDEST_STORAGE..=CURRENT_STORAGE`).
    fn validate_readable(&self) -> Result<Gates, Error> {
        let gates = self.gates();
        gates.validate()?;
        match self {
            Self::Metadata(metadata, _) => {
                formats::gates::check_storage_versions(metadata.storage_versions.iter().copied())?;
            }
            Self::Formats { gates, .. } => {
                formats::gates::check_storage_versions(OLDEST_STORAGE..=gates.storage)?;
            }
        }
        Ok(gates)
    }
}

/// Where `bucket` keeps its gates, its objects asked for by `get`: its metadata if it has any,
/// else its `formats`, else none.
async fn stored_by<Fut>(get: impl Fn(&'static str) -> Fut) -> Result<Option<Stored>, Error>
where
    Fut: Future<Output = Result<Option<bucket::Object>, Error>>,
{
    let metadata = |object: bucket::Object| {
        Ok(Some(Stored::Metadata(Metadata::decode(&object.bytes)?, object.meta.version)))
    };
    if let Some(object) = get(layout::METADATA).await? {
        return metadata(object);
    }
    let Some(object) = get(layout::FORMATS).await? else { return Ok(None) };
    let (gates, header) = Gates::decode_versioned(&object.bytes)?;
    let moved = header >= MOVED;
    // A move begun: finished, perhaps, since the metadata was asked for.
    if moved && let Some(object) = get(layout::METADATA).await? {
        return metadata(object);
    }
    gates.validate()?;
    Ok(Some(Stored::Formats { gates, moved, version: object.meta.version }))
}

/// Where `bucket` keeps its gates ([`stored_by`]), each object asked for until it answers.
async fn stored(bucket: &impl Bucket) -> Result<Option<Stored>, Error> {
    stored_by(|key| async move { Ok(bucket::get(bucket, key).await?) }).await
}

/// Where `bucket` keeps its gates ([`stored_by`]), each object asked for once (board 16544).
#[cfg(feature = "full")]
async fn stored_once(bucket: &impl Bucket) -> Result<Option<Stored>, Error> {
    stored_by(|key| once(bucket, key)).await
}

/// Holds `member`, a bucket opened before, to this build's write floor
/// (`OLDEST_WRITABLE_STORAGE`). A level only rises, so a handle whose opening loaded its gates
/// (`loads_gates`) and holds them at or above the floor is asked nothing. Else its gates are read
/// again, once, and the write goes by what they say: a bucket ratcheted since it was opened is
/// written with no restart.
///
/// What is read goes into the handle by [`Ratchet::advance`], never stored over it: the answer of
/// a read that was long in coming, from before a ratchet, lowers nothing a later answer raised
/// (review 1464), as it would for every other user of the handle.
#[cfg(feature = "full")]
pub(crate) async fn check_member_writable(
    member: &impl Bucket,
    loads_gates: bool,
) -> Result<(), Error> {
    let cached = member.ratchet().storage();
    if loads_gates && cached >= formats::gates::OLDEST_WRITABLE_STORAGE {
        return Ok(formats::gates::check_writable_storage(cached)?);
    }
    match stored_once(member).await? {
        Some(stored) => {
            let gates = stored.validate_readable()?;
            gates.check_writable()?;
            member.ratchet().advance(gates)?;
            Ok(())
        }
        // No gates of its own: at the level its handle holds, a pre-ratchet bucket's the oldest.
        None => Ok(formats::gates::check_writable_storage(member.ratchet().storage())?),
    }
}

/// The object at `key` in `bucket`, asked for once: `None` if it has none.
#[cfg(feature = "full")]
async fn once(bucket: &impl Bucket, key: &'static str) -> Result<Option<bucket::Object>, Error> {
    match bucket.get(key).await {
        Ok(object) => Ok(Some(object)),
        Err(bucket::Error::NotFound) => Ok(None),
        Err(bucket::Error::Refused(refusal)) => Err(bucket::Refused::of(key, refusal).into()),
        Err(err) => Err(Error::Read(format!("{key}: {err}"))),
    }
}

/// What a bucket says of its gates, as a host finds it.
enum Found {
    /// Its gates, where it keeps them.
    Stored(Stored),
    /// None, in a bucket holding objects: one a build from before the ratchet wrote, which wrote
    /// no `formats`.
    PreRatchet,
    /// None, in an empty bucket.
    Empty,
}

/// The most [`found`]'s BUGGIFY site holds its listing back.
#[cfg(feature = "full")]
const FOUND_HOLD: std::time::Duration = std::time::Duration::from_millis(200);

/// What `bucket` says of its gates. This build writes its gates before any other object of a
/// bucket (a daemon's boot, [`ensure_formatted`], [`spread`]), so an object listed beside none is a
/// pre-ratchet build's, unless it is a formatting's that landed between the read and the listing:
/// the gates are read again once the listing shows objects, so that one host formatting a bucket
/// never makes another booting beside it take the bucket for pre-ratchet (board 16149).
async fn found(bucket: &impl Bucket) -> Result<Found, Error> {
    if let Some(stored) = stored(bucket).await? {
        return Ok(Found::Stored(stored));
    }
    // cladefs: BUGGIFY (board 16149): the listing made long after the read, as a slow network or a
    // paused process makes it, so that another host's formatting, and its first objects, land
    // between them.
    #[cfg(feature = "full")]
    if crate::buggify!(0.3) {
        crate::buggify::hold(FOUND_HOLD).await;
    }
    if !has_objects(bucket).await? {
        return Ok(Found::Empty);
    }
    Ok(stored(bucket).await?.map_or(Found::PreRatchet, Found::Stored))
}

pub(crate) fn pre_ratchet_error() -> Error {
    Error::Gates(formats::gates::incompatible_storage(1))
}

/// `bucket`'s gates, or `Ok(None)` if it has none.
pub async fn get(bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
    Ok(stored(bucket).await?.map(|stored| stored.gates()))
}

/// `bucket`'s metadata (`cladefsctl formats`), or what its move to [`layout::METADATA`] will make
/// of its `formats`; `Ok(None)` if it has neither.
pub async fn metadata(bucket: &impl Bucket) -> Result<Option<Metadata>, Error> {
    stored(bucket).await?.map(Stored::metadata).transpose()
}

/// Checks that `bucket`'s active gates (if any) are within this build's readable range
/// (`OLDEST_STORAGE..=CURRENT_STORAGE`) and refuses non-empty pre-ratchet buckets, without
/// enforcing `storage_versions` or the write floor: used by metadata inspection commands
/// (`cladefsctl formats`, `cladefsctl buckets`) so operators can still inspect why a bucket was
/// refused for being below the write floor or holding unreadable `storage_versions`.
pub async fn check_supported(bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
    match found(bucket).await? {
        Found::Stored(stored) => {
            let gates = stored.gates();
            gates.validate()?;
            Ok(Some(gates))
        }
        Found::PreRatchet => Err(pre_ratchet_error()),
        Found::Empty => Ok(None),
    }
}

/// What [`update`] found of a bucket's gates, and left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratcheted {
    /// The gates the bucket's hosts were held to: its own gates, or those it was to be formatted
    /// at for an empty bucket.
    pub from: Gates,
    /// Its gates now.
    pub to: Gates,
    /// Whether this wrote the bucket's gates, moving them or the bucket to [`layout::METADATA`],
    /// rather than finding them there at `to` already.
    pub wrote: bool,
}

/// Moves `bucket`'s gates to what `next` makes of those its hosts are held to (`empty`, for an
/// empty bucket), by compare-and-swap, from what another host or operator wrote meanwhile: every
/// write of a bucket's gates is this. The storage version moved to joins its metadata's storage
/// versions in the same write, so that it never holds objects of one they lack; a bucket of
/// `formats` alone, or none, moves to [`layout::METADATA`] on the way (`formats` first, as format
/// gates v2, then its metadata), whose storage versions are every one its hosts may have written.
async fn update(
    bucket: &impl Bucket,
    empty: Gates,
    check_readable_versions: bool,
    next: impl Fn(Gates) -> Result<Gates, Error>,
) -> Result<Ratcheted, Error> {
    loop {
        let found = found(bucket).await?;
        let from = match &found {
            Found::Stored(stored) => {
                if check_readable_versions {
                    stored.validate_readable()?
                } else {
                    stored.gates()
                }
            }
            Found::PreRatchet => return Err(pre_ratchet_error()),
            Found::Empty => empty,
        };
        from.validate()?;
        let to = next(from)?;
        to.validate()?;
        let held = match found {
            Found::Stored(Stored::Metadata(metadata, version)) => {
                if to == from {
                    return Ok(Ratcheted { from, to, wrote: false });
                }
                let moved = metadata.moved_to(to).encode();
                match bucket::update(bucket, layout::METADATA, moved, &version).await? {
                    Updated::Updated(_) => return Ok(Ratcheted { from, to, wrote: true }),
                    Updated::Changed => continue,
                }
            }
            Found::Stored(Stored::Formats { moved, version, .. }) => {
                if !moved {
                    // The builds before the move refuse the bucket from here on.
                    let moving = from.encode();
                    match bucket::update(bucket, layout::FORMATS, moving, &version).await? {
                        Updated::Updated(_) => {}
                        Updated::Changed => continue,
                    }
                }
                // Its history unknown: every version up to its gates'.
                (OLDEST_STORAGE..=from.storage).collect()
            }
            Found::Empty => match bucket::create(bucket, layout::FORMATS, from.encode()).await? {
                Created::Created(_) => BTreeSet::from([from.storage]),
                Created::Exists(_) => continue,
            },
            Found::PreRatchet => unreachable!("returned above"),
        };
        let metadata = Metadata::new(from, held).moved_to(to).encode();
        match bucket::create(bucket, layout::METADATA, metadata).await? {
            Created::Created(_) => return Ok(Ratcheted { from, to, wrote: true }),
            Created::Exists(_) => continue,
        }
    }
}

/// Ensures `bucket` has its gates, writing [`Gates::current()`] in a brand-new empty bucket and
/// moving an existing writable `formats`-only bucket to [`layout::METADATA`]. Refuses pre-ratchet
/// buckets, buckets gated outside this build's readable range (`OLDEST_STORAGE..=CURRENT_STORAGE`),
/// buckets below this build's write floor (`OLDEST_WRITABLE_STORAGE`), and buckets holding
/// unreadable `storage_versions` without modifying them. Validates and returns the gates.
pub async fn ensure_formatted(bucket: &impl Bucket) -> Result<Gates, Error> {
    let initial = Gates::current();
    // cladefs: in this crate's own tests, the storage version `CLADEFS_TEST_STORAGE` names, as its
    // hosts' ratchets have it ([`crate::object_bucket::default_ratchet`]): a bucket the tests
    // format gated as the hosts reading it are, not apart from them (board 16382).
    #[cfg(all(test, feature = "full"))]
    let initial = Gates { storage: crate::object_bucket::default_ratchet().storage(), ..initial };
    Ok(update(bucket, initial, true, |gates| {
        gates.check_writable()?;
        Ok(gates)
    })
    .await?
    .to)
}

/// Monotonically copies `gates` to `bucket` unless it already holds versions at or above `gates`
/// in both knobs (never regresses either knob); an empty bucket's are `gates`.
pub async fn spread(gates: Gates, bucket: &impl Bucket) -> Result<(), Error> {
    gates.validate()?;
    update(bucket, gates, false, |existing| Ok(existing.merge_monotonic(gates))).await.map(drop)
}

/// Like [`spread`], checking first that `bucket`'s identity matches `entry` so ratcheting a
/// cluster never advances an unrelated bucket if a recorded member URL was repointed (board
/// 16294, review 662 #4169).
#[cfg(feature = "full")]
pub async fn spread_to(
    gates: Gates,
    entry: &crate::identity::Entry,
    bucket: &impl Bucket,
) -> Result<(), Error> {
    crate::identity::verified(entry, crate::identity::get(bucket).await?)?;
    spread(gates, bucket).await
}

/// Monotonically advances `bucket`'s gates for `storage` and/or `removed_fxfs` ([`update`]):
/// never lowering either knob, refusing to. Works on buckets below this build's write floor so
/// operators can raise them with `cladefsctl ratchet`.
pub async fn ratchet(
    bucket: &impl Bucket,
    storage: Option<u32>,
    removed_fxfs: Option<u32>,
) -> Result<Ratcheted, Error> {
    update(bucket, Gates::current(), false, |gates| Ok(gates.ratchet(storage, removed_fxfs)?.0))
        .await
}

/// The buckets of `registry` a ratchet of the bucket numbered `own` spreads its gates to
/// ([`spread_to_member`]): every other one it records a URL of.
#[cfg(feature = "full")]
pub fn members(
    registry: &crate::identity::Registry,
    own: u16,
) -> impl Iterator<Item = &crate::identity::Entry> {
    (registry.buckets.iter())
        .filter(move |entry| entry.number != own && entry.details.url.is_some())
}

/// Spreads `gates` to the member bucket `entry` records, as `home` reaches it
/// ([`RoutedBucket::numbered`](crate::routed::RoutedBucket::numbered)): checked to be the bucket
/// `entry` records ([`spread_to`]), its gates advanced monotonically, then `home`'s handle of it
/// advanced too, so that what `home`'s host writes there next is gated as the bucket now is
/// (`cladefsctl ratchet`; a daemon's `[bucket] ratchet = "latest"`, board 17383).
#[cfg(feature = "full")]
pub async fn spread_to_member<B: Bucket>(
    gates: Gates,
    home: &crate::routed::RoutedBucket<B>,
    entry: &crate::identity::Entry,
) -> Result<(), Error> {
    let member = home.numbered(entry.number).await?;
    spread_to(gates, entry, &*member).await?;
    member.ratchet().advance(gates)?;
    Ok(())
}

/// Loads `bucket`'s gates and installs them into `ratchet`, writing nothing, for a read-only tool
/// (e.g. collector dry-run/explain/cells/usage).
///
/// - If it has gates: validates them and its `storage_versions` against this build's readable
///   range (failing hard if either is outside `OLDEST_STORAGE..=CURRENT_STORAGE`) and loads them
///   into `ratchet`.
/// - If it has none and holds objects (pre-ratchet): fails hard with [`formats::GateError::IncompatibleGate`].
/// - If it has none and is completely empty: leaves `ratchet` at `Gates::current()`.
pub async fn load_for_host(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Option<Gates>, Error> {
    match found(bucket).await? {
        Found::Stored(stored) => {
            let gates = stored.validate_readable()?;
            ratchet.load(gates)?;
            Ok(Some(gates))
        }
        Found::PreRatchet => Err(pre_ratchet_error()),
        Found::Empty => Ok(None),
    }
}

/// Like [`load_for_host`], for a writer (e.g. collector sweep/delete, standalone shred, registry
/// update): also refuses any non-empty bucket ratcheted below this build's write floor
/// (`OLDEST_WRITABLE_STORAGE`) with [`formats::GateError::BelowWriteFloor`] (and pre-ratchet or
/// `< OLDEST_STORAGE` buckets with [`formats::GateError::IncompatibleGate`]).
pub async fn load_for_writer(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Option<Gates>, Error> {
    match found(bucket).await? {
        Found::Stored(stored) => {
            let gates = stored.validate_readable()?;
            gates.check_writable()?;
            ratchet.load(gates)?;
            Ok(Some(gates))
        }
        Found::PreRatchet => Err(pre_ratchet_error()),
        Found::Empty => Ok(None),
    }
}

/// Formats a daemon's home `bucket`'s gates at its boot, as [`ensure_formatted`] does, before the
/// daemon writes anything else to it, and installs them into `ratchet`. A daemon booting on an
/// empty bucket that left it unformatted would make it non-empty with its first object of any
/// other kind, and every host booting after it would refuse the bucket as pre-ratchet (board 16149).
pub async fn format_for_host(bucket: &impl Bucket, ratchet: &Ratchet) -> Result<Gates, Error> {
    let gates = ensure_formatted(bucket).await?;
    ratchet.load(gates)?;
    Ok(gates)
}

/// What a daemon's boot reads of its home `bucket`'s gates before it has checked the bucket is
/// its own (board 17383, review 1153): validates readability (including `storage_versions`) and
/// installs them into `ratchet`, writing nothing but an empty bucket's, formatted before anything
/// else lands in it (board 16149). Returns whether they are in its metadata already; if not,
/// `settle_home_gates` checks the write floor (or ratchets under `[bucket] ratchet = "latest"`)
/// once the boot has checked the bucket. Refuses pre-ratchet buckets and buckets outside this
/// build's supported storage range.
pub async fn load_or_format_empty(bucket: &impl Bucket, ratchet: &Ratchet) -> Result<bool, Error> {
    match found(bucket).await? {
        Found::Stored(stored) => {
            let gates = stored.validate_readable()?;
            ratchet.load(gates)?;
            Ok(matches!(stored, Stored::Metadata(..)))
        }
        Found::PreRatchet => Err(pre_ratchet_error()),
        Found::Empty => {
            format_for_host(bucket, ratchet).await?;
            Ok(true)
        }
    }
}

/// Single-shot version of [`load_for_host`] for reaching another bucket in a multi-bucket
/// registry (`Registered::reach`, board 15151): asks once (never retrying an unreachable bucket
/// forever, board 5528), and fails hard on unsupported, unreadable `storage_versions`, or missing
/// (pre-ratchet) gates. Does not enforce the write floor here so read-only opens and `cladefsctl
/// ratchet` spreading can still reach older readable member buckets.
#[cfg(feature = "full")]
pub(crate) async fn load_once_for_host(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Gates, Error> {
    let stored = stored_once(bucket).await?.ok_or_else(pre_ratchet_error)?;
    let gates = stored.validate_readable()?;
    ratchet.load(gates)?;
    Ok(gates)
}

/// Single-shot version of [`load_for_host`] for URL-opened buckets (`host_cell::bucket_on`,
/// board 15226): asks once without retrying forever on unreachable URLs, fails hard on
/// unsupported, unreadable `storage_versions`, corrupt, or non-empty pre-ratchet buckets, and
/// leaves brand-new empty buckets at `Gates::current()`.
#[cfg(feature = "full")]
pub async fn load_once_or_empty(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Option<Gates>, Error> {
    if let Some(stored) = stored_once(bucket).await? {
        let gates = stored.validate_readable()?;
        ratchet.load(gates)?;
        return Ok(Some(gates));
    }
    let mut after: Option<String> = None;
    loop {
        let page = bucket::Page { after: after.as_deref(), max: 1 };
        match bucket.list_delimited("", page).await {
            Ok(listed) => {
                if !listed.objects.is_empty() || !listed.prefixes.is_empty() {
                    // A formatting's, perhaps, landed since the gates were read, as `found` reads
                    // them again (board 16149).
                    let stored = stored_once(bucket).await?.ok_or_else(pre_ratchet_error)?;
                    let gates = stored.validate_readable()?;
                    ratchet.load(gates)?;
                    return Ok(Some(gates));
                }
                match listed.next {
                    Some(next) => after = Some(next),
                    None => return Ok(None),
                }
            }
            Err(bucket::Error::Refused(refusal)) => {
                return Err(bucket::Refused { key: String::new(), refusal }.into());
            }
            Err(err) => {
                return Err(Error::Read(format!("listing bucket for format gates: {err}")));
            }
        }
    }
}

/// `bucket`'s gates, each object asked for once, without retrying `Unavailable` (board 16544):
/// `None` if it has none.
#[cfg(feature = "full")]
pub async fn get_once(bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
    Ok(stored_once(bucket).await?.map(|stored| stored.gates()))
}

/// `bucket`'s gates if it moved to [`layout::METADATA`], asked for once (board 16544): validates
/// readability (including `storage_versions`) before returning them.
#[cfg(feature = "full")]
pub async fn moved_once(bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
    let Some(object) = once(bucket, layout::METADATA).await? else { return Ok(None) };
    let metadata = Metadata::decode(&object.bytes)?;
    let gates = metadata.gates();
    gates.validate()?;
    formats::gates::check_storage_versions(metadata.storage_versions.iter().copied())?;
    Ok(Some(gates))
}

/// Conditional poller (`If-None-Match` -> 304 Not Modified) for a bucket's gates: its metadata,
/// or, while it has none, its `formats`.
#[derive(Clone, Debug, Default)]
pub struct Poller {
    metadata: Option<Version>,
    formats: Option<Version>,
}

impl Poller {
    pub fn new() -> Self {
        Self::default()
    }

    /// Polls `bucket` for changes to its gates. Returns `Ok(None)` when absent or unchanged.
    pub async fn poll(&mut self, bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
        self.poll_by(|key, last| async move {
            Ok(bucket::get_if_changed(bucket, key, last.as_ref()).await?)
        })
        .await
    }

    /// Single-shot conditional poll: fails fast on transient transport errors instead of retrying
    /// indefinitely, so polling an unreachable foreign bucket cannot stall root `events`
    /// processing (review 290 finding 1663).
    pub async fn poll_once(&mut self, bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
        self.poll_by(|key, last| async move {
            let asked = match &last {
                Some(version) => bucket
                    .get_if_changed(key, version)
                    .await
                    .map(|changed| changed.map_or(IfChanged::Unchanged, IfChanged::Changed)),
                None => bucket.get(key).await.map(IfChanged::Changed),
            };
            match asked {
                Ok(changed) => Ok(changed),
                Err(bucket::Error::NotFound) => Ok(IfChanged::Missing),
                Err(bucket::Error::Refused(refusal)) => {
                    Err(bucket::Refused::of(key, refusal).into())
                }
                Err(err) => Err(Error::Read(format!("{key}: {err}"))),
            }
        })
        .await
    }

    /// [`Poller::poll`], `changed` asking whether an object changed since the version given.
    async fn poll_by<Fut>(
        &mut self,
        changed: impl Fn(&'static str, Option<Version>) -> Fut,
    ) -> Result<Option<Gates>, Error>
    where
        Fut: Future<Output = Result<IfChanged, Error>>,
    {
        let gates = match changed(layout::METADATA, self.metadata.clone()).await? {
            IfChanged::Unchanged => return Ok(None),
            IfChanged::Changed(object) => {
                let metadata = Metadata::decode(&object.bytes)?;
                let gates = metadata.gates();
                gates.validate()?;
                formats::gates::check_storage_versions(metadata.storage_versions.iter().copied())?;
                self.metadata = Some(object.meta.version);
                return Ok(Some(gates));
            }
            // A bucket not moved to it yet: its `formats`.
            IfChanged::Missing => match changed(layout::FORMATS, self.formats.clone()).await? {
                IfChanged::Missing | IfChanged::Unchanged => return Ok(None),
                IfChanged::Changed(object) => {
                    self.formats = Some(object.meta.version.clone());
                    let gates = Gates::decode(&object.bytes)?;
                    gates.validate()?;
                    formats::gates::check_storage_versions(OLDEST_STORAGE..=gates.storage)?;
                    gates
                }
            },
        };
        Ok(Some(gates))
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::identity;
    use crate::object_bucket::ObjectBucket;
    use futures::executor::block_on;
    use std::sync::Arc;

    fn memory() -> ObjectBucket {
        ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
    }

    /// `bucket`'s metadata as it holds it, and the version of its `formats`.
    async fn held(bucket: &ObjectBucket) -> (Metadata, u32) {
        let metadata = bucket::get(bucket, layout::METADATA).await.unwrap().expect("its metadata");
        let formats = bucket::get(bucket, layout::FORMATS).await.unwrap().expect("its formats");
        let (_, version) = Gates::decode_versioned(&formats.bytes).unwrap();
        (Metadata::decode(&metadata.bytes).unwrap(), version)
    }

    /// Board 17383: every bucket a build before `metadata.json` left, or a move cut short, moves to
    /// it the first time this build writes its gates: its `formats` left as those builds refuse
    /// (format gates v2), its storage versions every one its hosts may have written; and from then
    /// on its gates move in its metadata alone, keeping what a newer build added there.
    #[test]
    fn buckets_move_to_metadata_with_every_storage_version_they_hold() {
        use formats::gates::{
            CURRENT_REMOVED_FXFS, CURRENT_STORAGE, OLDEST_STORAGE, OLDEST_WRITABLE_STORAGE,
        };
        block_on(async {
            let at = |storage| Gates { storage, removed_fxfs: CURRENT_REMOVED_FXFS };
            let v1 = |gates: Gates| {
                format!(
                    "cladefs format 1\nstorage {}\nfxfs {}\n",
                    gates.storage, gates.removed_fxfs
                )
            };

            // Gated in `formats` v1 below the write floor (storage 7): `ensure_formatted` and
            // `load_for_writer` refuse without modifying the bucket, while `load_for_host` reads
            // it and `ratchet` moves it to `metadata.json` with every supported storage version up
            // to its gates'.
            let gated_old = memory();
            bucket::create(&gated_old, layout::FORMATS, v1(at(7)).into_bytes()).await.unwrap();
            assert_eq!(get(&gated_old).await.unwrap(), Some(at(7)));
            assert!(matches!(
                ensure_formatted(&gated_old).await,
                Err(Error::Gates(formats::GateError::BelowWriteFloor { gated: 7, .. }))
            ));
            assert!(bucket::get(&gated_old, layout::METADATA).await.unwrap().is_none());
            let r = Ratchet::current();
            assert_eq!(load_for_host(&gated_old, &r).await.unwrap(), Some(at(7)));
            assert!(matches!(
                load_for_writer(&gated_old, &Ratchet::current()).await,
                Err(Error::Gates(formats::GateError::BelowWriteFloor { gated: 7, .. }))
            ));
            // Ratcheted: moves `formats` to v2 and writes `metadata.json`.
            let ratcheted = ratchet(&gated_old, Some(CURRENT_STORAGE), None).await.unwrap();
            assert_eq!(
                (ratcheted.from, ratcheted.to, ratcheted.wrote),
                (at(7), at(CURRENT_STORAGE), true)
            );
            let (metadata, version) = held(&gated_old).await;
            assert_eq!(version, MOVED);
            assert_eq!(metadata.storage_versions, BTreeSet::from([6, 7, CURRENT_STORAGE]));
            let formats = bucket::get(&gated_old, layout::FORMATS).await.unwrap().unwrap();
            assert_eq!(Gates::decode(&formats.bytes).unwrap(), at(7));
            assert_eq!(get(&gated_old).await.unwrap(), Some(at(CURRENT_STORAGE)));

            // Gated in `formats` v1 at the write floor: `ensure_formatted` moves it to
            // `metadata.json` with every supported storage version up to its gates'.
            let gated = memory();
            bucket::create(&gated, layout::FORMATS, v1(at(OLDEST_WRITABLE_STORAGE)).into_bytes())
                .await
                .unwrap();
            assert_eq!(ensure_formatted(&gated).await.unwrap(), at(OLDEST_WRITABLE_STORAGE));
            let (metadata, version) = held(&gated).await;
            assert_eq!(version, MOVED);
            assert_eq!(metadata.gates(), at(OLDEST_WRITABLE_STORAGE));
            assert_eq!(
                metadata.storage_versions,
                (OLDEST_STORAGE..=OLDEST_WRITABLE_STORAGE).collect()
            );

            // Pre-ratchet (non-empty without gates) and storage < 6 are refused without writing.
            let pre_ratchet = memory();
            bucket::create(&pre_ratchet, "some-object", b"x".to_vec()).await.unwrap();
            let probe = Ratchet::current();
            for res in [
                ensure_formatted(&pre_ratchet).await.map(drop),
                load_for_host(&pre_ratchet, &probe).await.map(drop),
                load_for_writer(&pre_ratchet, &probe).await.map(drop),
                load_or_format_empty(&pre_ratchet, &probe).await.map(drop),
                load_once_for_host(&pre_ratchet, &probe).await.map(drop),
                load_once_or_empty(&pre_ratchet, &probe).await.map(drop),
                ratchet(&pre_ratchet, Some(CURRENT_STORAGE), None).await.map(drop),
            ] {
                assert!(
                    matches!(
                        res,
                        Err(Error::Gates(formats::GateError::IncompatibleGate {
                            knob: "storage",
                            gated: 1,
                            ..
                        }))
                    ),
                    "pre-ratchet bucket must be refused, got {res:?}"
                );
            }
            assert!(bucket::get(&pre_ratchet, layout::FORMATS).await.unwrap().is_none());
            assert!(bucket::get(&pre_ratchet, layout::METADATA).await.unwrap().is_none());

            let old_bucket = memory();
            bucket::create(
                &old_bucket,
                layout::METADATA,
                Metadata::new(at(5), BTreeSet::from([5])).encode(),
            )
            .await
            .unwrap();
            for res in [
                ensure_formatted(&old_bucket).await.map(drop),
                load_for_host(&old_bucket, &probe).await.map(drop),
                load_for_writer(&old_bucket, &probe).await.map(drop),
                load_or_format_empty(&old_bucket, &probe).await.map(drop),
                load_once_for_host(&old_bucket, &probe).await.map(drop),
                load_once_or_empty(&old_bucket, &probe).await.map(drop),
                ratchet(&old_bucket, Some(CURRENT_STORAGE), None).await.map(drop),
            ] {
                assert!(
                    matches!(
                        res,
                        Err(Error::Gates(formats::GateError::IncompatibleGate {
                            knob: "storage",
                            gated: 5,
                            ..
                        }))
                    ),
                    "storage-5 bucket must be refused, got {res:?}"
                );
            }
            // identity::format and identity::add also refuse pre-ratchet and storage-5 buckets.
            assert!(matches!(
                identity::format(&pre_ratchet, &identity::Details::default()).await,
                Err(Error::Gates(formats::GateError::IncompatibleGate {
                    knob: "storage",
                    gated: 1,
                    ..
                }))
            ));
            assert!(matches!(
                identity::format(&old_bucket, &identity::Details::default()).await,
                Err(Error::Gates(formats::GateError::IncompatibleGate {
                    knob: "storage",
                    gated: 5,
                    ..
                }))
            ));
            let good_root = memory();
            identity::format(&good_root, &identity::Details::default()).await.unwrap();
            assert!(matches!(
                identity::add(
                    &good_root,
                    &identity::Details::default(),
                    &old_bucket,
                    identity::Details { url: Some("memory:///old".into()), ..Default::default() },
                )
                .await,
                Err(Error::Gates(formats::GateError::IncompatibleGate {
                    knob: "storage",
                    gated: 5,
                    ..
                }))
            ));

            // Unreadable storage_versions alongside a readable `storage` gate: refused for both
            // readers and writers, while `metadata()` and `ratchet()` still inspect/operate.
            let unreadable = memory();
            let bad_meta = Metadata::new(
                at(CURRENT_STORAGE),
                BTreeSet::from([CURRENT_STORAGE, CURRENT_STORAGE + 1]),
            );
            bucket::create(&unreadable, layout::METADATA, bad_meta.encode()).await.unwrap();
            assert!(matches!(
                load_for_host(&unreadable, &Ratchet::current()).await,
                Err(Error::Gates(formats::GateError::UnreadableStorageVersions { .. }))
            ));
            assert!(matches!(
                load_for_writer(&unreadable, &Ratchet::current()).await,
                Err(Error::Gates(formats::GateError::UnreadableStorageVersions { .. }))
            ));
            assert!(matches!(
                moved_once(&unreadable).await,
                Err(Error::Gates(formats::GateError::UnreadableStorageVersions { .. }))
            ));
            assert!(super::metadata(&unreadable).await.unwrap().is_some());

            // Empty: what it is formatted at alone.
            let empty = memory();
            let formatted = ensure_formatted(&empty).await.unwrap();
            let (metadata, version) = held(&empty).await;
            assert_eq!(
                (metadata.storage_versions, version),
                (BTreeSet::from([formatted.storage]), MOVED)
            );

            // A move cut short, `formats` v2 written and its metadata not: read from `formats`,
            // finished as one of `formats` v1 is.
            let cut_short = memory();
            bucket::create(&cut_short, layout::FORMATS, at(6).encode()).await.unwrap();
            assert_eq!(get(&cut_short).await.unwrap(), Some(at(6)));
            spread(at(8), &cut_short).await.unwrap();
            let (metadata, version) = held(&cut_short).await;
            assert_eq!(metadata.gates(), at(8));
            assert_eq!((metadata.storage_versions, version), (BTreeSet::from([6, 8]), MOVED));

            // A newer build's field, kept through a ratchet; a ratchet past this build refused,
            // writing nothing.
            let newer = memory();
            let mut metadata = Metadata::new(at(6), BTreeSet::new());
            metadata.unknown.insert("scanned".into(), serde_json::json!({"through": 1}));
            bucket::create(&newer, layout::METADATA, metadata.encode()).await.unwrap();
            ratchet(&newer, Some(7), None).await.unwrap();
            let object = bucket::get(&newer, layout::METADATA).await.unwrap().unwrap();
            let moved = Metadata::decode(&object.bytes).unwrap();
            assert_eq!(moved.unknown, metadata.unknown);
            assert_eq!(moved.storage_versions, BTreeSet::from([6, 7]));
            let future = Metadata::new(at(CURRENT_STORAGE + 1), BTreeSet::new());
            let ahead = memory();
            bucket::create(&ahead, layout::METADATA, future.encode()).await.unwrap();
            assert!(matches!(
                ensure_formatted(&ahead).await,
                Err(Error::Gates(formats::GateError::IncompatibleGate { .. }))
            ));
            assert!(bucket::get(&ahead, layout::FORMATS).await.unwrap().is_none());
        });
    }

    #[test]
    fn format_bucket_writes_gates_and_add_bucket_copies_them() {
        block_on(async {
            let root = memory();
            let _ = identity::format(&root, &identity::Details::default()).await.unwrap();
            let initial = get(&root).await.unwrap().expect("formats written at format time");
            // This build's, as the tests' knob says it (`CLADEFS_TEST_STORAGE`, board 16382).
            let storage = crate::object_bucket::default_ratchet().storage();
            assert_eq!(initial, Gates { storage, ..Gates::current() });

            // Adding a member bucket copies root's gates.
            let member = memory();
            let _ = identity::add(
                &root,
                &identity::Details::default(),
                &member,
                identity::Details { url: Some("memory:///member".into()), ..Default::default() },
            )
            .await
            .unwrap();
            assert_eq!(get(&member).await.unwrap(), Some(initial));

            // Poller returns gates once, then None on 304 Not Modified.
            let mut poller = Poller::new();
            assert_eq!(poller.poll(&root).await.unwrap(), Some(initial));
            assert_eq!(poller.poll(&root).await.unwrap(), None);

            // Boot against a bucket ratcheted past this build fails hard.
            let future_bucket = memory();
            let future = Gates {
                storage: formats::gates::CURRENT_STORAGE + 1,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            bucket::create(&future_bucket, layout::FORMATS, future.encode()).await.unwrap();
            let ratchet = Ratchet::current();
            let err = load_for_host(&future_bucket, &ratchet).await.unwrap_err();
            assert!(matches!(err, Error::Gates(formats::GateError::IncompatibleGate { .. })));

            // Downgrade is refused by ratchet().
            let err = self::ratchet(&root, Some(0), None).await.unwrap_err();
            assert!(matches!(err, Error::Gates(formats::GateError::CannotDowngrade { .. })));

            // Board 16294: spread_to refuses to advance an unrelated older bucket when a recorded
            // member URL has been repointed.
            let reg = identity::registry(&root).await.unwrap().unwrap();
            let member_entry = reg.bucket(2).unwrap();
            let unrelated = memory();
            let old_gates = Gates {
                storage: formats::gates::OLDEST_WRITABLE_STORAGE,
                removed_fxfs: formats::gates::OLDEST_REMOVED_FXFS,
            };
            bucket::create(&unrelated, layout::FORMATS, old_gates.encode()).await.unwrap();
            let _ = identity::format(&unrelated, &identity::Details::default()).await.unwrap();
            let err = spread_to(Gates::current(), member_entry, &unrelated).await.unwrap_err();
            assert!(
                matches!(err, Error::Mismatched { number: 2, found: Some(1) }),
                "expected Mismatched, got {err:?}"
            );
            assert_eq!(
                get(&unrelated).await.unwrap(),
                Some(old_gates),
                "unrelated bucket's gates must remain untouched when identity verification fails"
            );
        });
    }

    #[test]
    fn legacy_formats_metadata_refuses_out_of_range_storage_before_materializing() {
        use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, GateError, OLDEST_STORAGE};
        block_on(async {
            // storage = 0 is rejected by decode as Corrupt.
            let zero_bucket = memory();
            let zero_gates = Gates { storage: 0, removed_fxfs: CURRENT_REMOVED_FXFS };
            bucket::create(&zero_bucket, layout::FORMATS, zero_gates.encode()).await.unwrap();
            assert!(matches!(
                metadata(&zero_bucket).await,
                Err(Error::Gates(GateError::Corrupt(_)))
            ));

            // Supported bounds [OLDEST_STORAGE, CURRENT_STORAGE] succeed and synthesize 1..=storage.
            for storage in [OLDEST_STORAGE, CURRENT_STORAGE] {
                let b = memory();
                let gates = Gates { storage, removed_fxfs: CURRENT_REMOVED_FXFS };
                bucket::create(&b, layout::FORMATS, gates.encode()).await.unwrap();
                let loaded = metadata(&b).await.unwrap().expect("metadata present");
                assert_eq!(loaded.gates(), gates);
                assert_eq!(loaded.storage_versions, (OLDEST_STORAGE..=storage).collect());
            }

            // Above CURRENT_STORAGE (including u32::MAX) must be refused by name before
            // materializing the synthetic set.
            for above in [CURRENT_STORAGE + 1, u32::MAX] {
                let future_bucket = memory();
                let future = Gates { storage: above, removed_fxfs: CURRENT_REMOVED_FXFS };
                bucket::create(&future_bucket, layout::FORMATS, future.encode()).await.unwrap();
                let err = metadata(&future_bucket)
                    .await
                    .expect_err("legacy formats above CURRENT_STORAGE must refuse");
                assert!(
                    matches!(
                        err,
                        Error::Gates(GateError::IncompatibleGate { knob: "storage", gated, .. })
                            if gated == above
                    ),
                    "expected IncompatibleGate for storage={above}, got {err:?}"
                );
            }
        });
    }

    /// Gates read again go into a handle by `advance` (review 1464). Two reads of a bucket's
    /// gates are under way as it is ratcheted twice: the one answered between the two ratchets
    /// is read last, and must lower nothing the other raised, or the handle's users write the
    /// older version into a bucket ratcheted past it.
    #[test]
    fn an_old_answer_read_late_lowers_no_handle() {
        use crate::bucket::PutMode;
        use crate::testing::{Fault, SimBucket, ratchet_at};
        use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, OLDEST_WRITABLE_STORAGE};
        use std::task::{Context, Poll};

        // Opened below the floor, so that each write reads its gates again.
        let sim = SimBucket::new().with_ratchet(ratchet_at(OLDEST_WRITABLE_STORAGE - 1));
        let gated = |storage| {
            let gates = Gates { storage, removed_fxfs: CURRENT_REMOVED_FXFS };
            crate::Bytes::from(Metadata::new(gates, BTreeSet::from([storage])).encode())
        };
        let put = |storage| sim.put(layout::METADATA, gated(storage), PutMode::Overwrite);
        sim.served(put(OLDEST_WRITABLE_STORAGE)).0.unwrap();

        // Asked and answered at the floor, its answer not yet read.
        let mut context = Context::from_waker(futures::task::noop_waker_ref());
        let mut late = std::pin::pin!(check_member_writable(&*sim, true));
        assert!(late.as_mut().poll(&mut context).is_pending());
        sim.complete(0, Fault::None);

        // The bucket is ratcheted again, and a second read finds it so.
        sim.served(put(CURRENT_STORAGE)).0.unwrap();
        sim.served(check_member_writable(&*sim, true)).0.unwrap();
        assert_eq!(sim.ratchet().storage(), CURRENT_STORAGE);

        // The first, read now, may write, and lowers nothing.
        let Poll::Ready(late) = late.as_mut().poll(&mut context) else {
            panic!("its request was answered")
        };
        late.unwrap();
        assert_eq!(sim.ratchet().storage(), CURRENT_STORAGE);
    }
}
