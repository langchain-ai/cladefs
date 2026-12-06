// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: buckets and their numbers (backlog doc-23, TASK-633.9). A bucket's number is in the
//! high bits of every cell ID it gives ([`crate::objectid`]), so that no two buckets give one ID,
//! and a child in one bucket names a parent in another by its ID alone.
//!
//! The **root bucket**, number [`ROOT`], keeps the record of every bucket: its [`Registry`], at
//! [`layout::BUCKETS`], each bucket's number, the random ID of its identity, and its details (its
//! provider, cloud region, URL, endpoint, KMS and master key's ID; never a key or a credential).
//! Adding a bucket ([`add`]) gives it the next number, sequentially, by a conditional write of the
//! root's registry, which serializes every addition. Every other bucket's root holds a copy of the
//! registry ([`spread`]), of a version no older than the copy before it; the root's is the
//! authority.
//!
//! A bucket's number is in its identity object ([`layout::IDENTITY`]), create-only, never changed:
//! [`format`] makes a bucket never formatted the root of buckets of its own, number 1, with a
//! registry of itself; [`add`] makes it the next bucket of another root's. An allocator formats its
//! bucket before it takes its first block, so that every bucket holding a cell has a number.
//! Numbers 0 ([`NAMED`], the IDs tests name) and 65535 ([`NONE`], as `u64::MAX` names no cell) are
//! no bucket's.

use crate::bucket::{self, Bucket};
#[cfg(feature = "full")]
use crate::bucket::{Created, Updated};
use crate::{Error, layout};
use fprint::TypeFingerprint;
use serde::{Deserialize, Serialize};

/// The number no bucket has, whose cells' IDs tests name, as no allocator gives them.
pub const NAMED: u16 = 0;

/// The number no bucket has, so that no allocator gives `u64::MAX`, which names no cell.
pub const NONE: u16 = u16::MAX;

/// The root bucket's number: the first bucket's, which keeps the record of every bucket.
pub const ROOT: u16 = 1;

/// What a bucket's identity object holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Identity {
    /// The format of the bucket's objects ([`layout::FORMAT`]), first, so that a reader of any
    /// format reads it.
    pub format: u32,
    /// The bucket's number, in the high bits of every cell ID it gives.
    pub number: u16,
    /// A random number its formatting or its addition chose: which bucket of that number this is.
    pub id: u64,
}

/// What the registry says of a bucket, as its formatting or its addition was told: none of it a
/// key or a credential, which each host keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Details {
    /// Its provider: `s3`, `gcs`, `azure`, `file` or `memory`.
    pub provider: Option<String>,
    /// Its cloud region.
    pub region: Option<String>,
    /// Its URL, as hosts reach it.
    pub url: Option<String>,
    /// Its endpoint, if not its provider's own.
    pub endpoint: Option<String>,
    /// The KMS its cells' keys are wrapped under (doc-16), as `CLADEFS_KMS` names it.
    pub kms: Option<String>,
    /// Under the bucket KMS, the ID of the master key that wraps its tenants' KEKs.
    pub master_key_id: Option<String>,
}

impl Details {
    /// These, each missing one of a bucket's whereabouts taken from `others`, their KMS choice
    /// kept as it is, a pin or none: an addition fills in the root's entry, and never pins, nor
    /// changes the pin of, a root hosts may have booted under (review 427 #2654, review 682
    /// #4299: a root formatting's registry, unpinned, landing after `add-bucket` resolved a pin).
    #[cfg(feature = "full")]
    fn filled(self, others: &Self) -> Self {
        let or = |mine: Option<String>, theirs: &Option<String>| mine.or_else(|| theirs.clone());
        Self {
            provider: or(self.provider, &others.provider),
            region: or(self.region, &others.region),
            url: or(self.url, &others.url),
            endpoint: or(self.endpoint, &others.endpoint),
            kms: self.kms,
            master_key_id: self.master_key_id,
        }
    }
}

/// A bucket, as the registry records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Entry {
    pub number: u16,
    /// Its identity's random ID ([`Identity::id`]).
    pub id: u64,
    pub details: Details,
}

/// The record of every bucket, the root's or a copy of it ([`layout::BUCKETS`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Registry {
    /// The format of the buckets' objects, first, as an identity's.
    pub format: u32,
    /// Which of the root's registries it is: one more at each change.
    pub version: u64,
    /// Every bucket, by number.
    pub buckets: Vec<Entry>,
}

impl Registry {
    /// The bucket of `number`, if recorded.
    pub fn bucket(&self, number: u16) -> Option<&Entry> {
        self.buckets.iter().find(|entry| entry.number == number)
    }

    /// The number an addition gives the next bucket: one past the last's, if one is left.
    fn next(&self) -> Result<u16, Error> {
        let last = self.buckets.iter().map(|entry| entry.number).max().unwrap_or(ROOT);
        last.checked_add(1).filter(|number| given(*number)).ok_or(Error::NoNumbers)
    }

    /// The entry an addition of the bucket at `url` made, if one did: by its URL, never the root's.
    fn added(&self, url: Option<&str>) -> Option<&Entry> {
        let url = url?;
        let added =
            |entry: &&Entry| entry.number != ROOT && entry.details.url.as_deref() == Some(url);
        self.buckets.iter().find(added)
    }
}

/// cladefs: the number [`add`] gives the bucket at `url`, the root's registry `registry`, if it
/// has one, as it is now: the number an addition of it gave it, if one did, else the next one
/// (board 5550). Its caller opens the bucket with that number's options, its own credentials,
/// before [`add`] reads it; another addition coming first takes that number, and [`add`] gives it
/// the next one.
pub fn number_for(registry: Option<&Registry>, url: &str) -> Result<u16, Error> {
    let Some(registry) = registry else { return Ok(ROOT + 1) };
    match registry.added(Some(url)) {
        Some(entry) => Ok(entry.number),
        None => registry.next(),
    }
}

/// Decodes an identity or a registry, checking its version against [`layout::FORMAT`] and refusing
/// trailing bytes (doc-28, board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let format: u32 = layout::decode(bytes.get(..4).unwrap_or(bytes))?;
    let format = layout::FORMAT.check(format).map_err(|_| Error::BucketFormat(format))?;
    match format {
        31.. => layout::decode(bytes),
        _ => unreachable!("FORMAT.check enforces oldest..=current"),
    }
}

/// The identity an identity object's `bytes` hold, refused if of an unsupported format or naming a
/// reserved bucket number (`NAMED` / `NONE`; Wave 8 watch-list).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse(bytes: &[u8]) -> Result<Identity, Error> {
    let identity: Identity = decode(bytes)?;
    if !given(identity.number) {
        return Err(Error::Corrupt(format!(
            "{}: invalid bucket number {}",
            layout::IDENTITY,
            identity.number
        )));
    }
    Ok(identity)
}

/// The registry a buckets object's `bytes` hold, refused if of an unsupported format or with an
/// exhausted version counter (board 15310).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse_registry(bytes: &[u8]) -> Result<Registry, Error> {
    let registry: Registry = decode(bytes)?;
    if registry.version == u64::MAX {
        return Err(Error::Corrupt(format!("{}: registry version exhausted", layout::BUCKETS)));
    }
    Ok(registry)
}

/// Whether `number` may be a bucket's: neither [`NAMED`] nor [`NONE`].
pub fn given(number: u16) -> bool {
    number != NAMED && number != NONE
}

/// The bucket's identity, if it was formatted or added.
pub async fn get(bucket: &impl Bucket) -> Result<Option<Identity>, Error> {
    let found = bucket::get(bucket, layout::IDENTITY).await?;
    found.map(|object| parse(&object.bytes)).transpose()
}

/// The registry in `bucket`'s root: the root bucket's own, or a copy, if it has one.
pub async fn registry(bucket: &impl Bucket) -> Result<Option<Registry>, Error> {
    Ok(registry_versioned(bucket).await?.map(|(registry, _)| registry))
}

/// cladefs: [`get`], asking once: the bucket failing, out of reach, fails it rather than being
/// retried until it answers (board 5528). For what finds other buckets for a request
/// ([`crate::object_bucket::Registered`]), whose request goes on without them, or tries again.
pub async fn get_once(bucket: &impl Bucket) -> Result<Option<Identity>, Error> {
    let found = once(bucket, layout::IDENTITY).await?;
    found.map(|object| parse(&object.bytes)).transpose()
}

/// cladefs: [`registry`], asking once, as [`get_once`] asks (board 5528).
pub async fn registry_once(bucket: &impl Bucket) -> Result<Option<Registry>, Error> {
    let found = once(bucket, layout::BUCKETS).await?;
    found.map(|object| parse_registry(&object.bytes)).transpose()
}

/// cladefs: whether `err` is a read of a bucket's identity or its registry of buckets failing,
/// asked once ([`get_once`], [`registry_once`]): its bucket out of reach, which says nothing of
/// what it holds, and may answer if asked again. Any other is for good: a bucket no registry
/// records, another at its URL, a URL or an option that opens none. Asked by the routed bucket and
/// the bucket KMS alone, of the full build.
#[cfg(feature = "full")]
pub(crate) fn unreached(err: &Error) -> bool {
    let read = |key: &str| matches!(err, Error::Read(why) if why.starts_with(key));
    read(layout::IDENTITY) || read(layout::BUCKETS) || read(layout::FORMATS)
}

/// The object at `key` in `bucket`, if any, asked for once.
async fn once(bucket: &impl Bucket, key: &str) -> Result<Option<bucket::Object>, Error> {
    match bucket.get(key).await {
        Ok(object) => Ok(Some(object)),
        Err(bucket::Error::NotFound) => Ok(None),
        Err(bucket::Error::Refused(refusal)) => Err(bucket::Refused::of(key, refusal).into()),
        Err(err) => Err(Error::Read(format!("{key}: {err}"))),
    }
}

/// The registry in `bucket`'s root, and the version of its object.
async fn registry_versioned(
    bucket: &impl Bucket,
) -> Result<Option<(Registry, bucket::Version)>, Error> {
    match bucket::get(bucket, layout::BUCKETS).await? {
        Some(object) => Ok(Some((parse_registry(&object.bytes)?, object.meta.version))),
        None => Ok(None),
    }
}

/// Formats `bucket`, unless it was formatted or added: the root of buckets of its own, number
/// [`ROOT`], its registry recording it alone, with `details`. Its identity either way. Formattings
/// at once agree on the one that landed first.
///
/// The registry is written before the identity that names it (board 16149), so that no crash, and
/// no host reading the bucket meanwhile, finds a root's identity without its registry, which a
/// daemon's boot refuses (review 424 #2634). A bucket holding a formatting's registry and no
/// identity ([`formatting`]) is unformatted to every reader but for its KMS pin, which a booting
/// host holds to as it would the identity's entry; the next formatting finishes it, taking the
/// identity's random ID from the registry and keeping its details, KMS pin or none, whatever
/// `details` say: hosts may have booted under them already. (`cladefsctl format-bucket` refuses to
/// finish one with no pin where it requires one, review 427 #2655.)
///
/// The identity is the bucket's for good, and its registry follows it: a root's identity without a
/// registry (an older build's formatting cut short) is given one with `details`, and a
/// formatting's registry of another ID (an older build's formatting racing this one, whose
/// identity, written first, landed first) is made to record the identity's.
#[cfg(feature = "full")]
pub async fn format(bucket: &impl Bucket, details: &Details) -> Result<Identity, Error> {
    format_with_gates(bucket, details).await.map(|(identity, _)| identity)
}

/// Like [`format`], also returning the validated [`crate::gates::Gates`] read or created during
/// formatting so callers such as `objectid::Allocator` avoid a redundant `formats` GET (board
/// 16544).
#[cfg(feature = "full")]
pub(crate) async fn format_with_gates(
    bucket: &impl Bucket,
    details: &Details,
) -> Result<(Identity, crate::gates::Gates), Error> {
    // Its gates made, or found to be ones this build reads: encode identity and registry at the
    // bucket's own gate version rather than the CLI handle's default (board 15048, review 241
    // finding 1244).
    let gates = crate::gates::ensure_formatted(bucket).await?;
    let write_format = layout::format_for_storage(gates.storage);
    let identity = match get(bucket).await? {
        Some(found) => found,
        None => match recorded(bucket, details, write_format).await? {
            Recorded::Formatting(id) => {
                // cladefs: BUGGIFY (board 16149): the identity written long after the registry, as
                // a slow network or a paused process writes it, so that hosts booting, formatting
                // and adding meanwhile find the registry alone.
                if crate::buggify!(0.3) {
                    crate::buggify::hold(FORMAT_HOLD).await;
                }
                let made = Identity { format: write_format, number: ROOT, id };
                match bucket::create(bucket, layout::IDENTITY, layout::encode(&made)).await? {
                    Created::Created(_) => made,
                    // Another formatting's, or an addition's, first.
                    Created::Exists(object) => parse(&object.bytes)?,
                }
            }
            Recorded::Identified(found) => found,
        },
    };
    if identity.number == ROOT {
        follow(bucket, identity, details, write_format).await?;
    }
    Ok((identity, gates))
}

/// The most [`format`]'s BUGGIFY site holds its identity back.
#[cfg(feature = "full")]
const FORMAT_HOLD: std::time::Duration = std::time::Duration::from_millis(200);

/// What [`recorded`] found a bucket with no identity to record.
#[cfg(feature = "full")]
enum Recorded {
    /// A formatting's registry, made now or before, of this root ID: the identity to write.
    Formatting(u64),
    /// An identity, landed since the bucket was found with none.
    Identified(Identity),
}

/// The registry of a formatting of `bucket`, found with no identity: the one there, or one made
/// with `details`, and the root ID it records. A registry of more than a root
/// alone is another's (a root's after an addition, or a copy of one): the bucket's identity is
/// read again, as it may have landed since, and the registry refused if it did not, as an
/// identity of that root's ID would make the bucket pass for it.
#[cfg(feature = "full")]
async fn recorded(
    bucket: &impl Bucket,
    details: &Details,
    write_format: u32,
) -> Result<Recorded, Error> {
    loop {
        let registry = match registry_versioned(bucket).await? {
            Some((found, _)) => found,
            None => {
                let id = bucket.random_u64();
                let entry = Entry { number: ROOT, id, details: details.clone() };
                let made = Registry { format: write_format, version: 1, buckets: vec![entry] };
                match bucket::create(bucket, layout::BUCKETS, layout::encode(&made)).await? {
                    Created::Created(_) => return Ok(Recorded::Formatting(id)),
                    // Another formatting's, first.
                    Created::Exists(_) => continue,
                }
            }
        };
        if let Some(entry) = formatting(&registry) {
            return Ok(Recorded::Formatting(entry.id));
        }
        return match get(bucket).await? {
            Some(found) => Ok(Recorded::Identified(found)),
            None => Err(Error::Corrupt(format!(
                "{}: a registry of {} buckets in a bucket with no {}",
                layout::BUCKETS,
                registry.buckets.len(),
                layout::IDENTITY
            ))),
        };
    }
}

/// Returns `version + 1` if it remains a decodable registry version (`< u64::MAX`, as
/// [`parse_registry`] rejects `u64::MAX`; review 694 #4330).
#[cfg(feature = "full")]
fn next_registry_version(version: u64) -> Result<u64, Error> {
    version
        .checked_add(1)
        .filter(|&next| next < u64::MAX)
        .ok_or_else(|| Error::Corrupt(format!("{}: registry version exhausted", layout::BUCKETS)))
}

/// Makes `bucket`'s registry follow its root identity `identity`: one made with `details` if it
/// has none, or a registry whose root entry records another ID (including after a mixed-version
/// `add-bucket` appended a member before `follow` ran; board 16303, review 675 #4250) updated to
/// record `identity.id` while preserving its details and any member entries.
#[cfg(feature = "full")]
async fn follow(
    bucket: &impl Bucket,
    identity: Identity,
    details: &Details,
    write_format: u32,
) -> Result<(), Error> {
    loop {
        match registry_versioned(bucket).await? {
            None => {
                let entry = Entry { number: ROOT, id: identity.id, details: details.clone() };
                let made = Registry { format: write_format, version: 1, buckets: vec![entry] };
                match bucket::create(bucket, layout::BUCKETS, layout::encode(&made)).await? {
                    Created::Created(_) => return Ok(()),
                    Created::Exists(_) => {}
                }
            }
            Some((registry, version)) => {
                let Some(entry) = registry.bucket(ROOT).filter(|entry| entry.id != identity.id)
                else {
                    return Ok(());
                };
                log::warn!(
                    "cladefs: {}: registry records root ID {:x} beside root identity {:x}: \
                     recording the identity's",
                    layout::BUCKETS,
                    entry.id,
                    identity.id
                );
                let mut changed = registry.clone();
                changed.format = write_format;
                changed.version = next_registry_version(changed.version)?;
                for entry in changed.buckets.iter_mut().filter(|entry| entry.number == ROOT) {
                    entry.id = identity.id;
                }
                let bytes = layout::encode(&changed);
                match bucket::update(bucket, layout::BUCKETS, bytes, &version).await? {
                    Updated::Updated(_) => return Ok(()),
                    Updated::Changed => {}
                }
            }
        }
    }
}

/// The root's entry of `registry` if it is a formatting's, recording the root alone: one
/// recording any other bucket is a root's after an addition, or a copy of one.
pub fn formatting(registry: &Registry) -> Option<&Entry> {
    match registry.buckets.as_slice() {
        [entry] if entry.number == ROOT => Some(entry),
        _ => None,
    }
}

/// How many decommissioned-host tombstones [`copy_tombstones`] writes into a newly added bucket at
/// once.
#[cfg(feature = "full")]
const TOMBSTONES_AT_ONCE: usize = 16;

/// cladefs: copies every decommissioned-host tombstone from the root bucket into `new`, numbered
/// `number` (board 9966, hotbed question 543), using a delimited listing of
/// [`layout::ephemeral_hosts`] so active ephemeral index entries under `<incarnation>/` are never
/// scanned. Called after recording `new` in the root's registry and before writing `new`'s
/// identity so it linearizes with concurrent [`crate::lifecycle::decommission`] calls, which write
/// the root tombstone first and then re-read the root's registry.
#[cfg(feature = "full")]
async fn copy_tombstones(root: &impl Bucket, new: &impl Bucket, number: u16) -> Result<(), Error> {
    use futures::StreamExt as _;
    let listed = bucket::list_delimited(root, &layout::ephemeral_hosts(ROOT)).await?;
    let keys: Vec<String> = listed
        .objects
        .iter()
        .filter_map(|meta| layout::decommissioned_of(&meta.key))
        .filter(|&(of, _)| of == ROOT)
        .map(|(_, incarnation)| layout::decommissioned(number, incarnation))
        .collect();
    // Make the creates' futures first so a caller's future stays `Send`.
    let creates: Vec<_> = keys.iter().map(|key| bucket::create(new, key, Vec::new())).collect();
    let results: Vec<Result<_, bucket::Refused>> =
        futures::stream::iter(creates).buffer_unordered(TOMBSTONES_AT_ONCE).collect().await;
    results.into_iter().collect::<Result<Vec<_>, _>>()?;
    Ok(())
}

/// Adds `new`, at `details.url`, to the buckets of the root bucket `root`, whose own details
/// missing from its registry `root_details` gives: the next number, given by a conditional write of
/// the root's registry, then the root's gates and decommissioned-host tombstones copied into `new`
/// (board 9966, hotbed question 543), then its identity, of that number. Its identity, and the
/// root's registry, which the caller copies to every bucket ([`spread`]). An addition that stopped
/// short of `new`'s identity is finished by another of the same URL. `root` unformatted is
/// formatted, the root; refused if it is another bucket ([`Error::NotRoot`]), as is `new` if it is
/// a bucket already ([`Error::Formatted`]), if no number is left ([`Error::NoNumbers`]), or if
/// `new`'s gates are ahead of the root's ([`Error::AheadOfRoot`]).
#[cfg(feature = "full")]
pub async fn add(
    root: &impl Bucket,
    root_details: &Details,
    new: &impl Bucket,
    details: Details,
) -> Result<(Identity, Registry), Error> {
    let url = details.url.clone();
    add_with::<Error>(root, root_details, new, url.as_deref(), |_| Ok(details.clone())).await
}

/// Like [`add`], resolving the new member's [`Details`] via `make_details(number)` for the exact
/// allocated bucket number inside the registry CAS loop (review 424 #2637).
#[cfg(feature = "full")]
pub async fn add_with<E: From<Error>>(
    root: &impl Bucket,
    root_details: &Details,
    new: &impl Bucket,
    url: Option<&str>,
    mut make_details: impl FnMut(u16) -> Result<Details, E>,
) -> Result<(Identity, Registry), E> {
    let ours = format(root, root_details).await?;
    if ours.number != ROOT {
        return Err(Error::NotRoot(ours.number).into());
    }
    let root_gates = crate::gates::ensure_formatted(root).await?;
    let found = get(new).await?;
    // A bucket with no identity holding a registry is a root's formatting, under way or cut short
    // before its identity (`format` writes the registry first, board 16149): a root, whose
    // registry, and the KMS pin it records, an addition's copy would replace.
    if found.is_none() && registry_versioned(new).await?.is_some() {
        return Err(Error::Formatted(ROOT).into());
    }
    let new_gates = crate::gates::get(new).await?;
    let (entry, registry) = loop {
        let (registry, version) = registry_versioned(root)
            .await?
            .ok_or_else(|| Error::Lost(layout::BUCKETS.to_owned()))?;
        // Added before: by this identity, or by an addition of its URL that stopped short of it.
        let added = match found {
            Some(found) => (registry.buckets.iter())
                .find(|entry| (entry.number, entry.id) == (found.number, found.id)),
            None => registry.added(url),
        };
        if let Some(entry) = added {
            if registry.bucket(ROOT).is_some_and(|r| r.id != ours.id) {
                follow(root, ours, root_details, layout::format_for_storage(root_gates.storage))
                    .await?;
                continue;
            }
            break (entry.clone(), registry);
        }
        if let Some(found) = found {
            return Err(Error::Formatted(found.number).into());
        }
        // A bucket a daemon booted on before its addition holds its build's gates, written first
        // (board 16149): ahead of a root not yet ratcheted to them, it is refused before it is
        // recorded (an addition recorded is finished whatever the bucket's gates). Its gates never
        // go back (a host that loaded them writes by them, and objects of theirs may be in it
        // already, which a host of the root's gates may not read), and the root's go forward by
        // the operator's ratchet alone, once every host runs a build that reads them.
        if let Some(ours) = new_gates
            && (ours.storage > root_gates.storage || ours.removed_fxfs > root_gates.removed_fxfs)
        {
            return Err(Error::AheadOfRoot { ours, root: root_gates }.into());
        }
        let number = registry.next()?;
        let details = make_details(number)?;
        let entry = Entry { number, id: root.random_u64(), details };
        let mut changed = registry.clone();
        changed.format = layout::format_for_storage(root_gates.storage);
        changed.version = next_registry_version(changed.version)?;
        for root_entry in changed.buckets.iter_mut().filter(|entry| entry.number == ROOT) {
            root_entry.id = ours.id;
            root_entry.details = std::mem::take(&mut root_entry.details).filled(root_details);
        }
        changed.buckets.push(entry.clone());
        let bytes = layout::encode(&changed);
        match bucket::update(root, layout::BUCKETS, bytes, &version).await.map_err(Error::from)? {
            Updated::Updated(_) => break (entry, changed),
            // Another's addition, first: the next number.
            Updated::Changed => {}
        }
    };
    // Its gates first, as every object of a bucket follows its `formats` (board 16149): a host
    // booting on `new` meanwhile takes it for pre-ratchet otherwise.
    crate::gates::spread(root_gates, new).await?;
    copy_tombstones(root, new, entry.number).await?;
    let identity = Identity {
        format: layout::format_for_storage(root_gates.storage),
        number: entry.number,
        id: entry.id,
    };
    match bucket::create(new, layout::IDENTITY, layout::encode(&identity))
        .await
        .map_err(Error::from)?
    {
        Created::Created(_) => Ok((identity, registry)),
        Created::Exists(object) => match parse(&object.bytes)? {
            found if (found.number, found.id) == (identity.number, identity.id) => {
                Ok((found, registry))
            }
            found => Err(Error::Formatted(found.number).into()),
        },
    }
}

/// cladefs: records `master_key_id` as the ID of the master key wrapping the tenants' KEKs of bucket
/// `number` in the root's registry, `root`'s, by a conditional update, unless its entry records
/// none: a bucket under a KMS its entry names, or added naming no master key, records none still
/// (board 8483). The registry as it is then, to [`spread`] to every bucket, if the entry records
/// the ID: so that recording again finishes a spread a failure cut short. Refused if `root` is
/// another bucket ([`Error::NotRoot`]), keeps no registry ([`Error::Lost`]), or records no bucket
/// `number` ([`Error::NoBucket`]).
#[cfg(feature = "full")]
pub async fn record_master_key(
    root: &impl Bucket,
    number: u16,
    master_key_id: &str,
) -> Result<Option<Registry>, Error> {
    match get(root).await? {
        Some(ours) if ours.number != ROOT => return Err(Error::NotRoot(ours.number)),
        _ => {}
    }
    // Read the root bucket's own `formats` gate rather than trusting an uninitialized handle's
    // build-current default (board 15048, review 241 finding 1245); pre-ratchet roots stay at
    // `OLDEST_STORAGE`.
    let storage = match crate::gates::get(root).await? {
        Some(gates) => {
            gates.validate()?;
            gates.storage
        }
        None => formats::gates::OLDEST_STORAGE,
    };
    let write_format = layout::format_for_storage(storage);
    loop {
        let (registry, version) = registry_versioned(root)
            .await?
            .ok_or_else(|| Error::Lost(layout::BUCKETS.to_owned()))?;
        let entry = registry.bucket(number).ok_or(Error::NoBucket(number))?;
        match entry.details.master_key_id.as_deref() {
            None => return Ok(None),
            Some(recorded) if recorded == master_key_id => return Ok(Some(registry)),
            Some(_) => {}
        }
        let mut changed = registry.clone();
        changed.format = write_format;
        changed.version = next_registry_version(changed.version)?;
        for entry in changed.buckets.iter_mut().filter(|entry| entry.number == number) {
            entry.details.master_key_id = Some(master_key_id.to_owned());
        }
        let bytes = layout::encode(&changed);
        match bucket::update(root, layout::BUCKETS, bytes, &version).await? {
            Updated::Updated(_) => return Ok(Some(changed)),
            // Another's change, first: read again, and recorded on it.
            Updated::Changed => {}
        }
    }
}

/// `found`, the identity of the bucket the registry records as `entry`, if it is that bucket: of
/// its number and its identity's random ID (TASK-633.3). Otherwise another bucket's, or no
/// bucket's, which a host refuses to use as it.
pub fn verified(entry: &Entry, found: Option<Identity>) -> Result<Identity, Error> {
    match found {
        Some(found) if (found.number, found.id) == (entry.number, entry.id) => Ok(found),
        found => Err(Error::Mismatched { number: entry.number, found: found.map(|f| f.number) }),
    }
}

/// Copies `registry` to `bucket`'s root, unless it holds one as new or newer: no copy goes back.
/// Encodes using `bucket`'s own `formats` gate so a member bucket still lagging at storage 1 after
/// an interrupted cluster ratchet never receives a v36 registry (board 15127, review 243 #1270).
#[cfg(feature = "full")]
pub async fn spread(registry: &Registry, bucket: &impl Bucket) -> Result<(), Error> {
    let dest_storage = match crate::gates::get(bucket).await? {
        Some(gates) => {
            gates.validate()?;
            gates.storage
        }
        None => formats::gates::OLDEST_STORAGE,
    };
    let mut encoded = registry.clone();
    encoded.format = layout::format_for_storage(dest_storage);
    let bytes = layout::encode(&encoded);
    loop {
        match registry_versioned(bucket).await? {
            Some((copy, _)) if copy.version >= registry.version => return Ok(()),
            Some((_, version)) => {
                match bucket::update(bucket, layout::BUCKETS, bytes.clone(), &version).await? {
                    Updated::Updated(_) => return Ok(()),
                    Updated::Changed => {}
                }
            }
            None => match bucket::create(bucket, layout::BUCKETS, bytes.clone()).await? {
                Created::Created(_) => return Ok(()),
                Created::Exists(_) => {}
            },
        }
    }
}

/// cladefs: copies `registry` to `bucket`'s root only after verifying `bucket`'s identity matches
/// `entry` ([`verified`], board 8365): so a stale or swapped URL in `registry` never overwrites an
/// unrelated bucket's registry.
#[cfg(feature = "full")]
pub async fn spread_to(
    registry: &Registry,
    entry: &Entry,
    bucket: &impl Bucket,
) -> Result<(), Error> {
    verified(entry, get(bucket).await?)?;
    spread(registry, bucket).await
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::object_bucket::ObjectBucket;
    use std::sync::Arc;

    fn memory() -> ObjectBucket {
        ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "")
    }

    /// Details of a bucket at `url`, in `region`.
    fn at(url: &str, region: &str) -> Details {
        Details {
            provider: Some("memory".into()),
            region: Some(region.into()),
            url: Some(url.into()),
            ..Details::default()
        }
    }

    /// A bucket formatted is the root of buckets of its own, number 1, its registry recording it
    /// alone, with the details it was formatted with; formatting it again changes nothing.
    #[test]
    fn a_bucket_formatted_is_a_root_of_its_own() {
        futures::executor::block_on(async {
            let bucket = memory();
            assert_eq!(get(&bucket).await, Ok(None));
            let details = at("memory:///root", "here");
            let made = format(&bucket, &details).await.unwrap();
            // Of the format its gate writes: this build's, as the tests' knob says it
            // (`CLADEFS_TEST_STORAGE`, board 16382).
            let storage = crate::object_bucket::default_ratchet().storage();
            let format_now = layout::format_for_storage(storage);
            assert_eq!((made.format, made.number), (format_now, ROOT));
            let entry = Entry { number: ROOT, id: made.id, details: details.clone() };
            let expected = Registry { format: format_now, version: 1, buckets: vec![entry] };
            assert_eq!(registry(&bucket).await, Ok(Some(expected.clone())));
            assert_eq!(format(&bucket, &at("memory:///other", "there")).await, Ok(made));
            assert_eq!(registry(&bucket).await, Ok(Some(expected)));
        });
    }

    /// A formatting that stopped short of the root's registry is finished by the next, which
    /// records the identity the first made.
    #[test]
    fn formattings_stopped_short_of_the_registry_are_finished() {
        futures::executor::block_on(async {
            let bucket = memory();
            let left = Identity { format: layout::FORMAT.current, number: ROOT, id: 0x51 };
            bucket::create(&bucket, layout::IDENTITY, layout::encode(&left)).await.unwrap();
            assert_eq!(registry(&bucket).await, Ok(None));
            assert_eq!(format(&bucket, &Details::default()).await, Ok(left));
            let registry = registry(&bucket).await.unwrap().unwrap();
            assert_eq!(registry.bucket(ROOT).map(|entry| entry.id), Some(0x51));
        });
    }

    /// A formatting cut short after its registry, before its identity, leaves a bucket every
    /// reader takes for unformatted; the next formatting finishes it with the registry's ID,
    /// keeping the details (a KMS pin) the first recorded, whatever its own (board 16149).
    #[test]
    fn formattings_stopped_short_of_the_identity_are_finished() {
        futures::executor::block_on(async {
            let bucket = memory();
            crate::gates::ensure_formatted(&bucket).await.unwrap();
            let pinned = Details { kms: Some("kms://pinned".into()), ..at("memory:///r", "here") };
            let entry = Entry { number: ROOT, id: 0x52, details: pinned };
            let left =
                Registry { format: layout::FORMAT.current, version: 1, buckets: vec![entry] };
            bucket::create(&bucket, layout::BUCKETS, layout::encode(&left)).await.unwrap();
            assert_eq!(get(&bucket).await, Ok(None));
            let made = format(&bucket, &Details::default()).await.unwrap();
            assert_eq!((made.number, made.id), (ROOT, 0x52));
            assert_eq!(get(&bucket).await, Ok(Some(made)));
            assert_eq!(registry(&bucket).await, Ok(Some(left)));
        });
    }

    /// A formatting finishing one cut short keeps the details its registry records, a KMS pin or
    /// none, whatever its own: hosts may have booted under them already (review 675 #4247).
    #[test]
    fn formattings_finished_keep_their_registrys_details() {
        futures::executor::block_on(async {
            let bucket = memory();
            crate::gates::ensure_formatted(&bucket).await.unwrap();
            let entry = Entry { number: ROOT, id: 0x62, details: Details::default() };
            let left =
                Registry { format: layout::FORMAT.current, version: 1, buckets: vec![entry] };
            bucket::create(&bucket, layout::BUCKETS, layout::encode(&left)).await.unwrap();
            let pinned = Details { kms: Some("kms://pinned".into()), ..Details::default() };
            let made = format(&bucket, &pinned).await.unwrap();
            assert_eq!((made.number, made.id), (ROOT, 0x62));
            assert_eq!(registry(&bucket).await, Ok(Some(left)));
        });
    }

    /// An older build's formatting, writing its identity first, racing this build's, which wrote
    /// its registry first: the identity, landed first, is the bucket's, and the registry is made
    /// to record its ID, keeping its pin, so that the root boots (board 16149, review 662).
    #[test]
    fn registries_follow_identities_an_older_formatting_landed_first() {
        futures::executor::block_on(async {
            let bucket = memory();
            crate::gates::ensure_formatted(&bucket).await.unwrap();
            let pinned = Details { kms: Some("kms://pinned".into()), ..Details::default() };
            let entry = Entry { number: ROOT, id: 0x60, details: pinned.clone() };
            let ours =
                Registry { format: layout::FORMAT.current, version: 1, buckets: vec![entry] };
            bucket::create(&bucket, layout::BUCKETS, layout::encode(&ours)).await.unwrap();
            let theirs = Identity { format: layout::FORMAT.current, number: ROOT, id: 0x61 };
            bucket::create(&bucket, layout::IDENTITY, layout::encode(&theirs)).await.unwrap();
            assert_eq!(format(&bucket, &Details::default()).await, Ok(theirs));
            let followed = registry(&bucket).await.unwrap().unwrap();
            let entry = followed.bucket(ROOT).unwrap();
            assert_eq!((entry.id, entry.details.clone()), (0x61, pinned));
            assert_eq!(verified(entry, get(&bucket).await.unwrap()), Ok(theirs));
        });
    }

    /// A bucket a root's formatting began, its registry written and not its identity, is no bucket
    /// to add: the addition's copy of its root's registry would replace the one recording its pin
    /// (board 16149, review 662).
    #[test]
    fn additions_refuse_buckets_a_formatting_began() {
        futures::executor::block_on(async {
            let (root, begun) = (memory(), memory());
            format(&root, &Details::default()).await.unwrap();
            crate::gates::ensure_formatted(&begun).await.unwrap();
            let entry = Entry { number: ROOT, id: 0x63, details: Details::default() };
            let left =
                Registry { format: layout::FORMAT.current, version: 1, buckets: vec![entry] };
            bucket::create(&begun, layout::BUCKETS, layout::encode(&left)).await.unwrap();
            let before = registry(&root).await.unwrap();
            let refused =
                add(&root, &Details::default(), &begun, at("memory:///begun", "here")).await;
            assert_eq!(refused, Err(Error::Formatted(ROOT)));
            assert_eq!(registry(&root).await.unwrap(), before);
        });
    }

    /// A registry of more than a root alone, in a bucket with no identity, is a root's after an
    /// addition, or a copy of one: no formatting's to finish, as an identity of that root's ID
    /// would make the bucket pass for it.
    #[test]
    fn registries_of_added_buckets_are_no_formattings_to_finish() {
        futures::executor::block_on(async {
            let bucket = memory();
            crate::gates::ensure_formatted(&bucket).await.unwrap();
            let entry = |number, id| Entry { number, id, details: Details::default() };
            let buckets = vec![entry(ROOT, 0x53), entry(2, 0x54)];
            let copy = Registry { format: layout::FORMAT.current, version: 2, buckets };
            bucket::create(&bucket, layout::BUCKETS, layout::encode(&copy)).await.unwrap();
            let refused = format(&bucket, &Details::default()).await;
            assert!(matches!(refused, Err(Error::Corrupt(_))), "{refused:?}");
            assert_eq!(get(&bucket).await, Ok(None));
        });
    }

    /// A bucket whose gates are ahead of the root's, as a daemon booting on it before its addition
    /// leaves it, is refused, nothing recorded; one whose gates the root's cover is added (board
    /// 16149).
    #[test]
    fn buckets_ahead_of_the_root_are_refused() {
        futures::executor::block_on(async {
            // A root a build before the ratchet used: an object, and no `formats`.
            let root = memory();
            bucket::create(&root, "hosts/old", Vec::new()).await.unwrap();
            format(&root, &Details::default()).await.unwrap();
            let before = registry(&root).await.unwrap();
            let booted = memory();
            crate::gates::ensure_formatted(&booted).await.unwrap();
            let refused =
                add(&root, &Details::default(), &booted, at("memory:///booted", "here")).await;
            let root_gates = crate::gates::ensure_formatted(&root).await.unwrap();
            assert_eq!(root_gates.storage, formats::gates::OLDEST_STORAGE);
            let ours = crate::gates::Gates::current();
            assert_eq!(refused, Err(Error::AheadOfRoot { ours, root: root_gates }));
            assert_eq!(registry(&root).await.unwrap(), before);
            assert_eq!(get(&booted).await, Ok(None));
            let (added, _) =
                add(&root, &Details::default(), &memory(), at("memory:///new", "here"))
                    .await
                    .unwrap();
            assert_eq!(added.number, 2);
        });
    }

    /// Buckets added take the next numbers, in turn, each recorded in the root's registry with its
    /// details, the root's own filled in; each copy spread to a bucket is the root's.
    #[test]
    fn buckets_added_take_the_next_numbers() {
        futures::executor::block_on(async {
            let (root, second, third) = (memory(), memory(), memory());
            format(&root, &Details::default()).await.unwrap();
            let root_details = at("memory:///root", "here");
            let (two, _) =
                add(&root, &root_details, &second, at("memory:///2", "east")).await.unwrap();
            let (three, registry) =
                add(&root, &root_details, &third, at("memory:///3", "west")).await.unwrap();
            assert_eq!((two.number, three.number), (2, 3));
            assert_eq!(get(&second).await, Ok(Some(two)));
            assert_eq!(get(&third).await, Ok(Some(three)));
            let numbers: Vec<_> = registry.buckets.iter().map(|entry| entry.number).collect();
            assert_eq!((registry.version, numbers), (3, vec![1, 2, 3]));
            assert_eq!(registry.bucket(ROOT).unwrap().details, root_details);
            assert_eq!(registry.bucket(3).unwrap().details, at("memory:///3", "west"));
            assert_eq!(registry.bucket(3).unwrap().id, three.id);
            assert_eq!(super::registry(&root).await, Ok(Some(registry.clone())));
            for bucket in [&root, &second, &third] {
                spread(&registry, bucket).await.unwrap();
                assert_eq!(super::registry(bucket).await, Ok(Some(registry.clone())));
            }
        });
    }

    /// A bucket whose root's registry another addition changes, `rival` its entry, just before
    /// this one's change of it lands: two additions at once, the other first.
    struct Preempted {
        bucket: ObjectBucket,
        rival: std::sync::Mutex<Option<Entry>>,
    }

    impl Bucket for Preempted {
        async fn get(&self, key: &str) -> Result<bucket::Object, bucket::Error> {
            self.bucket.get(key).await
        }

        async fn get_range(
            &self,
            key: &str,
            range: bucket::ByteRange,
        ) -> Result<Vec<u8>, bucket::Error> {
            self.bucket.get_range(key, range).await
        }

        async fn head(&self, key: &str) -> Result<bucket::Meta, bucket::Error> {
            self.bucket.head(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<bucket::Meta>, bucket::Error> {
            self.bucket.list(prefix).await
        }

        async fn list_delimited(
            &self,
            prefix: &str,
            page: bucket::Page<'_>,
        ) -> Result<bucket::Listing, bucket::Error> {
            self.bucket.list_delimited(prefix, page).await
        }

        async fn put(
            &self,
            key: &str,
            bytes: bytes::Bytes,
            mode: bucket::PutMode,
        ) -> Result<bucket::Version, bucket::Error> {
            let updating = key == layout::BUCKETS && matches!(mode, bucket::PutMode::Update(_));
            let rival = updating.then(|| self.rival.lock().unwrap().take()).flatten();
            if let Some(rival) = rival {
                let (mut theirs, version) =
                    registry_versioned(&self.bucket).await.unwrap().unwrap();
                theirs.version += 1;
                theirs.buckets.push(rival);
                let theirs = layout::encode(&theirs).into();
                self.bucket.put(key, theirs, bucket::PutMode::Update(version)).await.unwrap();
            }
            self.bucket.put(key, bytes, mode).await
        }

        async fn delete(&self, key: &str) -> Result<(), bucket::Error> {
            self.bucket.delete(key).await
        }

        fn now(&self) -> u64 {
            self.bucket.now()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.bucket.ratchet()
        }
    }

    /// Two additions at once take two numbers: the one whose change of the root's registry was
    /// beaten takes the next, recording both.
    #[test]
    fn additions_at_once_take_numbers_in_turn() {
        futures::executor::block_on(async {
            let rival = Entry { number: 2, id: 0x99, details: at("memory:///rival", "north") };
            let root = Preempted { bucket: memory(), rival: std::sync::Mutex::new(Some(rival)) };
            let new = memory();
            let (added, registry) =
                add(&root, &Details::default(), &new, at("memory:///new", "south")).await.unwrap();
            assert_eq!(added.number, 3);
            let numbers: Vec<_> = registry.buckets.iter().map(|entry| entry.number).collect();
            assert_eq!((registry.version, numbers), (3, vec![1, 2, 3]));
            assert_eq!(registry.bucket(2).map(|entry| entry.id), Some(0x99));
            assert_eq!(super::registry(&root).await, Ok(Some(registry)));
        });
    }

    /// An addition that stopped short of its bucket's identity is finished by another of the same
    /// URL, which takes the number recorded, not the next.
    #[test]
    fn additions_stopped_short_are_finished() {
        futures::executor::block_on(async {
            let (root, new) = (memory(), memory());
            let details = at("memory:///new", "east");
            let (added, _) = add(&root, &Details::default(), &new, details.clone()).await.unwrap();
            bucket::delete(&new, layout::IDENTITY).await.unwrap();
            let (again, registry) =
                add(&root, &Details::default(), &new, details.clone()).await.unwrap();
            assert_eq!(again, added);
            assert_eq!(get(&new).await, Ok(Some(added)));
            let numbers: Vec<_> = registry.buckets.iter().map(|entry| entry.number).collect();
            assert_eq!(numbers, vec![1, 2]);
            // Added again, it is as it was.
            assert_eq!(add(&root, &Details::default(), &new, details).await.unwrap().0, added);
        });
    }

    /// A bucket already formatted, or added to another root, is no bucket to add; one not the root
    /// adds none; and once every number is given, none is added.
    #[test]
    fn additions_are_refused_where_they_would_number_twice() {
        futures::executor::block_on(async {
            let (root, formatted, added) = (memory(), memory(), memory());
            format(&formatted, &Details::default()).await.unwrap();
            let refused = add(&root, &Details::default(), &formatted, at("memory:///f", "x")).await;
            assert_eq!(refused, Err(Error::Formatted(ROOT)));
            add(&root, &Details::default(), &added, at("memory:///a", "x")).await.unwrap();
            let refused = add(&added, &Details::default(), &memory(), at("memory:///b", "x")).await;
            assert_eq!(refused, Err(Error::NotRoot(2)));

            let full = memory();
            format(&full, &Details::default()).await.unwrap();
            let (mut registry, version) = registry_versioned(&full).await.unwrap().unwrap();
            registry.buckets.push(Entry { number: NONE - 1, id: 1, details: Details::default() });
            bucket::update(&full, layout::BUCKETS, layout::encode(&registry), &version)
                .await
                .unwrap();
            let refused = add(&full, &Details::default(), &memory(), at("memory:///c", "x")).await;
            assert_eq!(refused, Err(Error::NoNumbers));
        });
    }

    /// A copy of the registry is never replaced by an older one.
    #[test]
    fn copies_never_go_back() {
        futures::executor::block_on(async {
            let (root, second, third, copy) = (memory(), memory(), memory(), memory());
            let (_, older) =
                add(&root, &Details::default(), &second, at("memory:///2", "x")).await.unwrap();
            let (_, newer) =
                add(&root, &Details::default(), &third, at("memory:///3", "x")).await.unwrap();
            spread(&newer, &copy).await.unwrap();
            spread(&older, &copy).await.unwrap();
            // `copy` has no `formats` object, so `spread` encodes it at v35 (pre-ratchet safe,
            // board 15127 #1270) while never regressing `version`.
            assert_eq!(
                registry(&copy).await,
                Ok(Some(Registry { format: layout::FORMAT_STORAGE_V1, ..newer }))
            );
        });
    }

    /// A bucket of another format is refused, formatted or asked for its identity.
    #[test]
    fn a_bucket_of_another_format_is_refused() {
        futures::executor::block_on(async {
            let bucket = memory();
            let other = Identity { format: layout::FORMAT.oldest - 1, number: 3, id: 1 };
            bucket::create(&bucket, layout::IDENTITY, layout::encode(&other)).await.unwrap();
            let refused = Error::BucketFormat(layout::FORMAT.oldest - 1);
            assert_eq!(get(&bucket).await, Err(refused.clone()));
            assert_eq!(format(&bucket, &Details::default()).await, Err(refused));
        });
    }

    /// Untrusted `buckets` registry object with `version == u64::MAX`: `parse_registry` accepts it
    /// and `add` / `record_master_key` run unchecked `changed.version += 1` — panicking in debug
    /// builds and wrapping to `version = 0` in release builds, after which `spread` (`copy.version
    /// >= registry.version`) permanently refuses to replicate the updated registry to any bucket.
    #[test]
    fn registry_version_u64_max_must_not_panic_or_split_cluster() {
        futures::executor::block_on(async {
            let (root, replica, new_bucket) = (memory(), memory(), memory());
            format(&root, &Details::default()).await.unwrap();
            let (mut reg, version) = registry_versioned(&root).await.unwrap().unwrap();
            reg.version = u64::MAX;
            let encoded = layout::encode(&reg);
            bucket::update(&root, layout::BUCKETS, encoded.clone(), &version).await.unwrap();
            bucket::create(&replica, layout::BUCKETS, encoded).await.unwrap();

            if let Ok((_added, updated)) =
                add(&root, &Details::default(), &new_bucket, at("memory:///new", "east")).await
            {
                assert!(updated.version > 0, "registry version wrapped to 0 after u64::MAX");
                spread(&updated, &replica).await.unwrap();
                assert_eq!(
                    registry(&replica).await.unwrap().as_ref().map(|r| r.buckets.len()),
                    Some(updated.buckets.len()),
                    "spread silently skipped replica after registry version wrapped to 0"
                );
            }

            // Review 694 #4330: a readable registry at `u64::MAX - 1` must also refuse to advance
            // to `u64::MAX`, which `parse_registry` rejects as corrupt.
            let near_max = memory();
            format(&near_max, &Details::default()).await.unwrap();
            let (mut reg2, ver2) = registry_versioned(&near_max).await.unwrap().unwrap();
            reg2.version = u64::MAX - 1;
            bucket::update(&near_max, layout::BUCKETS, layout::encode(&reg2), &ver2).await.unwrap();
            let err = add(&near_max, &Details::default(), &memory(), at("memory:///max", "east"))
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Corrupt(_)),
                "advancing u64::MAX - 1 to undecodable u64::MAX must fail Corrupt, got {err:?}"
            );
            assert_eq!(
                registry(&near_max).await.unwrap().unwrap().version,
                u64::MAX - 1,
                "registry must remain readable at u64::MAX - 1"
            );
        });
    }

    #[test]
    fn parse_rejects_reserved_bucket_numbers() {
        for reserved in [NAMED, NONE] {
            let crafted = Identity { format: layout::FORMAT.current, number: reserved, id: 7 };
            let res = parse(&layout::encode(&crafted));
            assert!(
                matches!(res, Err(Error::Corrupt(_))),
                "identity::parse must reject reserved bucket number {reserved}, got {res:?}"
            );
        }
    }

    #[test]
    fn adversarial_identity_and_registry_boundaries() {
        for number in formats::adversarial::boundary_u16s() {
            let crafted = Identity { format: layout::FORMAT.current, number, id: 7 };
            let res = parse(&layout::encode(&crafted));
            if number == NAMED || number == NONE {
                assert!(matches!(res, Err(Error::Corrupt(_))), "reserved number {number}");
            } else {
                assert_eq!(res.unwrap().number, number);
            }
        }
        for version in formats::adversarial::boundary_u64s(u64::MAX) {
            let reg = Registry { format: layout::FORMAT.current, version, buckets: Vec::new() };
            let res = parse_registry(&layout::encode(&reg));
            if version == u64::MAX {
                assert!(matches!(res, Err(Error::Corrupt(_))), "registry version=u64::MAX");
            } else {
                assert_eq!(res.unwrap().version, version);
            }
        }
    }

    /// Board 16303 (review 675 #4250): if a mixed-version `add-bucket` grows a root registry whose
    /// root entry still carries a stale formatting ID `R != S` alongside the committed root
    /// identity `S`, `format()` (`follow`) must repair the root entry to `S` while preserving the
    /// added member entries so root boot verification succeeds.
    #[test]
    fn follow_repairs_mismatched_root_id_in_multi_bucket_registry() {
        futures::executor::block_on(async {
            let root = memory();
            let gates = crate::gates::ensure_formatted(&root).await.unwrap();
            let fmt = layout::format_for_storage(gates.storage);
            let root_id = Identity { format: fmt, number: ROOT, id: 0x5555 };
            bucket::create(&root, layout::IDENTITY, layout::encode(&root_id)).await.unwrap();
            let mismatched = Registry {
                format: fmt,
                version: 2,
                buckets: vec![
                    Entry { number: ROOT, id: 0x1111, details: at("memory:///root", "here") },
                    Entry { number: 2, id: 0x2222, details: at("memory:///member", "east") },
                ],
            };
            bucket::create(&root, layout::BUCKETS, layout::encode(&mismatched)).await.unwrap();

            let id = format(&root, &Details::default()).await.unwrap();
            assert_eq!(id, root_id);

            let repaired = registry(&root).await.unwrap().expect("repaired registry");
            assert_eq!(repaired.version, 3);
            assert_eq!(repaired.buckets.len(), 2);
            let root_entry = repaired.bucket(ROOT).expect("root entry");
            assert_eq!(root_entry.id, root_id.id);
            assert_eq!(root_entry.details, at("memory:///root", "here"));
            verified(root_entry, Some(root_id)).unwrap();
            let member = repaired.bucket(2).expect("member entry preserved");
            assert_eq!(member.id, 0x2222);
            assert_eq!(member.details, at("memory:///member", "east"));
        });
    }
}
