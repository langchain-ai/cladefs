// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a bucket's identity and registry (backlog doc-23, TASK-633.9). A bucket's number
//! ([`ROOT`]) is in the high bits of every cell ID it gives ([`crate::objectid`]).
//!
//! The bucket keeps its [`Registry`] at [`layout::BUCKETS`] (recording its random ID and details:
//! provider, cloud region, URL, endpoint, KMS and master key's ID; never a key or a credential),
//! and its create-only identity at [`layout::IDENTITY`]. [`format`] makes an unformatted bucket
//! number 1 ([`ROOT`]) with a registry of itself. An allocator formats its bucket before taking
//! its first block, so that every bucket holding a cell has an identity.
//! Numbers 0 ([`NAMED`], the IDs tests name) and 65535 ([`NONE`], as `u64::MAX` names no cell) are
//! no bucket's.

use crate::bucket::{self, Bucket};
#[cfg(feature = "full")]
use crate::bucket::{Created, Updated};
use crate::{Error, layout};
use formats::TypeFingerprint;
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

/// A bucket, as the registry records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Entry {
    pub number: u16,
    /// Its identity's random ID ([`Identity::id`]).
    pub id: u64,
    pub details: Details,
}

/// The record of the bucket ([`layout::BUCKETS`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Registry {
    /// The format of the bucket's objects, first, as an identity's.
    pub format: u32,
    /// Monotonic version of the registry: one more at each change.
    pub version: u64,
    /// Recorded bucket entries, by number.
    pub buckets: Vec<Entry>,
}

impl Registry {
    /// The bucket of `number`, if recorded.
    pub fn bucket(&self, number: u16) -> Option<&Entry> {
        self.buckets.iter().find(|entry| entry.number == number)
    }
}

/// Decodes an identity or a registry, checking its version against [`layout::FORMAT`] and refusing
/// trailing bytes (doc-28, board 10038).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let format: u32 = layout::decode(bytes.get(..4).unwrap_or(bytes))?;
    let format = layout::FORMAT.check(format).map_err(|_| Error::BucketFormat(format))?;
    match format {
        39.. => layout::decode(bytes),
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
pub fn unreached(err: &Error) -> bool {
    let read = |key: &str| matches!(err, Error::Read(why) if why.starts_with(key));
    read("lost-wal-volumes/")
        || read(layout::IDENTITY)
        || read(layout::BUCKETS)
        || read(layout::FORMATS)
        || read(layout::METADATA)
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
    let write_format = layout::format_for_storage(gates.storage)?;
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

/// The root's entry of `registry` if it is a formatting's, recording the root alone.
pub fn formatting(registry: &Registry) -> Option<&Entry> {
    match registry.buckets.as_slice() {
        [entry] if entry.number == ROOT => Some(entry),
        _ => None,
    }
}

/// cladefs: records `master_key_id` as the ID of the master key wrapping the tenants' KEKs of
/// `bucket` in its registry by a conditional update, unless its entry records none (board 8483).
/// Returns `Ok(Some(registry))` if the entry records a master key ID, or `Ok(None)` if the bucket
/// is unformatted or its entry records no master key.
#[cfg(feature = "full")]
pub async fn record_master_key(
    bucket: &impl Bucket,
    master_key_id: &str,
) -> Result<Option<Registry>, Error> {
    let Some(ours) = get(bucket).await? else {
        return Ok(None);
    };
    let probe = crate::gates::Ratchet::current();
    crate::gates::load_for_writer(bucket, &probe).await?;
    let write_format = layout::format_for_storage(probe.storage())?;
    loop {
        let (registry, version) = registry_versioned(bucket)
            .await?
            .ok_or_else(|| Error::Lost(layout::BUCKETS.to_owned()))?;
        let Some(entry) = registry.bucket(ours.number) else {
            return Err(Error::Mismatched { number: ours.number, found: Some(ours.number) });
        };
        match entry.details.master_key_id.as_deref() {
            None => return Ok(None),
            Some(recorded) if recorded == master_key_id => return Ok(Some(registry)),
            Some(_) => {}
        }
        let mut changed = registry.clone();
        changed.format = write_format;
        changed.version = next_registry_version(changed.version)?;
        for entry in changed.buckets.iter_mut().filter(|entry| entry.number == ours.number) {
            entry.details.master_key_id = Some(master_key_id.to_owned());
        }
        let bytes = layout::encode(&changed);
        match bucket::update(bucket, layout::BUCKETS, bytes, &version).await? {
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
