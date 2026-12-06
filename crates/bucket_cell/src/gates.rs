// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bucket-stored storage-version upgrade ratchets (`formats`, doc-28).
//!
//! Every formatted bucket stores a 2-knob [`Gates`] object (`storage` + `fxfs`) at
//! [`layout::FORMATS`], written at format time (`identity::format`) with this build's current
//! versions (or copied from the root bucket on `identity::add`). Operators advance gates
//! monotonically via [`ratchet`] once all nodes run the new build, keeping partial upgrades and
//! rollbacks safe while mixed builds run side by side.

use crate::bucket::{self, Bucket, Created, IfChanged, Updated, Version};
use crate::{Error, layout};
pub use formats::{Gates, Ratchet};

/// Returns `true` if `bucket` already holds any objects or prefixes (i.e., a pre-ratchet bucket
/// that predates `layout::FORMATS` rather than a brand-new empty bucket; board 15048, review 241
/// finding 1246).
async fn has_objects(bucket: &impl Bucket) -> Result<bool, Error> {
    let listed = bucket::list_delimited(bucket, "").await?;
    Ok(!listed.objects.is_empty() || !listed.prefixes.is_empty())
}

fn pre_ratchet_gates() -> Gates {
    Gates {
        storage: formats::gates::OLDEST_STORAGE,
        removed_fxfs: formats::gates::OLDEST_REMOVED_FXFS,
    }
}

/// Reads and decodes [`layout::FORMATS`] from `bucket`, or `Ok(None)` if not yet created.
pub async fn get(bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
    Ok(get_versioned(bucket).await?.map(|(gates, _)| gates))
}

/// Reads and decodes [`layout::FORMATS`] from `bucket` along with its object version.
async fn get_versioned(bucket: &impl Bucket) -> Result<Option<(Gates, Version)>, Error> {
    match bucket::get(bucket, layout::FORMATS).await? {
        Some(object) => Ok(Some((Gates::decode(&object.bytes)?, object.meta.version))),
        None => Ok(None),
    }
}

/// Ensures [`layout::FORMATS`] exists in a brand-new empty `bucket`, creating it (create-only)
/// with [`Gates::current()`] if absent. For an already non-empty pre-ratchet bucket that lacks
/// `formats`, returns `pre_ratchet_gates()` WITHOUT writing `formats` so rolling upgrades never
/// silently ratchet an existing bucket forward without operator action (board 15127, review 243
/// finding 1267). Validates and returns the resulting [`Gates`].
pub async fn ensure_formatted(bucket: &impl Bucket) -> Result<Gates, Error> {
    if let Some(found) = get(bucket).await? {
        found.validate()?;
        return Ok(found);
    }
    if has_objects(bucket).await? {
        return Ok(pre_ratchet_gates());
    }
    let initial = Gates::current();
    // cladefs: in this crate's own tests, the storage version `CLADEFS_TEST_STORAGE` names, as
    // its hosts' ratchets have it ([`crate::object_bucket::default_ratchet`]): a bucket the tests
    // format gated as the hosts reading it are, not apart from them (board 16382).
    #[cfg(all(test, feature = "full"))]
    let initial = Gates { storage: crate::object_bucket::default_ratchet().storage(), ..initial };
    match bucket::create(bucket, layout::FORMATS, initial.encode()).await? {
        Created::Created(_) => Ok(initial),
        Created::Exists(object) => {
            let found = Gates::decode(&object.bytes)?;
            found.validate()?;
            Ok(found)
        }
    }
}

/// Monotonically copies `gates` to `bucket`'s root unless `bucket` already holds versions at or
/// above `gates` in both knobs (never regresses either knob).
pub async fn spread(gates: Gates, bucket: &impl Bucket) -> Result<(), Error> {
    gates.validate()?;
    loop {
        match get_versioned(bucket).await? {
            Some((existing, _))
                if existing.storage >= gates.storage
                    && existing.removed_fxfs >= gates.removed_fxfs =>
            {
                return Ok(());
            }
            Some((existing, version)) => {
                let merged = existing.merge_monotonic(gates);
                match bucket::update(bucket, layout::FORMATS, merged.encode(), &version).await? {
                    Updated::Updated(_) => return Ok(()),
                    Updated::Changed => {}
                }
            }
            None => match bucket::create(bucket, layout::FORMATS, gates.encode()).await? {
                Created::Created(_) => return Ok(()),
                Created::Exists(_) => {}
            },
        }
    }
}

/// Monotonically advances the bucket's [`layout::FORMATS`] ratchet for `storage` and/or
/// `removed_fxfs` using CAS create/update. Returns `(resulting_gates, changed)`.
pub async fn ratchet(
    bucket: &impl Bucket,
    storage: Option<u32>,
    removed_fxfs: Option<u32>,
) -> Result<(Gates, bool), Error> {
    loop {
        match get_versioned(bucket).await? {
            Some((current, version)) => {
                let (next, changed) = current.ratchet(storage, removed_fxfs)?;
                if !changed {
                    return Ok((current, false));
                }
                match bucket::update(bucket, layout::FORMATS, next.encode(), &version).await? {
                    Updated::Updated(_) => return Ok((next, true)),
                    Updated::Changed => continue,
                }
            }
            None => {
                let base =
                    if has_objects(bucket).await? { pre_ratchet_gates() } else { Gates::current() };
                let (next, _) = base.ratchet(storage, removed_fxfs)?;
                match bucket::create(bucket, layout::FORMATS, next.encode()).await? {
                    Created::Created(_) => return Ok((next, true)),
                    Created::Exists(_) => continue,
                }
            }
        }
    }
}

/// Loads [`layout::FORMATS`] from the host's home `bucket` at startup and installs it into
/// `ratchet`.
///
/// - If `formats` exists: validates it against this build (failing hard if either knob was
///   ratcheted past what this build supports) and loads it into `ratchet`.
/// - If `formats` is absent on a non-empty (pre-ratchet) bucket: pins `ratchet` to
///   `OLDEST_STORAGE`/`OLDEST_REMOVED_FXFS` so pre-ratchet buckets stay compatible with older builds until
///   an operator explicitly ratchets forward (board 15048, review 241 finding 1246).
/// - If `formats` is absent on a completely empty bucket: leaves `ratchet` at `Gates::current()`.
pub async fn load_for_host(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Option<Gates>, Error> {
    if let Some(gates) = get(bucket).await? {
        ratchet.load(gates)?;
        return Ok(Some(gates));
    }
    if has_objects(bucket).await? {
        ratchet.load(pre_ratchet_gates())?;
    }
    Ok(None)
}

/// Single-shot version of [`load_for_host`] for reaching another bucket in a multi-bucket
/// registry (`Registered::reach`, board 15151): asks once (never retrying an unreachable bucket
/// forever, board 5528), rejects future-ratcheted buckets with `Error::Gates`, and pins
/// pre-ratchet member buckets (already verified to hold `identity`) to `OLDEST_STORAGE`.
#[cfg(feature = "full")]
pub(crate) async fn load_once_for_host(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Option<Gates>, Error> {
    match bucket.get(layout::FORMATS).await {
        Ok(object) => {
            let gates = Gates::decode(&object.bytes)?;
            ratchet.load(gates)?;
            Ok(Some(gates))
        }
        Err(bucket::Error::NotFound) => {
            ratchet.load(pre_ratchet_gates())?;
            Ok(None)
        }
        Err(bucket::Error::Refused(refusal)) => {
            Err(bucket::Refused { key: layout::FORMATS.to_owned(), refusal }.into())
        }
        Err(err) => Err(Error::Read(format!("{}: {err}", layout::FORMATS))),
    }
}

/// Single-shot version of [`load_for_host`] for URL-opened buckets (`host_cell::bucket_on`,
/// board 15226): asks once without retrying forever on unreachable URLs, fails hard on
/// future-ratcheted or corrupt `formats`, pins non-empty pre-ratchet buckets to
/// `OLDEST_STORAGE`/`OLDEST_REMOVED_FXFS`, and leaves brand-new empty buckets at `Gates::current()`.
#[cfg(feature = "full")]
pub async fn load_once_or_empty(
    bucket: &impl Bucket,
    ratchet: &Ratchet,
) -> Result<Option<Gates>, Error> {
    match bucket.get(layout::FORMATS).await {
        Ok(object) => {
            let gates = Gates::decode(&object.bytes)?;
            ratchet.load(gates)?;
            Ok(Some(gates))
        }
        Err(bucket::Error::NotFound) => {
            let mut after: Option<String> = None;
            loop {
                let page = bucket::Page { after: after.as_deref(), max: 1 };
                match bucket.list_delimited("", page).await {
                    Ok(listed) => {
                        if !listed.objects.is_empty() || !listed.prefixes.is_empty() {
                            ratchet.load(pre_ratchet_gates())?;
                            return Ok(None);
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
        Err(bucket::Error::Refused(refusal)) => {
            Err(bucket::Refused { key: layout::FORMATS.to_owned(), refusal }.into())
        }
        Err(err) => Err(Error::Read(format!("{}: {err}", layout::FORMATS))),
    }
}

/// Conditional poller (`If-None-Match` -> 304 Not Modified) for [`layout::FORMATS`] in a host's
/// home bucket.
#[derive(Clone, Debug, Default)]
pub struct Poller {
    last_version: Option<Version>,
}

impl Poller {
    pub fn new() -> Self {
        Self::default()
    }

    /// Polls `bucket` for changes to [`layout::FORMATS`]. Returns `Ok(None)` when absent or
    /// unchanged.
    pub async fn poll(&mut self, bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
        let object =
            match bucket::get_if_changed(bucket, layout::FORMATS, self.last_version.as_ref())
                .await?
            {
                IfChanged::Missing | IfChanged::Unchanged => return Ok(None),
                IfChanged::Changed(object) => object,
            };
        let gates = Gates::decode(&object.bytes)?;
        gates.validate()?;
        self.last_version = Some(object.meta.version);
        Ok(Some(gates))
    }

    /// Single-shot conditional poll (`If-None-Match` -> 304 Not Modified) for [`layout::FORMATS`]:
    /// fails fast on transient transport errors instead of retrying indefinitely, so polling an
    /// unreachable foreign bucket cannot stall root `events` processing (review 290 finding 1663).
    pub async fn poll_once(&mut self, bucket: &impl Bucket) -> Result<Option<Gates>, Error> {
        let object = match self.last_version.as_ref() {
            Some(version) => match bucket.get_if_changed(layout::FORMATS, version).await {
                Ok(Some(object)) => object,
                Ok(None) | Err(bucket::Error::NotFound) => return Ok(None),
                Err(bucket::Error::Refused(refusal)) => {
                    return Err(bucket::Refused::of(layout::FORMATS, refusal).into());
                }
                Err(err) => return Err(Error::Read(format!("{}: {err}", layout::FORMATS))),
            },
            None => match bucket.get(layout::FORMATS).await {
                Ok(object) => object,
                Err(bucket::Error::NotFound) => return Ok(None),
                Err(bucket::Error::Refused(refusal)) => {
                    return Err(bucket::Refused::of(layout::FORMATS, refusal).into());
                }
                Err(err) => return Err(Error::Read(format!("{}: {err}", layout::FORMATS))),
            },
        };
        let gates = Gates::decode(&object.bytes)?;
        gates.validate()?;
        self.last_version = Some(object.meta.version);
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
        });
    }
}
