// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what the CAS reads and writes of the bucket (board 15894), under its prefix alone:
//!
//! - `packs/<yyyymmdd>/<id>.pack`: packs (`format`), each put once by the host that closed it. A
//!   blob is read by the range of its stored bytes alone, then checked: its CRC, its SHA-256.
//! - `index/<yyyymmdd>/<millis>-<random>.idx`: index manifests, each listing the tables of the
//!   packs a host uploaded since its last. As the daemon starts, it reads every manifest, then the
//!   table of every pack none lists (a host's last packs before it crashed); and every
//!   `[cas].manifest_secs` after, the manifests of today and yesterday it hasn't read
//!   ([`keep_up`]). So that a host knows where in the bucket every blob is, whoever uploaded it,
//!   its index bounding how many.
//! - `ac/<sha256>`: action results, each wrapped with where its outputs are (`format`), written
//!   once they are in the bucket ([`super::upload`]), the newest kept.
//!
//! What is read of manifests and actions' wrappers is bounded by their formats' largest
//! ([`format::MAX_MANIFEST_BYTES`], [`format::MAX_ACTION_BYTES`]), whatever the object is.

use super::format::{self, ActionResult, Listed, Sha, Table};
use super::{Cas, Digest, Remote};
use bucket_cell::bucket::{Bucket as _, ByteRange, Error, PutMode};
use futures::StreamExt as _;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tonic::Status;

/// How long a read of the bucket a caller waits for takes at most.
const DEADLINE: Duration = Duration::from_secs(30);

/// How many packs' tables, or manifests, are read at once.
const READS_AT_ONCE: usize = 16;

/// The suffix of a pack read first for its table: most packs' whole.
const FIRST_SUFFIX: u64 = 64 << 10;

/// The blob `digest` from the bucket at `remote`, checked: none if it isn't there, or isn't the
/// blob (counted as corrupt, and said), that place then forgotten (review 501 finding 3162); the
/// place noted as the bucket's own say-so once the blob read there is checked. An error if the
/// bucket doesn't answer, which says nothing of what it holds.
pub(crate) async fn read(
    cas: &Cas,
    digest: &Digest,
    remote: &Remote,
) -> Result<Option<Arc<[u8]>>, String> {
    let stored = remote.stored;
    if stored.raw_len != digest.size {
        return Ok(None);
    }
    let Some(end) = stored.offset.checked_add(stored.len) else { return Ok(None) };
    // An empty blob stores no bytes: none read, as no backend reads an empty range.
    let read = match stored.len {
        0 => Ok(Ok(Vec::new())),
        _ => {
            let range = ByteRange::Bounded(stored.offset..end);
            tokio::time::timeout(DEADLINE, cas.bucket.get_range(&remote.key, range)).await
        }
    };
    let bytes = match read {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(Error::NotFound)) => {
            log::warn!("cladefsd: CAS: {} not in the bucket, as was said: forgotten", remote.key);
            cas.retire(&digest.sha, remote);
            return Ok(None);
        }
        Ok(Err(err)) => {
            return Err(format!("reading {} of {}: {err}", format::hex(&digest.sha), remote.key));
        }
        Err(_) => return Err(format!("reading {}: no answer within {DEADLINE:?}", remote.key)),
    };
    let unpack = || stored.unpack(&digest.sha, &bytes);
    let unpacked = match stored.len >= 1 << 20 {
        true => local_cell::upload::blocking(unpack),
        false => unpack(),
    };
    match unpacked {
        Ok(blob) => {
            cas.counts.from_bucket.fetch_add(1, Ordering::Relaxed);
            cas.learn_remote(digest.sha, remote.clone());
            Ok(Some(blob.into()))
        }
        Err(err) => {
            cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
            log::error!(
                "cladefsd: CAS: {} at {}: {err}: forgotten",
                format::hex(&digest.sha),
                remote.key
            );
            cas.retire(&digest.sha, remote);
            Ok(None)
        }
    }
}

/// Why a pack's table, or a manifest, was not read.
enum Unread {
    /// What the bucket holds is not one: passed over.
    Corrupt(String),
    /// The bucket didn't answer: read again later (review 501 finding 3167).
    Unavailable(String),
}

/// The table of the pack at `key`, of `size` bytes, read from its suffix: checked.
async fn read_table(cas: &Cas, key: &str, size: u64) -> Result<Table, Unread> {
    let suffix = |len: u64| async move {
        let read = cas.bucket.get_range(key, ByteRange::Suffix(len)).await;
        read.map_err(|err| Unread::Unavailable(format!("reading the end of {key}: {err}")))
    };
    let corrupt = |err: format::Corrupt| Unread::Corrupt(format!("{key}: {err}"));
    let first = suffix(size.min(FIRST_SUFFIX)).await?;
    let trailer_at = first.len().saturating_sub(format::TRAILER as usize);
    let trailer = first.get(trailer_at..).unwrap_or_default();
    let len = Table::suffix_len(trailer, size).map_err(corrupt)?;
    let bytes = match len <= first.len() as u64 {
        true => first,
        false => suffix(len).await?,
    };
    Table::decode(&bytes, size).map_err(corrupt)
}

/// The object at `key`, if any, read no further than one byte past `most`, whatever it is:
/// refused, as corrupt, if longer (review 501 finding 3157).
async fn read_bounded(cas: &Cas, key: &str, most: u64) -> Result<Option<Vec<u8>>, Unread> {
    let range = ByteRange::Bounded(0..most.saturating_add(1));
    let bytes = match tokio::time::timeout(DEADLINE, cas.bucket.get_range(key, range)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(Error::NotFound)) => return Ok(None),
        // No byte of an empty object is a range's: its size says it is one.
        Ok(Err(err)) => match cas.bucket.head(key).await {
            Ok(meta) if meta.size == 0 => Vec::new(),
            Err(Error::NotFound) => return Ok(None),
            _ => return Err(Unread::Unavailable(format!("reading {key}: {err}"))),
        },
        Err(_) => {
            return Err(Unread::Unavailable(format!(
                "reading {key}: no answer within {DEADLINE:?}"
            )));
        }
    };
    if bytes.len() as u64 > most {
        return Err(Unread::Corrupt(format!("{key}: more than {most} bytes")));
    }
    Ok(Some(bytes))
}

/// Notes in `cas`'s index where in the bucket each blob of the pack at `key` is, as `table` says.
fn learn(cas: &Cas, key: &Arc<str>, table: Table) {
    for (sha, stored) in table.entries {
        cas.learn_remote(sha, Remote { key: Arc::clone(key), stored });
    }
}

/// What `cas` read of the bucket's index: the manifests, and the packs listed in one or read.
#[derive(Default)]
struct Known {
    manifests: HashSet<String>,
    packs: HashSet<Arc<str>>,
}

/// Reads the manifest at `key`, noting what it lists; skipped (and said) if corrupt.
async fn read_manifest(cas: &Cas, key: &str, known: &mut Known) -> Result<(), String> {
    let read = match read_bounded(cas, key, format::MAX_MANIFEST_BYTES).await {
        Ok(read) => read.map(|bytes| {
            format::decode_manifest(&bytes, &cas.settings.packs()).map_err(|err| err.to_string())
        }),
        Err(Unread::Corrupt(why)) => Some(Err(why)),
        Err(Unread::Unavailable(why)) => return Err(why),
    };
    known.manifests.insert(key.to_owned());
    // Deleted since it was listed: what it listed is read as packs are.
    let Some(read) = read else { return Ok(()) };
    match read {
        Ok(listed) => {
            for Listed { key, table } in listed {
                learn(cas, &key, table);
                known.packs.insert(key);
            }
        }
        Err(err) => {
            cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
            log::error!("cladefsd: CAS: {key}: {err}: skipped");
        }
    }
    Ok(())
}

/// Reads the manifests under `prefix` not read yet.
async fn read_manifests(cas: &Cas, prefix: &str, known: &mut Known) -> Result<usize, String> {
    let listed = bucket_cell::bucket::list(&*cas.bucket, prefix)
        .await
        .map_err(|err| format!("listing {prefix}: {err}"))?;
    let new: Vec<String> = listed
        .into_iter()
        .map(|meta| meta.key)
        .filter(|key| key.ends_with(".idx") && !known.manifests.contains(key))
        .collect();
    for key in &new {
        read_manifest(cas, key, known).await?;
    }
    Ok(new.len())
}

/// What the bucket holds of the CAS, as the daemon starts: every manifest, then the table of
/// every pack none lists.
async fn bootstrap(cas: &Cas, known: &mut Known) -> Result<(), String> {
    let manifests = read_manifests(cas, &cas.settings.manifests(), known).await?;
    let packs = cas.settings.packs();
    let listed = bucket_cell::bucket::list(&*cas.bucket, &packs)
        .await
        .map_err(|err| format!("listing {packs}: {err}"))?;
    let unlisted: Vec<(Arc<str>, u64)> = listed
        .into_iter()
        .filter(|meta| format::is_pack_key(&meta.key, &packs))
        .map(|meta| (Arc::<str>::from(meta.key), meta.size))
        .filter(|(key, _)| !known.packs.contains(key))
        .collect();
    let tables = futures::stream::iter(unlisted)
        .map(|(key, size)| async move {
            let table = read_table(cas, &key, size).await;
            (key, table)
        })
        .buffer_unordered(READS_AT_ONCE);
    let read: Vec<(Arc<str>, Result<Table, Unread>)> = tables.collect().await;
    let mut packs_read = 0usize;
    let mut unavailable = None;
    for (key, table) in read {
        match table {
            Ok(table) => learn(cas, &key, table),
            Err(Unread::Corrupt(err)) => {
                cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                log::error!("cladefsd: CAS: {err}: its blobs not found through it");
            }
            // Not known: read again as the bootstrap is tried again.
            Err(Unread::Unavailable(err)) => {
                unavailable.get_or_insert(err);
                continue;
            }
        }
        packs_read += 1;
        known.packs.insert(key);
    }
    if let Some(err) = unavailable {
        return Err(err);
    }
    log::info!("cladefsd: CAS: read {manifests} index manifests and {packs_read} packs' tables");
    Ok(())
}

/// Keeps `cas`'s index up with the bucket: everything as it starts, tried again until it is read;
/// then, every `[cas].manifest_secs`, the manifests of today and yesterday not read yet.
pub(crate) async fn keep_up(cas: Arc<Cas>) {
    let mut known = Known::default();
    let mut failures = 0u32;
    while let Err(err) = bootstrap(&cas, &mut known).await {
        failures = failures.saturating_add(1);
        log::warn!("cladefsd: CAS: reading the bucket's index: {err}: tried again");
        cas.bucket.pause(failures).await;
    }
    cas.indexed.send_replace(true);
    loop {
        tokio::time::sleep(cas.settings.manifest_every).await;
        let millis = cas.bucket_now();
        for day in [millis, millis.saturating_sub(86_400_000)] {
            let prefix = format!("{}{}/", cas.settings.manifests(), format::date(day));
            if let Err(err) = read_manifests(&cas, &prefix, &mut known).await {
                log::warn!("cladefsd: CAS: reading new index manifests: {err}");
            }
        }
    }
}

/// Writes an index manifest of `listed`.
pub(crate) async fn write_manifest(cas: &Cas, listed: &[Listed]) -> Result<(), String> {
    let millis = cas.bucket_now();
    let key = format!(
        "{}{}/{millis:016x}-{:016x}.idx",
        cas.settings.manifests(),
        format::date(millis),
        rand::random::<u64>()
    );
    let bytes = format::encode_manifest(listed);
    cas.bucket
        .put(&key, bytes.into(), PutMode::Create)
        .await
        .map(drop)
        .map_err(|err| format!("{key}: {err}"))
}

/// Writes the result of `action`, wrapped with where its outputs are, replacing any there.
pub(crate) async fn put_action(cas: &Cas, action: &Sha, kept: &ActionResult) -> Result<(), String> {
    let key = cas.settings.action_key(action);
    bucket_cell::bucket::overwrite(&*cas.bucket, &key, kept.encode().into())
        .await
        .map(drop)
        .map_err(|err| format!("{key}: {err}"))
}

/// The result of `action` in the bucket, if any: UNAVAILABLE if the bucket doesn't answer;
/// none if what is there is no result (said).
pub(crate) async fn get_action(cas: &Cas, action: &Sha) -> Result<Option<ActionResult>, Status> {
    let key = cas.settings.action_key(action);
    let decoded = match read_bounded(cas, &key, format::MAX_ACTION_BYTES).await {
        Ok(None) => return Ok(None),
        Ok(Some(bytes)) => {
            ActionResult::decode(&bytes, &cas.settings.packs()).map_err(|err| err.to_string())
        }
        Err(Unread::Corrupt(why)) => Err(why),
        Err(Unread::Unavailable(why)) => return Err(Status::unavailable(why)),
    };
    match decoded {
        Ok(kept) => Ok(Some(kept)),
        Err(err) => {
            cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
            log::error!("cladefsd: CAS: {key}: {err}");
            Ok(None)
        }
    }
}
