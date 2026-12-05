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
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, watch};
use tonic::Status;

/// How long a read of the bucket a caller waits for takes at most.
const DEADLINE: Duration = Duration::from_secs(30);

/// How many packs' tables, or manifests, are read at once.
const READS_AT_ONCE: usize = 16;

/// The suffix of a pack read first for its table: most packs' whole.
const FIRST_SUFFIX: u64 = 64 << 10;

/// Cooldown after an on-demand manifest refresh discovers 0 new manifests, bounding R2 `LIST`
/// volume during cold-build `FindMissingBlobs` or missing-blob bursts.
const MANIFEST_EMPTY_COOLDOWN: Duration = Duration::from_millis(500);

/// Cooldown after an on-demand unlisted-pack scan discovers 0 new packs.
const PACK_EMPTY_COOLDOWN: Duration = Duration::from_millis(500);

/// Maximum time a caller waits for a coalesced on-demand R2 refresh.
const REFRESH_WAIT: Duration = Duration::from_secs(10);

/// Outcome of requesting an on-demand R2 index refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefreshOutcome {
    /// A refresh that started at or after this call completed.
    RanFresh,
    /// Coalesced onto an already in-flight refresh that started before this call.
    JoinedPreArrival,
    /// Rate-limited by a recent empty refresh (0 R2 calls made).
    CooledDown,
}

#[derive(Default)]
struct RefreshState {
    manifests_done: u64,
    manifests_wanted: u64,
    manifests_started: Option<Instant>,
    manifests_empty_until: Option<Instant>,
    packs_done: u64,
    packs_wanted: u64,
    packs_started: Option<Instant>,
    packs_empty_until: Option<Instant>,
}

/// Coalesced, rate-limited single-flight coordinator between `GetBlob`/`FindMissingBlobs` misses
/// and [`keep_up`]'s R2 index reader, so cross-DC nodes discover newly flushed packs immediately
/// without hammering R2 under concurrent miss storms.
pub(crate) struct Refresher {
    state: Mutex<RefreshState>,
    kick: Notify,
    done: watch::Sender<(u64, u64)>,
}

impl Refresher {
    pub(crate) fn new() -> Self {
        Self { state: Mutex::default(), kick: Notify::new(), done: watch::channel((0, 0)).0 }
    }

    /// Requests an on-demand refresh of unseen `_cas/index/` manifests (today + yesterday).
    pub(crate) async fn refresh_manifests(&self, force_fresh: bool) -> RefreshOutcome {
        self.request(false, force_fresh).await
    }

    /// Requests an on-demand scan of unseen `_cas/packs/` suffix tables (today + yesterday),
    /// discovering packs uploaded after `flush_ms` before their host writes an index manifest.
    pub(crate) async fn refresh_packs(&self, force_fresh: bool) -> RefreshOutcome {
        self.request(true, force_fresh).await
    }

    async fn request(&self, packs: bool, force_fresh: bool) -> RefreshOutcome {
        let arrived = Instant::now();
        let mut rx = self.done.subscribe();
        let (target, outcome) = {
            let mut state = self.state.lock().unwrap();
            let (done, wanted, started, empty_until) = if packs {
                let state = &mut *state;
                (
                    state.packs_done,
                    &mut state.packs_wanted,
                    state.packs_started,
                    state.packs_empty_until,
                )
            } else {
                let state = &mut *state;
                (
                    state.manifests_done,
                    &mut state.manifests_wanted,
                    state.manifests_started,
                    state.manifests_empty_until,
                )
            };
            if *wanted > done {
                let target = *wanted;
                let fresh = started.is_some_and(|at| at >= arrived);
                (
                    target,
                    if fresh { RefreshOutcome::RanFresh } else { RefreshOutcome::JoinedPreArrival },
                )
            } else if !force_fresh && empty_until.is_some_and(|until| arrived < until) {
                return RefreshOutcome::CooledDown;
            } else {
                let target = done.saturating_add(1);
                *wanted = target;
                self.kick.notify_one();
                (target, RefreshOutcome::RanFresh)
            }
        };
        let wait = rx.wait_for(
            |&(manifests, pack_scans)| {
                if packs { pack_scans >= target } else { manifests >= target }
            },
        );
        // Bounded wait: `done` lives as long as `Cas`; timeout returns whatever was learned so far.
        let _ = tokio::time::timeout(REFRESH_WAIT, wait).await;
        outcome
    }

    fn take_work(&self) -> (bool, bool) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        let do_manifests = state.manifests_wanted > state.manifests_done;
        if do_manifests {
            state.manifests_started = Some(now);
        }
        let do_packs = state.packs_wanted > state.packs_done;
        if do_packs {
            state.packs_started = Some(now);
        }
        (do_manifests, do_packs)
    }

    fn finish_manifests(&self, learned: usize, succeeded: bool, cooldown: Duration) {
        let mut state = self.state.lock().unwrap();
        state.manifests_done = state.manifests_done.saturating_add(1);
        if state.manifests_wanted < state.manifests_done {
            state.manifests_wanted = state.manifests_done;
        }
        if learned > 0 {
            state.manifests_empty_until = None;
        } else if succeeded {
            state.manifests_empty_until = Some(Instant::now() + cooldown);
        }
        self.done.send_replace((state.manifests_done, state.packs_done));
    }

    fn finish_packs(&self, learned: usize, succeeded: bool, cooldown: Duration) {
        let mut state = self.state.lock().unwrap();
        state.packs_done = state.packs_done.saturating_add(1);
        if state.packs_wanted < state.packs_done {
            state.packs_wanted = state.packs_done;
        }
        if learned > 0 {
            state.packs_empty_until = None;
        } else if succeeded {
            state.packs_empty_until = Some(Instant::now() + cooldown);
        }
        self.done.send_replace((state.manifests_done, state.packs_done));
    }
}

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

/// Reads the manifests under `prefix` not read yet, concurrently up to [`READS_AT_ONCE`],
/// each bounded by [`format::MAX_MANIFEST_BYTES`] (review 501 finding 3157).
async fn read_manifests(cas: &Cas, prefix: &str, known: &mut Known) -> Result<usize, String> {
    let listed = bucket_cell::bucket::list(&*cas.bucket, prefix)
        .await
        .map_err(|err| format!("listing {prefix}: {err}"))?;
    let new: Vec<String> = listed
        .into_iter()
        .map(|meta| meta.key)
        .filter(|key| key.ends_with(".idx") && !known.manifests.contains(key))
        .collect();
    if new.is_empty() {
        return Ok(0);
    }
    let reads = futures::stream::iter(new)
        .map(|key| async move {
            let res = read_bounded(cas, &key, format::MAX_MANIFEST_BYTES).await;
            (key, res)
        })
        .buffer_unordered(READS_AT_ONCE)
        .collect::<Vec<_>>()
        .await;
    let mut read_count = 0usize;
    let mut first_err: Option<String> = None;
    for (key, res) in reads {
        match res {
            Ok(Some(bytes)) => {
                known.manifests.insert(key.clone());
                match format::decode_manifest(&bytes, &cas.settings.packs()) {
                    Ok(listed) => {
                        for Listed { key, table } in listed {
                            learn(cas, &key, table);
                            known.packs.insert(key);
                        }
                        read_count += 1;
                    }
                    Err(err) => {
                        cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                        log::error!("cladefsd: CAS: {key}: {err}: skipped");
                    }
                }
            }
            Ok(None) => {
                // Deleted since it was listed: what it listed is read as packs are.
                known.manifests.insert(key);
            }
            Err(Unread::Corrupt(err)) => {
                known.manifests.insert(key);
                cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                log::error!("cladefsd: CAS: {err}: skipped");
            }
            Err(Unread::Unavailable(err)) => {
                // Not known: read again on the next poll or bootstrap retry.
                first_err.get_or_insert(err);
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(read_count)
}

/// Reads the suffix tables of packs under `prefix` not yet in `known.packs`.
async fn read_unlisted_packs(cas: &Cas, prefix: &str, known: &mut Known) -> Result<usize, String> {
    let packs_root = cas.settings.packs();
    let listed = bucket_cell::bucket::list(&*cas.bucket, prefix)
        .await
        .map_err(|err| format!("listing {prefix}: {err}"))?;
    let unlisted: Vec<(Arc<str>, u64)> = listed
        .into_iter()
        .filter(|meta| format::is_pack_key(&meta.key, &packs_root))
        .map(|meta| (Arc::<str>::from(meta.key), meta.size))
        .filter(|(key, _)| !known.packs.contains(key))
        .collect();
    if unlisted.is_empty() {
        return Ok(0);
    }
    let read: Vec<(Arc<str>, Result<Table, Unread>)> = futures::stream::iter(unlisted)
        .map(|(key, size)| async move {
            let table = read_table(cas, &key, size).await;
            (key, table)
        })
        .buffer_unordered(READS_AT_ONCE)
        .collect()
        .await;
    let mut learned = 0usize;
    let mut first_err: Option<String> = None;
    for (key, table) in read {
        match table {
            Ok(table) => {
                learn(cas, &key, table);
                known.packs.insert(key);
                learned += 1;
            }
            Err(Unread::Corrupt(err)) => {
                cas.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                log::error!("cladefsd: CAS: {err}: its blobs not found through it");
                known.packs.insert(key);
            }
            // Not known: read again as bootstrap or the next scan retries (review 501 finding 3167).
            Err(Unread::Unavailable(err)) => {
                log::warn!("cladefsd: CAS: {err}: will retry");
                first_err.get_or_insert(err);
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(learned)
}

/// What the bucket holds of the CAS, as the daemon starts: every manifest, then the table of
/// every pack none lists.
async fn bootstrap(cas: &Cas, known: &mut Known) -> Result<(), String> {
    let manifests = read_manifests(cas, &cas.settings.manifests(), known).await?;
    let packs_read = read_unlisted_packs(cas, &cas.settings.packs(), known).await?;
    log::info!("cladefsd: CAS: read {manifests} index manifests and {packs_read} packs' tables");
    Ok(())
}

/// Today and yesterday UTC `yyyymmdd` prefixes (deduplicated).
fn recent_days(cas: &Cas) -> Vec<String> {
    let millis = cas.bucket_now();
    let today = format::date(millis);
    let yesterday = format::date(millis.saturating_sub(86_400_000));
    if today == yesterday { vec![today] } else { vec![today, yesterday] }
}

async fn poll_recent_manifests(cas: &Cas, known: &mut Known) -> (usize, bool) {
    let mut learned = 0usize;
    let mut ok = true;
    for day in recent_days(cas) {
        let prefix = format!("{}{day}/", cas.settings.manifests());
        match read_manifests(cas, &prefix, known).await {
            Ok(n) => learned = learned.saturating_add(n),
            Err(err) => {
                ok = false;
                log::warn!("cladefsd: CAS: reading new index manifests: {err}");
            }
        }
    }
    (learned, ok)
}

async fn poll_recent_packs(cas: &Cas, known: &mut Known) -> (usize, bool) {
    let mut learned = 0usize;
    let mut ok = true;
    for day in recent_days(cas) {
        let prefix = format!("{}{day}/", cas.settings.packs());
        match read_unlisted_packs(cas, &prefix, known).await {
            Ok(n) => learned = learned.saturating_add(n),
            Err(err) => {
                ok = false;
                log::warn!("cladefsd: CAS: scanning unlisted packs: {err}");
            }
        }
    }
    (learned, ok)
}

/// Keeps `cas`'s index up with the bucket: everything as it starts, tried again until it is read;
/// then, every `[cas].manifest_secs` (and on-demand via [`Refresher`] when `GetBlob` or
/// `FindMissingBlobs` misses), the manifests and unlisted packs of today and yesterday not read
/// yet.
pub(crate) async fn keep_up(cas: Arc<Cas>) {
    let mut known = Known::default();
    let mut failures = 0u32;
    while let Err(err) = bootstrap(&cas, &mut known).await {
        failures = failures.saturating_add(1);
        log::warn!("cladefsd: CAS: reading the bucket's index: {err}: tried again");
        cas.bucket.pause(failures).await;
    }
    cas.indexed.send_replace(true);
    let manifest_cooldown = MANIFEST_EMPTY_COOLDOWN.min(cas.settings.manifest_every);
    let pack_cooldown = PACK_EMPTY_COOLDOWN.min(cas.settings.manifest_every);
    loop {
        tokio::select! {
            () = tokio::time::sleep(cas.settings.manifest_every) => {
                let _ = poll_recent_manifests(&cas, &mut known).await;
            }
            () = cas.refresher.kick.notified() => {
                loop {
                    let (do_manifests, do_packs) = cas.refresher.take_work();
                    if !do_manifests && !do_packs {
                        break;
                    }
                    if do_manifests {
                        cas.counts.index_refreshes.fetch_add(1, Ordering::Relaxed);
                        let (learned, ok) = poll_recent_manifests(&cas, &mut known).await;
                        cas.refresher.finish_manifests(learned, ok, manifest_cooldown);
                    }
                    if do_packs {
                        let (learned, ok) = poll_recent_packs(&cas, &mut known).await;
                        if learned > 0 {
                            cas.counts.packs_discovered.fetch_add(learned as u64, Ordering::Relaxed);
                        }
                        cas.refresher.finish_packs(learned, ok, pack_cooldown);
                    }
                }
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
