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

/// How many packs' tables are read at once.
const READS_AT_ONCE: usize = 16;

/// How many index manifests (each up to [`format::MAX_MANIFEST_BYTES`], 10 MiB) are downloaded in
/// flight at once so streaming discovery bounds peak memory (review 517 finding 3311).
const MANIFEST_READS_AT_ONCE: usize = 4;

/// The suffix of a pack read first for its table: most packs' whole.
const FIRST_SUFFIX: u64 = 64 << 10;

/// Cooldown after an empty on-demand manifest refresh, bounding R2 `LIST` rate under continuous
/// miss storms while keeping post-`Flush` reads linearizable (review 517 findings 3313, 3314).
const MANIFEST_EMPTY_COOLDOWN: Duration = Duration::from_millis(250);

/// Cooldown after an empty on-demand unlisted-pack scan.
const PACK_EMPTY_COOLDOWN: Duration = Duration::from_millis(250);

/// Maximum time a caller waits for a coalesced on-demand R2 refresh before failing `UNAVAILABLE`
/// (review 517 finding 3312).
const REFRESH_WAIT: Duration = Duration::from_secs(10);

/// How many completed generation errors are retained so waiters woken after a later generation
/// already finished still see the exact result of their generation.
const ERROR_HISTORY: usize = 8;

#[derive(Default)]
struct RefreshSlot {
    /// Last completed generation.
    done: u64,
    /// Generation currently running (`0` when idle, else `done + 1`).
    running: u64,
    /// When `running` started (strictly before its R2 `LIST`).
    running_started: Option<Instant>,
    /// Next queued generation (`<= running.max(done)` when nothing is queued).
    queued: u64,
    /// Earliest instant a new scan may start after an empty scan.
    empty_until: Option<Instant>,
    /// Recent failed generations `(gen, error_message)` (bounded by [`ERROR_HISTORY`]).
    errors: std::collections::VecDeque<(u64, String)>,
}

impl RefreshSlot {
    fn schedule(&mut self, arrived: Instant) -> (u64, bool) {
        if self.running > self.done && self.running_started.is_some_and(|at| at >= arrived) {
            return (self.running, false);
        }
        let next = self.running.max(self.done).saturating_add(1);
        if self.queued >= next {
            return (self.queued, false);
        }
        self.queued = next;
        (next, true)
    }

    fn take_if_ready(&mut self, now: Instant) -> Result<Option<u64>, Instant> {
        if self.queued <= self.done {
            return Ok(None);
        }
        if let Some(until) = self.empty_until
            && now < until
        {
            return Err(until);
        }
        let generation = self.done.saturating_add(1);
        self.running = generation;
        self.running_started = Some(now);
        if self.queued < generation {
            self.queued = generation;
        }
        Ok(Some(generation))
    }

    fn finish(&mut self, generation: u64, learned: usize, err: Option<String>, cooldown: Duration) {
        self.done = generation;
        self.running = 0;
        self.running_started = None;
        if let Some(err) = err {
            self.errors.push_back((generation, err));
            while self.errors.len() > ERROR_HISTORY {
                self.errors.pop_front();
            }
            // Do not install an empty-scan cooldown after a bucket failure.
            self.empty_until = None;
        } else if learned > 0 {
            self.empty_until = None;
        } else {
            self.empty_until = Some(Instant::now() + cooldown);
        }
    }

    fn error_for(&self, generation: u64) -> Option<String> {
        self.errors.iter().find(|(g, _)| *g == generation).map(|(_, err)| err.clone())
    }
}

#[derive(Default)]
struct RefreshState {
    manifests: RefreshSlot,
    packs: RefreshSlot,
}

enum NextWork {
    RunManifests(u64),
    RunPacks(u64),
    WaitUntil(Instant),
    Idle,
}

/// Coalesced, rate-limited, linearizable single-flight coordinator between
/// `GetBlob`/`FindMissingBlobs` misses and [`keep_up`]'s R2 index reader (board 15899, review 517
/// findings 3312–3314).
///
/// Every caller joins either an in-flight scan that started at or after its arrival or a queued
/// scan scheduled after any active empty-scan cooldown, guaranteeing:
/// - linearizable post-`Flush` reads (no stale negative returned inside a cooldown),
/// - strict rate limiting under continuous miss storms (all overlapping misses share one queued
///   scan after the cooldown expires), and
/// - explicit error propagation when R2 is unreachable or a refresh times out.
pub(crate) struct Refresher {
    state: Mutex<RefreshState>,
    kick: Notify,
    done: watch::Sender<(u64, u64)>,
}

impl Refresher {
    pub(crate) fn new() -> Self {
        Self { state: Mutex::default(), kick: Notify::new(), done: watch::channel((0, 0)).0 }
    }

    /// Requests a linearizable on-demand refresh of unseen `_cas/index/` manifests (today +
    /// yesterday). Returns `Err` if R2 listing/reading failed or timed out.
    pub(crate) async fn refresh_manifests(&self) -> Result<(), String> {
        self.request(false).await
    }

    /// Requests a linearizable on-demand scan of unseen `_cas/packs/` suffix tables (today +
    /// yesterday), discovering packs uploaded after `flush_ms` before their host writes a manifest.
    pub(crate) async fn refresh_packs(&self) -> Result<(), String> {
        self.request(true).await
    }

    async fn request(&self, packs: bool) -> Result<(), String> {
        let arrived = Instant::now();
        let mut rx = self.done.subscribe();
        let target = {
            let mut state = self.state.lock().unwrap();
            let slot = if packs { &mut state.packs } else { &mut state.manifests };
            let (target, notify) = slot.schedule(arrived);
            if notify {
                self.kick.notify_one();
            }
            target
        };
        let wait = rx.wait_for(
            |&(manifests, pack_scans)| {
                if packs { pack_scans >= target } else { manifests >= target }
            },
        );
        match tokio::time::timeout(REFRESH_WAIT, wait).await {
            Ok(Ok(_)) => {
                let state = self.state.lock().unwrap();
                let slot = if packs { &state.packs } else { &state.manifests };
                match slot.error_for(target) {
                    Some(err) => Err(err),
                    None => Ok(()),
                }
            }
            Ok(Err(_)) => Err("CAS index reader stopped".to_owned()),
            Err(_) => Err(format!("refreshing the bucket index timed out after {REFRESH_WAIT:?}")),
        }
    }

    fn next_work(&self, now: Instant) -> NextWork {
        let mut state = self.state.lock().unwrap();
        let mut wait_until: Option<Instant> = None;
        match state.manifests.take_if_ready(now) {
            Ok(Some(generation)) => return NextWork::RunManifests(generation),
            Ok(None) => {}
            Err(until) => wait_until = Some(until),
        }
        match state.packs.take_if_ready(now) {
            Ok(Some(generation)) => return NextWork::RunPacks(generation),
            Ok(None) => {}
            Err(until) => {
                wait_until = Some(match wait_until {
                    Some(earlier) => earlier.min(until),
                    None => until,
                });
            }
        }
        match wait_until {
            Some(until) => NextWork::WaitUntil(until),
            None => NextWork::Idle,
        }
    }

    fn finish_manifests(
        &self,
        generation: u64,
        learned: usize,
        err: Option<String>,
        cooldown: Duration,
    ) {
        let mut state = self.state.lock().unwrap();
        state.manifests.finish(generation, learned, err, cooldown);
        self.done.send_replace((state.manifests.done, state.packs.done));
    }

    fn finish_packs(
        &self,
        generation: u64,
        learned: usize,
        err: Option<String>,
        cooldown: Duration,
    ) {
        let mut state = self.state.lock().unwrap();
        state.packs.finish(generation, learned, err, cooldown);
        self.done.send_replace((state.manifests.done, state.packs.done));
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

/// Reads the manifests under `prefix` not read yet, streaming incrementally up to
/// [`MANIFEST_READS_AT_ONCE`] in flight so decoded manifest bodies are dropped immediately instead
/// of retained until the whole batch completes (review 501 finding 3157, review 517 finding 3311).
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
    let mut reads = futures::stream::iter(new)
        .map(|key| async move {
            let res = read_bounded(cas, &key, format::MAX_MANIFEST_BYTES).await;
            (key, res)
        })
        .buffer_unordered(MANIFEST_READS_AT_ONCE);
    let mut read_count = 0usize;
    let mut first_err: Option<String> = None;
    while let Some((key, res)) = reads.next().await {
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

/// Reads the suffix tables of packs under `prefix` not yet in `known.packs`, streaming
/// incrementally up to [`READS_AT_ONCE`] in flight (review 517 finding 3311).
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
    let mut reads = futures::stream::iter(unlisted)
        .map(|(key, size)| async move {
            let table = read_table(cas, &key, size).await;
            (key, table)
        })
        .buffer_unordered(READS_AT_ONCE);
    let mut learned = 0usize;
    let mut first_err: Option<String> = None;
    while let Some((key, table)) = reads.next().await {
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

/// Whether `date` (`yyyymmdd`) falls inside the today/yesterday on-demand pack discovery window
/// (review 517 finding 3322).
pub(super) fn is_recent_day(cas: &Cas, date: &str) -> bool {
    recent_days(cas).iter().any(|day| day == date)
}

async fn poll_recent_manifests(cas: &Cas, known: &mut Known) -> (usize, Option<String>) {
    let mut learned = 0usize;
    let mut first_err = None;
    for day in recent_days(cas) {
        let prefix = format!("{}{day}/", cas.settings.manifests());
        match read_manifests(cas, &prefix, known).await {
            Ok(n) => learned = learned.saturating_add(n),
            Err(err) => {
                log::warn!("cladefsd: CAS: reading new index manifests: {err}");
                first_err.get_or_insert(err);
            }
        }
    }
    (learned, first_err)
}

async fn poll_recent_packs(cas: &Cas, known: &mut Known) -> (usize, Option<String>) {
    let mut learned = 0usize;
    let mut first_err = None;
    for day in recent_days(cas) {
        let prefix = format!("{}{day}/", cas.settings.packs());
        match read_unlisted_packs(cas, &prefix, known).await {
            Ok(n) => learned = learned.saturating_add(n),
            Err(err) => {
                log::warn!("cladefsd: CAS: scanning unlisted packs: {err}");
                first_err.get_or_insert(err);
            }
        }
    }
    (learned, first_err)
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
    let mut periodic_due = Instant::now() + cas.settings.manifest_every;
    loop {
        match cas.refresher.next_work(Instant::now()) {
            NextWork::RunManifests(generation) => {
                cas.counts.index_refreshes.fetch_add(1, Ordering::Relaxed);
                let (learned, err) = poll_recent_manifests(&cas, &mut known).await;
                cas.refresher.finish_manifests(generation, learned, err, manifest_cooldown);
            }
            NextWork::RunPacks(generation) => {
                let (learned, err) = poll_recent_packs(&cas, &mut known).await;
                if learned > 0 {
                    cas.counts.packs_discovered.fetch_add(learned as u64, Ordering::Relaxed);
                }
                cas.refresher.finish_packs(generation, learned, err, pack_cooldown);
            }
            NextWork::WaitUntil(until) => {
                let wake_at = until.min(periodic_due);
                let sleep_for = wake_at.saturating_duration_since(Instant::now());
                tokio::select! {
                    () = tokio::time::sleep(sleep_for) => {
                        if Instant::now() >= periodic_due {
                            let _ = poll_recent_manifests(&cas, &mut known).await;
                            periodic_due = Instant::now() + cas.settings.manifest_every;
                        }
                    }
                    () = cas.refresher.kick.notified() => {}
                }
            }
            NextWork::Idle => {
                let sleep_for = periodic_due.saturating_duration_since(Instant::now());
                tokio::select! {
                    () = tokio::time::sleep(sleep_for) => {
                        let _ = poll_recent_manifests(&cas, &mut known).await;
                        periodic_due = Instant::now() + cas.settings.manifest_every;
                    }
                    () = cas.refresher.kick.notified() => {}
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
