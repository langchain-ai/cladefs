// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's uploader (board 15894): each closed pack put into the bucket, a few at once,
//! each tried again until the bucket has it; then its blobs noted there, their owners told, and
//! the pack listed in the next index manifest. And the action results kept, each written to the
//! bucket once every output it names is there (so that none in the bucket names a blob the bucket
//! lacks), with where each output is: given up past [`ACTION_PATIENCE`].
//!
//! What was handed to it is numbered, packs and results apart, so that [`Uploads::flushed`] waits
//! for everything handed to it before it was called and nothing after. A pack's bytes are read
//! back from the host's disk and checked, every blob of them, before they are uploaded; a pack
//! whose blobs are not all whole, or whose key another object holds, goes to the bucket as another
//! pack of those that are. An action result's write that fails is tried again until it lands, or a
//! later result of its action goes in its place.

use super::format::{self, ActionResult, Listed, Record, Sha, Table};
use super::store::Pack;
use super::{Cas, Digest, Remote, peer};
use bucket_cell::bucket::{Bucket as _, ByteRange, Error, PutMode};
use futures::StreamExt as _;
use futures::stream::FuturesUnordered;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, watch};
use tonic::Status;

/// How many packs are uploaded at once.
const AT_ONCE: usize = 4;

/// How long an action result waits for its outputs to be in the bucket before it is given up.
const ACTION_PATIENCE: Duration = Duration::from_secs(600);

/// How often the action results waiting are looked at, and their outputs' owners asked; and how
/// soon a manifest that failed to be written is tried again.
const ACTIONS_EVERY: Duration = Duration::from_secs(1);

/// The most action results given up a flush may say, the latest.
const FAILED_KEPT: usize = 4096;

/// How many bytes of a pack in the bucket are read at once, to compare with the one this host
/// uploads under its key.
const COMPARED_AT_ONCE: u64 = 8 << 20;

/// An action result waiting for its outputs to be in the bucket.
struct Waiting {
    seq: u64,
    action: Sha,
    kept: Arc<ActionResult>,
    since: Instant,
    /// Whether it is being written.
    writing: bool,
    /// How many times writing it failed in a row, and when it is tried again.
    failures: u32,
    retry: Option<Instant>,
}

/// What was handed to the uploader, and how far it got.
#[derive(Default)]
struct Progress {
    packs: u64,
    packs_left: BTreeSet<u64>,
    actions: u64,
    actions_left: BTreeSet<u64>,
    waiting: VecDeque<Waiting>,
    /// The action results given up, by number, and why: what a flush waiting for one says
    /// (review 501 finding 3155). The latest [`FAILED_KEPT`].
    failed: BTreeMap<u64, String>,
    listed: Vec<Listed>,
    manifests_asked: u64,
}

impl Progress {
    /// Action result `seq` is done with: in the bucket, given up (`failed` says why), or
    /// superseded by a later one of its action.
    fn action_done(&mut self, seq: u64, failed: Option<String>) -> u64 {
        self.waiting.retain(|waiting| waiting.seq != seq);
        self.actions_left.remove(&seq);
        if let Some(why) = failed {
            self.failed.insert(seq, why);
            while self.failed.len() > FAILED_KEPT {
                self.failed.pop_first();
            }
        }
        done_through(self.actions, &self.actions_left)
    }
}

/// What hands the uploader its work, and waits for it.
pub(crate) struct Uploads {
    handing: mpsc::UnboundedSender<(u64, Arc<Pack>)>,
    progress: Mutex<Progress>,
    /// Every pack numbered up to this is in the bucket.
    uploaded: watch::Sender<u64>,
    /// Every action result numbered up to this is done with.
    published: watch::Sender<u64>,
    /// Every manifest asked for up to this is written.
    manifests: watch::Sender<u64>,
    kicked: Notify,
}

/// What the uploader task reads its packs from.
pub(crate) struct Uploading(mpsc::UnboundedReceiver<(u64, Arc<Pack>)>);

/// The highest number of `left`'s kind all of whose numbers up to it are done, `handed` of them.
fn done_through(handed: u64, left: &BTreeSet<u64>) -> u64 {
    left.first().map_or(handed, |first| first.saturating_sub(1))
}

impl Uploads {
    pub(crate) fn new() -> (Self, Uploading) {
        let (handing, handed) = mpsc::unbounded_channel();
        let uploads = Self {
            handing,
            progress: Mutex::default(),
            uploaded: watch::channel(0).0,
            published: watch::channel(0).0,
            manifests: watch::channel(0).0,
            kicked: Notify::new(),
        };
        (uploads, Uploading(handed))
    }

    /// Hands it `pack`, closed, to upload.
    pub(crate) fn sealed(&self, pack: Arc<Pack>) {
        let mut progress = self.progress.lock().unwrap();
        progress.packs = progress.packs.saturating_add(1);
        let seq = progress.packs;
        progress.packs_left.insert(seq);
        // The uploader gone, the daemon is: the pack is uploaded as it starts again.
        let _ = self.handing.send((seq, pack));
    }

    /// Hands it the result of `action`, to write to the bucket once its outputs are there: in
    /// place of one of the action handed before and not being written, and after one being written
    /// (review 501 finding 3154), so that the last handed is the one the bucket keeps.
    pub(crate) fn publish(&self, action: Sha, kept: Arc<ActionResult>) {
        let mut progress = self.progress.lock().unwrap();
        progress.actions = progress.actions.saturating_add(1);
        let seq = progress.actions;
        progress.actions_left.insert(seq);
        let superseded: Vec<u64> = progress
            .waiting
            .iter()
            .filter(|waiting| waiting.action == action && !waiting.writing)
            .map(|waiting| waiting.seq)
            .collect();
        for older in superseded {
            progress.action_done(older, None);
        }
        progress.waiting.push_back(Waiting {
            seq,
            action,
            kept,
            since: Instant::now(),
            writing: false,
            failures: 0,
            retry: None,
        });
        let through = done_through(progress.actions, &progress.actions_left);
        drop(progress);
        self.published.send_replace(through);
        self.kicked.notify_one();
    }

    /// Returns once everything handed to it before is done: every pack uploaded, every action
    /// result written (or given up), and a manifest of the packs written. FAILED_PRECONDITION if an
    /// action result outstanding as it was called was given up, its outputs never in the bucket.
    pub(crate) async fn flushed(&self) -> Result<(), Status> {
        let packs = self.progress.lock().unwrap().packs;
        // The sender lives as long as the CAS.
        let _ = self.uploaded.subscribe().wait_for(|done| *done >= packs).await;
        let (actions, from) = (self.progress.lock().unwrap().actions, *self.published.borrow());
        self.kicked.notify_one();
        let _ = self.published.subscribe().wait_for(|done| *done >= actions).await;
        let failed: Vec<String> = {
            let progress = self.progress.lock().unwrap();
            let range = from.saturating_add(1)..=actions;
            progress.failed.range(range).map(|(_, why)| why.clone()).collect()
        };
        let asked = {
            let mut progress = self.progress.lock().unwrap();
            progress.manifests_asked = progress.manifests_asked.saturating_add(1);
            progress.manifests_asked
        };
        self.kicked.notify_one();
        let _ = self.manifests.subscribe().wait_for(|done| *done >= asked).await;
        match failed.first() {
            None => Ok(()),
            Some(first) => Err(Status::failed_precondition(format!(
                "{} action results not in the bucket: {first}",
                failed.len()
            ))),
        }
    }

    /// Pack `seq` is in the bucket, or no blob of it is left to be.
    fn pack_done(&self, seq: u64) {
        let mut progress = self.progress.lock().unwrap();
        progress.packs_left.remove(&seq);
        let through = done_through(progress.packs, &progress.packs_left);
        self.uploaded.send_replace(through);
    }

    /// Action result `seq` is done with, as [`Progress::action_done`] says.
    fn action_done(&self, seq: u64, failed: Option<String>) {
        let through = self.progress.lock().unwrap().action_done(seq, failed);
        self.published.send_replace(through);
    }

    /// Writing action result `seq` failed, as `why` says: tried again later, unless a later one of
    /// its action was handed meanwhile, which goes in its place.
    fn action_failed(&self, seq: u64, why: &str) {
        let mut progress = self.progress.lock().unwrap();
        let Some(at) = progress.waiting.iter().position(|waiting| waiting.seq == seq) else {
            return;
        };
        let action = progress.waiting[at].action;
        if progress.waiting.iter().any(|waiting| waiting.action == action && waiting.seq > seq) {
            let through = progress.action_done(seq, None);
            drop(progress);
            self.published.send_replace(through);
            return;
        }
        let waiting = &mut progress.waiting[at];
        waiting.writing = false;
        waiting.failures = waiting.failures.saturating_add(1);
        let backoff = Duration::from_millis(100u64 << waiting.failures.min(6));
        waiting.retry = Some(Instant::now() + backoff);
        if waiting.failures.is_power_of_two() {
            log::warn!(
                "cladefsd: CAS: writing the result of {} ({} failures): {why}: tried again",
                format::hex(&action),
                waiting.failures
            );
        }
    }
}

/// The uploader task of `cas`. See the module docs.
pub(crate) async fn run(cas: Arc<Cas>, Uploading(mut handed): Uploading) {
    let mut queue: VecDeque<(u64, Arc<Pack>)> = VecDeque::new();
    let mut uploading = FuturesUnordered::new();
    let mut actions = tokio::time::interval(ACTIONS_EVERY);
    actions.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut manifest_due = Instant::now().checked_add(cas.settings.manifest_every);
    let mut handed_open = true;
    loop {
        while uploading.len() < AT_ONCE
            && let Some((seq, pack)) = queue.pop_front()
        {
            uploading.push(upload(Arc::clone(&cas), seq, pack));
        }
        tokio::select! {
            received = handed.recv(), if handed_open => match received {
                Some(pack) => queue.push_back(pack),
                None => handed_open = false,
            },
            Some((seq, pack)) = uploading.next(), if !uploading.is_empty() => {
                uploaded(&cas, seq, pack);
                check_actions(&cas, false).await;
            }
            _ = actions.tick() => {
                check_actions(&cas, true).await;
                let outstanding = cas.uploads.progress.lock().unwrap().manifests_asked
                    > *cas.uploads.manifests.borrow();
                if outstanding || manifest_due.is_some_and(|due| Instant::now() >= due) {
                    manifest_due = match write_manifests(&cas).await {
                        true => Instant::now().checked_add(cas.settings.manifest_every),
                        false => Instant::now().checked_add(ACTIONS_EVERY),
                    };
                }
                if local_cell::upload::blocking(|| cas.store.rename_uploaded()) {
                    log::warn!("cladefsd: CAS: packs uploaded not yet renamed so: tried again");
                }
                cas.reannounce();
            }
            () = cas.uploads.kicked.notified() => {
                check_actions(&cas, true).await;
                let asked = cas.uploads.progress.lock().unwrap().manifests_asked;
                if asked > *cas.uploads.manifests.borrow() && !write_manifests(&cas).await {
                    manifest_due = Instant::now().checked_add(ACTIONS_EVERY);
                }
            }
        }
    }
}

/// Pack `pack`'s bytes on the host's disk, checked as they are to be uploaded.
enum Checked {
    /// As its table says: each blob's checked against its SHA-256 (review 501 finding 3151).
    Whole(Vec<u8>),
    /// Not: the records of the blobs that are whole, and how many are not.
    Damaged(Vec<Record>, usize),
}

/// The stored bytes of `entry`, a blob of a table, in `bytes`, its pack's, if they unpack to its
/// SHA-256's blob.
fn whole<'a>(bytes: &'a [u8], (sha, stored): &(Sha, format::Stored)) -> Option<&'a [u8]> {
    let start = usize::try_from(stored.offset).ok()?;
    let end = usize::try_from(stored.offset.checked_add(stored.len)?).ok()?;
    bytes.get(start..end).filter(|stored_bytes| stored.unpack(sha, stored_bytes).is_ok())
}

/// The records of the blobs `table` says `bytes`, a pack's, hold whole, as they are stored.
fn whole_records(bytes: &[u8], table: &Table) -> Vec<Record> {
    let records = table.entries.iter().filter_map(|entry| {
        let stored_bytes = whole(bytes, entry)?;
        let (sha, stored) = entry;
        Some(Record {
            sha: *sha,
            raw_len: stored.raw_len,
            encoding: stored.encoding,
            stored: stored_bytes.to_vec(),
        })
    });
    records.collect()
}

/// `pack`'s bytes, read from the host's disk and checked: its table as the writer made it, each
/// of its blobs unpacked to its SHA-256's, before any is acknowledged as in the bucket.
fn check(cas: &Cas, pack: &Pack) -> std::io::Result<Checked> {
    let bytes = cas.store.bytes_of(pack)?;
    let table = pack.table();
    let damaged = table.entries.iter().filter(|entry| whole(&bytes, entry).is_none()).count();
    let size = bytes.len() as u64;
    if damaged == 0 && Table::decode(&bytes, size).is_ok_and(|read| read == table) {
        return Ok(Checked::Whole(bytes));
    }
    Ok(Checked::Damaged(whole_records(&bytes, &table), damaged))
}

/// What became of a put of a pack.
enum Put {
    Uploaded,
    /// Its key holds another object: not this host's pack, which goes under another.
    Taken,
    Failed(String),
}

/// Puts `bytes` at `key`, as a new object. Found there already, its own put that landed though its
/// answer was lost if what is there is these bytes alone (review 501 finding 3174).
async fn put_pack(cas: &Cas, key: &str, bytes: &bucket_cell::Bytes) -> Put {
    match cas.bucket.put(key, bytes.clone(), PutMode::Create).await {
        Ok(_) => Put::Uploaded,
        Err(Error::AlreadyExists) => match same_object(cas, key, bytes).await {
            Ok(true) => Put::Uploaded,
            Ok(false) => Put::Taken,
            Err(err) => Put::Failed(err.to_string()),
        },
        Err(err) => Put::Failed(err.to_string()),
    }
}

/// Whether the object at `key` is `bytes`, read [`COMPARED_AT_ONCE`] at a time.
async fn same_object(cas: &Cas, key: &str, bytes: &[u8]) -> Result<bool, Error> {
    let size = bytes.len() as u64;
    if cas.bucket.head(key).await?.size != size {
        return Ok(false);
    }
    let mut at = 0u64;
    while at < size {
        let end = at.saturating_add(COMPARED_AT_ONCE).min(size);
        let there = cas.bucket.get_range(key, ByteRange::Bounded(at..end)).await?;
        let here = bytes.get(at as usize..end as usize).unwrap_or_default();
        if there != here {
            return Ok(false);
        }
        at = end;
    }
    Ok(true)
}

/// A pack of blobs given this host made again of `old`'s blobs `records` (those whole), under a
/// new ID, its key another; `old` then forgotten, its file removed. None if no blob is left.
fn repack(cas: &Cas, old: &Arc<Pack>, records: &[Record]) -> std::io::Result<Option<Arc<Pack>>> {
    let pack = match records.is_empty() {
        true => None,
        false => {
            let admitted = records.iter().map(|record| record.raw_len).sum();
            let pack = cas.store.pack_of(records, admitted)?;
            cas.store.readmit(admitted);
            cas.learn_pack(&pack);
            Some(pack)
        }
    };
    cas.store.discard(old);
    cas.forget_local(std::slice::from_ref(old));
    Ok(pack)
}

/// Uploads pack `seq`, tried again until the bucket has it: the pack uploaded, which is another
/// made of its blobs if it couldn't be as it was, or none if none of its blobs was whole.
async fn upload(cas: Arc<Cas>, seq: u64, mut pack: Arc<Pack>) -> (u64, Option<Arc<Pack>>) {
    let mut failures = 0u32;
    let mut failed = |why: String, key: &str| {
        failures = failures.saturating_add(1);
        if failures.is_power_of_two() {
            log::warn!("cladefsd: CAS: uploading {key} ({failures} failures): {why}");
        }
        failures
    };
    loop {
        let key = pack.key(&cas.settings);
        let checked = local_cell::upload::blocking(|| check(&cas, &pack));
        let records = match checked {
            Ok(Checked::Whole(bytes)) => {
                let bytes = bucket_cell::Bytes::from(bytes);
                match put_pack(&cas, &key, &bytes).await {
                    Put::Uploaded => {
                        // If a recovered/delayed pack's creation date falls outside the
                        // today/yesterday on-demand pack discovery window, publish a current-day
                        // manifest BEFORE marking the pack `.up` on disk so a restart before the
                        // manifest lands re-advertises it on recovery (review 517 #3322, review
                        // 526 #3386).
                        if !super::remote::is_recent_day(&cas, pack.date()) {
                            let listed =
                                [Listed { key: Arc::from(key.as_str()), table: pack.table() }];
                            if let Err(why) = super::remote::write_manifest(&cas, &listed).await {
                                let failures = failed(
                                    format!("advertising old-dated pack in manifest: {why}"),
                                    &key,
                                );
                                cas.bucket.pause(failures).await;
                                continue;
                            }
                            cas.counts.manifests_written.fetch_add(1, Ordering::Relaxed);
                        }
                        return (seq, Some(pack));
                    }
                    Put::Taken => {
                        log::error!(
                            "cladefsd: CAS: {key}: another object is there: its blobs uploaded \
                             under another key"
                        );
                        whole_records(&bytes, &pack.table())
                    }
                    Put::Failed(why) => {
                        let failures = failed(why, &key);
                        cas.bucket.pause(failures).await;
                        continue;
                    }
                }
            }
            Ok(Checked::Damaged(whole, damaged)) => {
                cas.counts.corrupt.fetch_add(damaged as u64, Ordering::Relaxed);
                log::error!(
                    "cladefsd: CAS: {key}: {damaged} of its blobs not as given on the host's disk: \
                     its {} others uploaded in another pack",
                    whole.len()
                );
                whole
            }
            Err(err) => {
                let failures = failed(format!("reading it from the host's disk: {err}"), &key);
                cas.bucket.pause(failures).await;
                continue;
            }
        };
        match local_cell::upload::blocking(|| repack(&cas, &pack, &records)) {
            Ok(Some(again)) => pack = again,
            Ok(None) => return (seq, None),
            Err(err) => {
                let failures = failed(format!("making its blobs another pack: {err}"), &key);
                cas.bucket.pause(failures).await;
            }
        }
    }
}

/// Pack `seq` is in the bucket, `pack` if any is left of it: noted so, on the host's disk and in
/// the index; its blobs' owners told where they are; listed for the next manifest.
fn uploaded(cas: &Arc<Cas>, seq: u64, pack: Option<Arc<Pack>>) {
    if let Some(pack) = pack {
        let key: Arc<str> = pack.key(&cas.settings).into();
        if let Err(err) = local_cell::upload::blocking(|| cas.store.uploaded(&pack)) {
            log::warn!(
                "cladefsd: CAS: renaming {key} uploaded on the host's disk: {err}: tried again"
            );
        }
        let table = pack.table();
        cas.counts.packs_uploaded.fetch_add(1, Ordering::Relaxed);
        cas.counts.bytes_uploaded.fetch_add(pack.size(), Ordering::Relaxed);
        let peers = cas.peers().is_some();
        let mut told = Vec::with_capacity(if peers { table.entries.len() } else { 0 });
        for (sha, stored) in &table.entries {
            let remote = Remote { key: Arc::clone(&key), stored: *stored };
            if peers {
                let digest = Digest { sha: *sha, size: stored.raw_len };
                told.push((*sha, peer::location(&digest, Some(&remote), None)));
            }
            cas.learn_remote(*sha, remote);
        }
        cas.uploads.progress.lock().unwrap().listed.push(Listed { key, table });
        if !told.is_empty() {
            let telling = Arc::clone(cas);
            cas.spawn(async move { telling.announce(told).await });
        }
    }
    cas.uploads.pack_done(seq);
    cas.evict_soon(cas.settings.disk_bytes);
}

/// Looks at the action results waiting: each whose outputs are all in the bucket, as the bucket
/// says, written there (one of an action at a time); each waiting past [`ACTION_PATIENCE`] given
/// up. If `ask`, their outputs' owners are asked where those not known to be in the bucket are,
/// and where a peer says one is is read, and checked, before it counts (review 501 finding 3152).
async fn check_actions(cas: &Arc<Cas>, ask: bool) {
    let now = Instant::now();
    let waiting: Vec<(u64, Sha, Arc<ActionResult>, Instant)> = {
        let progress = cas.uploads.progress.lock().unwrap();
        let writing: HashSet<Sha> = progress
            .waiting
            .iter()
            .filter(|waiting| waiting.writing)
            .map(|waiting| waiting.action)
            .collect();
        let idle = progress.waiting.iter().filter(|waiting| {
            !waiting.writing
                && !writing.contains(&waiting.action)
                && waiting.retry.is_none_or(|retry| retry <= now)
        });
        idle.map(|waiting| (waiting.seq, waiting.action, Arc::clone(&waiting.kept), waiting.since))
            .collect()
    };
    if waiting.is_empty() {
        return;
    }
    if ask {
        let unknown: Vec<Digest> = waiting
            .iter()
            .flat_map(|(_, _, kept, _)| kept.outputs.iter())
            .filter(|output| output.at.is_none())
            .map(|output| Digest { sha: output.sha, size: output.size })
            .filter(|digest| {
                let index = cas.index.lock().unwrap();
                index.peek(&digest.sha).is_none_or(|entry| entry.remote.is_none())
            })
            .collect();
        if !unknown.is_empty() {
            // What their owners say is noted in the index as hints (`Cas::locate`), then read.
            cas.locate(unknown.iter().map(|digest| digest.sha).collect()).await;
            cas.check_hints(&unknown).await;
        }
    }
    for (seq, action, kept, since) in waiting {
        let digests: Vec<Digest> = kept
            .outputs
            .iter()
            .map(|output| Digest { sha: output.sha, size: output.size })
            .collect();
        let known = cas.outputs(&digests);
        let outputs: Vec<format::Output> = kept
            .outputs
            .iter()
            .zip(known)
            .map(|(kept, known)| if kept.at.is_some() { kept.clone() } else { known })
            .collect();
        if outputs.iter().all(|output| output.at.is_some()) {
            {
                let mut progress = cas.uploads.progress.lock().unwrap();
                match progress.waiting.iter_mut().find(|waiting| waiting.seq == seq) {
                    Some(waiting) => waiting.writing = true,
                    // Superseded meanwhile.
                    None => continue,
                }
            }
            let publishing = ActionResult { result: kept.result.clone(), outputs };
            let writing = Arc::clone(cas);
            cas.spawn(async move {
                match super::remote::put_action(&writing, &action, &publishing).await {
                    Ok(()) => {
                        writing.counts.actions_published.fetch_add(1, Ordering::Relaxed);
                        writing.uploads.action_done(seq, None);
                    }
                    Err(err) => writing.uploads.action_failed(seq, &err),
                }
            });
        } else if since.elapsed() > ACTION_PATIENCE {
            cas.counts.actions_given_up.fetch_add(1, Ordering::Relaxed);
            let why = format!(
                "the result of {}: its outputs not in the bucket after {:?}: kept by its owner \
                 alone",
                format::hex(&action),
                ACTION_PATIENCE
            );
            log::warn!("cladefsd: CAS: {why}");
            cas.uploads.action_done(seq, Some(why));
        }
    }
}

/// Writes the index manifests of the packs uploaded since the last, if any, then notes every
/// manifest asked for before written: whether it did. Those listed are put back to try again if
/// the bucket fails, the manifests asked for with them (review 501 finding 3150).
async fn write_manifests(cas: &Arc<Cas>) -> bool {
    let (asked, listed) = {
        let mut progress = cas.uploads.progress.lock().unwrap();
        (progress.manifests_asked, std::mem::take(&mut progress.listed))
    };
    let mut left = listed.into_iter().peekable();
    while left.peek().is_some() {
        let mut chunk = Vec::new();
        let mut entries = 0u64;
        while let Some(next) = left.peek() {
            let more = next.table.entries.len() as u64;
            if !chunk.is_empty()
                && (chunk.len() as u64 >= format::MAX_MANIFEST_PACKS
                    || entries.saturating_add(more) > format::MAX_MANIFEST_ENTRIES)
            {
                break;
            }
            entries = entries.saturating_add(more);
            chunk.extend(left.next());
        }
        if let Err(err) = super::remote::write_manifest(cas, &chunk).await {
            log::warn!("cladefsd: CAS: writing an index manifest: {err}: tried again");
            let mut progress = cas.uploads.progress.lock().unwrap();
            let later = std::mem::take(&mut progress.listed);
            progress.listed.extend(chunk);
            progress.listed.extend(left);
            progress.listed.extend(later);
            return false;
        }
        cas.counts.manifests_written.fetch_add(1, Ordering::Relaxed);
    }
    cas.uploads.manifests.send_if_modified(|done| {
        let raised = asked > *done;
        *done = (*done).max(asked);
        raised
    });
    true
}
