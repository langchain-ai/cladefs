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
//! for everything handed to it before it was called and nothing after.

use super::format::{self, ActionResult, Listed, Sha};
use super::store::Pack;
use super::{Cas, Remote, peer};
use bucket_cell::bucket::{Bucket as _, Error, PutMode};
use futures::StreamExt as _;
use futures::stream::FuturesUnordered;
use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, watch};

/// How many packs are uploaded at once.
const AT_ONCE: usize = 4;

/// How long an action result waits for its outputs to be in the bucket before it is given up.
const ACTION_PATIENCE: Duration = Duration::from_secs(600);

/// How often the action results waiting are looked at, and their outputs' owners asked.
const ACTIONS_EVERY: Duration = Duration::from_secs(1);

/// The most packs, and their entries, one index manifest lists.
const MANIFEST_PACKS: usize = 4096;
const MANIFEST_ENTRIES: usize = 1 << 20;

/// An action result waiting for its outputs to be in the bucket.
struct Waiting {
    seq: u64,
    action: Sha,
    kept: Arc<ActionResult>,
    since: Instant,
    /// Whether it is being written.
    writing: bool,
}

/// What was handed to the uploader, and how far it got.
#[derive(Default)]
struct Progress {
    packs: u64,
    packs_left: BTreeSet<u64>,
    actions: u64,
    actions_left: BTreeSet<u64>,
    waiting: VecDeque<Waiting>,
    listed: Vec<Listed>,
    manifests_asked: u64,
}

/// What hands the uploader its work, and waits for it.
pub(crate) struct Uploads {
    handing: mpsc::UnboundedSender<(u64, Arc<Pack>)>,
    progress: Mutex<Progress>,
    /// Every pack numbered up to this is in the bucket.
    uploaded: watch::Sender<u64>,
    /// Every action result numbered up to this is in the bucket, or given up.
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

    /// Hands it the result of `action`, to write to the bucket once its outputs are there.
    pub(crate) fn publish(&self, action: Sha, kept: Arc<ActionResult>) {
        let mut progress = self.progress.lock().unwrap();
        progress.actions = progress.actions.saturating_add(1);
        let seq = progress.actions;
        progress.actions_left.insert(seq);
        progress.waiting.push_back(Waiting {
            seq,
            action,
            kept,
            since: Instant::now(),
            writing: false,
        });
        drop(progress);
        self.kicked.notify_one();
    }

    /// Returns once everything handed to it before is done: every pack uploaded, every action
    /// result written (or given up), and a manifest of the packs written.
    pub(crate) async fn flushed(&self) {
        let packs = self.progress.lock().unwrap().packs;
        // The sender lives as long as the CAS.
        let _ = self.uploaded.subscribe().wait_for(|done| *done >= packs).await;
        let actions = self.progress.lock().unwrap().actions;
        self.kicked.notify_one();
        let _ = self.published.subscribe().wait_for(|done| *done >= actions).await;
        let asked = {
            let mut progress = self.progress.lock().unwrap();
            progress.manifests_asked = progress.manifests_asked.saturating_add(1);
            progress.manifests_asked
        };
        self.kicked.notify_one();
        let _ = self.manifests.subscribe().wait_for(|done| *done >= asked).await;
    }

    /// Pack `seq` is in the bucket.
    fn pack_done(&self, seq: u64) {
        let mut progress = self.progress.lock().unwrap();
        progress.packs_left.remove(&seq);
        let through = done_through(progress.packs, &progress.packs_left);
        self.uploaded.send_replace(through);
    }

    /// Action result `seq` is in the bucket, or given up.
    fn action_done(&self, seq: u64) {
        let mut progress = self.progress.lock().unwrap();
        progress.waiting.retain(|waiting| waiting.seq != seq);
        progress.actions_left.remove(&seq);
        let through = done_through(progress.actions, &progress.actions_left);
        self.published.send_replace(through);
    }
}

/// The uploader task of `cas`. See the module docs.
pub(crate) async fn run(cas: Arc<Cas>, Uploading(mut handed): Uploading) {
    let mut queue: VecDeque<(u64, Arc<Pack>)> = VecDeque::new();
    let mut uploading = FuturesUnordered::new();
    let mut actions = tokio::time::interval(ACTIONS_EVERY);
    actions.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut manifest_due = Instant::now() + cas.settings.manifest_every;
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
                uploaded(&cas, seq, &pack);
                check_actions(&cas, false).await;
            }
            _ = actions.tick() => {
                check_actions(&cas, true).await;
                if Instant::now() >= manifest_due {
                    write_manifests(&cas, None).await;
                    manifest_due = Instant::now() + cas.settings.manifest_every;
                }
            }
            () = cas.uploads.kicked.notified() => {
                check_actions(&cas, true).await;
                let asked = cas.uploads.progress.lock().unwrap().manifests_asked;
                if asked > *cas.uploads.manifests.borrow() {
                    write_manifests(&cas, Some(asked)).await;
                }
            }
        }
    }
}

/// Uploads pack `seq`, tried again until the bucket has it.
async fn upload(cas: Arc<Cas>, seq: u64, pack: Arc<Pack>) -> (u64, Arc<Pack>) {
    let key = pack.key(&cas.settings);
    let mut failures = 0u32;
    let bytes = loop {
        match local_cell::upload::blocking(|| pack.bytes()) {
            Ok(bytes) => break bytes,
            Err(err) => {
                failures = failures.saturating_add(1);
                log::error!("cladefsd: CAS: reading {key} from the host's disk to upload: {err}");
                cas.bucket.pause(failures).await;
            }
        }
    };
    let mut failures = 0u32;
    loop {
        match cas.bucket.put(&key, bytes.clone().into(), PutMode::Create).await {
            Ok(_) => break,
            // Perhaps its own put, which landed though its answer was lost: its size says, as its
            // key's random ID is this host's alone.
            Err(Error::AlreadyExists) => match cas.bucket.head(&key).await {
                Ok(meta) if meta.size == bytes.len() as u64 => break,
                Ok(meta) => {
                    // No other host writes this host's keys: what is there is no pack of its, and
                    // is replaced by the one it names.
                    log::error!(
                        "cladefsd: CAS: {key}: an object of {} bytes is there, not this host's \
                         pack of {}: replaced",
                        meta.size,
                        bytes.len()
                    );
                    match cas.bucket.put(&key, bytes.clone().into(), PutMode::Overwrite).await {
                        Ok(_) => break,
                        Err(err) => {
                            failures = failures.saturating_add(1);
                            log::warn!("cladefsd: CAS: uploading {key}: {err}");
                            cas.bucket.pause(failures).await;
                        }
                    }
                }
                Err(err) => {
                    failures = failures.saturating_add(1);
                    log::warn!("cladefsd: CAS: uploading {key}: {err}");
                    cas.bucket.pause(failures).await;
                }
            },
            Err(err) => {
                failures = failures.saturating_add(1);
                if failures.is_power_of_two() {
                    log::warn!("cladefsd: CAS: uploading {key} ({failures} failures): {err}");
                }
                cas.bucket.pause(failures).await;
            }
        }
    }
    (seq, pack)
}

/// Pack `seq` is in the bucket: noted so, on the host's disk and in the index; its blobs' owners
/// told where they are; listed for the next manifest.
fn uploaded(cas: &Arc<Cas>, seq: u64, pack: &Arc<Pack>) {
    let key: Arc<str> = pack.key(&cas.settings).into();
    if let Err(err) = local_cell::upload::blocking(|| cas.store.uploaded(pack)) {
        log::error!("cladefsd: CAS: noting {key} uploaded on the host's disk: {err}");
    }
    let table = pack.table();
    let size: u64 = pack.size();
    cas.counts.packs_uploaded.fetch_add(1, Ordering::Relaxed);
    cas.counts.bytes_uploaded.fetch_add(size, Ordering::Relaxed);
    let mut told = Vec::with_capacity(table.entries.len());
    for (sha, stored) in &table.entries {
        let remote = Remote { key: Arc::clone(&key), stored: *stored };
        let digest = super::Digest { sha: *sha, size: stored.raw_len };
        told.push((*sha, peer::location(&digest, Some(&remote), None)));
        cas.learn_remote(*sha, remote);
    }
    cas.uploads.progress.lock().unwrap().listed.push(Listed { key, table });
    cas.uploads.pack_done(seq);
    let evicted = cas.store.evict();
    cas.forget_local(&evicted);
    if let Some(daemon) = cas.daemon() {
        let telling = Arc::clone(cas);
        drop(daemon.spawn(async move { telling.announce(told).await }));
    }
}

/// Looks at the action results waiting: each whose outputs are all in the bucket written there,
/// each waiting past [`ACTION_PATIENCE`] given up. If `ask`, their outputs' owners are asked
/// where those not known to be in the bucket are.
async fn check_actions(cas: &Arc<Cas>, ask: bool) {
    let waiting: Vec<(u64, Sha, Arc<ActionResult>, Instant)> = {
        let progress = cas.uploads.progress.lock().unwrap();
        let idle = progress.waiting.iter().filter(|waiting| !waiting.writing);
        idle.map(|waiting| (waiting.seq, waiting.action, Arc::clone(&waiting.kept), waiting.since))
            .collect()
    };
    if waiting.is_empty() {
        return;
    }
    if ask {
        let unknown: Vec<Sha> = waiting
            .iter()
            .flat_map(|(_, _, kept, _)| kept.outputs.iter())
            .filter(|output| output.at.is_none())
            .map(|output| output.sha)
            .filter(|sha| {
                let index = cas.index.lock().unwrap();
                index.peek(sha).is_none_or(|entry| entry.remote.is_none())
            })
            .collect();
        if !unknown.is_empty() {
            // What their owners say is noted in the index (`Cas::locate`).
            cas.locate(unknown).await;
        }
    }
    for (seq, action, kept, since) in waiting {
        let digests: Vec<super::Digest> = kept
            .outputs
            .iter()
            .map(|output| super::Digest { sha: output.sha, size: output.size })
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
                if let Some(waiting) = progress.waiting.iter_mut().find(|w| w.seq == seq) {
                    waiting.writing = true;
                }
            }
            let publishing = ActionResult { result: kept.result.clone(), outputs };
            let Some(daemon) = cas.daemon() else { return };
            let writing = Arc::clone(cas);
            drop(daemon.spawn(async move {
                match super::remote::put_action(&writing, &action, &publishing).await {
                    Ok(()) => {
                        writing.counts.actions_published.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        writing.counts.actions_given_up.fetch_add(1, Ordering::Relaxed);
                        log::warn!(
                            "cladefsd: CAS: writing the result of {}: {err}: given up",
                            format::hex(&action)
                        );
                    }
                }
                writing.uploads.action_done(seq);
            }));
        } else if since.elapsed() > ACTION_PATIENCE {
            cas.counts.actions_given_up.fetch_add(1, Ordering::Relaxed);
            log::warn!(
                "cladefsd: CAS: the result of {}: its outputs not in the bucket after {:?}: kept \
                 by its owner alone",
                format::hex(&action),
                ACTION_PATIENCE
            );
            cas.uploads.action_done(seq);
        }
    }
}

/// Writes the index manifests of the packs uploaded since the last, if any: those listed put
/// back to try again if the bucket fails. Then notes manifests up to `asked` written.
async fn write_manifests(cas: &Arc<Cas>, asked: Option<u64>) {
    let listed = std::mem::take(&mut cas.uploads.progress.lock().unwrap().listed);
    let mut left = listed.into_iter().peekable();
    while left.peek().is_some() {
        let mut chunk = Vec::new();
        let mut entries = 0usize;
        while let Some(next) = left.peek() {
            let more = next.table.entries.len();
            if !chunk.is_empty()
                && (chunk.len() >= MANIFEST_PACKS || entries + more > MANIFEST_ENTRIES)
            {
                break;
            }
            entries += more;
            chunk.extend(left.next());
        }
        if let Err(err) = super::remote::write_manifest(cas, &chunk).await {
            log::warn!("cladefsd: CAS: writing an index manifest: {err}: tried again");
            let mut progress = cas.uploads.progress.lock().unwrap();
            progress.listed.extend(chunk);
            progress.listed.extend(left);
            return;
        }
        cas.counts.manifests_written.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(asked) = asked {
        cas.uploads.manifests.send_if_modified(|done| {
            let raised = asked > *done;
            *done = (*done).max(asked);
            raised
        });
    }
}
