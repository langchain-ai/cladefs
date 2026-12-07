// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's uploader (board 15894): each closed pack put into the bucket, a few at once,
//! each tried again until the bucket has it; then its blobs noted there, their owners told, and
//! the pack listed in the next index manifest. And the action results kept, each written to the
//! bucket once every output it names is there (so that none in the bucket names a blob the bucket
//! lacks), with where each output is: given up past `[cas]`'s patience
//! ([`super::Settings::action_patience`]).
//!
//! What was handed to it is numbered, packs and results apart, so that a [`Flush`] waits for
//! everything handed to it before it began and nothing after, and is told, as each comes, every
//! outcome of those that failed it: blobs dropped as their pack was found damaged on the host's
//! disk, results given up (review 509 findings 3217, 3218). A pack's bytes are read back from the
//! host's disk and checked, every blob of them, before they are uploaded; a pack whose blobs are
//! not all whole, or whose key another object holds, goes to the bucket as another pack of those
//! that are. An action result's write that fails is tried again until it lands, or a later result
//! of its action goes in its place, done as that one is.

use super::format::{self, ActionResult, Listed, Record, Sha, Table};
use super::store::Pack;
use super::{Cas, Digest, Remote, peer};
use bucket_cell::bucket::{Bucket as _, ByteRange, Error, PutMode};
use futures::StreamExt as _;
use futures::stream::FuturesUnordered;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, watch};
use tonic::Status;

/// How many packs are uploaded at once.
const AT_ONCE: usize = 4;

/// Maximum number of ready action-result bucket PUTs running concurrently (board 15952).
pub(crate) const ACTION_WRITES_AT_ONCE: usize = 16;

/// How often the action results waiting are looked at, and their outputs' owners asked; and how
/// soon a manifest that failed to be written is tried again.
const ACTIONS_EVERY: Duration = Duration::from_secs(1);

/// How many bytes of a pack in the bucket are read at once, to compare with the one this host
/// uploads under its key.
const COMPARED_AT_ONCE: u64 = 8 << 20;

/// Maximum consecutive retries in `check_actions` when concurrent retirements race with claiming
/// a single waiting action before yielding back to the uploader loop (board 15996).
const MAX_CLAIM_RETRIES: usize = 8;

/// An action result waiting for its outputs to be in the bucket.
struct Waiting {
    /// Unique identifier shared with `Progress::by_sha` across admission and queuing.
    id: u64,
    seq: u64,
    action: Sha,
    kept: Arc<ActionResult>,
    since: Instant,
    /// Whether it is being written.
    writing: bool,
    /// How many times writing it failed in a row, and when it is tried again.
    failures: u32,
    retry: Option<Instant>,
    /// The number of the earliest result of its action whose place it took, or its own: done as it
    /// is, its outcome theirs (review 509 finding 3235), so that a flush waiting for one waits for a
    /// write of the action. Of the numbers it stands for, this one alone is left outstanding: a
    /// flush waiting for any of them waits for one at or past it, which this holds back; and one
    /// action's results, however many replace each other, hold one number (review 527 finding
    /// 3397).
    earliest: u64,
}

/// What a flush lost of one kind: how many, and why the first was.
#[derive(Default)]
struct Lost {
    count: u64,
    first: Option<String>,
}

impl Lost {
    fn add(&mut self, count: u64, why: &str) {
        self.count = self.count.saturating_add(count);
        self.first.get_or_insert_with(|| why.to_owned());
    }
}

/// A flush under way ([`Flush`]): what it waits for, and what of that failed, noted as each
/// outcome comes rather than looked up after (review 509 findings 3215, 3217).
struct Flushing {
    id: u64,
    /// The last pack it waits for, once the blobs given before it are sealed; every pack until.
    packs: Option<u64>,
    /// The last action result it waits for: those handed before it began.
    actions: u64,
    /// Blobs given, dropped as their packs were found damaged on the host's disk.
    blobs: Lost,
    /// Action results given up, their outputs never in the bucket.
    results: Lost,
}

/// Where a [`PendingManifest`]'s table comes from at manifest-write time (board 16140, review 615
/// #3863).
enum PendingSource {
    /// Fresh pack uploaded by this daemon in the current lifetime, fenced by the `confirmed_gen`
    /// returned by `try_confirm_uploaded_pack` so a post-confirm 404/replacement before batched
    /// manifest completion cannot mark the remaining local copy evictable (review 688 #4311).
    /// Carries its original upload `seq` so later retries never block earlier flushes (review 690
    /// #4320), and `manifest_published` so a replacement after a published or lost-response
    /// manifest PUT schedules a corrective manifest for the original key (review 690 #4319).
    LocalUpload { confirmed_gen: u64, seq: u64, manifest_published: bool },
    /// Legacy `.up` pack reconciled at startup (`seq == 0`), OR a key-only corrective manifest
    /// (`pack == None`) queued when a published/lost-response local manifest's pack key was
    /// replaced by another valid pack (review 690 #4319). `manifest_published` tracks whether a
    /// manifest for this key has already been published (and therefore any subsequent replacement
    /// MUST publish a corrective replacement manifest before `Flush` completes; board 16173,
    /// review 626 #3956).
    ReconciledUp {
        size: u64,
        table_fp: [u8; 32],
        corrupt_local: bool,
        manifest_published: bool,
        seq: u64,
    },
}

/// An uploaded pack whose durable index manifest has not yet been published in the bucket
/// (board 15987): holds only lightweight metadata (`key`, `pack`, `source`, and `entry_count`) and
/// materializes `Table`s ONLY for the single bounded manifest chunk currently being written so
/// `progress.listed` never retains decoded tables during an index PUT outage (review 605 #3832,
/// review 612 #3861, board 16140 / review 615 #3863). `pack` is `None` for key-only corrective
/// manifests queued when a replaced local pack is repacked under a new key (review 690 #4319).
struct PendingManifest {
    key: Arc<str>,
    pack: Option<Arc<Pack>>,
    source: PendingSource,
    entry_count: u64,
}

impl PendingManifest {
    fn seq(&self) -> u64 {
        match self.source {
            PendingSource::LocalUpload { seq, .. } | PendingSource::ReconciledUp { seq, .. } => seq,
        }
    }

    fn corrective_for(key: Arc<str>, seq: u64) -> Self {
        Self {
            key,
            pack: None,
            source: PendingSource::ReconciledUp {
                size: 0,
                table_fp: [0; 32],
                corrupt_local: true,
                manifest_published: true,
                seq,
            },
            entry_count: 1,
        }
    }
}

/// One queued pack upload/re-upload job dispatched under the bounded `AT_ONCE` concurrency limit
/// (review 690 #4318).
struct UploadJob {
    seq: u64,
    pack: Arc<Pack>,
    force_repack: bool,
    is_reupload: bool,
    /// Whether a manifest PUT (batched or inline) may already have landed for `pack`'s current
    /// key, so any repack to a new key must also schedule a corrective manifest for the old key
    /// (review 690 #4319).
    manifest_published: bool,
    lost: Option<(u64, String)>,
}

/// What was handed to the uploader, and how far it got.
#[derive(Default)]
struct Progress {
    packs: u64,
    packs_left: BTreeSet<u64>,
    actions: u64,
    actions_left: BTreeSet<u64>,
    waiting: HashMap<u64, Waiting>,
    flushing: Vec<Flushing>,
    flushes: u64,
    /// Blobs given dropped as damaged that no flush returned yet: said by the next to return,
    /// whenever it began, as no flush may have been waiting as they were (review 527 finding 3393).
    unreported: Lost,
    listed: Vec<PendingManifest>,
    /// Original `seq`s of retired/replaced `LocalUpload` packs currently queued or re-uploading
    /// from `write_manifests`, so each `Flush` waits only for packs with `seq <= packs_cutoff`
    /// (review 688 #4311, review 690 #4320).
    reuploading_seqs: BTreeSet<u64>,
    /// Whether an active `Flush` or startup reconciliation wants pending `listed` manifests
    /// written immediately rather than waiting for `manifest_every`.
    manifest_wanted: bool,
    /// Whether startup reconciliation of recovered `.up` packs (`seq == 0`) has finished enqueuing
    /// every unmanifested `.up` pack so `uploads.manifests` may advance past `0` (review 691
    /// #4321).
    up_reconciled: bool,
    /// Monotonic counter incremented on every [`Uploads::retire`], used to detect concurrent
    /// retirements between reading a queued action's outputs and claiming it for write (board
    /// 15996).
    retire_gen: u64,
    /// Monotonic entry IDs shared by `pending` admissions and `waiting` entries so promoting an
    /// admission to `waiting` is O(1) without touching `by_sha` (review 554 #3575/#3578).
    next_entry_id: u64,
    /// Resolved action results currently in `Cas::put_action`'s peer-await window before enqueue.
    pending: HashMap<u64, Arc<ActionResult>>,
    /// Inverted index mapping each placed output `Sha` (`output.at.is_some()`) to `entry_id ->
    /// output indices` across `pending` and `waiting`: O(1) for unrelated retirements, O(1) per
    /// distinct SHA in `unindex_outputs`, and O(1) entry lookup in `retire` (review 554
    /// #3575/#3578, review 556 #3585).
    by_sha: HashMap<Sha, HashMap<u64, Vec<usize>>>,
    /// Inverted index mapping each unplaced non-intrinsic output `Sha` (`output.at.is_none()`) to
    /// `entry_id -> output indices` across `pending` and `waiting` so [`Uploads::confirm_output`]
    /// attaches durable bucket coordinates directly in O(1) even when `index_entries` evicts
    /// earlier outputs before the action's last output uploads (review 563 #3620).
    unplaced_by_sha: HashMap<Sha, HashMap<u64, Vec<usize>>>,
    /// Total weighted memory bytes of `ActionResult`s held across `pending` and `waiting`
    /// (board 15952).
    pending_bytes: u64,
    /// Number of `waiting` entries currently executing `remote::put_action` (bounded by
    /// [`ACTION_WRITES_AT_ONCE`]; board 15952).
    writing_count: usize,
}

impl Progress {
    fn index_outputs(&mut self, id: u64, kept: &ActionResult) {
        for (idx, output) in kept.outputs.iter().enumerate() {
            if output.at.is_some() {
                self.by_sha.entry(output.sha).or_default().entry(id).or_default().push(idx);
            } else if !Digest::of_output(output).intrinsic() {
                self.unplaced_by_sha
                    .entry(output.sha)
                    .or_default()
                    .entry(id)
                    .or_default()
                    .push(idx);
            }
        }
    }

    fn unindex_outputs(&mut self, id: u64, kept: &ActionResult) {
        for output in &kept.outputs {
            if let Some(by_entry) = self.by_sha.get_mut(&output.sha)
                && by_entry.remove(&id).is_some()
                && by_entry.is_empty()
            {
                self.by_sha.remove(&output.sha);
            }
            if let Some(by_entry) = self.unplaced_by_sha.get_mut(&output.sha)
                && by_entry.remove(&id).is_some()
                && by_entry.is_empty()
            {
                self.unplaced_by_sha.remove(&output.sha);
            }
        }
    }

    /// Records permanently lost damaged blobs from a pack (`seq`) so flushes covering `seq` (and
    /// the next flush via `unreported`) return `DATA_LOSS` (review 527 finding 3393, review 688
    /// #4311/#4312, review 690 #4320).
    fn record_lost(&mut self, seq: u64, count: u64, why: &str) {
        self.unreported.add(count, why);
        for flushing in &mut self.flushing {
            if flushing.packs.is_none_or(|last| seq <= last) {
                flushing.blobs.add(count, why);
            }
        }
    }

    /// Pack `seq` is done with: in the bucket, but for `lost`'s count of its blobs, dropped as
    /// damaged, and why; told every flush waiting for it, and kept for the next to return.
    fn pack_done(&mut self, seq: u64, lost: Option<(u64, &str)>) {
        self.packs_left.remove(&seq);
        if let Some((count, why)) = lost {
            self.record_lost(seq, count, why);
        }
    }

    /// Computes the highest `1 + k` manifest completion level for which every startup `.up`
    /// manifest (`seq == 0`) and every uploaded pack `1..=k` has left `packs_left`,
    /// `reuploading_seqs`, and `listed` (including any corrective manifests), and clears
    /// `manifest_wanted` once no manifests or reuploads remain pending (review 690 #4320,
    /// review 691 #4321).
    fn completed_manifest_level(&mut self) -> u64 {
        if !self.up_reconciled {
            return 0;
        }
        let mut min_pending = self.packs_left.first().copied();
        if let Some(&first_reup) = self.reuploading_seqs.first() {
            min_pending = Some(min_pending.map_or(first_reup, |cur| cur.min(first_reup)));
        }
        for item in &self.listed {
            let seq = item.seq();
            min_pending = Some(min_pending.map_or(seq, |cur| cur.min(seq)));
        }
        if self.listed.is_empty() && self.reuploading_seqs.is_empty() {
            self.manifest_wanted = false;
        }
        min_pending.unwrap_or_else(|| self.packs.saturating_add(1))
    }

    /// Action result `seq` is done with, and every earlier one of its action whose place it took:
    /// in the bucket, or given up (`failed` says why), told every flush waiting for one of them.
    /// Returns `false` without altering `actions_left` or `flushing` when `seq` is no longer in
    /// `waiting` (e.g. a stale expiry after replacement; board 15995).
    fn action_done(&mut self, seq: u64, failed: Option<&str>, require_idle: bool) -> bool {
        let Some(&entry_id) = self
            .waiting
            .iter()
            .find(|(_, waiting)| waiting.seq == seq && (!require_idle || !waiting.writing))
            .map(|(id, _)| id)
        else {
            return false;
        };
        let done = self.waiting.remove(&entry_id).expect("checked entry_id");
        self.pending_bytes = self.pending_bytes.saturating_sub(super::action_weight(&done.kept));
        if done.writing {
            self.writing_count = self.writing_count.saturating_sub(1);
        }
        self.unindex_outputs(done.id, &done.kept);
        self.actions_left.remove(&done.earliest);
        if let Some(why) = failed {
            for flushing in &mut self.flushing {
                if done.earliest <= flushing.actions {
                    flushing.results.add(1, why);
                }
            }
        }
        true
    }
}

/// Tracks a resolved `Cas::put_action` admission across its peer-await window so concurrent
/// [`Uploads::retire`] calls invalidate matching outputs directly in place without replay logs
/// or overflow (board 15996, review 554 #3575/#3578).
pub(crate) struct PublishAdmission<'a> {
    uploads: &'a Uploads,
    entry_id: u64,
    active: bool,
}

impl PublishAdmission<'_> {
    /// Promotes the tracked admission into the uploader's waiting queue in O(1).
    pub(crate) fn publish(mut self, action: Sha) {
        self.active = false;
        self.uploads.publish_admitted(self.entry_id, action);
    }
}

impl Drop for PublishAdmission<'_> {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut progress) = self.uploads.progress.lock()
            && let Some(kept) = progress.pending.remove(&self.entry_id)
        {
            progress.pending_bytes =
                progress.pending_bytes.saturating_sub(super::action_weight(&kept));
            progress.unindex_outputs(self.entry_id, &kept);
        }
    }
}

/// What hands the uploader its work, and waits for it.
pub(crate) struct Uploads {
    handing: mpsc::UnboundedSender<(u64, Arc<Pack>, bool)>,
    progress: Mutex<Progress>,
    /// Maximum total weighted bytes of pending/waiting action results admitted outside the
    /// trimmable action LRU (board 15952).
    max_action_bytes: AtomicU64,
    /// Every pack numbered up to this is in the bucket.
    uploaded: watch::Sender<u64>,
    /// Every action result numbered up to this is done with.
    published: watch::Sender<u64>,
    /// Every manifest asked for up to this is written.
    manifests: watch::Sender<u64>,
    kicked: Notify,
    /// Single-flight guard for detached manifest-pack verification spawned from `check_actions` so
    /// slow manifest packs never stall the uploader loop (board 16446, review 790 #4717).
    verifying_manifests: std::sync::atomic::AtomicBool,
    /// Round-robin continuation cursor and error backoff for background `check_actions` manifest
    /// verification (review 790 #4717, review 799 #4759/#4760).
    manifest_verify: Mutex<(Option<Arc<str>>, Option<Instant>)>,
}

/// What the uploader task reads its packs from.
pub(crate) struct Uploading(mpsc::UnboundedReceiver<(u64, Arc<Pack>, bool)>);

/// The highest number of `left`'s kind all of whose numbers up to it are done, `handed` of them.
fn done_through(handed: u64, left: &BTreeSet<u64>) -> u64 {
    left.first().map_or(handed, |first| first.saturating_sub(1))
}

/// Raises `mark` to `to`, never lowers it.
fn raise(mark: &watch::Sender<u64>, to: u64) {
    mark.send_if_modified(|done| {
        let raised = to > *done;
        *done = (*done).max(to);
        raised
    });
}

impl Uploads {
    pub(crate) fn new(max_action_bytes: u64, up_reconciled: bool) -> (Self, Uploading) {
        let (handing, handed) = mpsc::unbounded_channel();
        let uploads = Self {
            handing,
            progress: Mutex::new(Progress { up_reconciled, ..Progress::default() }),
            max_action_bytes: AtomicU64::new(max_action_bytes),
            uploaded: watch::channel(0).0,
            published: watch::channel(0).0,
            manifests: watch::channel(0).0,
            kicked: Notify::new(),
            verifying_manifests: std::sync::atomic::AtomicBool::new(false),
            manifest_verify: Mutex::default(),
        };
        (uploads, Uploading(handed))
    }

    /// Notes that startup legacy `.up` reconciliation has finished enqueuing every `seq == 0`
    /// item and wakes the uploader loop to advance `manifests` once all `seq == 0` work is
    /// durable (review 691 #4321).
    pub(crate) fn mark_up_reconciled(&self) {
        self.progress.lock().unwrap().up_reconciled = true;
        self.kicked.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn set_max_action_bytes(&self, bytes: u64) {
        self.max_action_bytes.store(bytes, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn pending_action_bytes(&self) -> u64 {
        self.progress.lock().unwrap().pending_bytes
    }

    #[cfg(test)]
    pub(crate) fn writing_actions(&self) -> usize {
        self.progress.lock().unwrap().writing_count
    }

    /// Says how far packs and results are done, as `progress`, whose lock its caller holds, says:
    /// so that two outcomes are said in their order, never a later one's before an earlier one's
    /// (review 509 finding 3216).
    fn mark(&self, progress: &Progress) {
        raise(&self.uploaded, done_through(progress.packs, &progress.packs_left));
        raise(&self.published, done_through(progress.actions, &progress.actions_left));
    }

    /// Hands it `pack`, closed, to upload.
    pub(crate) fn sealed(&self, pack: Arc<Pack>) {
        self.hand_pack(pack, false);
    }

    /// Hands it a recovered `.pack` loaded from disk on startup: conservatively marks
    /// `manifest_published = true` so if a prior process published a manifest for this key before
    /// crashing and another valid pack now holds the key, the collision publishes a corrective
    /// replacement manifest before discarding the old pack (review 691 #4322).
    pub(crate) fn sealed_recovered(&self, pack: Arc<Pack>) {
        self.hand_pack(pack, true);
    }

    fn hand_pack(&self, pack: Arc<Pack>, manifest_published: bool) {
        let mut progress = self.progress.lock().unwrap();
        progress.packs = progress.packs.saturating_add(1);
        let seq = progress.packs;
        progress.packs_left.insert(seq);
        // The uploader gone, the daemon is: the pack is uploaded as it starts again.
        let _ = self.handing.send((seq, pack, manifest_published));
    }

    /// Registers a resolved [`ActionResult`] in `pending` and indexes its placed outputs under
    /// `by_sha` while the caller holds `Cas::index` (strict `index` -> `progress` lock order;
    /// board 15996, review 554 #3575/#3578). Rejects with `RESOURCE_EXHAUSTED` when outstanding
    /// pending/waiting action bytes exceed `max_action_bytes` (board 15952).
    pub(crate) fn admit_resolved(
        &self,
        kept: Arc<ActionResult>,
    ) -> Result<PublishAdmission<'_>, Status> {
        let weight = super::action_weight(&kept);
        let cap = self.max_action_bytes.load(Ordering::Relaxed);
        let mut progress = self.progress.lock().unwrap();
        if progress.pending_bytes.saturating_add(weight) > cap {
            return Err(Status::resource_exhausted(format!(
                "CAS pending action backlog holds {} bytes (limit {cap})",
                progress.pending_bytes
            )));
        }
        progress.pending_bytes = progress.pending_bytes.saturating_add(weight);
        progress.next_entry_id = progress.next_entry_id.saturating_add(1);
        let entry_id = progress.next_entry_id;
        progress.index_outputs(entry_id, &kept);
        progress.pending.insert(entry_id, kept);
        Ok(PublishAdmission { uploads: self, entry_id, active: true })
    }

    /// Hands it the result of `action`, to write to the bucket once its outputs are there: in
    /// place of those of the action handed before and not being written, done as it is (review
    /// 509 finding 3235), and after one being written (review 501 finding 3154), so that the last
    /// handed is the one the bucket keeps.
    #[cfg(test)]
    pub(crate) fn publish(&self, action: Sha, kept: Arc<ActionResult>) {
        let admission = self.admit_resolved(kept).expect("test action admission within cap");
        admission.publish(action);
    }

    fn publish_admitted(&self, entry_id: u64, action: Sha) {
        let mut progress = self.progress.lock().unwrap();
        let Some(kept) = progress.pending.remove(&entry_id) else {
            return;
        };
        progress.actions = progress.actions.saturating_add(1);
        let seq = progress.actions;
        // At most one waits idle of an action: this one takes its place, and its earliest number.
        let replaced_id = progress
            .waiting
            .iter()
            .find(|(_, waiting)| waiting.action == action && !waiting.writing)
            .map(|(&id, _)| id);
        let earliest = match replaced_id.and_then(|id| progress.waiting.remove(&id)) {
            Some(replaced) => {
                progress.pending_bytes =
                    progress.pending_bytes.saturating_sub(super::action_weight(&replaced.kept));
                progress.unindex_outputs(replaced.id, &replaced.kept);
                replaced.earliest
            }
            None => {
                progress.actions_left.insert(seq);
                seq
            }
        };
        progress.waiting.insert(
            entry_id,
            Waiting {
                id: entry_id,
                seq,
                action,
                kept,
                since: Instant::now(),
                writing: false,
                failures: 0,
                retry: None,
                earliest,
            },
        );
        drop(progress);
        self.kicked.notify_one();
    }

    /// A flush beginning: of every action result handed before now, and of the packs of the blobs
    /// given before now, once they are sealed ([`Flush::wait`]).
    pub(crate) fn flush(&self) -> Flush<'_> {
        let mut progress = self.progress.lock().unwrap();
        progress.flushes = progress.flushes.saturating_add(1);
        let id = progress.flushes;
        let actions = progress.actions;
        progress.flushing.push(Flushing {
            id,
            packs: None,
            actions,
            blobs: Lost::default(),
            results: Lost::default(),
        });
        Flush { uploads: self, id, actions }
    }

    /// Forgets that the blob `sha` is at `remote` in every queued or in-flight-admission result
    /// (including entries currently being written, in case they fail and retry) using the `by_sha`
    /// inverted index and O(1) entry lookup by ID (review 527 finding 3395, board 15996, review
    /// 554 #3575/#3578, review 556 #3585).
    pub(crate) fn retire(&self, sha: &Sha, remote: &Remote) {
        let mut progress = self.progress.lock().unwrap();
        progress.retire_gen = progress.retire_gen.saturating_add(1);
        let Some(mut by_entry) = progress.by_sha.remove(sha) else {
            return;
        };
        let mut newly_unplaced: Vec<(u64, Vec<usize>)> = Vec::new();
        by_entry.retain(|&entry_id, indices| {
            let kept = if let Some(kept) = progress.pending.get_mut(&entry_id) {
                kept
            } else if let Some(waiting) = progress.waiting.get_mut(&entry_id) {
                &mut waiting.kept
            } else {
                return false;
            };
            let mut matched = Vec::new();
            indices.retain(|&idx| {
                let is_match = kept.outputs.get(idx).is_some_and(|output| {
                    output.sha == *sha
                        && output.at.as_ref().is_some_and(|(key, stored)| {
                            **key == *remote.key && *stored == remote.stored
                        })
                });
                if is_match {
                    matched.push(idx);
                    false
                } else {
                    true
                }
            });
            if !matched.is_empty() {
                let kept_mut = Arc::make_mut(kept);
                let mut unplaced_idxs = Vec::new();
                for idx in matched {
                    if let Some(output) = kept_mut.outputs.get_mut(idx) {
                        output.at = None;
                        if !Digest::of_output(output).intrinsic() {
                            unplaced_idxs.push(idx);
                        }
                    }
                }
                if !unplaced_idxs.is_empty() {
                    newly_unplaced.push((entry_id, unplaced_idxs));
                }
            }
            !indices.is_empty()
        });
        if !by_entry.is_empty() {
            progress.by_sha.insert(*sha, by_entry);
        }
        for (entry_id, idxs) in newly_unplaced {
            progress
                .unplaced_by_sha
                .entry(*sha)
                .or_default()
                .entry(entry_id)
                .or_default()
                .extend(idxs);
        }
    }

    /// Whether any queued (`waiting`) or in-flight-admission (`pending`) action output holds a
    /// coordinate in `pack_key` that is absent from `entries` (review 713). Allocates only for
    /// waiting outputs referencing `pack_key`, never copying `entries`.
    pub(crate) fn has_waiting_mismatch(
        &self,
        pack_key: &str,
        entries: &[(Sha, format::Stored)],
    ) -> bool {
        let mut needed: HashSet<(Sha, format::Stored)> = HashSet::new();
        {
            let progress = self.progress.lock().unwrap();
            let mut collect = |kept: &ActionResult| {
                for output in &kept.outputs {
                    if let Some((key, stored)) = &output.at
                        && key.as_ref() == pack_key
                    {
                        needed.insert((output.sha, *stored));
                    }
                }
            };
            for kept in progress.pending.values() {
                collect(kept);
            }
            for waiting in progress.waiting.values() {
                collect(&waiting.kept);
            }
        }
        if needed.is_empty() {
            return false;
        }
        for entry in entries {
            needed.remove(entry);
            if needed.is_empty() {
                return false;
            }
        }
        true
    }

    /// Forgets every output coordinate pointing to missing bucket pack `pack_key` across all
    /// queued or in-flight-admission results so a 404 on one blob in `pack_key` prevents any
    /// sibling output in the same deleted pack from being published (review 564 #3628).
    pub(crate) fn retire_pack(&self, pack_key: &Arc<str>) {
        let mut progress = self.progress.lock().unwrap();
        progress.retire_gen = progress.retire_gen.saturating_add(1);
        let mut by_sha_entry: HashMap<(Sha, u64), HashSet<usize>> = HashMap::new();
        let mut strip = |entry_id: u64, kept: &mut Arc<ActionResult>| {
            let hits: Vec<usize> = kept
                .outputs
                .iter()
                .enumerate()
                .filter_map(|(idx, output)| {
                    output.at.as_ref().is_some_and(|(key, _)| **key == **pack_key).then_some(idx)
                })
                .collect();
            if hits.is_empty() {
                return;
            }
            let kept_mut = Arc::make_mut(kept);
            for idx in hits {
                if let Some(output) = kept_mut.outputs.get_mut(idx) {
                    let sha = output.sha;
                    output.at = None;
                    if !Digest::of_output(output).intrinsic() {
                        by_sha_entry.entry((sha, entry_id)).or_default().insert(idx);
                    }
                }
            }
        };
        for (&entry_id, kept) in &mut progress.pending {
            strip(entry_id, kept);
        }
        for (&entry_id, waiting) in &mut progress.waiting {
            strip(entry_id, &mut waiting.kept);
        }
        for ((sha, entry_id), removed_idxs) in by_sha_entry {
            if let Some(by_entry) = progress.by_sha.get_mut(&sha) {
                if let Some(indices) = by_entry.get_mut(&entry_id) {
                    indices.retain(|i| !removed_idxs.contains(i));
                    if indices.is_empty() {
                        by_entry.remove(&entry_id);
                    }
                }
                if by_entry.is_empty() {
                    progress.by_sha.remove(&sha);
                }
            }
            progress
                .unplaced_by_sha
                .entry(sha)
                .or_default()
                .entry(entry_id)
                .or_default()
                .extend(removed_idxs);
        }
    }

    /// Attaches a confirmed durable bucket coordinate `remote` to every queued or in-flight
    /// admission output waiting on `sha` with matching length, indexing it in `by_sha` so any
    /// subsequent retirement still strips it atomically (called under strict
    /// `index -> retired -> progress` lock order; review 563 #3620).
    pub(crate) fn confirm_output(&self, sha: &Sha, remote: &Remote) {
        let mut progress = self.progress.lock().unwrap();
        let Some(mut by_entry) = progress.unplaced_by_sha.remove(sha) else {
            return;
        };
        let mut newly_placed: Vec<(u64, Vec<usize>)> = Vec::new();
        by_entry.retain(|&entry_id, indices| {
            let kept = if let Some(kept) = progress.pending.get_mut(&entry_id) {
                kept
            } else if let Some(waiting) = progress.waiting.get_mut(&entry_id) {
                &mut waiting.kept
            } else {
                return false;
            };
            let mut matched = Vec::new();
            indices.retain(|&idx| {
                let can_place = kept.outputs.get(idx).is_some_and(|output| {
                    output.sha == *sha
                        && output.at.is_none()
                        && output.size == remote.stored.raw_len
                });
                if can_place {
                    matched.push(idx);
                    false
                } else {
                    true
                }
            });
            if !matched.is_empty() {
                let kept_mut = Arc::make_mut(kept);
                for &idx in &matched {
                    if let Some(output) = kept_mut.outputs.get_mut(idx) {
                        output.at = Some((Arc::clone(&remote.key), remote.stored));
                    }
                }
                newly_placed.push((entry_id, matched));
            }
            !indices.is_empty()
        });
        if !by_entry.is_empty() {
            progress.unplaced_by_sha.insert(*sha, by_entry);
        }
        for (entry_id, idxs) in newly_placed {
            progress.by_sha.entry(*sha).or_default().entry(entry_id).or_default().extend(idxs);
        }
    }

    /// How many action results are outstanding, as numbered: one an action, however many of its
    /// results replaced each other.
    #[cfg(test)]
    pub(crate) fn outstanding(&self) -> usize {
        self.progress.lock().unwrap().actions_left.len()
    }

    #[cfg(test)]
    pub(crate) fn published_mark(&self) -> u64 {
        *self.published.borrow()
    }

    #[cfg(test)]
    pub(crate) fn kick(&self) {
        self.kicked.notify_one();
    }

    /// Enqueues recovered legacy `.up` packs that lack a durable bucket manifest and requests an
    /// immediate manifest write so peerless readers and `Flush` observe them without retaining
    /// decoded tables in `progress.listed` (board 16051, review 605 #3832, review 612 #3861).
    pub(crate) fn queue_pending_manifests(
        &self,
        items: Vec<(Arc<str>, Arc<Pack>, (u64, [u8; 32], bool), u64)>,
    ) {
        if items.is_empty() {
            return;
        }
        {
            let mut progress = self.progress.lock().unwrap();
            for (key, pack, (size, table_fp, corrupt_local), entry_count) in items {
                progress.listed.push(PendingManifest {
                    key,
                    pack: Some(pack),
                    source: PendingSource::ReconciledUp {
                        size,
                        table_fp,
                        corrupt_local,
                        manifest_published: false,
                        seq: 0,
                    },
                    entry_count,
                });
            }
            progress.manifest_wanted = true;
        }
        self.kicked.notify_one();
    }

    /// Action result `seq` is done with, as [`Progress::action_done`] says.
    fn action_done(&self, seq: u64, failed: Option<&str>) -> bool {
        let (removed, more) = {
            let mut progress = self.progress.lock().unwrap();
            let removed = progress.action_done(seq, failed, false);
            if removed {
                self.mark(&progress);
            }
            (removed, !progress.waiting.is_empty())
        };
        if removed && more {
            self.kicked.notify_one();
        }
        removed
    }

    /// Expires idle action result `seq` if it is still queued and not currently being written
    /// (board 15995). Returns `false` if `seq` was already replaced or completed.
    fn expire_action(&self, seq: u64, why: &str) -> bool {
        let mut progress = self.progress.lock().unwrap();
        let removed = progress.action_done(seq, Some(why), true);
        if removed {
            self.mark(&progress);
        }
        removed
    }

    /// Writing action result `seq` failed, as `why` says: tried again later, unless a later one of
    /// its action was handed meanwhile, which goes in its place, done as that one is.
    fn action_failed(&self, seq: u64, why: &str) {
        let kick = {
            let mut progress = self.progress.lock().unwrap();
            let Some(&entry_id) =
                progress.waiting.iter().find(|(_, waiting)| waiting.seq == seq).map(|(id, _)| id)
            else {
                return;
            };
            let action = progress.waiting[&entry_id].action;
            let later_id = progress
                .waiting
                .iter()
                .filter(|(_, waiting)| waiting.action == action && waiting.seq > seq)
                .max_by_key(|(_, waiting)| waiting.seq)
                .map(|(&id, _)| id);
            if let Some(later_id) = later_id {
                let Some(failed) = progress.waiting.remove(&entry_id) else { return };
                progress.pending_bytes =
                    progress.pending_bytes.saturating_sub(super::action_weight(&failed.kept));
                if failed.writing {
                    progress.writing_count = progress.writing_count.saturating_sub(1);
                }
                progress.unindex_outputs(failed.id, &failed.kept);
                let Some(taking) = progress.waiting.get_mut(&later_id) else {
                    return;
                };
                // The failed one's earliest number is the earlier: the one left outstanding.
                let theirs = std::mem::replace(&mut taking.earliest, failed.earliest);
                if theirs != failed.earliest {
                    progress.actions_left.remove(&theirs);
                }
                true
            } else {
                let was_writing = {
                    let waiting = progress.waiting.get_mut(&entry_id).expect("checked entry_id");
                    let was = waiting.writing;
                    waiting.writing = false;
                    waiting.failures = waiting.failures.saturating_add(1);
                    let backoff = Duration::from_millis(100u64 << waiting.failures.min(6));
                    waiting.retry = Some(Instant::now() + backoff);
                    if waiting.failures.is_power_of_two() {
                        log::warn!(
                            "cladefsd: CAS: writing the result of {} ({} failures): {why}: tried \
                             again",
                            format::hex(&action),
                            waiting.failures
                        );
                    }
                    was
                };
                if was_writing {
                    progress.writing_count = progress.writing_count.saturating_sub(1);
                }
                was_writing && progress.waiting.len() > 1
            }
        };
        if kick {
            self.kicked.notify_one();
        }
    }
}

/// A flush under way, noted in the uploader's progress from before the blobs given before it are
/// sealed until it returns, so that every outcome it waits for is told it as it comes; forgotten
/// as it is dropped, returned or not.
pub(crate) struct Flush<'a> {
    uploads: &'a Uploads,
    id: u64,
    actions: u64,
}

impl Flush<'_> {
    /// Returns once everything handed to the uploader before the flush began is done, the blobs
    /// given before it sealed now: every pack uploaded, every action result written (or given up),
    /// and a manifest of the packs written. DATA_LOSS if blobs of a pack were dropped, damaged on
    /// the host's disk (review 509 finding 3218); FAILED_PRECONDITION if an action result
    /// outstanding as it began was given up, its outputs never in the bucket.
    pub(crate) async fn wait(self) -> Result<(), Status> {
        let uploads = self.uploads;
        let packs = {
            let mut progress = uploads.progress.lock().unwrap();
            let packs = progress.packs;
            if let Some(flushing) = progress.flushing.iter_mut().find(|f| f.id == self.id) {
                flushing.packs = Some(packs);
            }
            packs
        };
        // The senders live as long as the CAS.
        let _ = uploads.uploaded.subscribe().wait_for(|done| *done >= packs).await;
        uploads.kicked.notify_one();
        let _ = uploads.published.subscribe().wait_for(|done| *done >= self.actions).await;
        let manifest_target = packs.saturating_add(1);
        {
            let mut progress = uploads.progress.lock().unwrap();
            if *uploads.manifests.borrow() < manifest_target {
                progress.manifest_wanted = true;
            }
        }
        uploads.kicked.notify_one();
        let _ = uploads.manifests.subscribe().wait_for(|done| *done >= manifest_target).await;
        let (blobs, results) = {
            let mut progress = uploads.progress.lock().unwrap();
            let (mut blobs, results) = match progress.flushing.iter_mut().find(|f| f.id == self.id)
            {
                Some(flushing) => {
                    (std::mem::take(&mut flushing.blobs), std::mem::take(&mut flushing.results))
                }
                None => (Lost::default(), Lost::default()),
            };
            // What no flush said yet, said by this one, which returns now: dropped before it
            // began, or as it waited (review 527 finding 3393).
            let unreported = std::mem::take(&mut progress.unreported);
            blobs.count = blobs.count.max(unreported.count);
            blobs.first = unreported.first.or(blobs.first);
            (blobs, results)
        };
        if let Some(first) = blobs.first {
            return Err(Status::data_loss(format!(
                "{} blobs given lost, damaged on the host's disk before they reached the bucket: \
                 put them again: {first}",
                blobs.count
            )));
        }
        if let Some(first) = results.first {
            return Err(Status::failed_precondition(format!(
                "{} action results not in the bucket: {first}",
                results.count
            )));
        }
        bucket_cell::buggify::probe("cas_flush_completed");
        Ok(())
    }
}

impl Drop for Flush<'_> {
    fn drop(&mut self) {
        if let Ok(mut progress) = self.uploads.progress.lock() {
            progress.flushing.retain(|flushing| flushing.id != self.id);
        }
    }
}

/// Advances `cas.uploads.manifests` to the highest `1 + k` level for which every startup `.up`
/// manifest (`seq == 0`) and every uploaded pack `1..=k` has left `packs_left`,
/// `reuploading_seqs`, and `progress.listed` (including any corrective manifests), so a later
/// pack's retry can never block an earlier `Flush` even when flushes interleave out of order
/// (review 690 #4320).
fn raise_completed_manifests(cas: &Arc<Cas>) {
    let level = cas.uploads.progress.lock().unwrap().completed_manifest_level();
    raise(&cas.uploads.manifests, level);
}

/// The uploader task of `cas`. See the module docs.
pub(crate) async fn run(cas: Arc<Cas>, Uploading(mut handed): Uploading) {
    let mut queue: VecDeque<UploadJob> = VecDeque::new();
    let mut uploading = FuturesUnordered::new();
    let mut actions =
        tokio::time::interval_at(tokio::time::Instant::now() + ACTIONS_EVERY, ACTIONS_EVERY);
    actions.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut manifest_due = Instant::now().checked_add(cas.settings.manifest_every);
    let mut handed_open = true;
    let enqueue_reuploads =
        |cas: &Arc<Cas>,
         queue: &mut VecDeque<UploadJob>,
         requeue: Vec<(u64, Arc<Pack>, bool, bool)>| {
            let level = {
                let mut progress = cas.uploads.progress.lock().unwrap();
                for &(seq, _, _, _) in &requeue {
                    progress.reuploading_seqs.insert(seq);
                }
                progress.completed_manifest_level()
            };
            for (seq, pack, force_repack, manifest_published) in requeue {
                queue.push_back(UploadJob {
                    seq,
                    pack,
                    force_repack,
                    is_reupload: true,
                    manifest_published,
                    lost: None,
                });
            }
            raise(&cas.uploads.manifests, level);
        };
    loop {
        while uploading.len() < AT_ONCE
            && let Some(job) = queue.pop_front()
        {
            uploading.push(upload(Arc::clone(&cas), job));
        }
        tokio::select! {
            received = handed.recv(), if handed_open => match received {
                Some((seq, pack, manifest_published)) => queue.push_back(UploadJob {
                    seq,
                    pack,
                    force_repack: false,
                    is_reupload: false,
                    manifest_published,
                    lost: None,
                }),
                None => handed_open = false,
            },
            Some(done) = uploading.next(), if !uploading.is_empty() => {
                if let Some(retry_job) = uploaded(&cas, done) {
                    queue.push_front(retry_job);
                } else {
                    check_actions(&cas, false).await;
                }
            }
            _ = actions.tick() => {
                check_actions(&cas, true).await;
                raise_completed_manifests(&cas);
                let needs_manifest = {
                    let progress = cas.uploads.progress.lock().unwrap();
                    !progress.listed.is_empty()
                        && (progress.manifest_wanted || manifest_pressure(&cas, &progress.listed))
                };
                if needs_manifest || manifest_due.is_some_and(|due| Instant::now() >= due) {
                    let (ok, requeue) = write_manifests(&cas).await;
                    enqueue_reuploads(&cas, &mut queue, requeue);
                    manifest_due = match ok {
                        true => Instant::now().checked_add(cas.settings.manifest_every),
                        false => Instant::now().checked_add(ACTIONS_EVERY),
                    };
                }
                if host_fs::blocking_async(|| cas.store.rename_uploaded()).await {
                    log::warn!("cladefsd: CAS: packs uploaded not yet renamed so: tried again");
                }
                cas.reannounce();
            }
            () = cas.uploads.kicked.notified() => {
                check_actions(&cas, true).await;
                raise_completed_manifests(&cas);
                let needs_manifest = {
                    let progress = cas.uploads.progress.lock().unwrap();
                    !progress.listed.is_empty()
                        && (progress.manifest_wanted || manifest_pressure(&cas, &progress.listed))
                };
                if needs_manifest {
                    let (ok, requeue) = write_manifests(&cas).await;
                    enqueue_reuploads(&cas, &mut queue, requeue);
                    manifest_due = match ok {
                        true => Instant::now().checked_add(cas.settings.manifest_every),
                        false => Instant::now().checked_add(ACTIONS_EVERY),
                    };
                }
            }
        }
    }
}

/// Pack `pack`'s bytes on the host's disk, checked as they are to be uploaded.
enum Checked {
    /// Small/medium pack (<= `MAX_UNARY_BLOB`) verified whole in memory.
    Whole(Vec<u8>),
    /// Large pack (> `MAX_UNARY_BLOB`) verified by streaming `STREAM_CHUNK` slices directly from
    /// disk without buffering the full pack in memory, carrying its verified whole-pack SHA-256
    /// so the upload stream detects any disk bit-flip before finalizing (board 15908, review 861
    /// #5037).
    StreamWhole(u64, [u8; 32]),
    /// Not: the records of the blobs that are whole (for small packs), and how many are not.
    Damaged(Vec<Record>, usize),
    /// Large pack with damaged entries: the surviving `(Sha, Stored)` coordinates to stream-copy
    /// into a replacement pack, and how many entries were damaged.
    StreamDamaged(Vec<(Sha, format::Stored)>, usize),
}

/// Verifies a single `(sha, stored)` entry directly from `file` in bounded `STREAM_CHUNK` slices
/// without allocating the full blob in memory (board 15908). Propagates transient disk I/O errors
/// as `Err` rather than treating them as checksum damage so a temporary read failure can never
/// discard the only copy of an acknowledged blob (review 861 #5036).
fn verify_entry_stream(
    file: &host_fs::File,
    sha: &Sha,
    stored: &format::Stored,
    mut pack_hasher: Option<&mut sha2::Sha256>,
) -> std::io::Result<bool> {
    use sha2::Digest as _;
    match stored.encoding {
        format::Encoding::Raw => {
            if stored.len != stored.raw_len {
                return Ok(false);
            }
            let mut crc = extent_frame::Crc::new();
            let mut hasher = sha2::Sha256::new();
            let mut buf = vec![0u8; format::STREAM_CHUNK];
            let mut pos = 0u64;
            while pos < stored.len {
                let take = (stored.len - pos).min(format::STREAM_CHUNK as u64) as usize;
                let Some(at) = stored.offset.checked_add(pos) else {
                    return Ok(false);
                };
                bucket_cell::direct::read_at(file, &mut buf[..take], at)?;
                if let Some(ph) = pack_hasher.as_deref_mut() {
                    ph.update(&buf[..take]);
                }
                crc.update(&buf[..take]);
                hasher.update(&buf[..take]);
                pos = pos.saturating_add(take as u64);
            }
            let actual_sha: Sha = hasher.finalize().into();
            Ok(crc.finish() == stored.crc && actual_sha == *sha)
        }
        format::Encoding::Zstd => {
            let Ok(len) = usize::try_from(stored.len) else {
                return Ok(false);
            };
            if stored.len > format::MAX_UNARY_BLOB || stored.raw_len > format::MAX_UNARY_BLOB {
                return Ok(false);
            }
            let mut buf = vec![0u8; len];
            bucket_cell::direct::read_at(file, &mut buf, stored.offset)?;
            if let Some(ph) = pack_hasher.as_deref_mut() {
                ph.update(&buf);
            }
            Ok(stored.unpack(sha, &buf).is_ok())
        }
    }
}

/// Stream-verifies a large pack (`size > MAX_UNARY_BLOB`) directly on disk in ONE sequential pass:
/// checks its suffix table against `pack.table()`, verifies every entry's CRC32C and SHA-256 in
/// bounded 1 MiB slices, and computes the whole-pack SHA-256 from those exact verified bytes so no
/// second unverified pass can launder a disk flip into the expected upload digest (board 15908,
/// review 861 #5036/#5037, review 865 #5079).
fn check_stream(pack: &Pack) -> std::io::Result<Checked> {
    use sha2::Digest as _;
    let size = pack.size();
    let table = pack.table();
    let file = pack.open_read()?;
    let suffix_len =
        (table.entries.len() as u64).saturating_mul(format::ENTRY).saturating_add(format::TRAILER);
    let mut suffix_bytes = None;
    let table_ok = if suffix_len <= size {
        let mut suffix = vec![0u8; usize::try_from(suffix_len).map_err(std::io::Error::other)?];
        bucket_cell::direct::read_at(&file, &mut suffix, size - suffix_len)?;
        let ok = Table::decode(&suffix, size).is_ok_and(|read| read == table);
        suffix_bytes = Some(suffix);
        ok
    } else {
        false
    };
    // Every valid sealed pack lays out `[HEADER][stored.len]` contiguously from offset 0 through
    // `size - suffix_len`. When contiguous and `table_ok`, verify every entry and compute the
    // whole-pack SHA-256 in one single sequential pass over the exact bytes verified (#5079).
    let contiguous = table_ok && {
        let mut cursor = 0u64;
        let mut ok = true;
        for &(_, stored) in &table.entries {
            if stored.offset != cursor.saturating_add(format::HEADER) {
                ok = false;
                break;
            }
            let Some(next) = stored.offset.checked_add(stored.len) else {
                ok = false;
                break;
            };
            cursor = next;
        }
        ok && cursor.checked_add(suffix_len) == Some(size)
    };
    if contiguous && let Some(suffix) = suffix_bytes.as_ref() {
        let mut pack_hasher = sha2::Sha256::new();
        let mut intact = Vec::with_capacity(table.entries.len());
        let mut damaged = 0usize;
        let mut header = [0u8; format::HEADER as usize];
        for &(sha, stored) in &table.entries {
            let header_off = stored.offset - format::HEADER;
            bucket_cell::direct::read_at(&file, &mut header, header_off)?;
            pack_hasher.update(header);
            if verify_entry_stream(&file, &sha, &stored, Some(&mut pack_hasher))? {
                intact.push((sha, stored));
            } else {
                damaged += 1;
            }
        }
        if damaged == 0 {
            pack_hasher.update(suffix);
            let pack_sha: [u8; 32] = pack_hasher.finalize().into();
            return Ok(Checked::StreamWhole(size, pack_sha));
        }
        return Ok(Checked::StreamDamaged(intact, damaged));
    }
    let mut intact = Vec::with_capacity(table.entries.len());
    let mut damaged = 0usize;
    for &(sha, stored) in &table.entries {
        if verify_entry_stream(&file, &sha, &stored, None)? {
            intact.push((sha, stored));
        } else {
            damaged += 1;
        }
    }
    Ok(Checked::StreamDamaged(intact, damaged))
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
/// of its blobs unpacked to its SHA-256's, before any is acknowledged as in the bucket. Large packs
/// (`> MAX_UNARY_BLOB`) are verified by streaming slices directly from disk (board 15908).
fn check(cas: &Cas, pack: &Pack) -> std::io::Result<Checked> {
    if pack.size() > format::MAX_UNARY_BLOB {
        return check_stream(pack);
    }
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
    // Exercise the rare key-collision repack path (`Put::Taken` -> `repack`) under BUGGIFY without
    // losing any data (production compiles this branch out).
    if bucket_cell::buggify!(0.05) {
        return Put::Taken;
    }
    match cas.bucket.put(key, bytes.clone(), PutMode::Create).await {
        Ok(_) => Put::Uploaded,
        Err(Error::AlreadyExists) => match same_object(cas, key, bytes).await {
            Ok(true) => {
                bucket_cell::buggify::probe("cas_pack_upload_idempotent");
                Put::Uploaded
            }
            Ok(false) => Put::Taken,
            Err(err) => Put::Failed(err.to_string()),
        },
        Err(err) => Put::Failed(err.to_string()),
    }
}

/// Streams a large pack file from disk into `key` using atomic create-if-absent publication and
/// pre-finalize `pack_sha` verification so multi-hundred-MiB / GiB packs are never buffered whole
/// in memory, never overwrite an existing key, and never publish bytes that flipped on disk after
/// verification (board 15908, review 861 #5034/#5035/#5037).
async fn put_pack_file(cas: &Cas, key: &str, pack: &Pack, size: u64, pack_sha: [u8; 32]) -> Put {
    if bucket_cell::buggify!(0.05) {
        return Put::Taken;
    }
    let file = match host_fs::blocking_async(|| pack.open_read()).await {
        Ok(file) => Arc::new(file),
        Err(err) => return Put::Failed(format!("opening pack for streaming upload: {err}")),
    };
    match cas.bucket.put_file_create(key, Arc::clone(&file), size, pack_sha).await {
        Ok(_) => Put::Uploaded,
        Err(bucket_cell::object_bucket::PutFileError::Bucket(Error::AlreadyExists)) => {
            match cas.bucket.head(key).await {
                Ok(meta) => match same_object_file(cas, key, &file, size, &meta, pack_sha).await {
                    Ok(true) => {
                        bucket_cell::buggify::probe("cas_pack_upload_idempotent");
                        Put::Uploaded
                    }
                    Ok(false) => Put::Taken,
                    Err(err) => Put::Failed(err),
                },
                Err(err) => Put::Failed(err.to_string()),
            }
        }
        Err(bucket_cell::object_bucket::PutFileError::Integrity(msg)) => Put::Failed(msg),
        Err(bucket_cell::object_bucket::PutFileError::Bucket(err)) => Put::Failed(err.to_string()),
    }
}

/// Compares the bucket object at `key` (pinned to `meta.version` across every range GET so a
/// concurrent replacement cannot mix two object versions; review 865 #5078) against local `file`
/// (`size` bytes) in `COMPARED_AT_ONCE` slices without buffering the full pack in memory, also
/// confirming the local bytes match `expected_sha` (board 15908, review 861 #5037).
async fn same_object_file(
    cas: &Cas,
    key: &str,
    file: &Arc<host_fs::File>,
    size: u64,
    meta: &bucket_cell::bucket::Meta,
    expected_sha: [u8; 32],
) -> Result<bool, String> {
    use sha2::Digest as _;
    if meta.size != size {
        return Ok(false);
    }
    let mut hasher = sha2::Sha256::new();
    let mut at = 0u64;
    while at < size {
        let end = at.saturating_add(COMPARED_AT_ONCE).min(size);
        let (there, slice_meta) = cas
            .bucket
            .get_range_meta(key, ByteRange::Bounded(at..end), Some(&meta.version))
            .await
            .map_err(|err| err.to_string())?;
        if slice_meta.size != size {
            return Err(format!("{key}: object size changed while comparing existing pack"));
        }
        let take = (end - at) as usize;
        let file_ref = Arc::clone(file);
        let here = host_fs::blocking_async(move || {
            let mut buf = vec![0u8; take];
            bucket_cell::direct::read_at(&file_ref, &mut buf, at)?;
            Ok::<_, std::io::Error>(buf)
        })
        .await
        .map_err(|err| err.to_string())?;
        if there.as_slice() != here.as_slice() {
            return Ok(false);
        }
        hasher.update(&here);
        at = end;
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected_sha {
        return Err(format!("{key}: local pack failed SHA-256 while comparing existing object"));
    }
    Ok(true)
}

/// Whether the object at `key` is `bytes`, read [`COMPARED_AT_ONCE`] at a time pinned to the
/// initial `HEAD` version (review 865 #5078).
async fn same_object(cas: &Cas, key: &str, bytes: &[u8]) -> Result<bool, Error> {
    let size = bytes.len() as u64;
    let meta = cas.bucket.head(key).await?;
    if meta.size != size {
        return Ok(false);
    }
    let mut at = 0u64;
    while at < size {
        let end = at.saturating_add(COMPARED_AT_ONCE).min(size);
        let (there, slice_meta) = cas
            .bucket
            .get_range_meta(key, ByteRange::Bounded(at..end), Some(&meta.version))
            .await?;
        if slice_meta.size != size {
            return Err(Error::Precondition);
        }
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
            let admitted = super::store::packed_bytes(records);
            // Enforce managed-disk write policy and spare disk allowance BEFORE writing the
            // replacement pack; if refused or if `pack_of` fails, `reservation` drops cleanly and
            // `old` stays intact for retry once space/policy recovers (review 570 #3662).
            let reservation = cas
                .store
                .admit_repack(admitted)
                .map_err(|status| std::io::Error::other(status.message().to_owned()))?;
            // Reclaim evictable packs so the temporary repair replacement stays within physical
            // managed-disk `spare_for_cas()` headroom before writing (review 605 #3840).
            cas.evict_for_write_blocking(false, false)
                .map_err(|status| std::io::Error::other(status.message().to_owned()))?;
            let pack = cas.store.pack_of(records, reservation.total())?;
            let _ = reservation.commit();
            cas.learn_pack(&pack);
            Some(pack)
        }
    };
    cas.store.discard(old);
    cas.forget_local(std::slice::from_ref(old));
    Ok(pack)
}

/// Stream-repacks verified `(Sha, Stored)` entries of a large pack under a new ID without
/// buffering the full pack in memory (board 15908).
fn repack_stream(
    cas: &Cas,
    old: &Arc<Pack>,
    entries: &[(Sha, format::Stored)],
) -> std::io::Result<Option<Arc<Pack>>> {
    let pack = match entries.is_empty() {
        true => None,
        false => {
            let admitted = entries
                .iter()
                .fold(0u64, |acc, (_, s)| {
                    acc.saturating_add(format::HEADER)
                        .saturating_add(s.len)
                        .saturating_add(format::ENTRY)
                })
                .saturating_add(format::TRAILER);
            let reservation = cas
                .store
                .admit_repack(admitted)
                .map_err(|status| std::io::Error::other(status.message().to_owned()))?;
            cas.evict_for_write_blocking(false, false)
                .map_err(|status| std::io::Error::other(status.message().to_owned()))?;
            let pack = cas.store.repack_streaming(old, entries, reservation.total())?;
            let _ = reservation.commit();
            cas.learn_pack(&pack);
            Some(pack)
        }
    };
    cas.store.discard(old);
    cas.forget_local(std::slice::from_ref(old));
    Ok(pack)
}

/// What became of a pack's upload.
struct Uploaded {
    seq: u64,
    is_reupload: bool,
    /// The pack uploaded: another made of its blobs if it couldn't be as it was; none if none of
    /// its blobs was whole.
    pack: Option<Arc<Pack>>,
    /// Whether an immediate manifest was already published for this pack inside `upload` (for
    /// old-dated packs outside the recent-day window; board 15987).
    manifested: bool,
    /// Whether any manifest PUT (batched or inline) may already have landed for `pack`'s current
    /// key (review 690 #4319).
    manifest_published: bool,
    /// Generation fence captured right before `put_pack` so `uploaded()` refuses to confirm or
    /// allow eviction if a newer 404/retirement/replacement intervened (review 685 #4304, board
    /// 16309).
    fence: Option<super::UploadFence>,
    /// How many of its blobs were dropped, damaged on the host's disk, and why.
    lost: Option<(u64, String)>,
}

/// Uploads `job`, tried again until the bucket has it: the pack uploaded, which is another made of
/// its blobs if it couldn't be as it was, or none if none of its blobs was whole. Preserves any
/// prior `lost` damage accumulator across confirmation retries (review 688 #4312), and schedules a
/// corrective manifest if a manifest PUT (batched or inline) may have landed for a key that is
/// subsequently repacked (review 690 #4319).
async fn upload(cas: Arc<Cas>, job: UploadJob) -> Uploaded {
    let UploadJob {
        seq,
        mut pack,
        mut force_repack,
        is_reupload,
        manifest_published: mut key_manifest_published,
        mut lost,
    } = job;
    let mut failures = 0u32;
    let mut failed = |why: String, key: &str| {
        failures = failures.saturating_add(1);
        if failures.is_power_of_two() {
            log::warn!("cladefsd: CAS: uploading {key} ({failures} failures): {why}");
        }
        failures
    };
    let schedule_corrective = |cas: &Cas, key: &str, key_manifest_published: &mut bool| {
        if *key_manifest_published {
            *key_manifest_published = false;
            {
                let mut progress = cas.uploads.progress.lock().unwrap();
                progress.listed.push(PendingManifest::corrective_for(Arc::from(key), seq));
                progress.manifest_wanted = true;
            }
            cas.uploads.kicked.notify_one();
        }
    };
    loop {
        let key = pack.key(&cas.settings);
        let checked = host_fs::blocking_async(|| check(&cas, &pack)).await;
        enum RepackKind {
            InMemory(Vec<Record>),
            Streaming(Vec<(Sha, format::Stored)>),
        }
        let (repack_kind, pending_damage) = match checked {
            Ok(Checked::Whole(bytes)) => {
                let table = pack.table();
                if force_repack {
                    schedule_corrective(&cas, &key, &mut key_manifest_published);
                    (RepackKind::InMemory(whole_records(&bytes, &table)), None)
                } else {
                    let fence = cas.pack_upload_fence();
                    let bytes = bucket_cell::Bytes::from(bytes);
                    match put_pack(&cas, &key, &bytes).await {
                        Put::Uploaded => {
                            // If a recovered/delayed pack's creation date falls outside the
                            // today/yesterday on-demand pack discovery window, publish a
                            // current-day manifest BEFORE marking the pack `.up` on disk so a
                            // restart before the manifest lands re-advertises it on recovery
                            // (review 517 #3322, review 526 #3386).
                            let mut manifested = false;
                            if !super::remote::is_recent_day(&cas, pack.date()) {
                                key_manifest_published = true;
                                let listed =
                                    [Listed { key: Arc::from(key.as_str()), table: table.clone() }];
                                if let Err(why) = super::remote::write_manifest(&cas, &listed).await
                                {
                                    let failures = failed(
                                        format!("advertising old-dated pack in manifest: {why}"),
                                        &key,
                                    );
                                    cas.bucket.pause(failures).await;
                                    continue;
                                }
                                cas.counts.manifests_written.fetch_add(1, Ordering::Relaxed);
                                manifested = true;
                            }
                            match cas.check_upload_fence(&key, &table.entries, fence) {
                                super::ConfirmUpload::Confirmed(_) => {
                                    return Uploaded {
                                        seq,
                                        is_reupload,
                                        pack: Some(pack),
                                        manifested,
                                        manifest_published: key_manifest_published,
                                        fence: Some(fence),
                                        lost,
                                    };
                                }
                                super::ConfirmUpload::Retry => {
                                    let failures = failed(
                                        "pack retired or quarantined during upload".to_owned(),
                                        &key,
                                    );
                                    cas.bucket.pause(failures).await;
                                    continue;
                                }
                                super::ConfirmUpload::Repack => {
                                    log::warn!(
                                        "cladefsd: CAS: {key}: pack key invalidated during \
                                         upload: its blobs uploaded under another key"
                                    );
                                    schedule_corrective(&cas, &key, &mut key_manifest_published);
                                    (RepackKind::InMemory(whole_records(&bytes, &table)), None)
                                }
                            }
                        }
                        Put::Taken => {
                            log::error!(
                                "cladefsd: CAS: {key}: another object is there: its blobs \
                                 uploaded under another key"
                            );
                            schedule_corrective(&cas, &key, &mut key_manifest_published);
                            (RepackKind::InMemory(whole_records(&bytes, &table)), None)
                        }
                        Put::Failed(why) => {
                            let failures = failed(why, &key);
                            cas.bucket.pause(failures).await;
                            continue;
                        }
                    }
                }
            }
            Ok(Checked::StreamWhole(size, pack_sha)) => {
                let table = pack.table();
                if force_repack {
                    schedule_corrective(&cas, &key, &mut key_manifest_published);
                    (RepackKind::Streaming(table.entries), None)
                } else {
                    let fence = cas.pack_upload_fence();
                    match put_pack_file(&cas, &key, &pack, size, pack_sha).await {
                        Put::Uploaded => {
                            let mut manifested = false;
                            if !super::remote::is_recent_day(&cas, pack.date()) {
                                key_manifest_published = true;
                                let listed =
                                    [Listed { key: Arc::from(key.as_str()), table: table.clone() }];
                                if let Err(why) = super::remote::write_manifest(&cas, &listed).await
                                {
                                    let failures = failed(
                                        format!("advertising old-dated pack in manifest: {why}"),
                                        &key,
                                    );
                                    cas.bucket.pause(failures).await;
                                    continue;
                                }
                                cas.counts.manifests_written.fetch_add(1, Ordering::Relaxed);
                                manifested = true;
                            }
                            match cas.check_upload_fence(&key, &table.entries, fence) {
                                super::ConfirmUpload::Confirmed(_) => {
                                    return Uploaded {
                                        seq,
                                        is_reupload,
                                        pack: Some(pack),
                                        manifested,
                                        manifest_published: key_manifest_published,
                                        fence: Some(fence),
                                        lost,
                                    };
                                }
                                super::ConfirmUpload::Retry => {
                                    let failures = failed(
                                        "pack retired or quarantined during upload".to_owned(),
                                        &key,
                                    );
                                    cas.bucket.pause(failures).await;
                                    continue;
                                }
                                super::ConfirmUpload::Repack => {
                                    log::warn!(
                                        "cladefsd: CAS: {key}: pack key invalidated during \
                                         upload: its blobs uploaded under another key"
                                    );
                                    schedule_corrective(&cas, &key, &mut key_manifest_published);
                                    (RepackKind::Streaming(table.entries), None)
                                }
                            }
                        }
                        Put::Taken => {
                            log::error!(
                                "cladefsd: CAS: {key}: another object is there: its blobs \
                                 uploaded under another key"
                            );
                            schedule_corrective(&cas, &key, &mut key_manifest_published);
                            (RepackKind::Streaming(table.entries), None)
                        }
                        Put::Failed(why) => {
                            let failures = failed(why, &key);
                            cas.bucket.pause(failures).await;
                            continue;
                        }
                    }
                }
            }
            Ok(Checked::Damaged(whole, damaged)) => {
                schedule_corrective(&cas, &key, &mut key_manifest_published);
                let why = format!(
                    "{key}: {damaged} of its blobs not as given on the host's disk: its {} others \
                     uploaded in another pack",
                    whole.len()
                );
                (RepackKind::InMemory(whole), Some((damaged, why)))
            }
            Ok(Checked::StreamDamaged(whole, damaged)) => {
                schedule_corrective(&cas, &key, &mut key_manifest_published);
                let why = format!(
                    "{key}: {damaged} of its blobs not as given on the host's disk: its {} others \
                     uploaded in another pack",
                    whole.len()
                );
                (RepackKind::Streaming(whole), Some((damaged, why)))
            }
            Err(err) => {
                let failures = failed(format!("reading it from the host's disk: {err}"), &key);
                cas.bucket.pause(failures).await;
                continue;
            }
        };
        let repacked_res = match &repack_kind {
            RepackKind::InMemory(records) => {
                host_fs::blocking_async(|| repack(&cas, &pack, records)).await
            }
            RepackKind::Streaming(entries) => {
                host_fs::blocking_async(|| repack_stream(&cas, &pack, entries)).await
            }
        };
        match repacked_res {
            Ok(repacked) => {
                force_repack = false;
                key_manifest_published = false;
                // Only record corruption and lost-blob counts once `repack` has actually retired
                // the damaged pack so failed repack retries never overcount the same damaged blobs
                // (review 509 finding 3218, review 571 #3678).
                if let Some((damaged, why)) = pending_damage {
                    bucket_cell::buggify::probe("cas_corrupt_detected");
                    cas.counts.corrupt.fetch_add(damaged as u64, Ordering::Relaxed);
                    log::error!("cladefsd: CAS: {why}");
                    if damaged > 0 {
                        let (count, _) = lost.get_or_insert_with(|| (0, why));
                        *count = count.saturating_add(damaged as u64);
                    }
                }
                match repacked {
                    Some(again) => {
                        bucket_cell::buggify::probe("cas_pack_repacked");
                        pack = again;
                    }
                    None => {
                        return Uploaded {
                            seq,
                            is_reupload,
                            pack: None,
                            manifested: false,
                            manifest_published: false,
                            fence: None,
                            lost,
                        };
                    }
                }
            }
            Err(err) => {
                let failures = failed(format!("making its blobs another pack: {err}"), &key);
                cas.bucket.pause(failures).await;
            }
        }
    }
}

/// Whether pending unmanifested packs occupy enough local disk space or count to flush a batched
/// manifest early (keeping unmanifested `.pack` files bounded without explicit `Flush`; board
/// 15987).
fn manifest_pressure(cas: &Cas, listed: &[PendingManifest]) -> bool {
    if listed.is_empty() {
        return false;
    }
    if listed.len() as u64 >= format::MAX_MANIFEST_PACKS {
        return true;
    }
    let threshold = cas.settings.disk_bytes / 4;
    if threshold == 0 {
        return false;
    }
    if cas.store.pending_manifest() >= threshold {
        return true;
    }
    let bytes: u64 = listed
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.pack.as_ref().map_or(0, |p| p.size())));
    bytes >= threshold
}

/// A pack is in the bucket, as `done` says, if any is left of it: noted so in memory/index and
/// its blobs' owners told where they are. If its manifest was already written inline, rename its
/// `.pack` file to `.up` and allow eviction now; otherwise keep `.pack` non-evictable on disk
/// until `write_manifests` durably publishes its batched manifest so a crash before manifest
/// publication re-publishes it on recovery (board 15987).
///
/// Returns `Some(UploadJob)` if a concurrent 404/retirement/replacement intervened between
/// `put_pack` and confirmation, leaving the local `.pack` intact and non-evictable and preserving
/// any accumulated `lost` damage count so the uploader retries or repacks under the bounded
/// `AT_ONCE` queue before confirming outputs (review 685 #4304, review 688 #4311/#4312, review
/// 690 #4318/#4319/#4320, board 16309).
fn uploaded(cas: &Arc<Cas>, done: Uploaded) -> Option<UploadJob> {
    let Uploaded { seq, is_reupload, pack, manifested, manifest_published, fence, lost } = done;
    let mut should_evict = false;
    let mut pending_manifest: Option<PendingManifest> = None;
    let mut told = Vec::new();
    if let Some(pack) = pack {
        let key: Arc<str> = pack.key(&cas.settings).into();
        let table = pack.table();
        let confirmed_gen = match fence {
            Some(fence) => match cas.try_confirm_uploaded_pack(
                &key,
                Some(&pack),
                &table.entries,
                fence,
                manifested,
            ) {
                super::ConfirmUpload::Confirmed(confirmed_gen) => confirmed_gen,
                super::ConfirmUpload::Retry => {
                    return Some(UploadJob {
                        seq,
                        pack,
                        force_repack: false,
                        is_reupload,
                        manifest_published,
                        lost,
                    });
                }
                super::ConfirmUpload::Repack => {
                    if manifest_published {
                        {
                            let mut progress = cas.uploads.progress.lock().unwrap();
                            progress.listed.push(PendingManifest::corrective_for(key, seq));
                            progress.manifest_wanted = true;
                        }
                        cas.uploads.kicked.notify_one();
                    }
                    return Some(UploadJob {
                        seq,
                        pack,
                        force_repack: true,
                        is_reupload,
                        manifest_published: false,
                        lost,
                    });
                }
            },
            None => 0,
        };
        if manifested {
            if let Err(err) = local_cell::upload::blocking(|| cas.store.rename_manifested(&pack)) {
                log::warn!(
                    "cladefsd: CAS: renaming {key} uploaded on the host's disk: {err}: tried again"
                );
            }
            should_evict = true;
        }
        bucket_cell::buggify::probe("cas_pack_uploaded");
        cas.counts.packs_uploaded.fetch_add(1, Ordering::Relaxed);
        cas.counts.bytes_uploaded.fetch_add(pack.size(), Ordering::Relaxed);
        if cas.peers().is_some() {
            told.reserve(table.entries.len());
            for (sha, stored) in &table.entries {
                let remote = Remote { key: Arc::clone(&key), stored: *stored };
                let digest = Digest { sha: *sha, size: stored.raw_len };
                told.push((*sha, peer::location(&digest, Some(&remote), None)));
            }
        }
        if !manifested {
            let entry_count = table.entries.len() as u64;
            pending_manifest = Some(PendingManifest {
                key,
                pack: Some(pack),
                source: PendingSource::LocalUpload { confirmed_gen, seq, manifest_published },
                entry_count,
            });
        }
    }
    let (kick, level) = {
        let mut progress = cas.uploads.progress.lock().unwrap();
        let has_pending_manifest = pending_manifest.is_some();
        if let Some(item) = pending_manifest {
            progress.listed.push(item);
        }
        if is_reupload {
            if let Some((count, why)) = lost {
                progress.record_lost(seq, count, &why);
            }
            progress.reuploading_seqs.remove(&seq);
        } else {
            progress.pack_done(seq, lost.as_ref().map(|(count, why)| (*count, why.as_str())));
            cas.uploads.mark(&progress);
        }
        let kick =
            is_reupload || (has_pending_manifest && manifest_pressure(cas, &progress.listed));
        let level = progress.completed_manifest_level();
        (kick, level)
    };
    raise(&cas.uploads.manifests, level);
    if kick {
        if !is_reupload {
            bucket_cell::buggify::probe("cas_manifest_pressure");
        }
        cas.uploads.kicked.notify_one();
    }
    if !told.is_empty() {
        let telling = Arc::clone(cas);
        cas.spawn(async move { telling.announce(told).await });
    }
    if should_evict {
        cas.evict_soon(cas.settings.disk_bytes);
    }
    None
}

/// Looks at the action results waiting: each whose outputs are all in the bucket, as the bucket
/// says now (review 509 finding 3221), written there (one of an action at a time); each waiting
/// past `[cas]`'s patience given up. If `ask`, their outputs' owners are asked where those not
/// known to be in the bucket are, and where a peer says one is is read, and checked, before it
/// counts (review 501 finding 3152). The empty blob is in no pack, and needs none (review 509
/// finding 3222).
async fn check_actions(cas: &Arc<Cas>, ask: bool) {
    let now = Instant::now();
    let waiting: Vec<(u64, u64, Sha, Arc<ActionResult>, Instant)> = {
        let progress = cas.uploads.progress.lock().unwrap();
        let writing: HashSet<Sha> = progress
            .waiting
            .values()
            .filter(|waiting| waiting.writing)
            .map(|waiting| waiting.action)
            .collect();
        let idle = progress.waiting.values().filter(|waiting| {
            !waiting.writing
                && !writing.contains(&waiting.action)
                && waiting.retry.is_none_or(|retry| retry <= now)
        });
        idle.map(|waiting| {
            (waiting.id, waiting.seq, waiting.action, Arc::clone(&waiting.kept), waiting.since)
        })
        .collect()
    };
    if waiting.is_empty() {
        return;
    }
    let unplaced = |outputs: &[format::Output]| -> Vec<Digest> {
        let digests = outputs.iter().filter(|output| output.at.is_none()).map(Digest::of_output);
        digests.filter(|digest| !digest.intrinsic()).collect()
    };
    if ask {
        let unknown: Vec<Digest> = waiting
            .iter()
            .flat_map(|(_, _, _, kept, _)| unplaced(&cas.outputs_known(&kept.outputs)))
            .collect();
        if !unknown.is_empty() {
            // Dispatch live verification of unverified manifest-only pack coordinates onto a
            // bounded single-flight detached task — capped to ONE concurrency wave
            // (`READS_AT_ONCE = 16`) so every selected key starts concurrently and the cursor never
            // skips unstarted healthy keys (review 799 #4759), and rate-limiting failed batches on
            // `ACTIONS_EVERY` without spinning `kicked` on fast bucket errors (review 799 #4760).
            let mut unverified_keys = cas.unverified_manifest_pack_keys_for(&unknown);
            let verify_ready = cas
                .uploads
                .manifest_verify
                .lock()
                .unwrap()
                .1
                .is_none_or(|retry_at| now >= retry_at);
            if !unverified_keys.is_empty()
                && verify_ready
                && !cas.uploads.verifying_manifests.swap(true, Ordering::AcqRel)
            {
                const VERIFY_BATCH: usize = super::remote::READS_AT_ONCE;
                unverified_keys.sort_unstable();
                let has_more_waves = unverified_keys.len() > VERIFY_BATCH;
                let batch: Vec<Arc<str>> = {
                    let mut state = cas.uploads.manifest_verify.lock().unwrap();
                    let start = match state.0.as_ref() {
                        Some(after) => unverified_keys.partition_point(|k| k <= after),
                        None => 0,
                    };
                    let mut selected = Vec::with_capacity(VERIFY_BATCH.min(unverified_keys.len()));
                    let mut last_key: Option<Arc<str>> = None;
                    let mut wrapped = false;
                    for key in unverified_keys.iter().skip(start) {
                        if selected.len() >= VERIFY_BATCH {
                            break;
                        }
                        last_key = Some(Arc::clone(key));
                        selected.push(Arc::clone(key));
                    }
                    if selected.len() < VERIFY_BATCH && start > 0 {
                        wrapped = true;
                        for key in unverified_keys.iter().take(start) {
                            if selected.len() >= VERIFY_BATCH {
                                break;
                            }
                            last_key = Some(Arc::clone(key));
                            selected.push(Arc::clone(key));
                        }
                    }
                    state.0 = if !wrapped && last_key.as_ref() == unverified_keys.last() {
                        None
                    } else {
                        last_key
                    };
                    selected
                };
                let verifying = Arc::clone(cas);
                cas.spawn(async move {
                    struct VerifyGuard<'a>(&'a Cas);
                    impl Drop for VerifyGuard<'_> {
                        fn drop(&mut self) {
                            self.0.uploads.verifying_manifests.store(false, Ordering::Release);
                        }
                    }
                    let guard = VerifyGuard(&verifying);
                    let (progressed, err) = super::remote::verify_manifest_packs_within(
                        &verifying,
                        batch,
                        super::remote::REFRESH_WAIT,
                    )
                    .await;
                    if let Some(err) = &err {
                        log::warn!("cladefsd: CAS: verifying manifest-only waiting outputs: {err}");
                    }
                    if progressed > 0 || (err.is_none() && has_more_waves) {
                        verifying.uploads.manifest_verify.lock().unwrap().1 = None;
                        drop(guard);
                        verifying.uploads.kicked.notify_one();
                    } else if err.is_some() {
                        let backoff = ACTIONS_EVERY.max(Duration::from_millis(500));
                        verifying.uploads.manifest_verify.lock().unwrap().1 =
                            Some(Instant::now() + backoff);
                    }
                });
            }
            // What their owners say is noted in the index as hints (`Cas::locate`), then read.
            cas.locate(unknown.iter().map(|digest| digest.sha).collect()).await;
            cas.check_hints(&unknown).await;
            if cas.index_has_evictions() {
                let still_unknown: HashSet<Digest> = waiting
                    .iter()
                    .flat_map(|(_, _, _, kept, _)| unplaced(&cas.outputs_known(&kept.outputs)))
                    .collect();
                if !still_unknown.is_empty() {
                    let empty_exclude = HashSet::new();
                    let (recovered, _) =
                        super::remote::lookup_evicted(cas, &still_unknown, &empty_exclude).await;
                    for (digest, remote) in recovered {
                        cas.attach_waiting_output(digest.sha, remote);
                    }
                }
            }
        }
    }
    for (entry_id, seq, action, _, since) in waiting {
        for attempt in 0..MAX_CLAIM_RETRIES {
            let (current_kept, gen_before) = {
                let progress = cas.uploads.progress.lock().unwrap();
                match progress
                    .waiting
                    .get(&entry_id)
                    .filter(|waiting| waiting.seq == seq && !waiting.writing)
                {
                    Some(waiting) => (Arc::clone(&waiting.kept), progress.retire_gen),
                    // Its place taken meanwhile.
                    None => break,
                }
            };
            let outputs = cas.outputs_known(&current_kept.outputs);
            if unplaced(&outputs).is_empty() {
                enum Claim {
                    Claimed,
                    Retry,
                    AtCap,
                    Gone,
                }
                let claim = {
                    let mut progress = cas.uploads.progress.lock().unwrap();
                    let retired = progress.retire_gen != gen_before;
                    if progress.writing_count >= ACTION_WRITES_AT_ONCE {
                        Claim::AtCap
                    } else if retired {
                        if progress
                            .waiting
                            .get(&entry_id)
                            .is_some_and(|waiting| waiting.seq == seq && !waiting.writing)
                        {
                            // A pack retirement landed while we evaluated `outputs_known`: re-read
                            // the current `waiting.kept` before publishing (board 15996).
                            Claim::Retry
                        } else {
                            Claim::Gone
                        }
                    } else if let Some(waiting) = progress
                        .waiting
                        .get_mut(&entry_id)
                        .filter(|waiting| waiting.seq == seq && !waiting.writing)
                    {
                        waiting.writing = true;
                        progress.writing_count = progress.writing_count.saturating_add(1);
                        Claim::Claimed
                    } else {
                        // Its place taken meanwhile.
                        Claim::Gone
                    }
                };
                match claim {
                    Claim::Claimed => {}
                    Claim::Retry => {
                        if attempt + 1 == MAX_CLAIM_RETRIES {
                            cas.uploads.kicked.notify_one();
                        }
                        continue;
                    }
                    Claim::AtCap | Claim::Gone => break,
                }
                let publishing = ActionResult { result: current_kept.result.clone(), outputs };
                let writing = Arc::clone(cas);
                cas.spawn(async move {
                    match super::remote::put_action(&writing, &action, &publishing).await {
                        Ok(()) => {
                            bucket_cell::buggify::probe("cas_action_published");
                            writing.counts.actions_published.fetch_add(1, Ordering::Relaxed);
                            writing.uploads.action_done(seq, None);
                        }
                        Err(err) => writing.uploads.action_failed(seq, &err),
                    }
                });
                break;
            } else if since.elapsed() > cas.settings.action_patience {
                let why = format!(
                    "the result of {}: its outputs not in the bucket after {:?}: kept by its \
                     owner alone",
                    format::hex(&action),
                    cas.settings.action_patience
                );
                if cas.uploads.expire_action(seq, why.as_str()) {
                    bucket_cell::buggify::probe("cas_action_given_up");
                    cas.counts.actions_given_up.fetch_add(1, Ordering::Relaxed);
                    log::warn!("cladefsd: CAS: {why}");
                }
                break;
            } else {
                break;
            }
        }
    }
}

/// Writes the index manifests of the packs uploaded since the last, if any, then marks each
/// pack in each durable manifest chunk `.up` and evictable on disk (board 15987), and notes every
/// manifest asked for before written. Those listed are put back to try again if the bucket fails,
/// the manifests asked for with them (review 501 finding 3150).
async fn write_manifests(cas: &Arc<Cas>) -> (bool, Vec<(u64, Arc<Pack>, bool, bool)>) {
    let mut listed = {
        let mut progress = cas.uploads.progress.lock().unwrap();
        std::mem::take(&mut progress.listed)
    };
    // Process lower `seq` values first so an earlier `Flush` is never blocked behind a later
    // pack's failing corrective manifest read (review 691 #4323).
    listed.sort_by_key(PendingManifest::seq);
    let mut left: VecDeque<PendingManifest> = listed.into();
    let mut requeue: Vec<(u64, Arc<Pack>, bool, bool)> = Vec::new();
    let mut retry_listed: Vec<PendingManifest> = Vec::new();
    let mut had_error = false;
    while !left.is_empty() {
        let mut chunk = Vec::new();
        let mut entries = 0u64;
        while let Some(next) = left.front() {
            let more = next.entry_count;
            if !chunk.is_empty()
                && (chunk.len() as u64 >= format::MAX_MANIFEST_PACKS
                    || entries.saturating_add(more) > format::MAX_MANIFEST_ENTRIES)
            {
                break;
            }
            entries = entries.saturating_add(more);
            chunk.extend(left.pop_front());
        }
        let mut manifest_entries: Vec<Listed> = Vec::with_capacity(chunk.len());
        let mut published_items: Vec<PendingManifest> = Vec::with_capacity(chunk.len());
        let mut encoded_entries = 0u64;
        let mut chunk_iter = chunk.into_iter();
        while let Some(mut item) = chunk_iter.next() {
            let table = match item.source {
                PendingSource::ReconciledUp { size, table_fp, manifest_published, seq, .. } => {
                    let q_gen = cas.quarantine_gen();
                    match super::remote::read_reconciled_table(cas, &item.key, size, table_fp).await
                    {
                        Ok(super::remote::ReconciledTable::Matched(table)) => table,
                        Ok(super::remote::ReconciledTable::Gone) => {
                            if !cas.retire_pack_if_current(&item.key, q_gen) {
                                // A newer manifest conflict quarantine superseded this read: retry
                                // this item later without starving independent earlier items
                                // (review 645 #4048, review 691 #4323).
                                retry_listed.push(item);
                                had_error = true;
                                continue;
                            }
                            if let Some(pack) = &item.pack {
                                host_fs::blocking_async(|| {
                                    let _unlink = cas.unlink_lock.lock().unwrap();
                                    cas.store.discard(pack);
                                    cas.forget_local_pack(pack);
                                })
                                .await;
                            }
                            continue;
                        }
                        Ok(super::remote::ReconciledTable::Corrupt) => {
                            if !cas.retire_corrupt_pack_if_current(&item.key, q_gen, None) {
                                retry_listed.push(item);
                                had_error = true;
                                continue;
                            }
                            if let Some(pack) = &item.pack {
                                host_fs::blocking_async(|| {
                                    let _unlink = cas.unlink_lock.lock().unwrap();
                                    cas.store.discard(pack);
                                    cas.forget_local_pack(pack);
                                })
                                .await;
                            }
                            continue;
                        }
                        Ok(super::remote::ReconciledTable::Replaced {
                            size: rep_size,
                            table: replacement,
                        }) => {
                            if !cas.replace_pack_entries_if_current(&item.key, &replacement, q_gen)
                            {
                                // A newer manifest conflict quarantine arrived while our read was
                                // in flight: retry this item without starving independent earlier
                                // items (review 645 #4048, review 691 #4323).
                                retry_listed.push(item);
                                had_error = true;
                                continue;
                            }
                            if let Some(pack) = &item.pack {
                                host_fs::blocking_async(|| {
                                    let _unlink = cas.unlink_lock.lock().unwrap();
                                    cas.store.discard(pack);
                                    cas.forget_local_pack(pack);
                                })
                                .await;
                            }
                            if !manifest_published {
                                continue;
                            }
                            // A stale manifest for `item.key` was ALREADY published earlier (and
                            // we are retrying after a transient post-PUT verification or
                            // corrective-PUT failure, or a replaced `LocalUpload` key): do NOT
                            // drop the item without publishing a corrective manifest for the
                            // current replacement table before `Flush` completes (board 16173,
                            // review 626 #3956, review 690 #4319).
                            let rep_fp = super::remote::table_fingerprint(&replacement);
                            item.pack = None;
                            item.source = PendingSource::ReconciledUp {
                                size: rep_size,
                                table_fp: rep_fp,
                                corrupt_local: true,
                                manifest_published: true,
                                seq,
                            };
                            replacement
                        }
                        Err(err) => {
                            log::warn!(
                                "cladefsd: CAS: fetching remote suffix table for {} before \
                                 manifest write: {err}: tried again",
                                item.key
                            );
                            // Defer only this failing key so ready independent items in the chunk
                            // can still publish their manifest (review 691 #4323).
                            retry_listed.push(item);
                            had_error = true;
                            continue;
                        }
                    }
                }
                PendingSource::LocalUpload { confirmed_gen, seq, manifest_published } => {
                    let pack = item.pack.clone().expect("LocalUpload carries its local pack");
                    let table = pack.table();
                    match cas.check_local_upload_current(&item.key, &table.entries, confirmed_gen) {
                        super::ConfirmUpload::Confirmed(_) => table,
                        super::ConfirmUpload::Retry => {
                            requeue.push((seq, pack, false, manifest_published));
                            continue;
                        }
                        super::ConfirmUpload::Repack => {
                            requeue.push((seq, pack, true, false));
                            if manifest_published {
                                left.push_back(PendingManifest::corrective_for(
                                    Arc::clone(&item.key),
                                    seq,
                                ));
                            }
                            continue;
                        }
                    }
                }
            };
            let actual = table.entries.len() as u64;
            // Enforce the manifest entry limit against the actual decoded tables (board 16140,
            // review 615 #3863): if an item's actual table would overflow the current chunk, push
            // it and the remaining items back onto `left` for the next manifest chunk.
            if !manifest_entries.is_empty()
                && (manifest_entries.len() as u64 >= format::MAX_MANIFEST_PACKS
                    || encoded_entries.saturating_add(actual) > format::MAX_MANIFEST_ENTRIES)
            {
                let mut overflow: Vec<PendingManifest> = Vec::new();
                overflow.push(PendingManifest { entry_count: actual, ..item });
                overflow.extend(chunk_iter);
                for back in overflow.into_iter().rev() {
                    left.push_front(back);
                }
                break;
            }
            encoded_entries = encoded_entries.saturating_add(actual);
            manifest_entries.push(Listed { key: Arc::clone(&item.key), table });
            published_items.push(item);
        }
        if manifest_entries.is_empty() {
            continue;
        }
        if let Err(err) = super::remote::write_manifest(cas, &manifest_entries).await {
            log::warn!("cladefsd: CAS: writing an index manifest: {err}: tried again");
            let mut progress = cas.uploads.progress.lock().unwrap();
            let later = std::mem::take(&mut progress.listed);
            progress.listed.extend(retry_listed);
            progress.listed.extend(published_items.into_iter().map(|mut it| {
                // `write_manifest` may have persisted the manifest before its response was lost
                // (e.g. network drop/503): mark `manifest_published = true` so if the pack is
                // replaced before retry, pre-PUT verification still publishes a corrective
                // replacement manifest before `Flush` completes (review 630 #3991, review 690
                // #4319).
                match &mut it.source {
                    PendingSource::ReconciledUp { manifest_published, .. }
                    | PendingSource::LocalUpload { manifest_published, .. } => {
                        *manifest_published = true;
                    }
                }
                it
            }));
            progress.listed.extend(left);
            progress.listed.extend(later);
            return (false, requeue);
        }
        // Process `LocalUpload` items first, gating local eviction on `try_manifest_uploaded_pack`
        // so a 404/retirement/replacement that arrived after upload confirmation never marks the
        // remaining local copy evictable (review 688 #4311), and scheduling a corrective manifest
        // for the original key whenever a replaced key is repacked after this manifest PUT landed
        // (review 690 #4319); then post-verify every `ReconciledUp` item against the bucket AFTER
        // the manifest PUT succeeded so an overwrite that landed while `write_manifest` was in
        // flight can never confirm stale coordinates or leave cold readers unaware of the
        // replacement (board 16140, review 622 #3920/#3924).
        let mut reconciled_to_confirm: VecDeque<(PendingManifest, Listed)> = VecDeque::new();
        for (item, listed) in published_items.into_iter().zip(manifest_entries.into_iter()) {
            match item.source {
                PendingSource::LocalUpload { confirmed_gen, seq, .. } => {
                    let pack = item.pack.expect("LocalUpload carries its local pack");
                    let key = Arc::clone(&item.key);
                    match cas.try_manifest_uploaded_pack(
                        &key,
                        &pack,
                        &listed.table.entries,
                        confirmed_gen,
                    ) {
                        super::ConfirmUpload::Confirmed(_) => {
                            if let Err(err) =
                                host_fs::blocking_async(|| cas.store.rename_manifested(&pack)).await
                            {
                                log::warn!(
                                    "cladefsd: CAS: renaming {key} uploaded on the host's disk: \
                                     {err}: tried again"
                                );
                            }
                        }
                        super::ConfirmUpload::Retry => {
                            requeue.push((seq, pack, false, true));
                        }
                        super::ConfirmUpload::Repack => {
                            requeue.push((seq, pack, true, false));
                            left.push_back(PendingManifest::corrective_for(key, seq));
                        }
                    }
                }
                PendingSource::ReconciledUp { .. } => {
                    reconciled_to_confirm.push_back((item, listed));
                }
            }
        }
        while let Some((mut item, listed)) = reconciled_to_confirm.pop_front() {
            let PendingSource::ReconciledUp { size, table_fp, corrupt_local, seq, .. } =
                item.source
            else {
                unreachable!();
            };
            let pack = item.pack.clone();
            let key = Arc::clone(&item.key);
            let q_gen = cas.quarantine_gen();
            match super::remote::read_reconciled_table(cas, &key, size, table_fp).await {
                Ok(super::remote::ReconciledTable::Matched(_)) => {
                    if !cas.confirm_reconciled_pack_if_current(&key, &listed.table, q_gen) {
                        // A manifest conflict quarantine, replacement, or pack retirement arrived
                        // concurrently with post-PUT verification: keep `manifest_published = true`
                        // and retry rather than stripping retirement or confirming stale
                        // coordinates (review 645 #4047/#4048, board 16236 / review 648 #4055).
                        if let PendingSource::ReconciledUp { manifest_published, .. } =
                            &mut item.source
                        {
                            *manifest_published = true;
                        }
                        retry_listed.push(item);
                        had_error = true;
                        continue;
                    }
                    if let Some(pack) = &pack {
                        if corrupt_local {
                            host_fs::blocking_async(|| {
                                let _unlink = cas.unlink_lock.lock().unwrap();
                                cas.store.discard(pack);
                            })
                            .await;
                        } else {
                            if let Err(err) =
                                host_fs::blocking_async(|| cas.store.manifested(pack)).await
                            {
                                log::warn!(
                                    "cladefsd: CAS: renaming {key} uploaded on the host's disk: \
                                     {err}: tried again"
                                );
                            }
                            cas.learn_pack(pack);
                        }
                    }
                }
                Ok(super::remote::ReconciledTable::Replaced {
                    size: rep_size,
                    table: replacement,
                }) => {
                    let rep_fp = super::remote::table_fingerprint(&replacement);
                    let rep_count = replacement.entries.len() as u64;
                    if !cas.replace_pack_entries_if_current(&key, &replacement, q_gen) {
                        // A newer conflict quarantine superseded this replacement observation:
                        // re-queue with `manifest_published = true` and retry (review 645 #4048).
                        if let PendingSource::ReconciledUp { manifest_published, .. } =
                            &mut item.source
                        {
                            *manifest_published = true;
                        }
                        retry_listed.push(item);
                        had_error = true;
                        continue;
                    }
                    if let Some(pack) = &pack {
                        host_fs::blocking_async(|| {
                            let _unlink = cas.unlink_lock.lock().unwrap();
                            cas.store.discard(pack);
                            cas.forget_local_pack(pack);
                        })
                        .await;
                    }
                    // Publish a follow-up manifest with the replacement table so cold readers
                    // whose `known.packs` observed the earlier manifest still learn the
                    // replacement and invalidate stale entries. If this corrective PUT fails
                    // transiently, re-queue a lightweight `ReconciledUp` item with
                    // `manifest_published: true` targeting `(rep_size, rep_fp)` so `Flush` waits
                    // until the replacement manifest is durable (board 16140, review 622 #3920,
                    // review 623 #3927, board 16173 / review 626 #3956).
                    let follow_up = [Listed { key: Arc::clone(&key), table: replacement }];
                    if let Err(err) = super::remote::write_manifest(cas, &follow_up).await {
                        log::warn!(
                            "cladefsd: CAS: writing replacement index manifest for {key}: {err}: \
                             tried again"
                        );
                        retry_listed.push(PendingManifest {
                            key,
                            pack: None,
                            entry_count: rep_count,
                            source: PendingSource::ReconciledUp {
                                size: rep_size,
                                table_fp: rep_fp,
                                corrupt_local: true,
                                manifest_published: true,
                                seq,
                            },
                        });
                        had_error = true;
                        continue;
                    }
                }
                Ok(super::remote::ReconciledTable::Gone) => {
                    if !cas.retire_pack_if_current(&key, q_gen) {
                        if let PendingSource::ReconciledUp { manifest_published, .. } =
                            &mut item.source
                        {
                            *manifest_published = true;
                        }
                        retry_listed.push(item);
                        had_error = true;
                        continue;
                    }
                    if let Some(pack) = &pack {
                        host_fs::blocking_async(|| {
                            let _unlink = cas.unlink_lock.lock().unwrap();
                            cas.store.discard(pack);
                            cas.forget_local_pack(pack);
                        })
                        .await;
                    }
                }
                Ok(super::remote::ReconciledTable::Corrupt) => {
                    if !cas.retire_corrupt_pack_if_current(&key, q_gen, None) {
                        if let PendingSource::ReconciledUp { manifest_published, .. } =
                            &mut item.source
                        {
                            *manifest_published = true;
                        }
                        retry_listed.push(item);
                        had_error = true;
                        continue;
                    }
                    if let Some(pack) = &pack {
                        host_fs::blocking_async(|| {
                            let _unlink = cas.unlink_lock.lock().unwrap();
                            cas.store.discard(pack);
                            cas.forget_local_pack(pack);
                        })
                        .await;
                    }
                }
                Err(err) => {
                    log::warn!(
                        "cladefsd: CAS: post-manifest verification for {key} failed: {err}: \
                         tried again"
                    );
                    if let PendingSource::ReconciledUp { manifest_published, .. } = &mut item.source
                    {
                        *manifest_published = true;
                    }
                    retry_listed.push(item);
                    had_error = true;
                    continue;
                }
            }
        }
        cas.evict_soon(cas.settings.disk_bytes);
        bucket_cell::buggify::probe("cas_manifest_written");
        cas.counts.manifests_written.fetch_add(1, Ordering::Relaxed);
    }
    let still_pending = {
        let mut progress = cas.uploads.progress.lock().unwrap();
        if !retry_listed.is_empty() {
            let later = std::mem::take(&mut progress.listed);
            progress.listed.extend(retry_listed);
            progress.listed.extend(later);
        }
        !requeue.is_empty() || !progress.reuploading_seqs.is_empty() || !progress.listed.is_empty()
    };
    (!had_error && !still_pending, requeue)
}
