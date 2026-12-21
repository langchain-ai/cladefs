// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Whole-bucket storage-version upgrade sweeper (`cladefsctl sweep-storage`, board 19258).
//!
//! Lists every object in a bucket, rewrites every object stored below `CURRENT_STORAGE` into the
//! current format using conditional writes (CAS) so live `cladefsd` daemons and `cladefs-gc` can
//! keep serving the bucket safely, verifies that no old-version objects remain, and shrinks
//! `metadata.json`'s `storage_versions` so builds with a higher `OLDEST_STORAGE` can open the
//! bucket.
//!
//! ## Safety with live daemons
//!
//! 1. **Ratchet first:** in non-dry-run mode, `metadata.json` is monotonically ratcheted to
//!    `CURRENT_STORAGE` before sweeping any objects so live daemons switch to writing the current
//!    format immediately. Existing `storage_versions` are preserved until the sweep finishes.
//! 2. **No false fencing on layout 39..=43 records:** `<C>head` records already on taking-record
//!    layouts (`39..=43`) are rewritten in place via CAS keeping `epoch`, `holder`, `token`,
//!    `ephemeral_owner`, `wal`, `wal_peer`, and all other ownership fields identical (only
//!    advancing `format` and `swaps`). Cells with an active `transfer` or `promoting` field are
//!    waited out briefly and otherwise left untouched for a follow-up pass.
//! 3. **Pre-39 heads (`31..=38`):** decoded via [`legacy`] and converted via CAS to layout-current
//!    taking records (for claimed cells, advancing `epoch -> epoch + 1` with `paths_from =
//!    epoch + 1`, `legacy`, and `<C>e/<epoch+1>/state/0`, followed by a verifying GET per doc-33).
//! 4. **Zero data re-encryption for segments, own extents, and read evidence:** framed objects are
//!    inspected via a single tail suffix read (`object::tail`); only objects below the target
//!    format are downloaded and restamped via [`extent_frame::restamp`], leaving all encrypted
//!    data part offsets, stored bytes, salts, CRCs, and tags byte-for-byte identical.
//! 5. **Verification pass before shrinking `storage_versions`:** every verified/rewritten
//!    `(key, version)` is tracked; after Pass 1, the bucket is re-listed and any new or changed
//!    object is inspected (and rewritten if needed, up to [`VERIFY_ROUNDS`]) before removing old
//!    versions from `metadata.json`. Any failed, unrewritable, or unrecognized object blocks
//!    removing its storage version(s) from `metadata.json`.

pub mod legacy;

use crate::bucket::{self, Bucket, Meta, Updated, Version};
use crate::keys::{CachingKms, CellKeys};
use crate::layout::{
    self, CellId, EpochState, Head, Joined, Kind, Mirror, Paths, Record, Reference, Retired,
};
use crate::{Error, checkpoint, events, evidence, gates, identity, keys, object, wal_loss};
use extent_frame::{KeyId, Keys as FrameKeys, Secret};
use formats::gates::CURRENT_STORAGE;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Maximum CAS conflict retries per object before reporting it as failed.
const CAS_RETRIES: usize = 16;

/// Maximum attempts waiting for an active `transfer` or `promoting` head to settle.
const ACTIVE_TRANSITION_RETRIES: usize = 4;

/// Maximum post-sweep verification rounds to catch old-format objects written while daemons were
/// still observing the pre-ratchet `metadata.json`.
const VERIFY_ROUNDS: usize = 2;

/// Default maximum concurrent per-object inspections and rewrites.
pub const DEFAULT_CONCURRENCY: usize = 16;

/// Default settle window waited after ratcheting or rewriting before the final verification pass
/// shrinks `metadata.json`'s `storage_versions`. `cladefsd`'s `GatesPoller` polls `metadata.json`
/// every ~20 s (with a 2 s timeout), so 60 s gives live daemons three poll cycles to adopt
/// `CURRENT_STORAGE` before verification confirms no old-format objects continue landing.
pub const DEFAULT_SETTLE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

// Keep `storage_for_layout` and `storage_versions_for_layout` synchronized whenever
// `CURRENT_STORAGE` or `layout::FORMAT.current` bumps.
const _: () = assert!(
    CURRENT_STORAGE == 12 && layout::FORMAT.current == 44,
    "storage/layout version moved: update bucket_cell::upgrade version mapping tables"
);

/// Canonical storage version that introduced bucket layout `format` (used for dry-run grouping).
pub const fn storage_for_layout(format: u32) -> Option<u32> {
    match format {
        31..=35 => Some(1),
        36 => Some(2),
        37 => Some(3),
        38 => Some(5),
        39 => Some(6),
        40 => Some(7),
        41 => Some(8),
        42 => Some(10),
        43 => Some(11),
        44 => Some(12),
        _ => None,
    }
}

/// Every storage version that wrote bucket layout `format` (used when computing which versions
/// must remain in `metadata.json`'s `storage_versions` if an object at `format` could not be
/// rewritten).
pub const fn storage_versions_for_layout(format: u32) -> &'static [u32] {
    match format {
        31..=35 => &[1],
        36 => &[2],
        37 => &[3, 4],
        38 => &[5],
        39 => &[6],
        40 => &[7],
        41 => &[8, 9],
        42 => &[10],
        43 => &[11],
        44 => &[12],
        _ => &[],
    }
}

/// Storage version that introduced `wal loss` v1 declarations.
const WAL_LOSS_V1_STORAGE: u32 = 7;

/// All storage versions that could have written a `wal loss` v1 declaration.
const WAL_LOSS_V1_STORAGES: &[u32] = &[7, 8, 9, 10, 11];

/// Options controlling [`sweep_bucket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Inspects every object in the bucket and reports what would be rewritten without modifying
    /// any object or ratcheting `metadata.json`.
    pub dry_run: bool,
    /// Maximum concurrent per-object inspections and rewrites (clamped to `>= 1`).
    pub concurrency: usize,
    /// How long to wait after ratcheting or rewriting before running the post-sweep verification
    /// pass that authorizes shrinking `metadata.json`'s `storage_versions` (giving live daemons
    /// time to poll the ratcheted gates and stop writing old formats). Set to `Duration::ZERO` for
    /// offline buckets or tests.
    pub settle_wait: std::time::Duration,
    /// Whether to shrink `metadata.json`'s `storage_versions` once verification finds zero
    /// remaining older-version objects (defaults to `true`; pass `false` / `--no-shrink` to
    /// ratchet and rewrite first and shrink in a later pass).
    pub shrink: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            dry_run: false,
            concurrency: DEFAULT_CONCURRENCY,
            settle_wait: DEFAULT_SETTLE_WAIT,
            shrink: true,
        }
    }
}

/// One object inspected or rewritten by [`sweep_bucket`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ObjectEntry {
    pub key: String,
    pub kind: String,
    /// Raw on-disk format version observed before rewriting.
    pub format: u32,
    /// Canonical storage version this object's format maps to.
    pub storage_version: u32,
}

/// An object that [`sweep_bucket`] could not inspect or rewrite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FailedObject {
    pub key: String,
    pub kind: String,
    pub format: Option<u32>,
    pub storage_version: Option<u32>,
    pub reason: String,
}

/// Per-storage-version summary of objects rewritten (or, in dry-run, that would be rewritten).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct VersionSummary {
    pub by_kind: BTreeMap<String, u64>,
    pub objects: Vec<ObjectEntry>,
}

/// Structured outcome of [`sweep_bucket`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub dry_run: bool,
    pub storage_from: u32,
    pub storage_to: u32,
    pub target_format: u32,
    pub storage_versions_before: BTreeSet<u32>,
    pub storage_versions_after: BTreeSet<u32>,
    pub storage_versions_shrunk: bool,
    pub objects_scanned: u64,
    pub objects_current: u64,
    pub objects_rewritten: u64,
    pub by_storage_version: BTreeMap<u32, VersionSummary>,
    pub failed: Vec<FailedObject>,
    pub unknown_keys: Vec<String>,
}

impl Report {
    fn record_rewritten(&mut self, key: String, kind: &str, format: u32, storage_version: u32) {
        self.objects_rewritten += 1;
        let summary = self.by_storage_version.entry(storage_version).or_default();
        *summary.by_kind.entry(kind.to_owned()).or_default() += 1;
        summary.objects.push(ObjectEntry { key, kind: kind.to_owned(), format, storage_version });
    }

    fn record_failed(
        &mut self,
        key: String,
        kind: &str,
        format: Option<u32>,
        storage_version: Option<u32>,
        reason: impl Into<String>,
    ) {
        self.failed.push(FailedObject {
            key,
            kind: kind.to_owned(),
            format,
            storage_version,
            reason: reason.into(),
        });
    }

    fn sort_deterministic(&mut self) {
        for summary in self.by_storage_version.values_mut() {
            summary.objects.sort_by(|a, b| a.key.cmp(&b.key));
        }
        self.failed.sort_by(|a, b| a.key.cmp(&b.key));
        self.unknown_keys.sort();
    }
}

/// Unwrapped DEKs collected across live cells (own and inherited) during a sweep, scoped per cell
/// via [`CellKeyView`].
#[derive(Default)]
struct SweepKeyMap {
    deks: HashMap<KeyId, Arc<Secret>>,
}

impl SweepKeyMap {
    fn view(&self, cell: u64) -> CellKeyView<'_> {
        CellKeyView { deks: &self.deks, cell }
    }

    fn get_dek(&self, id: KeyId) -> Option<&Arc<Secret>> {
        self.deks.get(&id)
    }

    fn has_cell(&self, cell: u64) -> bool {
        self.deks.keys().any(|id| id.cell == cell)
    }
}

struct CellKeyView<'a> {
    deks: &'a HashMap<KeyId, Arc<Secret>>,
    cell: u64,
}

impl FrameKeys for CellKeyView<'_> {
    fn dek(&self, id: KeyId) -> Option<&Secret> {
        (id.cell == self.cell).then(|| self.deks.get(&id).map(|s| &**s)).flatten()
    }

    fn encrypted(&self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug)]
enum FramedKind {
    Segment,
    Extent,
    Checkpoint,
    Evidence,
}

impl FramedKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Segment => "segment",
            Self::Extent => "extent",
            Self::Checkpoint => "checkpoint",
            Self::Evidence => "evidence",
        }
    }
}

#[derive(Clone, Debug)]
struct FramedItem {
    key: String,
    cell: CellId,
    kind: FramedKind,
    meta_version: Version,
}

#[derive(Clone, Debug)]
struct SimpleMetaItem {
    key: String,
    kind: SimpleMetaKind,
}

#[derive(Clone, Copy, Debug)]
enum SimpleMetaKind {
    ObjectId,
    WalLoss([u8; 16]),
    State { cell: CellId, epoch: u64, n: u64 },
    CollectorLease { cell: CellId },
    Reference { name: &'static str },
    Retired,
    Mirror,
}

impl SimpleMetaKind {
    const fn name(self) -> &'static str {
        match self {
            Self::ObjectId => "objectid",
            Self::WalLoss(_) => "wal-loss",
            Self::State { .. } => "state",
            Self::CollectorLease { .. } => "gc-lease",
            Self::Reference { name } => name,
            Self::Retired => "retired",
            Self::Mirror => "mirror",
        }
    }
}

enum ObjectOutcome {
    Current(String, Version),
    Rewritten {
        key: String,
        kind: &'static str,
        format: u32,
        storage_version: u32,
        new_version: Option<Version>,
    },
    Gone,
    Failed(FailedObject),
}

enum HeadOutcome {
    Current {
        cell: CellId,
        key: String,
        version: Version,
        record: Record,
    },
    Rewritten {
        cell: CellId,
        key: String,
        old_format: u32,
        old_storage: u32,
        new_version: Option<Version>,
        record: Record,
        created_state: Option<(String, Version)>,
    },
    Gone,
    Failed {
        cell: CellId,
        record: Option<Record>,
        failed: FailedObject,
    },
}

/// Sweeps every object in `bucket`, rewriting any object stored below `CURRENT_STORAGE` to the
/// current format and (once zero old objects remain) shrinking `metadata.json`'s
/// `storage_versions`.
///
/// `kms` is required only in non-dry-run mode when framed data objects (segments, own extents,
/// checkpoints, or read evidence) are found below the target format; metadata-only buckets and
/// dry runs need no KMS.
pub async fn sweep_bucket(
    bucket: &impl Bucket,
    kms: Option<&Arc<CachingKms>>,
    options: Options,
) -> Result<Report, Error> {
    let concurrency = options.concurrency.max(1);
    let target_format = layout::format_for_storage(CURRENT_STORAGE)?;

    // 0. Inspect current bucket gates without modifying anything (refuses buckets > CURRENT_STORAGE).
    let initial = gates::inspect_for_upgrade(bucket).await?;
    let mut report = Report {
        dry_run: options.dry_run,
        storage_from: initial.storage,
        storage_to: CURRENT_STORAGE,
        target_format,
        storage_versions_before: initial.storage_versions.clone(),
        storage_versions_after: initial.storage_versions.clone(),
        ..Report::default()
    };

    if initial.empty {
        return Ok(report);
    }

    // 1. In live mode, ratchet `metadata.json` to `CURRENT_STORAGE` FIRST so live daemons
    //    immediately switch to writing the current format.
    if !options.dry_run {
        let ratcheted = gates::ratchet_for_upgrade(bucket).await?;
        bucket.ratchet().advance(ratcheted.to)?;
        report.storage_from = ratcheted.from.storage;
        report.storage_to = ratcheted.to.storage;
        if let Some(meta) = gates::metadata(bucket).await? {
            report.storage_versions_after = meta.storage_versions;
        }
    }

    let mut verified_current: HashMap<String, Version> = HashMap::new();
    let mut known_records: HashMap<CellId, Record> = HashMap::new();
    let mut sweep_keys = SweepKeyMap::default();
    let mut unwrapped_cells: BTreeSet<CellId> = BTreeSet::new();
    let mut unwrap_errors: HashMap<CellId, String> = HashMap::new();

    // Main pass (round 0), plus up to VERIFY_ROUNDS post-sweep verification passes in live mode
    // checking only newly appeared or changed object versions. When `settle_wait > 0`, we wait
    // before each verification round after ratcheting or rewriting so live daemons' ~20 s gates
    // poller observes `CURRENT_STORAGE` before we verify zero old-format objects continue landing.
    let max_rounds = if options.dry_run || !options.shrink { 1 } else { 1 + VERIFY_ROUNDS };
    for round in 0..max_rounds {
        let listed = bucket::list(bucket, "").await?;
        let mut pending: Vec<Meta> = Vec::new();
        for meta in listed {
            if round > 0 && verified_current.get(&meta.key) == Some(&meta.version) {
                continue;
            }
            pending.push(meta);
        }

        if round > 0 && pending.is_empty() {
            break;
        }

        let prev_rewritten = report.objects_rewritten;
        run_pass(
            bucket,
            kms,
            options,
            concurrency,
            target_format,
            round == 0,
            initial.storage,
            pending,
            &mut verified_current,
            &mut known_records,
            &mut sweep_keys,
            &mut unwrapped_cells,
            &mut unwrap_errors,
            &mut report,
        )
        .await?;

        if options.dry_run || !options.shrink {
            break;
        }
        // If anything failed or unknown objects exist, don't loop further.
        if !report.failed.is_empty() || !report.unknown_keys.is_empty() {
            break;
        }
        // On round 0: only skip the settle + verification pass if `storage_versions` already
        // contains nothing older than `CURRENT_STORAGE` (nothing to shrink) and we neither
        // ratcheted nor rewrote anything. A bucket ratcheted earlier whose `storage_versions`
        // still lists older versions MUST still settle and verify before shrinking.
        let has_old_versions = report.storage_versions_before.iter().any(|&v| v < CURRENT_STORAGE);
        if round == 0
            && report.storage_from == CURRENT_STORAGE
            && report.objects_rewritten == 0
            && !has_old_versions
        {
            break;
        }
        // On verification rounds: stop once a post-settle verification listing finds zero new old
        // objects.
        if round > 0 && report.objects_rewritten == prev_rewritten {
            break;
        }
        // If the final verification round STILL saw newly written old objects, an older-build
        // daemon is actively writing to the bucket: fail safe and do not shrink storage_versions.
        if round + 1 == max_rounds && report.objects_rewritten > prev_rewritten {
            report.record_failed(
                layout::METADATA.to_owned(),
                "metadata",
                None,
                None,
                "old-version objects kept appearing during verification passes; an older daemon \
                 may still be writing to this bucket",
            );
            break;
        }
        if !options.settle_wait.is_zero() {
            tokio::time::sleep(options.settle_wait).await;
        }
    }

    // Compute which old storage versions must be retained in `metadata.json`.
    let keep = compute_must_keep_versions(&report);
    if options.dry_run {
        match keep {
            None => {
                // Unknown objects or unversioned failures prevent shrinking.
                report.storage_versions_after = report.storage_versions_before.clone();
                report.storage_versions_shrunk = false;
            }
            Some(must_keep) => {
                let mut predicted: BTreeSet<u32> = report
                    .storage_versions_before
                    .iter()
                    .copied()
                    .filter(|v| *v == CURRENT_STORAGE || must_keep.contains(v))
                    .collect();
                predicted.insert(CURRENT_STORAGE);
                report.storage_versions_shrunk =
                    options.shrink && predicted != report.storage_versions_before;
                report.storage_versions_after =
                    if options.shrink { predicted } else { report.storage_versions_before.clone() };
            }
        }
    } else if options.shrink
        && let Some(must_keep) = keep
    {
        let (after, shrunk) = gates::shrink_storage_versions(bucket, &must_keep).await?;
        report.storage_versions_after = after;
        report.storage_versions_shrunk = shrunk;
    }

    report.sort_deterministic();
    Ok(report)
}

/// Computes the set of old storage versions that MUST stay in `metadata.json`, or `None` if
/// `storage_versions` cannot be safely shrunk at all (e.g. unknown keys or uninspected failures).
fn compute_must_keep_versions(report: &Report) -> Option<BTreeSet<u32>> {
    if !report.unknown_keys.is_empty() {
        return None;
    }
    let mut keep = BTreeSet::from([CURRENT_STORAGE]);
    for failed in &report.failed {
        match (failed.kind.as_str(), failed.format, failed.storage_version) {
            ("wal-loss", Some(1), _) => keep.extend(WAL_LOSS_V1_STORAGES.iter().copied()),
            (_, Some(fmt), _) => {
                let versions = storage_versions_for_layout(fmt);
                if versions.is_empty() {
                    return None;
                }
                keep.extend(versions.iter().copied());
            }
            (_, None, Some(sv)) => {
                keep.insert(sv);
            }
            (_, None, None) => return None,
        }
    }
    Some(keep)
}

#[allow(clippy::too_many_arguments)]
async fn run_pass(
    bucket: &impl Bucket,
    kms: Option<&Arc<CachingKms>>,
    options: Options,
    concurrency: usize,
    target_format: u32,
    first_round: bool,
    initial_storage: u32,
    pending: Vec<Meta>,
    verified_current: &mut HashMap<String, Version>,
    known_records: &mut HashMap<CellId, Record>,
    sweep_keys: &mut SweepKeyMap,
    unwrapped_cells: &mut BTreeSet<CellId>,
    unwrap_errors: &mut HashMap<CellId, String>,
    report: &mut Report,
) -> Result<(), Error> {
    let mut identity_meta: Option<Meta> = None;
    let mut buckets_meta: Option<Meta> = None;
    let mut formats_meta: Option<Meta> = None;
    let mut events_meta: Option<Meta> = None;
    let mut kek_metas: Vec<(u64, Meta)> = Vec::new();
    let mut head_metas: Vec<(CellId, Meta)> = Vec::new();
    let mut simple_items: Vec<SimpleMetaItem> = Vec::new();
    let mut framed_items: Vec<FramedItem> = Vec::new();

    for meta in pending {
        if first_round {
            report.objects_scanned += 1;
        }
        let key = meta.key.as_str();
        if key == layout::METADATA {
            verified_current.insert(meta.key, meta.version);
            if first_round {
                report.objects_current += 1;
            }
            continue;
        }
        if key == layout::FORMATS {
            formats_meta = Some(meta);
            continue;
        }
        if key == layout::EVENTS {
            events_meta = Some(meta);
            continue;
        }
        if bucket::probe(key) {
            // Ephemeral conditional-write capability probe (`probe/<nonce>`, reaped by
            // `bucket::reap_probes`), never storage-versioned.
            verified_current.insert(meta.key, meta.version);
            if first_round {
                report.objects_current += 1;
            }
            continue;
        }
        if let Some(uuid) = wal_loss::uuid_of(key) {
            simple_items
                .push(SimpleMetaItem { key: meta.key, kind: SimpleMetaKind::WalLoss(uuid) });
            continue;
        }
        match layout::kind(key) {
            Kind::Identity => identity_meta = Some(meta),
            Kind::Buckets => buckets_meta = Some(meta),
            Kind::ObjectIds { .. } => {
                simple_items.push(SimpleMetaItem { key: meta.key, kind: SimpleMetaKind::ObjectId })
            }
            Kind::Kek { tenant } => kek_metas.push((tenant, meta)),
            Kind::Ephemeral { .. } | Kind::EphemeralIndex { .. } | Kind::Decommissioned { .. } => {
                verified_current.insert(meta.key, meta.version);
                if first_round {
                    report.objects_current += 1;
                }
            }
            Kind::Head { cell } => head_metas.push((cell, meta)),
            Kind::State { cell, epoch, n } => simple_items.push(SimpleMetaItem {
                key: meta.key,
                kind: SimpleMetaKind::State { cell, epoch, n },
            }),
            Kind::CollectorLease { cell } => simple_items.push(SimpleMetaItem {
                key: meta.key,
                kind: SimpleMetaKind::CollectorLease { cell },
            }),
            kind @ (Kind::Reference { .. }
            | Kind::Pin { .. }
            | Kind::Hold { .. }
            | Kind::ReaderPin { .. }) => simple_items.push(SimpleMetaItem {
                key: meta.key,
                kind: SimpleMetaKind::Reference { name: kind.name() },
            }),
            Kind::Retired { .. } => {
                simple_items.push(SimpleMetaItem { key: meta.key, kind: SimpleMetaKind::Retired })
            }
            Kind::Mirror { .. } => {
                simple_items.push(SimpleMetaItem { key: meta.key, kind: SimpleMetaKind::Mirror })
            }
            Kind::Segment { cell, .. } => framed_items.push(FramedItem {
                key: meta.key,
                cell,
                kind: FramedKind::Segment,
                meta_version: meta.version,
            }),
            Kind::Extent { cell, .. } => framed_items.push(FramedItem {
                key: meta.key,
                cell,
                kind: FramedKind::Extent,
                meta_version: meta.version,
            }),
            Kind::Checkpoint { cell, .. } => framed_items.push(FramedItem {
                key: meta.key,
                cell,
                kind: FramedKind::Checkpoint,
                meta_version: meta.version,
            }),
            Kind::Evidence { parent, .. } => framed_items.push(FramedItem {
                key: meta.key,
                cell: parent,
                kind: FramedKind::Evidence,
                meta_version: meta.version,
            }),
            Kind::Former { format, .. } => {
                report.record_failed(
                    meta.key,
                    "former",
                    Some(format),
                    None,
                    format!("unsupported pre-v29 bucket layout object (format {format})"),
                );
            }
            Kind::Wal { .. } | Kind::SharedWal { .. } | Kind::Made { .. } => {
                report.record_failed(
                    meta.key,
                    "fast-wal",
                    None,
                    None,
                    "retired fast WAL object remains in bucket",
                );
            }
            Kind::Unknown => {
                report.unknown_keys.push(meta.key);
            }
        }
    }

    // Step 2a: Check `formats` (already moved in Step 1 in live mode; report v1 in dry-run).
    if let Some(meta) = formats_meta {
        if let Some(obj) = bucket::get(bucket, &meta.key).await? {
            match formats::Gates::decode_versioned(&obj.bytes) {
                Ok((_, version)) if version >= formats::gates::MOVED => {
                    verified_current.insert(meta.key, obj.meta.version);
                    if first_round {
                        report.objects_current += 1;
                    }
                }
                Ok((_, version)) => {
                    // In dry-run, `formats` v1 would be moved to v2 + `metadata.json`.
                    report.record_rewritten(meta.key, "formats", version, initial_storage);
                }
                Err(err) => {
                    report.record_failed(meta.key, "formats", None, None, err.to_string());
                }
            }
        }
    }

    // Step 2b: Verify `events` and `tenants/<T>/kek` objects are valid current-version objects.
    if let Some(meta) = events_meta {
        if let Some(obj) = bucket::get(bucket, &meta.key).await? {
            match events::decode(&obj.bytes) {
                Ok(_) => {
                    verified_current.insert(meta.key, obj.meta.version);
                    if first_round {
                        report.objects_current += 1;
                    }
                }
                Err(err) => {
                    report.record_failed(meta.key, "events", None, None, err.to_string());
                }
            }
        }
    }
    let kek_results: Vec<ObjectOutcome> = stream::iter(kek_metas)
        .map(|(tenant, meta)| async move {
            let Some(obj) = bucket::get(bucket, &meta.key).await? else {
                return Ok::<_, Error>(ObjectOutcome::Gone);
            };
            match extent_keys::kms::bucket::KekObject::decode(tenant, &obj.bytes) {
                Ok(_) => Ok(ObjectOutcome::Current(meta.key, obj.meta.version)),
                Err(err) => Ok(ObjectOutcome::Failed(FailedObject {
                    key: meta.key,
                    kind: "kek".to_owned(),
                    format: None,
                    storage_version: None,
                    reason: err.to_string(),
                })),
            }
        })
        .buffer_unordered(concurrency)
        .try_collect()
        .await?;
    for outcome in kek_results {
        apply_object_outcome(outcome, first_round, verified_current, report);
    }

    // Step 3: Rewrite root `identity` and `buckets` BEFORE any KMS calls (`BucketKms` reads
    // `identity::get`, which requires format >= 39).
    if identity_meta.is_some() {
        let outcome = sweep_identity(bucket, target_format, options.dry_run).await?;
        apply_object_outcome(outcome, first_round, verified_current, report);
    }
    if buckets_meta.is_some() {
        let outcome = sweep_registry(bucket, target_format, options.dry_run).await?;
        apply_object_outcome(outcome, first_round, verified_current, report);
    }

    // Step 4 (Pass A): Sweep all `<C>head` objects first so every cell's head is at current
    // format (and every parent head is readable by `keys::ring` and `paths_from` is settled).
    let head_results: Vec<HeadOutcome> = stream::iter(head_metas)
        .map(|(cell, _)| sweep_head(bucket, cell, target_format, options.dry_run))
        .buffer_unordered(concurrency)
        .try_collect()
        .await?;
    for outcome in head_results {
        match outcome {
            HeadOutcome::Current { cell, key, version, record } => {
                verified_current.insert(key, version);
                known_records.insert(cell, record);
                if first_round {
                    report.objects_current += 1;
                }
            }
            HeadOutcome::Rewritten {
                cell,
                key,
                old_format,
                old_storage,
                new_version,
                record,
                created_state,
            } => {
                if let Some(ver) = new_version {
                    verified_current.insert(key.clone(), ver);
                }
                if let Some((state_key, state_ver)) = created_state {
                    verified_current.insert(state_key, state_ver);
                }
                known_records.insert(cell, record);
                report.record_rewritten(key, "head", old_format, old_storage);
            }
            HeadOutcome::Gone => {}
            HeadOutcome::Failed { cell, record, failed } => {
                if let Some(rec) = record {
                    known_records.insert(cell, rec);
                }
                report.failed.push(failed);
            }
        }
    }

    // Step 5: Inspect framed objects via tail suffix reads first (zero full GETs or KMS calls for
    // already-current objects).
    let inspected: Vec<FramedInspect> = stream::iter(framed_items)
        .map(|item| inspect_framed_tail(bucket, item, target_format))
        .buffer_unordered(concurrency)
        .try_collect()
        .await?;

    let mut framed_to_rewrite: Vec<(FramedItem, u32)> = Vec::new();
    for res in inspected {
        match res {
            FramedInspect::Current(key, version) => {
                verified_current.insert(key, version);
                if first_round {
                    report.objects_current += 1;
                }
            }
            FramedInspect::NeedsRewrite(item, old_format) => {
                let Some(sv) = storage_for_layout(old_format) else {
                    report.record_failed(
                        item.key,
                        item.kind.name(),
                        Some(old_format),
                        None,
                        format!("unmapped bucket layout format version {old_format}"),
                    );
                    continue;
                };
                if options.dry_run {
                    report.record_rewritten(item.key, item.kind.name(), old_format, sv);
                } else {
                    framed_to_rewrite.push((item, old_format));
                }
            }
            FramedInspect::Gone => {}
            FramedInspect::Failed(failed) => {
                report.failed.push(failed);
            }
        }
    }

    // Rewrite queued framed objects in live mode (using cell DEKs unwrapped via KMS).
    if !framed_to_rewrite.is_empty() {
        let needed_cells: BTreeSet<CellId> =
            framed_to_rewrite.iter().map(|(item, _)| item.cell).collect();
        if let Some(kms) = kms {
            unwrap_needed_cells(
                bucket,
                kms,
                &needed_cells,
                known_records,
                sweep_keys,
                unwrapped_cells,
                unwrap_errors,
            )
            .await?;
        }

        // Rewrite framed objects concurrently with read-only access to `sweep_keys` and
        // `known_records`.
        let sweep_keys_ref: &SweepKeyMap = sweep_keys;
        let known_records_ref: &HashMap<CellId, Record> = known_records;
        let unwrap_errors_ref: &HashMap<CellId, String> = unwrap_errors;
        let kms_configured = kms.is_some();

        let rewrite_results: Vec<ObjectOutcome> = stream::iter(framed_to_rewrite)
            .map(|(item, old_format)| async move {
                if !sweep_keys_ref.has_cell(item.cell.id) {
                    let sv = storage_for_layout(old_format);
                    let reason = if !kms_configured {
                        "KMS required to rewrite framed object (configure CLADEFS_KMS, \
                         CLADEFS_MASTER_KEY*, or --config PATH)"
                            .to_owned()
                    } else if let Some(err) = unwrap_errors_ref.get(&item.cell) {
                        err.clone()
                    } else {
                        format!(
                            "cell {} has no available DEK (cell may be shredded; run `cladefs-gc` \
                             to reap dead shredded cells)",
                            item.cell
                        )
                    };
                    return Ok::<_, Error>(ObjectOutcome::Failed(FailedObject {
                        key: item.key,
                        kind: item.kind.name().to_owned(),
                        format: Some(old_format),
                        storage_version: sv,
                        reason,
                    }));
                }
                let paths = known_records_ref
                    .get(&item.cell)
                    .map_or(Paths::NEW, |r| Paths { from: r.paths_from });
                rewrite_framed_object(bucket, item, paths, sweep_keys_ref, target_format).await
            })
            .buffer_unordered(concurrency)
            .try_collect()
            .await?;

        for outcome in rewrite_results {
            apply_object_outcome(outcome, first_round, verified_current, report);
        }
    }

    // Step 6: Sweep unencrypted metadata (`objectid/*`, `lost-wal-volumes/*`, states, gc/lease,
    // refs, retired, mirrors).
    let meta_results: Vec<ObjectOutcome> = stream::iter(simple_items)
        .map(|item| sweep_simple_meta(bucket, item, target_format, options.dry_run))
        .buffer_unordered(concurrency)
        .try_collect()
        .await?;
    for outcome in meta_results {
        apply_object_outcome(outcome, first_round, verified_current, report);
    }

    Ok(())
}

fn apply_object_outcome(
    outcome: ObjectOutcome,
    first_round: bool,
    verified_current: &mut HashMap<String, Version>,
    report: &mut Report,
) {
    match outcome {
        ObjectOutcome::Current(key, version) => {
            verified_current.insert(key, version);
            if first_round {
                report.objects_current += 1;
            }
        }
        ObjectOutcome::Rewritten { key, kind, format, storage_version, new_version } => {
            if let Some(ver) = new_version {
                verified_current.insert(key.clone(), ver);
            }
            report.record_rewritten(key, kind, format, storage_version);
        }
        ObjectOutcome::Gone => {}
        ObjectOutcome::Failed(failed) => {
            report.failed.push(failed);
        }
    }
}

/// Unwraps DEKs for every cell in `needed_cells`, falling back to `InheritedDek`s from live child
/// cells if a parent cell was shredded while its objects are still referenced by live forks.
async fn unwrap_needed_cells(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    needed_cells: &BTreeSet<CellId>,
    known_records: &HashMap<CellId, Record>,
    sweep_keys: &mut SweepKeyMap,
    unwrapped_cells: &mut BTreeSet<CellId>,
    unwrap_errors: &mut HashMap<CellId, String>,
) -> Result<(), Error> {
    // 1. Try unwrapping each needed cell directly from its own head.
    for &cell in needed_cells {
        if sweep_keys.has_cell(cell.id) || unwrapped_cells.contains(&cell) {
            continue;
        }
        unwrapped_cells.insert(cell);
        let Some(record) = known_records.get(&cell) else {
            unwrap_errors.insert(cell, format!("cell {cell} has no head record"));
            continue;
        };
        if record.shredded {
            unwrap_errors.insert(
                cell,
                format!("cell {cell} is shredded; run `cladefs-gc` to reap its objects"),
            );
            continue;
        }
        if record.deks.is_empty() && record.made.origin().is_none() {
            unwrap_errors.insert(cell, format!("cell {cell} has no DEKs on its head"));
            continue;
        }
        match unwrap_record_ring(bucket, kms, cell, record).await {
            Ok(ring) => {
                ring.export_deks(&mut sweep_keys.deks);
            }
            Err(err) => {
                unwrap_errors.insert(cell, format!("unwrapping keys for cell {cell}: {err}"));
            }
        }
    }

    // 2. For any needed cell STILL missing keys (e.g. shredded parent referenced by live
    //    cross-tenant forks), find live child cells whose `inherited` DEKs include that cell ID.
    let still_missing: BTreeSet<u64> = needed_cells
        .iter()
        .filter(|cell| !sweep_keys.has_cell(cell.id))
        .map(|cell| cell.id)
        .collect();
    if still_missing.is_empty() {
        return Ok(());
    }

    for (&child, record) in known_records {
        if record.shredded || unwrapped_cells.contains(&child) {
            continue;
        }
        if !record.inherited.iter().any(|inh| still_missing.contains(&inh.cell.id)) {
            continue;
        }
        unwrapped_cells.insert(child);
        match unwrap_record_ring(bucket, kms, child, record).await {
            Ok(ring) => ring.export_deks(&mut sweep_keys.deks),
            Err(err) => {
                // Best-effort inherited-key lookup from a live child; if no child provides the
                // parent's DEK, the parent's own unwrap error is reported on its objects.
                log::debug!("cladefs: sweep-storage: inherited key unwrap via {child}: {err}");
            }
        }
    }
    Ok(())
}

async fn unwrap_record_ring(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
    record: &Record,
) -> Result<Arc<keys::Ring>, Error> {
    let head = match Head::joined(cell, record.clone(), None)? {
        Joined::Head(head) => head,
        Joined::Behind => return Err(Error::Corrupt(format!("{cell}: record behind none"))),
    };
    let cell_keys = CellKeys::of(cell, &head, kms.clone());
    keys::ring(bucket, &cell_keys, cell, &head, false).await
}

async fn sweep_identity(
    bucket: &impl Bucket,
    target_format: u32,
    dry_run: bool,
) -> Result<ObjectOutcome, Error> {
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, layout::IDENTITY).await? else {
            return Ok(ObjectOutcome::Gone);
        };
        let mut id = match legacy::decode_identity(&object.bytes) {
            Ok(id) => id,
            Err(err) => {
                let fmt = legacy::leading_format(&object.bytes);
                return Ok(ObjectOutcome::Failed(FailedObject {
                    key: layout::IDENTITY.to_owned(),
                    kind: "identity".to_owned(),
                    format: fmt,
                    storage_version: fmt.and_then(storage_for_layout),
                    reason: err.to_string(),
                }));
            }
        };
        if id.format >= target_format {
            return Ok(ObjectOutcome::Current(layout::IDENTITY.to_owned(), object.meta.version));
        }
        let old_format = id.format;
        let sv = match require_storage_for_layout(layout::IDENTITY, "identity", old_format) {
            Ok(sv) => sv,
            Err(failed) => return Ok(failed),
        };
        if dry_run {
            return Ok(ObjectOutcome::Rewritten {
                key: layout::IDENTITY.to_owned(),
                kind: "identity",
                format: old_format,
                storage_version: sv,
                new_version: None,
            });
        }
        id.format = target_format;
        let bytes = layout::encode(&id);
        identity::parse(&bytes)?;
        match bucket::update(bucket, layout::IDENTITY, bytes, &object.meta.version).await? {
            Updated::Updated(new_ver) => {
                return Ok(ObjectOutcome::Rewritten {
                    key: layout::IDENTITY.to_owned(),
                    kind: "identity",
                    format: old_format,
                    storage_version: sv,
                    new_version: Some(new_ver),
                });
            }
            Updated::Changed => continue,
        }
    }
    Ok(ObjectOutcome::Failed(FailedObject {
        key: layout::IDENTITY.to_owned(),
        kind: "identity".to_owned(),
        format: None,
        storage_version: None,
        reason: "CAS retries exhausted".to_owned(),
    }))
}

async fn sweep_registry(
    bucket: &impl Bucket,
    target_format: u32,
    dry_run: bool,
) -> Result<ObjectOutcome, Error> {
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, layout::BUCKETS).await? else {
            return Ok(ObjectOutcome::Gone);
        };
        let mut reg = match legacy::decode_registry(&object.bytes) {
            Ok(reg) => reg,
            Err(err) => {
                let fmt = legacy::leading_format(&object.bytes);
                return Ok(ObjectOutcome::Failed(FailedObject {
                    key: layout::BUCKETS.to_owned(),
                    kind: "buckets".to_owned(),
                    format: fmt,
                    storage_version: fmt.and_then(storage_for_layout),
                    reason: err.to_string(),
                }));
            }
        };
        if reg.format >= target_format {
            return Ok(ObjectOutcome::Current(layout::BUCKETS.to_owned(), object.meta.version));
        }
        let old_format = reg.format;
        let sv = match require_storage_for_layout(layout::BUCKETS, "buckets", old_format) {
            Ok(sv) => sv,
            Err(failed) => return Ok(failed),
        };
        if dry_run {
            return Ok(ObjectOutcome::Rewritten {
                key: layout::BUCKETS.to_owned(),
                kind: "buckets",
                format: old_format,
                storage_version: sv,
                new_version: None,
            });
        }
        reg.format = target_format;
        let bytes = layout::encode(&reg);
        identity::parse_registry(&bytes)?;
        match bucket::update(bucket, layout::BUCKETS, bytes, &object.meta.version).await? {
            Updated::Updated(new_ver) => {
                return Ok(ObjectOutcome::Rewritten {
                    key: layout::BUCKETS.to_owned(),
                    kind: "buckets",
                    format: old_format,
                    storage_version: sv,
                    new_version: Some(new_ver),
                });
            }
            Updated::Changed => continue,
        }
    }
    Ok(ObjectOutcome::Failed(FailedObject {
        key: layout::BUCKETS.to_owned(),
        kind: "buckets".to_owned(),
        format: None,
        storage_version: None,
        reason: "CAS retries exhausted".to_owned(),
    }))
}

async fn sweep_head(
    bucket: &impl Bucket,
    cell: CellId,
    target_format: u32,
    dry_run: bool,
) -> Result<HeadOutcome, Error> {
    let key = layout::head(cell);
    let mut active_waits = 0usize;
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, &key).await? else {
            return Ok(HeadOutcome::Gone);
        };
        let Some(raw_format) = legacy::leading_format(&object.bytes) else {
            return Ok(HeadOutcome::Failed {
                cell,
                record: None,
                failed: FailedObject {
                    key,
                    kind: "head".to_owned(),
                    format: None,
                    storage_version: None,
                    reason: "head object shorter than 4-byte format tag".to_owned(),
                },
            });
        };

        // Branch 1: Layout 39..=current taking `Record`.
        if raw_format >= layout::FORMAT.oldest {
            let record = match Record::decode(cell, &object.bytes) {
                Ok(record) => record,
                Err(err) => {
                    return Ok(HeadOutcome::Failed {
                        cell,
                        record: None,
                        failed: FailedObject {
                            key,
                            kind: "head".to_owned(),
                            format: Some(raw_format),
                            storage_version: storage_for_layout(raw_format),
                            reason: err.to_string(),
                        },
                    });
                }
            };
            let legacy_old =
                record.legacy.as_ref().map(|l| l.format).filter(|&f| f < target_format);
            if record.format >= target_format && legacy_old.is_none() {
                return Ok(HeadOutcome::Current {
                    cell,
                    key,
                    version: object.meta.version,
                    record,
                });
            }
            let old_format = legacy_old.map_or(record.format, |lf| record.format.min(lf));
            let Some(old_storage) = storage_for_layout(old_format) else {
                return Ok(HeadOutcome::Failed {
                    cell,
                    record: Some(record),
                    failed: FailedObject {
                        key,
                        kind: "head".to_owned(),
                        format: Some(old_format),
                        storage_version: None,
                        reason: format!("unmapped bucket layout format version {old_format}"),
                    },
                });
            };

            if dry_run {
                return Ok(HeadOutcome::Rewritten {
                    cell,
                    key,
                    old_format,
                    old_storage,
                    new_version: None,
                    record,
                    created_state: None,
                });
            }

            // Never touch a head while an atomic handover (`transfer`) or promotion is in flight:
            // `Transfer::check_cell` pins `swaps` and promotion cutover swaps `promoting -> None`.
            if record.transfer.is_some() || record.promoting.is_some() {
                if active_waits < ACTIVE_TRANSITION_RETRIES {
                    active_waits += 1;
                    bucket.pause(active_waits as u32).await;
                    continue;
                }
                return Ok(HeadOutcome::Failed {
                    cell,
                    record: Some(record),
                    failed: FailedObject {
                        key,
                        kind: "head".to_owned(),
                        format: Some(old_format),
                        storage_version: Some(old_storage),
                        reason: "active transfer or promotion in progress; re-run once settled"
                            .to_owned(),
                    },
                });
            }

            let Some(swaps) = record.swaps.checked_add(1).filter(|&s| s < u64::MAX) else {
                return Ok(HeadOutcome::Failed {
                    cell,
                    record: Some(record),
                    failed: FailedObject {
                        key,
                        kind: "head".to_owned(),
                        format: Some(old_format),
                        storage_version: Some(old_storage),
                        reason: "head swaps counter exhausted".to_owned(),
                    },
                });
            };
            let upgraded = Record {
                format: target_format,
                swaps,
                legacy: record.legacy.clone().map(|mut l| {
                    l.format = target_format;
                    l
                }),
                ..record.clone()
            };
            let (_, bytes) = match upgraded.encode_for_storage(CURRENT_STORAGE) {
                Ok(encoded) => encoded,
                Err(err) => {
                    return Ok(HeadOutcome::Failed {
                        cell,
                        record: Some(record),
                        failed: FailedObject {
                            key,
                            kind: "head".to_owned(),
                            format: Some(old_format),
                            storage_version: Some(old_storage),
                            reason: err.to_string(),
                        },
                    });
                }
            };
            Record::decode(cell, &bytes)?;
            match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
                Updated::Updated(new_ver) => {
                    return Ok(HeadOutcome::Rewritten {
                        cell,
                        key,
                        old_format,
                        old_storage,
                        new_version: Some(new_ver),
                        record: upgraded,
                        created_state: None,
                    });
                }
                Updated::Changed => continue,
            }
        }

        // Branch 2: Pre-39 legacy `Head` (layouts 31..=38).
        let decoded = match legacy::decode_head(cell, &object.bytes) {
            Ok(decoded) => decoded,
            Err(err) => {
                return Ok(HeadOutcome::Failed {
                    cell,
                    record: None,
                    failed: FailedObject {
                        key,
                        kind: "head".to_owned(),
                        format: Some(raw_format),
                        storage_version: storage_for_layout(raw_format),
                        reason: err.to_string(),
                    },
                });
            }
        };
        let legacy::DecodedHead { head, has_peer_replication } = decoded;
        let old_format = head.format;
        let Some(old_storage) = storage_for_layout(old_format) else {
            return Ok(HeadOutcome::Failed {
                cell,
                record: None,
                failed: FailedObject {
                    key,
                    kind: "head".to_owned(),
                    format: Some(old_format),
                    storage_version: None,
                    reason: format!("unmapped bucket layout format version {old_format}"),
                },
            });
        };
        if !head.deleted() && has_peer_replication {
            return Ok(HeadOutcome::Failed {
                cell,
                record: None,
                failed: FailedObject {
                    key,
                    kind: "head".to_owned(),
                    format: Some(old_format),
                    storage_version: Some(old_storage),
                    reason: "cell head names retired peer replication (doc-21); refusing to drop \
                             replication guard because acknowledged commits may exist only on peers"
                        .to_owned(),
                },
            });
        }
        let Some(swaps) = head.swaps.checked_add(1).filter(|&s| s < u64::MAX) else {
            return Ok(HeadOutcome::Failed {
                cell,
                record: None,
                failed: FailedObject {
                    key,
                    kind: "head".to_owned(),
                    format: Some(old_format),
                    storage_version: Some(old_storage),
                    reason: "head swaps counter exhausted".to_owned(),
                },
            });
        };

        if head.deleted() {
            let record = Record {
                format: target_format,
                owner: head.owner,
                made: head.made,
                kind: head.kind,
                keks: head.keks.clone(),
                shredded: head.shredded,
                deks: head.deks.clone(),
                inherited: head.inherited.clone(),
                epoch: Head::FINAL,
                holder: head.holder,
                token: u64::MAX,
                swaps,
                promoting: None,
                opened: None,
                legacy: None,
                // Pre-39 epochs keep their flat keys so standing forks continue reading them.
                paths_from: Head::FINAL - 2,
                origin_paths_from: None,
                level: None,
                wal: None,
                transfer: None,
                ephemeral_owner: None,
                wal_peer: None,
            };
            let (_, bytes) = record.encode_for_storage(CURRENT_STORAGE)?;
            Record::decode(cell, &bytes)?;
            if dry_run {
                return Ok(HeadOutcome::Rewritten {
                    cell,
                    key,
                    old_format,
                    old_storage,
                    new_version: None,
                    record,
                    created_state: None,
                });
            }
            match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
                Updated::Updated(new_ver) => {
                    return Ok(HeadOutcome::Rewritten {
                        cell,
                        key,
                        old_format,
                        old_storage,
                        new_version: Some(new_ver),
                        record,
                        created_state: None,
                    });
                }
                Updated::Changed => continue,
            }
        }

        if head.epoch == 0 {
            if head.end != 0
                || !head.runs.is_empty()
                || !head.versions.is_empty()
                || head.checkpoint.is_some()
            {
                return Ok(HeadOutcome::Failed {
                    cell,
                    record: None,
                    failed: FailedObject {
                        key,
                        kind: "head".to_owned(),
                        format: Some(old_format),
                        storage_version: Some(old_storage),
                        reason: format!(
                            "unclaimed pre-39 head carries non-empty state (end {})",
                            head.end
                        ),
                    },
                });
            }
            let record = Record {
                format: target_format,
                owner: head.owner,
                made: head.made,
                kind: head.kind,
                keks: head.keks.clone(),
                shredded: head.shredded,
                deks: head.deks.clone(),
                inherited: head.inherited.clone(),
                epoch: 0,
                holder: head.holder,
                token: head.token,
                swaps,
                promoting: head.promoting,
                opened: None,
                legacy: None,
                paths_from: 1,
                origin_paths_from: None,
                level: None,
                wal: None,
                transfer: None,
                ephemeral_owner: None,
                wal_peer: None,
            };
            let (_, bytes) = record.encode_for_storage(CURRENT_STORAGE)?;
            Record::decode(cell, &bytes)?;
            if dry_run {
                return Ok(HeadOutcome::Rewritten {
                    cell,
                    key,
                    old_format,
                    old_storage,
                    new_version: None,
                    record,
                    created_state: None,
                });
            }
            match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
                Updated::Updated(new_ver) => {
                    return Ok(HeadOutcome::Rewritten {
                        cell,
                        key,
                        old_format,
                        old_storage,
                        new_version: Some(new_ver),
                        record,
                        created_state: None,
                    });
                }
                Updated::Changed => continue,
            }
        }

        // Claimed pre-39 cell (`0 < head.epoch < Head::FINAL`):
        // 1. CAS `<C>head` to `next_epoch = head.epoch + 1`, carrying `legacy` (at current format)
        //    and setting `paths_from = next_epoch` so pre-39 epochs keep their flat keys.
        // 2. Create `<C>e/<next_epoch>/state/0` carrying the exact pre-39 progress so the cell is
        //    immediately `trusted` (`mid_take == false`).
        // 3. GET `<C>head` to verify our taking per doc-33.
        let Some(next_epoch) = head.epoch.checked_add(1).filter(|&e| e < Head::FINAL - 1) else {
            return Ok(HeadOutcome::Failed {
                cell,
                record: None,
                failed: FailedObject {
                    key,
                    kind: "head".to_owned(),
                    format: Some(old_format),
                    storage_version: Some(old_storage),
                    reason: "head epoch exhausted".to_owned(),
                },
            });
        };
        let mut holder = bucket.random_u64();
        if holder == 0 || holder == head.holder {
            holder = head.holder.wrapping_add(1).max(1);
        }
        let legacy_state = EpochState::of(&head, head.epoch, 0);
        let record = Record {
            format: target_format,
            owner: head.owner,
            made: head.made,
            kind: head.kind,
            keks: head.keks.clone(),
            shredded: head.shredded,
            deks: head.deks.clone(),
            inherited: head.inherited.clone(),
            epoch: next_epoch,
            holder,
            token: head.token,
            swaps,
            promoting: head.promoting,
            opened: None,
            legacy: Some(legacy_state),
            paths_from: next_epoch,
            origin_paths_from: None,
            level: None,
            wal: None,
            transfer: None,
            ephemeral_owner: None,
            wal_peer: None,
        };
        let open_state = EpochState::of(&head, next_epoch, 0);
        let (_, rec_bytes) = record.encode_for_storage(CURRENT_STORAGE)?;
        let (_, state_bytes) = open_state.encode_for_storage(CURRENT_STORAGE)?;
        Record::decode(cell, &rec_bytes)?;
        EpochState::decode(cell, next_epoch, 0, &state_bytes)?;

        if dry_run {
            return Ok(HeadOutcome::Rewritten {
                cell,
                key,
                old_format,
                old_storage,
                new_version: None,
                record,
                created_state: None,
            });
        }

        let new_ver = match bucket::update(bucket, &key, rec_bytes, &object.meta.version).await? {
            Updated::Updated(v) => v,
            Updated::Changed => continue,
        };
        let state_key = layout::state(cell, next_epoch, 0);
        let created_state = match bucket::create(bucket, &state_key, state_bytes).await? {
            bucket::Created::Created(ver) => Some((state_key, ver)),
            bucket::Created::Exists(existing) => Some((state_key, existing.meta.version)),
        };
        // Verify the taking record after writing `state/0` per doc-33.
        drop(bucket::get(bucket, &key).await?);

        return Ok(HeadOutcome::Rewritten {
            cell,
            key,
            old_format,
            old_storage,
            new_version: Some(new_ver),
            record,
            created_state,
        });
    }

    Ok(HeadOutcome::Failed {
        cell,
        record: None,
        failed: FailedObject {
            key,
            kind: "head".to_owned(),
            format: None,
            storage_version: None,
            reason: "CAS retries exhausted".to_owned(),
        },
    })
}

enum FramedInspect {
    Current(String, Version),
    NeedsRewrite(FramedItem, u32),
    Gone,
    Failed(FailedObject),
}

async fn inspect_framed_tail(
    bucket: &impl Bucket,
    item: FramedItem,
    target_format: u32,
) -> Result<FramedInspect, Error> {
    let tail = match object::tail(bucket, &item.key).await {
        Ok(Some(tail)) => tail,
        Ok(None) => return Ok(FramedInspect::Gone),
        Err(err) => {
            return Ok(FramedInspect::Failed(FailedObject {
                key: item.key,
                kind: item.kind.name().to_owned(),
                format: None,
                storage_version: None,
                reason: err.to_string(),
            }));
        }
    };
    let footer = tail.footer();
    let inspected = match item.kind {
        FramedKind::Segment => {
            extent_frame::segment::Footer::decode(footer, layout::DATA_FOOTER_FORMAT)
                .map_err(Error::from)
                .and_then(|_| {
                    legacy::leading_format(footer)
                        .ok_or_else(|| Error::Corrupt("segment footer missing version".into()))
                })
        }
        FramedKind::Extent => layout::decode_own_extent_footer(footer).and_then(|_| {
            legacy::leading_format(footer)
                .ok_or_else(|| Error::Corrupt("own extent footer missing version".into()))
        }),
        FramedKind::Evidence => evidence::Footer::decode(footer).map(|ef| ef.format),
        FramedKind::Checkpoint => checkpoint::Table::decode(footer).and_then(|table| {
            let table_fmt = legacy::leading_format(footer)
                .ok_or_else(|| Error::Corrupt("checkpoint table footer missing version".into()))?;
            let (tf, _) = table.into_parts();
            let state_fmt = legacy::leading_format(&tf.rest)
                .ok_or_else(|| Error::Corrupt("checkpoint state missing version".into()))?;
            Ok(table_fmt.min(state_fmt))
        }),
    };
    match inspected {
        Ok(fmt) if fmt >= target_format => Ok(FramedInspect::Current(item.key, item.meta_version)),
        Ok(fmt) => Ok(FramedInspect::NeedsRewrite(item, fmt)),
        Err(err) => {
            let fmt = legacy::leading_format(footer);
            Ok(FramedInspect::Failed(FailedObject {
                key: item.key,
                kind: item.kind.name().to_owned(),
                format: fmt,
                storage_version: fmt.and_then(storage_for_layout),
                reason: err.to_string(),
            }))
        }
    }
}

async fn rewrite_framed_object(
    bucket: &impl Bucket,
    item: FramedItem,
    paths: Paths,
    sweep_keys: &SweepKeyMap,
    target_format: u32,
) -> Result<ObjectOutcome, Error> {
    let cell_keys = sweep_keys.view(item.cell.id);
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, &item.key).await? else {
            return Ok(ObjectOutcome::Gone);
        };
        let rewritten = match item.kind {
            FramedKind::Segment => rewrite_segment_bytes(&object.bytes, &cell_keys, target_format),
            FramedKind::Extent => rewrite_extent_bytes(&object.bytes, &cell_keys, target_format),
            FramedKind::Evidence => {
                rewrite_evidence_bytes(&object.bytes, &cell_keys, target_format)
            }
            FramedKind::Checkpoint => rewrite_checkpoint_bytes(
                &object.bytes,
                paths,
                sweep_keys,
                &cell_keys,
                target_format,
            ),
        };
        let (old_format, new_bytes) = match rewritten {
            Ok(None) => return Ok(ObjectOutcome::Current(item.key, object.meta.version)),
            Ok(Some(pair)) => pair,
            Err((fmt, err)) => {
                return Ok(ObjectOutcome::Failed(FailedObject {
                    key: item.key,
                    kind: item.kind.name().to_owned(),
                    format: fmt,
                    storage_version: fmt.and_then(storage_for_layout),
                    reason: err.to_string(),
                }));
            }
        };
        let sv = match require_storage_for_layout(&item.key, item.kind.name(), old_format) {
            Ok(sv) => sv,
            Err(failed) => return Ok(failed),
        };
        match bucket::update(bucket, &item.key, new_bytes, &object.meta.version).await? {
            Updated::Updated(new_ver) => {
                return Ok(ObjectOutcome::Rewritten {
                    key: item.key,
                    kind: item.kind.name(),
                    format: old_format,
                    storage_version: sv,
                    new_version: Some(new_ver),
                });
            }
            Updated::Changed => continue,
        }
    }
    Ok(ObjectOutcome::Failed(FailedObject {
        key: item.key,
        kind: item.kind.name().to_owned(),
        format: None,
        storage_version: None,
        reason: "CAS retries exhausted".to_owned(),
    }))
}

fn rewrite_segment_bytes(
    bytes: &[u8],
    keys: &CellKeyView<'_>,
    target_format: u32,
) -> Result<Option<(u32, Vec<u8>)>, (Option<u32>, Error)> {
    let footer_bytes = extent_frame::footer(bytes, keys).map_err(|e| (None, Error::from(e)))?;
    let old_format = legacy::leading_format(footer_bytes)
        .ok_or_else(|| (None, Error::Corrupt("segment footer missing version".into())))?;
    if old_format >= target_format {
        return Ok(None);
    }
    let footer = extent_frame::segment::Footer::decode(footer_bytes, layout::DATA_FOOTER_FORMAT)
        .map_err(|e| (Some(old_format), Error::from(e)))?;
    let new_footer = layout::encode_segment_footer_as(&footer, target_format);
    let restamped = extent_frame::restamp(bytes, &new_footer, keys)
        .map_err(|e| (Some(old_format), Error::from(e)))?;
    // Self-check under the cell's keys before writing.
    let check_footer =
        extent_frame::footer(&restamped, keys).map_err(|e| (Some(old_format), Error::from(e)))?;
    let checked = extent_frame::segment::Footer::decode(check_footer, layout::DATA_FOOTER_FORMAT)
        .map_err(|e| (Some(old_format), Error::from(e)))?;
    if checked != footer || legacy::leading_format(check_footer) != Some(target_format) {
        return Err((
            Some(old_format),
            Error::Corrupt("restamped segment footer failed round-trip check".into()),
        ));
    }
    Ok(Some((old_format, restamped)))
}

fn rewrite_extent_bytes(
    bytes: &[u8],
    keys: &CellKeyView<'_>,
    target_format: u32,
) -> Result<Option<(u32, Vec<u8>)>, (Option<u32>, Error)> {
    let footer_bytes = extent_frame::footer(bytes, keys).map_err(|e| (None, Error::from(e)))?;
    let old_format = legacy::leading_format(footer_bytes)
        .ok_or_else(|| (None, Error::Corrupt("own extent footer missing version".into())))?;
    if old_format >= target_format {
        return Ok(None);
    }
    let extent_id =
        layout::decode_own_extent_footer(footer_bytes).map_err(|e| (Some(old_format), e))?;
    let new_footer = layout::own_extent_footer_as(extent_id, target_format);
    let restamped = extent_frame::restamp(bytes, &new_footer, keys)
        .map_err(|e| (Some(old_format), Error::from(e)))?;
    let check_footer =
        extent_frame::footer(&restamped, keys).map_err(|e| (Some(old_format), Error::from(e)))?;
    let checked =
        layout::decode_own_extent_footer(check_footer).map_err(|e| (Some(old_format), e))?;
    if checked != extent_id || legacy::leading_format(check_footer) != Some(target_format) {
        return Err((
            Some(old_format),
            Error::Corrupt("restamped own-extent footer failed round-trip check".into()),
        ));
    }
    Ok(Some((old_format, restamped)))
}

fn rewrite_evidence_bytes(
    bytes: &[u8],
    keys: &CellKeyView<'_>,
    target_format: u32,
) -> Result<Option<(u32, Vec<u8>)>, (Option<u32>, Error)> {
    let footer_bytes = extent_frame::footer(bytes, keys).map_err(|e| (None, Error::from(e)))?;
    let ef = evidence::Footer::decode(footer_bytes)
        .map_err(|e| (legacy::leading_format(footer_bytes), e))?;
    let old_format = ef.format;
    if old_format >= target_format {
        return Ok(None);
    }
    let new_footer =
        layout::encode(&evidence::Footer { format: target_format, key: ef.key.clone() });
    let restamped = extent_frame::restamp(bytes, &new_footer, keys)
        .map_err(|e| (Some(old_format), Error::from(e)))?;
    let check_footer =
        extent_frame::footer(&restamped, keys).map_err(|e| (Some(old_format), Error::from(e)))?;
    let checked = evidence::Footer::decode(check_footer).map_err(|e| (Some(old_format), e))?;
    if checked.format != target_format || checked.key != ef.key {
        return Err((
            Some(old_format),
            Error::Corrupt("restamped evidence footer failed round-trip check".into()),
        ));
    }
    Ok(Some((old_format, restamped)))
}

fn rewrite_checkpoint_bytes(
    bytes: &[u8],
    paths: Paths,
    sweep_keys: &SweepKeyMap,
    cell_keys: &CellKeyView<'_>,
    target_format: u32,
) -> Result<Option<(u32, Vec<u8>)>, (Option<u32>, Error)> {
    let footer_bytes =
        extent_frame::footer(bytes, cell_keys).map_err(|e| (None, Error::from(e)))?;
    let table_fmt = legacy::leading_format(footer_bytes)
        .ok_or_else(|| (None, Error::Corrupt("checkpoint footer missing version".into())))?;
    let table = checkpoint::Table::decode(footer_bytes).map_err(|e| (Some(table_fmt), e))?;
    let (tf, _) = table.into_parts();
    let state_fmt = legacy::leading_format(&tf.rest).ok_or_else(|| {
        (Some(table_fmt), Error::Corrupt("checkpoint state missing version".into()))
    })?;
    let old_format = table_fmt.min(state_fmt);
    if old_format >= target_format {
        return Ok(None);
    }

    let (state, auth_key) = checkpoint::decode_under_with_key(bytes, cell_keys, paths)
        .map_err(|e| (Some(old_format), e))?;
    let dek =
        sweep_keys.get_dek(auth_key).ok_or_else(|| (Some(old_format), Error::NoKey(auth_key)))?;
    let (reencoded, _) =
        checkpoint::encode_kept_as(&state, (Arc::clone(dek), auth_key), target_format);

    // Self-check full round-trip decode under the cell's keys before writing.
    let (checked_state, _) = checkpoint::decode_under_with_key(&reencoded, cell_keys, paths)
        .map_err(|e| (Some(old_format), e))?;
    let check_footer = extent_frame::footer(&reencoded, cell_keys)
        .map_err(|e| (Some(old_format), Error::from(e)))?;
    if checked_state != state || legacy::leading_format(check_footer) != Some(target_format) {
        return Err((
            Some(old_format),
            Error::Corrupt("re-encoded checkpoint failed round-trip check".into()),
        ));
    }
    Ok(Some((old_format, reencoded)))
}

async fn sweep_simple_meta(
    bucket: &impl Bucket,
    item: SimpleMetaItem,
    target_format: u32,
    dry_run: bool,
) -> Result<ObjectOutcome, Error> {
    let kind_name = item.kind.name();
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, &item.key).await? else {
            return Ok(ObjectOutcome::Gone);
        };
        let (old_format, old_storage, new_bytes) = match item.kind {
            SimpleMetaKind::ObjectId => {
                let mut taker = match legacy::decode_objectid(&object.bytes) {
                    Ok(v) => v,
                    Err(err) => return Ok(failed_meta(item.key, kind_name, &object.bytes, err)),
                };
                if taker.format >= target_format {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                }
                let old_fmt = taker.format;
                taker.format = target_format;
                let encoded = layout::encode(&taker);
                legacy::decode_objectid(&encoded)?;
                let sv = match require_storage_for_layout(&item.key, kind_name, old_fmt) {
                    Ok(sv) => sv,
                    Err(failed) => return Ok(failed),
                };
                (old_fmt, sv, encoded)
            }
            SimpleMetaKind::WalLoss(uuid) => {
                let (old_fmt, maybe_bytes) =
                    match wal_loss::inspect_and_reencode(uuid, &object.bytes) {
                        Ok(v) => v,
                        Err(err) => {
                            return Ok(ObjectOutcome::Failed(FailedObject {
                                key: item.key,
                                kind: kind_name.to_owned(),
                                format: None,
                                storage_version: None,
                                reason: err.to_string(),
                            }));
                        }
                    };
                let Some(encoded) = maybe_bytes else {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                };
                (old_fmt, WAL_LOSS_V1_STORAGE, encoded)
            }
            SimpleMetaKind::State { cell, epoch, n } => {
                let state = match EpochState::decode(cell, epoch, n, &object.bytes) {
                    Ok(v) => v,
                    Err(err) => return Ok(failed_meta(item.key, kind_name, &object.bytes, err)),
                };
                let old_fmt = legacy::leading_format(&object.bytes).unwrap_or(state.format);
                if old_fmt >= target_format {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                }
                let (_, encoded) = state.encode_for_storage(CURRENT_STORAGE)?;
                EpochState::decode(cell, epoch, n, &encoded)?;
                let sv = match require_storage_for_layout(&item.key, kind_name, old_fmt) {
                    Ok(sv) => sv,
                    Err(failed) => return Ok(failed),
                };
                (old_fmt, sv, encoded)
            }
            SimpleMetaKind::CollectorLease { cell } => {
                let mut lease = match legacy::decode_collector_lease(cell, &object.bytes) {
                    Ok(v) => v,
                    Err(err) => return Ok(failed_meta(item.key, kind_name, &object.bytes, err)),
                };
                if lease.format >= target_format {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                }
                let old_fmt = lease.format;
                lease.format = target_format;
                let encoded = layout::encode(&lease);
                crate::passed::CollectorLease::decode(cell, &encoded)?;
                let sv = match require_storage_for_layout(&item.key, kind_name, old_fmt) {
                    Ok(sv) => sv,
                    Err(failed) => return Ok(failed),
                };
                (old_fmt, sv, encoded)
            }
            SimpleMetaKind::Reference { .. } => {
                let reference = match legacy::decode_reference(&object.bytes) {
                    Ok(v) => v,
                    Err(err) => return Ok(failed_meta(item.key, kind_name, &object.bytes, err)),
                };
                if reference.format >= target_format {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                }
                let old_fmt = reference.format;
                let encoded = layout::encode(&Reference::of_format(reference.owner, target_format));
                Reference::decode(&encoded)?;
                let sv = match require_storage_for_layout(&item.key, kind_name, old_fmt) {
                    Ok(sv) => sv,
                    Err(failed) => return Ok(failed),
                };
                (old_fmt, sv, encoded)
            }
            SimpleMetaKind::Retired => {
                let retired = match legacy::decode_retired(&object.bytes) {
                    Ok(v) => v,
                    Err(err) => return Ok(failed_meta(item.key, kind_name, &object.bytes, err)),
                };
                if retired.format >= target_format {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                }
                let old_fmt = retired.format;
                let encoded = layout::encode(&Retired::of_format(target_format));
                Retired::decode(&encoded)?;
                let sv = match require_storage_for_layout(&item.key, kind_name, old_fmt) {
                    Ok(sv) => sv,
                    Err(failed) => return Ok(failed),
                };
                (old_fmt, sv, encoded)
            }
            SimpleMetaKind::Mirror => {
                let (old_fmt, mirror) = match legacy::decode_mirror(&object.bytes) {
                    Ok(v) => v,
                    Err(err) => return Ok(failed_meta(item.key, kind_name, &object.bytes, err)),
                };
                if old_fmt >= target_format {
                    return Ok(ObjectOutcome::Current(item.key, object.meta.version));
                }
                let encoded =
                    layout::encode(&Mirror { format: target_format, state: mirror.state });
                Mirror::decode(&encoded)?;
                let sv = match require_storage_for_layout(&item.key, kind_name, old_fmt) {
                    Ok(sv) => sv,
                    Err(failed) => return Ok(failed),
                };
                (old_fmt, sv, encoded)
            }
        };

        if dry_run {
            return Ok(ObjectOutcome::Rewritten {
                key: item.key,
                kind: kind_name,
                format: old_format,
                storage_version: old_storage,
                new_version: None,
            });
        }
        match bucket::update(bucket, &item.key, new_bytes, &object.meta.version).await? {
            Updated::Updated(new_ver) => {
                return Ok(ObjectOutcome::Rewritten {
                    key: item.key,
                    kind: kind_name,
                    format: old_format,
                    storage_version: old_storage,
                    new_version: Some(new_ver),
                });
            }
            Updated::Changed => continue,
        }
    }
    Ok(ObjectOutcome::Failed(FailedObject {
        key: item.key,
        kind: kind_name.to_owned(),
        format: None,
        storage_version: None,
        reason: "CAS retries exhausted".to_owned(),
    }))
}

fn require_storage_for_layout(key: &str, kind: &str, format: u32) -> Result<u32, ObjectOutcome> {
    storage_for_layout(format).ok_or_else(|| {
        ObjectOutcome::Failed(FailedObject {
            key: key.to_owned(),
            kind: kind.to_owned(),
            format: Some(format),
            storage_version: None,
            reason: format!("unmapped bucket layout format version {format}"),
        })
    })
}

fn failed_meta(key: String, kind: &str, bytes: &[u8], err: Error) -> ObjectOutcome {
    let fmt = legacy::leading_format(bytes);
    ObjectOutcome::Failed(FailedObject {
        key,
        kind: kind.to_owned(),
        format: fmt,
        storage_version: fmt.and_then(storage_for_layout),
        reason: err.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::PutMode;
    use crate::bucket_kms::BucketKms;
    use crate::cell::Kind as CellKind;
    use crate::collector::Collector;
    use crate::fetch::{self, Fetcher};
    use crate::keys::{Dek, FIRST, InheritedDek, Kek, Ring, RingHold};
    use crate::layout::Keys as _;
    use crate::metadata::Metadata;
    use crate::object_bucket::ObjectBucket;
    use crate::passed::CollectorLease;
    use crate::record::Made;
    use crate::recovery::State;
    use crate::{batch, head, lifecycle, objectid, recovery, writer};
    use extent_device::ExtentId;
    use extent_frame::segment::{Contents, Footer, NewVersion};
    use extent_keys::kms::master::{MASTER_KEY_VAR, MasterKeys};
    use formats::gates::{CURRENT_REMOVED_FXFS, OLDEST_WRITABLE_STORAGE};
    use futures::executor::block_on;

    struct TestFetcher {
        fetcher: Fetcher<ObjectBucket>,
        _hold: RingHold,
    }

    impl TestFetcher {
        fn new(bucket: Arc<ObjectBucket>, ring: Arc<Ring>) -> Self {
            let memory = fetch::Memory::new();
            let hold = memory.keys().hold(ring);
            let fetcher =
                Fetcher::new(bucket, fetch::Budget::new(fetch::Limits::UNBOUNDED), memory, None);
            Self { fetcher, _hold: hold }
        }

        async fn read_extent(&self, extent: ExtentId, loc: &layout::Location) -> Vec<u8> {
            self.fetcher.read(extent, loc, 0, loc.len, fetch::Priority::Demand).await.unwrap()
        }

        async fn lookup(&self, key: &str, extent: ExtentId) -> Option<layout::Location> {
            self.fetcher.lookup(key, extent).await.unwrap()
        }
    }

    async fn upload_commit(
        w: &writer::Writer<ObjectBucket>,
        tag: u64,
        ext: ExtentId,
        data: Vec<u8>,
        root: Vec<u8>,
    ) {
        let builder = batch::SegmentBuilder::from(batch::Commit {
            tag,
            extents: vec![(ext, data)],
            root: Some(root),
            capacity: Some(1 << 20),
            ..batch::Commit::default()
        });
        let seg = builder.close(&mut w.chain()).frame_as(w.keys().encrypting(), w.framing());
        let at = w.add_segment(seg).unwrap();
        w.upload(at).await.unwrap();
        w.acknowledge().await.unwrap();
    }

    fn test_master_keys() -> MasterKeys {
        MasterKeys::parse(&"11".repeat(32), MASTER_KEY_VAR).unwrap()
    }

    /// Zero-settle options for offline in-memory tests (production `Options::default()` uses
    /// `DEFAULT_SETTLE_WAIT` so live daemons observe the ratchet before shrinking).
    fn fast_options() -> Options {
        Options { settle_wait: std::time::Duration::ZERO, ..Options::default() }
    }

    fn make_kms(bucket: Arc<ObjectBucket>) -> Arc<CachingKms> {
        let bkms = Arc::new(BucketKms::new(bucket, test_master_keys()));
        CachingKms::new(bkms)
    }

    /// Generates a valid wrapped KEK + DEK pair for `cell` using `kms`.
    async fn make_cell_keys(
        kms: &Arc<CachingKms>,
        cell: CellId,
    ) -> (Kek, Dek, Arc<Secret>, extent_frame::KeyId) {
        let (kek_secret, wrapped_kek) = kms.new_kek(cell).await.unwrap();
        let kek = Kek { generation: FIRST, wrapped: wrapped_kek };
        let dek_secret = Arc::new(Secret::random());
        let dek = keys::wrap_dek((&kek_secret, FIRST), cell, FIRST, &dek_secret);
        let key_id = extent_frame::KeyId { cell: cell.id, generation: FIRST };
        (kek, dek, dek_secret, key_id)
    }

    /// Asserts that EVERY object in `bucket` is encoded strictly at `CURRENT_STORAGE` /
    /// `layout::FORMAT.current` (simulating a future build that reads ONLY `CURRENT_STORAGE`).
    async fn assert_bucket_strictly_current_only(bucket: &ObjectBucket, kms: &Arc<CachingKms>) {
        let target = layout::FORMAT.current;
        let strict_format =
            formats::Format { name: "strict current", oldest: target, current: target };

        let meta_obj = bucket::get(bucket, layout::METADATA).await.unwrap().expect("metadata.json");
        let metadata = Metadata::decode(&meta_obj.bytes).unwrap();
        assert_eq!(metadata.storage, CURRENT_STORAGE);
        assert_eq!(metadata.storage_versions, BTreeSet::from([CURRENT_STORAGE]));

        let formats_obj = bucket::get(bucket, layout::FORMATS).await.unwrap().expect("formats");
        let (_, formats_ver) = formats::Gates::decode_versioned(&formats_obj.bytes).unwrap();
        assert_eq!(formats_ver, formats::gates::MOVED);

        let listed = bucket::list(bucket, "").await.unwrap();
        let mut cell_paths: HashMap<CellId, Paths> = HashMap::new();
        let mut cell_rings: HashMap<CellId, Arc<Ring>> = HashMap::new();

        // First pass: check all heads and unwrap rings.
        for meta in &listed {
            if let Kind::Head { cell } = layout::kind(&meta.key) {
                let obj = bucket::get(bucket, &meta.key).await.unwrap().unwrap();
                assert_eq!(
                    legacy::leading_format(&obj.bytes),
                    Some(target),
                    "head {} not at {target}",
                    meta.key
                );
                let rec = Record::decode(cell, &obj.bytes).unwrap();
                assert_eq!(rec.format, target);
                if let Some(ref leg) = rec.legacy {
                    assert_eq!(leg.format, target, "legacy state on {} not at {target}", meta.key);
                }
                cell_paths.insert(cell, Paths { from: rec.paths_from });
                if !rec.shredded && !rec.deks.is_empty() {
                    let ring = unwrap_record_ring(bucket, kms, cell, &rec).await.unwrap();
                    cell_rings.insert(cell, ring);
                }
            }
        }

        // Second pass: verify EVERY object in the bucket strictly at target format.
        for meta in &listed {
            let key = meta.key.as_str();
            if key == layout::METADATA || key == layout::FORMATS {
                continue;
            }
            if key == layout::EVENTS {
                let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                events::decode(&obj.bytes).unwrap();
                continue;
            }
            if let Some(uuid) = wal_loss::uuid_of(key) {
                let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                let (fmt, rewrite) = wal_loss::inspect_and_reencode(uuid, &obj.bytes).unwrap();
                assert_eq!(fmt, 2, "wal-loss {key} not v2");
                assert!(rewrite.is_none());
                continue;
            }
            match layout::kind(key) {
                Kind::Identity | Kind::Buckets | Kind::ObjectIds { .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    assert_eq!(
                        legacy::leading_format(&obj.bytes),
                        Some(target),
                        "{key} not at {target}"
                    );
                }
                Kind::Kek { tenant } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    extent_keys::kms::bucket::KekObject::decode(tenant, &obj.bytes).unwrap();
                }
                Kind::Ephemeral { .. }
                | Kind::EphemeralIndex { .. }
                | Kind::Decommissioned { .. }
                | Kind::Head { .. } => {}
                Kind::State { cell, epoch, n } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    assert_eq!(
                        legacy::leading_format(&obj.bytes),
                        Some(target),
                        "state {key} not at {target}"
                    );
                    let st = EpochState::decode(cell, epoch, n, &obj.bytes).unwrap();
                    assert_eq!(st.format, target);
                }
                Kind::CollectorLease { cell } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let lease = CollectorLease::decode(cell, &obj.bytes).unwrap();
                    assert_eq!(lease.format, target);
                }
                Kind::Reference { .. }
                | Kind::Pin { .. }
                | Kind::Hold { .. }
                | Kind::ReaderPin { .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let r = Reference::decode(&obj.bytes).unwrap();
                    assert_eq!(r.format, target);
                }
                Kind::Retired { .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let r = Retired::decode(&obj.bytes).unwrap();
                    assert_eq!(r.format, target);
                }
                Kind::Mirror { .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    assert_eq!(legacy::leading_format(&obj.bytes), Some(target));
                    let m = Mirror::decode(&obj.bytes).unwrap();
                    assert_eq!(m.format, target);
                }
                Kind::Segment { cell, .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let view = cell_rings[&cell].of(cell.id);
                    let footer_bytes = extent_frame::footer(&obj.bytes, &view).unwrap();
                    Footer::decode(footer_bytes, strict_format).unwrap();
                }
                Kind::Extent { cell, .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let view = cell_rings[&cell].of(cell.id);
                    let footer_bytes = extent_frame::footer(&obj.bytes, &view).unwrap();
                    assert_eq!(legacy::leading_format(footer_bytes), Some(target));
                    layout::decode_own_extent_footer(footer_bytes).unwrap();
                }
                Kind::Evidence { parent, .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let view = cell_rings[&parent].of(parent.id);
                    let footer_bytes = extent_frame::footer(&obj.bytes, &view).unwrap();
                    let ef = evidence::Footer::decode(footer_bytes).unwrap();
                    assert_eq!(ef.format, target);
                }
                Kind::Checkpoint { cell, .. } => {
                    let obj = bucket::get(bucket, key).await.unwrap().unwrap();
                    let view = cell_rings[&cell].of(cell.id);
                    let decoded =
                        extent_frame::table::decode(&obj.bytes, &view, strict_format).unwrap();
                    assert_eq!(
                        legacy::leading_format(&decoded.footer.rest),
                        Some(target),
                        "checkpoint state {key} not at {target}"
                    );
                    assert_eq!(
                        legacy::leading_format(&decoded.appendix),
                        Some(target),
                        "checkpoint appendix {key} not at {target}"
                    );
                    let paths = cell_paths[&cell];
                    checkpoint::decode_under(&obj.bytes, &view, paths).unwrap();
                }
                other => panic!("unexpected object kind {other:?} at {key}"),
            }
        }
    }

    /// AC #1 + AC #3: A bucket formatted at storage 1 and ratcheted through to storage 9 with
    /// cells of layouts 35, 37, 41, and 43 (ephemeral), plus root metadata, objectid blocks,
    /// v1 wal-loss declaration, segments, own extents, checkpoints, evidence, leases, refs,
    /// retired marks, and 4-byte v31 mirrors. Dry-run reports every object grouped by storage
    /// version without mutating the bucket; live sweep rewrites everything to CURRENT_STORAGE,
    /// shrinks storage_versions to `[CURRENT_STORAGE]`, preserves unknown metadata fields, passes
    /// a strict current-only audit, opens/forks/reads all data unchanged, and is idempotent.
    #[test]
    fn sweeps_mixed_storage_1_to_current_bucket_and_verifies_current_only_readability() {
        block_on(async {
            let store = Arc::new(object_store::memory::InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let kms = make_kms(bucket.clone());

            // Seed `metadata.json` at storage 9 with storage_versions [1, 2, 3, 4, 9] and an
            // unknown JSON field (like LangSmith's dev bucket), plus `formats` v2.
            let gates_v9 = formats::Gates { storage: 9, removed_fxfs: CURRENT_REMOVED_FXFS };
            bucket::create(&*bucket, layout::FORMATS, gates_v9.encode()).await.unwrap();
            let mut meta = Metadata::new(gates_v9, BTreeSet::from([1, 2, 3, 4, 9]));
            meta.unknown.insert("keep_me".to_owned(), serde_json::json!({"ok": true}));
            bucket::create(&*bucket, layout::METADATA, meta.encode()).await.unwrap();

            // Seed legacy format-31 `identity`, `buckets`, and `objectid/*` blocks (31 and 41).
            let old_id = identity::Identity { format: 31, number: 1, id: 0xfeed_beef };
            bucket::create(&*bucket, layout::IDENTITY, layout::encode(&old_id)).await.unwrap();
            let old_reg = identity::Registry {
                format: 31,
                version: 1,
                buckets: vec![identity::Entry {
                    number: 1,
                    id: 0xfeed_beef,
                    details: identity::Details::default(),
                }],
            };
            bucket::create(&*bucket, layout::BUCKETS, layout::encode(&old_reg)).await.unwrap();
            bucket::create(
                &*bucket,
                &layout::objectid_block(1),
                layout::encode(&objectid::BlockTaker::of_format(11, 31)),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::objectid_block(2),
                layout::encode(&objectid::BlockTaker::of_format(22, 41)),
            )
            .await
            .unwrap();

            // Seed a legacy v1 binary `lost-wal-volumes/<uuid>` declaration.
            let lost_uuid = layout::new_wal_uuid_v7();
            let mut v1_wal_loss = Vec::new();
            v1_wal_loss.extend_from_slice(&1u32.to_le_bytes());
            v1_wal_loss.extend_from_slice(&lost_uuid);
            v1_wal_loss.extend_from_slice(&123_456u64.to_le_bytes());
            v1_wal_loss.extend_from_slice(b"ebs lost");
            v1_wal_loss.extend_from_slice(&[0xaa; 32]); // legacy 32-byte MAC
            bucket::create(
                &*bucket,
                &format!("lost-wal-volumes/{}", layout::format_wal_uuid(lost_uuid)),
                v1_wal_loss,
            )
            .await
            .unwrap();

            // Temporarily set a valid format-44 identity? No — `BucketKms::wrap` reads
            // `identity::get` when wrapping KEKs during our test setup, so create KEKs with a
            // separate identity-44 view or create KEKs first, then downgrade `identity` to 31!
            // Here we overwrite `identity` to 44 briefly during fixture setup, then put format-31
            // back so the sweeper proves it upgrades `identity` BEFORE invoking `BucketKms`!
            let id_44 = identity::Identity { format: layout::FORMAT.current, ..old_id };
            bucket
                .put(layout::IDENTITY, layout::encode(&id_44).into(), PutMode::Overwrite)
                .await
                .unwrap();

            // --- Cell A: layout 37 claimed cell (with flat segment, own extent, checkpoint,
            //     version, read evidence, collector lease, ref, retired, 4-byte v31 mirror) ---
            let cell_a = layout::test_cell(100);
            let (kek_a, dek_a, secret_a, kid_a) = make_cell_keys(&kms, cell_a).await;
            let seg_a_data = b"cell-a in-segment payload v37".to_vec();
            let own_a_data = b"cell-a own-extent payload v37".to_vec();
            let ext_a_seg = ExtentId::new(cell_a.id, 1);
            let ext_a_own = ExtentId::new(cell_a.id, 2);
            let version_a_id = 0xdead_beef_u64;

            let own_a_key = layout::flat::extent(cell_a, 1, 0, ext_a_own);
            bucket::create(
                &*bucket,
                &own_a_key,
                layout::own_extent_as(ext_a_own, &own_a_data, (&*secret_a, kid_a), 37),
            )
            .await
            .unwrap();

            let seg_a_footer = Footer {
                cell: cell_a,
                segment: 0,
                epoch: 1,
                contents: Contents {
                    commits: vec![1],
                    extents: vec![(ext_a_seg, 0, seg_a_data.len() as u64)],
                    own: vec![(ext_a_own.sequence, own_a_data.len() as u64)],
                    frees: vec![],
                    root: Some(b"root-a".to_vec()),
                    next_sequence: 3,
                    capacity: Some(1 << 20),
                    continued: None,
                    versions: vec![NewVersion { id: version_a_id, keep_last: None }],
                },
            };
            let seg_a_key = layout::flat::segment(cell_a, 0, 1);
            let seg_a_bytes = layout::Segment { data: seg_a_data.clone(), footer: seg_a_footer }
                .encode_as((&*secret_a, kid_a), 37);
            bucket::create(&*bucket, &seg_a_key, seg_a_bytes).await.unwrap();

            let mut state_a = State::new(cell_a);
            state_a.extents.insert(
                ext_a_seg,
                layout::Location {
                    key: Arc::from(seg_a_key.as_str()),
                    offset: 0,
                    len: seg_a_data.len() as u64,
                },
            );
            state_a.extents.insert(
                ext_a_own,
                layout::Location {
                    key: Arc::from(own_a_key.as_str()),
                    offset: 0,
                    len: own_a_data.len() as u64,
                },
            );
            state_a.lengths.insert(Arc::from(seg_a_key.as_str()), seg_a_data.len() as u64);
            state_a.root = Some(b"root-a".to_vec());
            state_a.through = Some(0);
            state_a.next_sequence = 3;
            state_a.capacity = Some(1 << 20);
            let ckpt_a_key = layout::flat::checkpoint(cell_a, 0, 1);
            let (ckpt_a_bytes, _) = checkpoint::encode_kept_as(&state_a, (&*secret_a, kid_a), 37);
            bucket::create(&*bucket, &ckpt_a_key, ckpt_a_bytes).await.unwrap();

            let ev_a_key = layout::evidence(cell_a, 0, cell_a.tenant, 7);
            let ev_a_bytes = evidence::encode_as(
                &ev_a_key,
                &[evidence::Unit { extent: ext_a_seg, mib: 0, first: 5 }],
                (&*secret_a, kid_a),
                37,
            );
            bucket::create(&*bucket, &ev_a_key, ev_a_bytes).await.unwrap();

            let head_a = Head {
                format: 37,
                owner: 1001,
                made: Made::Own,
                kind: Some(CellKind::Disk),
                keks: vec![kek_a],
                shredded: false,
                deks: vec![dek_a],
                inherited: vec![],
                epoch: 1,
                holder: 77,
                token: 10,
                end: 1,
                swaps: 2,
                runs: vec![(0, 1)],
                checkpoint: Some((0, 1)),
                versions: vec![layout::Version { id: version_a_id, at: 0, epoch: 1, shared: true }],
                ..Head::default()
            };
            bucket::create(
                &*bucket,
                &layout::head(cell_a),
                legacy::encode_legacy::head_v37(&head_a),
            )
            .await
            .unwrap();

            // Pre-39 metadata on cell A: collector lease (31), ref (31), retired (31), 4-byte mirror (31).
            bucket::create(
                &*bucket,
                &layout::collector_lease(cell_a),
                layout::encode(&CollectorLease {
                    format: 31,
                    epoch: 1,
                    holder: 1,
                    until: 0,
                    ended: 5,
                    passed: None,
                }),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::reference(cell_a, 0, layout::test_cell(101)),
                layout::encode(&Reference::of_format(505, 31)),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::retired(cell_a, 0, layout::test_cell(102)),
                layout::encode(&Retired::of_format(31)),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::mirror(cell_a, 0),
                legacy::encode_legacy::mirror_v31(31),
            )
            .await
            .unwrap();

            // --- Cell B: layout 35 unclaimed cell (storage 1) ---
            let cell_b = layout::test_cell(200);
            let head_b = Head {
                format: 35,
                owner: 2001,
                made: Made::Own,
                kind: Some(CellKind::Sqlite),
                epoch: 0,
                swaps: 0,
                ..Head::default()
            };
            bucket::create(
                &*bucket,
                &layout::head(cell_b),
                legacy::encode_legacy::head_v35(&head_b),
            )
            .await
            .unwrap();

            // --- Cell C: layout 37 deleted cell ---
            let cell_c = layout::test_cell(300);
            let head_c = Head {
                format: 37,
                owner: 3001,
                made: Made::Own,
                kind: Some(CellKind::Disk),
                epoch: Head::FINAL,
                token: u64::MAX,
                swaps: 3,
                ..Head::default()
            };
            bucket::create(
                &*bucket,
                &layout::head(cell_c),
                legacy::encode_legacy::head_v37(&head_c),
            )
            .await
            .unwrap();

            // --- Cell D: layout 41 taking-record cell (storage 8/9) ---
            let cell_d = layout::test_cell(400);
            let (kek_d, dek_d, secret_d, kid_d) = make_cell_keys(&kms, cell_d).await;
            let seg_d_data = b"cell-d payload v41".to_vec();
            let ext_d = ExtentId::new(cell_d.id, 1);
            let seg_d_key = Paths::NEW.segment(cell_d, 0, 1);
            let seg_d_footer = Footer {
                cell: cell_d,
                segment: 0,
                epoch: 1,
                contents: Contents {
                    commits: vec![1],
                    extents: vec![(ext_d, 0, seg_d_data.len() as u64)],
                    own: vec![],
                    frees: vec![],
                    root: Some(b"root-d".to_vec()),
                    next_sequence: 2,
                    capacity: Some(1 << 20),
                    continued: None,
                    versions: vec![],
                },
            };
            bucket::create(
                &*bucket,
                &seg_d_key,
                layout::Segment { data: seg_d_data.clone(), footer: seg_d_footer }
                    .encode_as((&*secret_d, kid_d), 41),
            )
            .await
            .unwrap();

            let mut state_d = State::new(cell_d);
            state_d.extents.insert(
                ext_d,
                layout::Location {
                    key: Arc::from(seg_d_key.as_str()),
                    offset: 0,
                    len: seg_d_data.len() as u64,
                },
            );
            state_d.lengths.insert(Arc::from(seg_d_key.as_str()), seg_d_data.len() as u64);
            state_d.root = Some(b"root-d".to_vec());
            state_d.through = Some(0);
            state_d.next_sequence = 2;
            state_d.capacity = Some(1 << 20);
            let ckpt_d_key = Paths::NEW.checkpoint(cell_d, 0, 1);
            let (ckpt_d_bytes, _) = checkpoint::encode_kept_as(&state_d, (&*secret_d, kid_d), 41);
            bucket::create(&*bucket, &ckpt_d_key, ckpt_d_bytes).await.unwrap();

            let rec_d = Record {
                format: 41,
                owner: 4001,
                made: Made::Own,
                kind: Some(CellKind::Disk),
                keks: vec![kek_d],
                shredded: false,
                deks: vec![dek_d],
                inherited: vec![],
                epoch: 1,
                holder: 88,
                token: 20,
                swaps: 1,
                promoting: None,
                opened: Some(1),
                legacy: None,
                paths_from: 1,
                origin_paths_from: None,
                level: Some(layout::Fsync::Ordered),
                wal: None,
                transfer: None,
                ephemeral_owner: None,
                wal_peer: None,
            };
            bucket::create(
                &*bucket,
                &layout::head(cell_d),
                legacy::encode_legacy::record_v41(&rec_d),
            )
            .await
            .unwrap();
            let ep_state_d = EpochState {
                format: 41,
                epoch: 1,
                n: 0,
                end: 1,
                runs: vec![],
                closed_end: 0,
                checkpoint: Some((0, 1)),
                versions: vec![],
                dropped: vec![],
                fast_wal: None,
            };
            bucket::create(
                &*bucket,
                &layout::state(cell_d, 1, 0),
                legacy::encode_legacy::state_v41(&ep_state_d),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::reader_pin(cell_d, 0, 1),
                layout::encode(&Reference::of_format(1, 41)),
            )
            .await
            .unwrap();

            // --- Cell E: layout 43 ephemeral head (storage 11) + 0-byte ephemeral markers ---
            let cell_e = layout::test_cell(500);
            let rec_e = Record {
                format: 43,
                owner: 5001,
                made: Made::Clone(layout::Origin { parent: cell_a, at: 0, epoch: 1 }),
                kind: Some(CellKind::Disk),
                keks: vec![],
                shredded: false,
                deks: vec![],
                inherited: vec![],
                epoch: 0,
                holder: 0,
                token: 0,
                swaps: 0,
                promoting: None,
                opened: None,
                legacy: None,
                paths_from: 1,
                origin_paths_from: Some(1),
                level: None,
                wal: None,
                transfer: None,
                ephemeral_owner: Some(0xabc1),
                wal_peer: None,
            };
            bucket::create(
                &*bucket,
                &layout::head(cell_e),
                legacy::encode_legacy::record_v43(&rec_e),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::ephemeral_reference(cell_a, 0, 0xabc1, cell_e),
                Vec::new(),
            )
            .await
            .unwrap();
            bucket::create(
                &*bucket,
                &layout::ephemeral_index(0xabc1, cell_a, 0, cell_e),
                Vec::new(),
            )
            .await
            .unwrap();

            // Restore format-31 `identity` so the sweeper has to upgrade it before using BucketKms.
            bucket
                .put(layout::IDENTITY, layout::encode(&old_id).into(), PutMode::Overwrite)
                .await
                .unwrap();

            // --- AC #3: Dry run (without KMS!) lists every object per storage version and
            //     modifies nothing ---
            let dry_bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let dry = sweep_bucket(
                &*dry_bucket,
                None,
                Options { dry_run: true, concurrency: 4, ..fast_options() },
            )
            .await
            .unwrap();
            assert!(dry.dry_run);
            assert_eq!(dry.storage_from, 9);
            assert_eq!(dry.storage_to, CURRENT_STORAGE);
            assert_eq!(dry.storage_versions_before, BTreeSet::from([1, 2, 3, 4, 9]));
            assert_eq!(dry.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));
            assert!(dry.storage_versions_shrunk);
            assert!(dry.failed.is_empty(), "dry failed: {:?}", dry.failed);
            assert!(dry.unknown_keys.is_empty(), "dry unknown: {:?}", dry.unknown_keys);
            // Verify per-storage-version grouping: 1 (31/35), 3 (37), 7 (wal-loss v1), 8 (41), 11 (43).
            for sv in [1, 3, 7, 8, 11] {
                assert!(
                    dry.by_storage_version.contains_key(&sv),
                    "expected storage version {sv} in dry-run report: {:?}",
                    dry.by_storage_version.keys().collect::<Vec<_>>()
                );
                assert!(!dry.by_storage_version[&sv].objects.is_empty());
            }
            // Dry run wrote nothing.
            let meta_still = Metadata::decode(
                &bucket::get(&*dry_bucket, layout::METADATA).await.unwrap().unwrap().bytes,
            )
            .unwrap();
            assert_eq!(meta_still.storage, 9);
            assert_eq!(meta_still.storage_versions, BTreeSet::from([1, 2, 3, 4, 9]));

            // --- AC #1: Real sweep with fresh BucketKms ---
            let sweep_b = Arc::new(ObjectBucket::new(store.clone(), ""));
            let sweep_kms = make_kms(sweep_b.clone());
            let done = sweep_bucket(
                &*sweep_b,
                Some(&sweep_kms),
                Options { dry_run: false, concurrency: 4, ..fast_options() },
            )
            .await
            .unwrap();
            assert!(!done.dry_run);
            assert!(done.failed.is_empty(), "failed: {:?}", done.failed);
            assert!(done.unknown_keys.is_empty(), "unknown: {:?}", done.unknown_keys);
            assert_eq!(done.storage_from, 9);
            assert_eq!(done.storage_to, CURRENT_STORAGE);
            assert_eq!(done.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));
            assert!(done.storage_versions_shrunk);
            assert_eq!(done.objects_rewritten, dry.objects_rewritten);

            // Unknown metadata field preserved!
            let meta_after = Metadata::decode(
                &bucket::get(&*sweep_b, layout::METADATA).await.unwrap().unwrap().bytes,
            )
            .unwrap();
            assert_eq!(meta_after.unknown.get("keep_me"), Some(&serde_json::json!({"ok": true})));

            // Strict CURRENT_STORAGE-only verification of EVERY object in the bucket.
            assert_bucket_strictly_current_only(&sweep_b, &sweep_kms).await;

            // Ephemeral owner preserved without fencing.
            let head_e_after = head::get(&*sweep_b, cell_e).await.unwrap().unwrap();
            assert_eq!(head_e_after.ephemeral_owner, Some(0xabc1));
            assert_eq!(head_e_after.format, layout::FORMAT.current);

            // Open Cell A & Cell D, verify data reads back unchanged, and fork Cell A!
            let ring_a = keys::writing(
                &*sweep_b,
                &sweep_kms,
                cell_a,
                &head::get(&*sweep_b, cell_a).await.unwrap().unwrap(),
            )
            .await
            .unwrap();
            let recovered_a =
                recovery::recover_under(&*sweep_b, cell_a, None, &ring_a).await.unwrap();
            assert_eq!(recovered_a.state.root, Some(b"root-a".to_vec()));
            let fetcher_a = TestFetcher::new(sweep_b.clone(), ring_a.clone());
            assert_eq!(
                fetcher_a.read_extent(ext_a_seg, &recovered_a.state.extents[&ext_a_seg]).await,
                seg_a_data
            );
            assert_eq!(
                fetcher_a.read_extent(ext_a_own, &recovered_a.state.extents[&ext_a_own]).await,
                own_a_data
            );

            // Fork Cell A's version into a brand-new child cell and verify inherited data reads!
            let fork_child = layout::test_cell(900);
            let origin_a = layout::Origin { parent: cell_a, at: 0, epoch: 1 };
            let mut inheriting = keys::inheriting(
                &sweep_kms,
                &ring_a,
                layout::Child { cell: fork_child, owner: 9001 },
            )
            .await
            .unwrap();
            lifecycle::fork_version_keyed(
                &*sweep_b,
                fork_child,
                version_a_id,
                origin_a,
                (9001, Some(&mut inheriting)),
                keys::Parents::Held(&ring_a),
            )
            .await
            .unwrap();
            let fork_head = head::get(&*sweep_b, fork_child).await.unwrap().unwrap();
            let fork_ring = keys::ring(
                &*sweep_b,
                &CellKeys::of(fork_child, &fork_head, sweep_kms.clone()),
                fork_child,
                &fork_head,
                false,
            )
            .await
            .unwrap();
            let recovered_fork =
                recovery::recover_under(&*sweep_b, fork_child, Some(origin_a), &fork_ring)
                    .await
                    .unwrap();
            let fork_fetcher = TestFetcher::new(sweep_b.clone(), fork_ring);
            assert_eq!(
                fork_fetcher
                    .read_extent(ext_a_seg, &recovered_fork.state.extents[&ext_a_seg])
                    .await,
                seg_a_data
            );
            assert_eq!(
                fork_fetcher
                    .read_extent(ext_a_own, &recovered_fork.state.extents[&ext_a_own])
                    .await,
                own_a_data
            );

            // Open Cell D and verify data reads back unchanged.
            let ring_d = keys::writing(
                &*sweep_b,
                &sweep_kms,
                cell_d,
                &head::get(&*sweep_b, cell_d).await.unwrap().unwrap(),
            )
            .await
            .unwrap();
            let recovered_d =
                recovery::recover_under(&*sweep_b, cell_d, None, &ring_d).await.unwrap();
            let fetcher_d = TestFetcher::new(sweep_b.clone(), ring_d);
            assert_eq!(
                fetcher_d.read_extent(ext_d, &recovered_d.state.extents[&ext_d]).await,
                seg_d_data
            );

            // GC pass succeeds cleanly over swept cells.
            Collector::new().collect(&*sweep_b, 999).await.unwrap();

            // Idempotency: second sweep rewrites 0 objects and leaves storage_versions unchanged.
            let second = sweep_bucket(
                &*sweep_b,
                Some(&sweep_kms),
                Options { dry_run: false, concurrency: 4, ..fast_options() },
            )
            .await
            .unwrap();
            assert_eq!(second.objects_rewritten, 0);
            assert!(!second.storage_versions_shrunk);
            assert!(second.failed.is_empty());
            assert_eq!(second.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));
        });
    }

    /// AC #2: Sweeping while a live `Writer` is actively committing segments and updating
    /// `wal_peer` (`head::swap`) and a live `Fetcher` has already cached an old-format checkpoint
    /// `Tail` loses zero commits, never fences the live writer, and never fails checkpoint lookups.
    #[test]
    fn sweeps_live_writer_and_cached_checkpoint_fetcher_without_fencing_or_losing_commits() {
        block_on(async {
            let store = Arc::new(object_store::memory::InMemory::new());
            // Start at OLDEST_WRITABLE_STORAGE (11 / layout 43).
            let ratchet = Arc::new(
                formats::Ratchet::from_gates(formats::Gates {
                    storage: OLDEST_WRITABLE_STORAGE,
                    removed_fxfs: CURRENT_REMOVED_FXFS,
                })
                .unwrap(),
            );
            let writer_bucket =
                Arc::new(ObjectBucket::new(store.clone(), "").with_ratchet(ratchet.clone()));
            let kms = make_kms(writer_bucket.clone());

            identity::format(&*writer_bucket, &identity::Details::default()).await.unwrap();
            let cell = layout::test_cell(77);
            lifecycle::create(&*writer_bucket, cell, 7701).await.unwrap();

            // Open a live writer at storage 11 (layout 43) with real BucketKms keys.
            let found = head::read(&*writer_bucket, cell).await.unwrap();
            let taking = head::Taking {
                holder: 99,
                token: 10,
                kind: Some(CellKind::Disk),
                ..head::Taking::default()
            };
            let (held, _) = keys::taking(&*writer_bucket, &kms, cell, found, taking).await.unwrap();
            let ring = keys::writing(&*writer_bucket, &kms, cell, &held.head).await.unwrap();
            let w = writer::Writer::holding(writer_bucket.clone(), cell, held, None, ring.clone())
                .await
                .unwrap();

            // Commit two segments and a checkpoint at layout 43.
            let ext0 = ExtentId::new(cell.id, 1);
            let ext1 = ExtentId::new(cell.id, 2);
            let p0 = b"commit-0-at-v43".to_vec();
            let p1 = b"commit-1-at-v43".to_vec();
            upload_commit(&w, 1, ext0, p0.clone(), b"r0".to_vec()).await;
            upload_commit(&w, 2, ext1, p1.clone(), b"r1".to_vec()).await;
            w.checkpoint().await.unwrap();

            let ckpt_key = Paths::NEW.checkpoint(cell, 1, 1);
            // Warm a live Fetcher's tail cache on the layout-43 checkpoint BEFORE the sweep!
            let fetcher = TestFetcher::new(writer_bucket.clone(), ring.clone());
            assert!(fetcher.lookup(&ckpt_key, ext0).await.is_some());

            // Verify head is currently layout 43 before sweep.
            let raw_head =
                bucket::get(&*writer_bucket, &layout::head(cell)).await.unwrap().unwrap();
            assert_eq!(legacy::leading_format(&raw_head.bytes), Some(43));

            // Run sweep-storage (Pass 1 ratchets to CURRENT_STORAGE and upgrades head/segments/
            // checkpoint/states in place while `w` holds the cell!).
            let sweeper_bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let sweeper_kms = make_kms(sweeper_bucket.clone());
            let swept = sweep_bucket(
                &*sweeper_bucket,
                Some(&sweeper_kms),
                Options { dry_run: false, concurrency: 4, ..fast_options() },
            )
            .await
            .unwrap();
            assert!(swept.failed.is_empty(), "failed: {:?}", swept.failed);
            assert!(swept.objects_rewritten > 0);
            assert_eq!(swept.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));

            // 1. Live Fetcher with stale cached layout-43 checkpoint tail must STILL resolve
            //    extents cleanly after the in-place checkpoint rewrite!
            let loc1 = fetcher.lookup(&ckpt_key, ext1).await.expect("ext1 in checkpoint");
            assert_eq!(fetcher.read_extent(ext1, &loc1).await, p1);

            // 2. Live Writer (whose cached `held.version` predates the sweep's in-place head
            //    upgrade!) must NOT be fenced on ordinary commits OR on `set_wal_peer` (`head::swap`)!
            // Simulate daemon polling metadata.json and advancing its handle ratchet.
            ratchet.advance(formats::Gates::current()).unwrap();
            let peer = layout::WalPeer {
                epoch: 1,
                incarnation: layout::new_wal_uuid_v7(),
                addr: "127.0.0.1:9001".to_owned(),
            };
            assert!(
                w.set_wal_peer(Some(peer)).await.unwrap(),
                "set_wal_peer must tolerate same-epoch head rewrite by sweep-storage"
            );
            let ext2 = ExtentId::new(cell.id, 3);
            let p2 = b"commit-2-after-sweep".to_vec();
            upload_commit(&w, 3, ext2, p2.clone(), b"r2".to_vec()).await;
            assert!(w.set_wal_peer(None).await.unwrap());
            assert!(w.stopped().is_none(), "live writer must never be fenced");
            drop(w);

            // Verify ALL 3 commits (before + after sweep) are intact and strictly current-only.
            assert_bucket_strictly_current_only(&sweeper_bucket, &sweeper_kms).await;
            let final_state =
                recovery::recover_under(&*sweeper_bucket, cell, None, &ring).await.unwrap();
            assert_eq!(final_state.state.root, Some(b"r2".to_vec()));
            for (ext, expected) in [(ext0, p0), (ext1, p1), (ext2, p2)] {
                assert_eq!(
                    fetcher.read_extent(ext, &final_state.state.extents[&ext]).await,
                    expected
                );
            }
        });
    }

    /// Safety checks: shredded cells with no live fork retain their storage version instead of
    /// silently shrinking `storage_versions`; shredded parents WITH a live fork get restamped via
    /// the child's `InheritedDek`; unknown keys block shrinking; future buckets are refused; and
    /// pre-ratchet buckets migrate cleanly.
    #[test]
    fn safety_shredded_inherited_unknown_future_and_pre_ratchet() {
        block_on(async {
            // 1. Shredded cell with un-reaped old segment (no live fork) -> reported in failed,
            //    storage version retained in metadata.json.
            let store = Arc::new(object_store::memory::InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let kms = make_kms(bucket.clone());
            identity::format(&*bucket, &identity::Details::default()).await.unwrap();
            // Lower metadata.json to include storage 8.
            let meta_v8 =
                Metadata::new(formats::Gates::current(), BTreeSet::from([8, CURRENT_STORAGE]));
            bucket
                .put(layout::METADATA, meta_v8.encode().into(), PutMode::Overwrite)
                .await
                .unwrap();

            let shredded_cell = layout::test_cell(600);
            let (_kek, dek, secret, kid) = make_cell_keys(&kms, shredded_cell).await;
            let seg_key = Paths::NEW.segment(shredded_cell, 0, 1);
            let footer = Footer {
                cell: shredded_cell,
                segment: 0,
                epoch: 1,
                contents: Contents { commits: vec![1], next_sequence: 1, ..Contents::default() },
            };
            bucket::create(
                &*bucket,
                &seg_key,
                layout::Segment { data: b"shredded".to_vec(), footer }
                    .encode_as((&*secret, kid), 41),
            )
            .await
            .unwrap();
            let shredded_rec = Record {
                format: 41,
                owner: 6001,
                made: Made::Own,
                kind: Some(CellKind::Disk),
                keks: vec![],
                shredded: true,
                deks: vec![dek],
                inherited: vec![],
                epoch: 1,
                holder: 1,
                token: 1,
                swaps: 1,
                promoting: None,
                opened: Some(1),
                legacy: None,
                paths_from: 1,
                origin_paths_from: None,
                level: Some(layout::Fsync::Ordered),
                wal: None,
                transfer: None,
                ephemeral_owner: None,
                wal_peer: None,
            };
            bucket::create(
                &*bucket,
                &layout::head(shredded_cell),
                legacy::encode_legacy::record_v41(&shredded_rec),
            )
            .await
            .unwrap();

            let rep = sweep_bucket(&*bucket, Some(&kms), fast_options()).await.unwrap();
            assert_eq!(rep.failed.len(), 1);
            assert_eq!(rep.failed[0].key, seg_key);
            assert!(
                rep.storage_versions_after.contains(&8),
                "must keep storage 8 while v41 seg fails"
            );

            // Now add a live child holding `InheritedDek` for `shredded_cell`: re-running the
            // sweep unwraps the inherited DEK, restamps `seg_key`, and shrinks storage_versions!
            let child = layout::test_cell(601);
            let (child_kek_secret, child_wrapped_kek) = kms.new_kek(child).await.unwrap();
            let child_kek = Kek { generation: FIRST, wrapped: child_wrapped_kek };
            let child_dek_secret = Secret::random();
            let child_dek =
                keys::wrap_dek((&child_kek_secret, FIRST), child, FIRST, &child_dek_secret);
            let inherited: InheritedDek = keys::wrap_inherited(
                (&child_kek_secret, FIRST),
                child,
                shredded_cell,
                FIRST,
                &secret,
            );
            let child_rec = Record {
                format: layout::FORMAT.current,
                owner: 6011,
                made: Made::Clone(layout::Origin { parent: shredded_cell, at: 0, epoch: 1 }),
                kind: Some(CellKind::Disk),
                keks: vec![child_kek],
                shredded: false,
                deks: vec![child_dek],
                inherited: vec![inherited],
                epoch: 1,
                holder: 2,
                token: 2,
                swaps: 0,
                promoting: None,
                opened: Some(1),
                legacy: None,
                paths_from: 1,
                origin_paths_from: Some(1),
                level: Some(layout::Fsync::Ordered),
                wal: None,
                transfer: None,
                ephemeral_owner: None,
                wal_peer: None,
            };
            bucket::create(
                &*bucket,
                &layout::head(child),
                child_rec.encode_for_storage(CURRENT_STORAGE).unwrap().1,
            )
            .await
            .unwrap();

            let rep2 = sweep_bucket(&*bucket, Some(&kms), fast_options()).await.unwrap();
            assert!(
                rep2.failed.is_empty(),
                "inherited DEK should restamp shredded parent: {:?}",
                rep2.failed
            );
            assert_eq!(rep2.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));

            // 2. Unknown key prevents shrinking storage_versions.
            bucket
                .put(
                    layout::METADATA,
                    Metadata::new(formats::Gates::current(), BTreeSet::from([8, CURRENT_STORAGE]))
                        .encode()
                        .into(),
                    PutMode::Overwrite,
                )
                .await
                .unwrap();
            bucket::create(&*bucket, "stray-unknown-file", b"hi".to_vec()).await.unwrap();
            let rep_unk = sweep_bucket(&*bucket, Some(&kms), fast_options()).await.unwrap();
            assert_eq!(rep_unk.unknown_keys, vec!["stray-unknown-file".to_owned()]);
            assert!(!rep_unk.storage_versions_shrunk);
            assert!(rep_unk.storage_versions_after.contains(&8));

            // 3. Future bucket (`storage > CURRENT_STORAGE`) is refused without writing.
            let future_store = Arc::new(object_store::memory::InMemory::new());
            let future_bucket = ObjectBucket::new(future_store, "");
            let future_meta = Metadata::new(
                formats::Gates { storage: CURRENT_STORAGE + 1, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([CURRENT_STORAGE + 1]),
            );
            bucket::create(&future_bucket, layout::METADATA, future_meta.encode()).await.unwrap();
            let err = sweep_bucket(&future_bucket, None, fast_options()).await.unwrap_err();
            assert!(matches!(err, Error::Gates(formats::GateError::IncompatibleGate { .. })));

            // 4. Pre-ratchet bucket (no `metadata.json` / `formats`) moves cleanly and shrinks to
            //    `[CURRENT_STORAGE]`.
            let pre_store = Arc::new(object_store::memory::InMemory::new());
            let pre_bucket = ObjectBucket::new(pre_store, "");
            let pre_cell = layout::test_cell(700);
            let pre_head = Head {
                format: 35,
                owner: 7001,
                made: Made::Own,
                kind: Some(CellKind::Sqlite),
                epoch: 0,
                ..Head::default()
            };
            bucket::create(
                &pre_bucket,
                &layout::head(pre_cell),
                legacy::encode_legacy::head_v35(&pre_head),
            )
            .await
            .unwrap();
            let rep_pre = sweep_bucket(&pre_bucket, None, fast_options()).await.unwrap();
            assert!(rep_pre.failed.is_empty(), "{:?}", rep_pre.failed);
            assert_eq!(rep_pre.storage_from, 1);
            assert_eq!(rep_pre.storage_to, CURRENT_STORAGE);
            assert_eq!(rep_pre.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));
            assert_eq!(
                head::get(&pre_bucket, pre_cell).await.unwrap().unwrap().format,
                layout::FORMAT.current
            );

            // 5. Non-deleted pre-39 head carrying retired peer replication is refused (preserving
            //    the head untouched and keeping storage versions 3 & 4 in `metadata.json`).
            let repl_store = Arc::new(object_store::memory::InMemory::new());
            let repl_bucket = ObjectBucket::new(repl_store, "");
            let repl_meta = Metadata::new(
                formats::Gates { storage: 9, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([3, 4, 9]),
            );
            bucket::create(&repl_bucket, layout::METADATA, repl_meta.encode()).await.unwrap();
            let repl_cell = layout::test_cell(710);
            let repl_head = Head {
                format: 37,
                owner: 7101,
                made: Made::Root,
                kind: Some(CellKind::Disk),
                epoch: 2,
                holder: 1,
                token: 1,
                ..Head::default()
            };
            let repl_raw = legacy::encode_legacy::head_v37_with_replication(&repl_head);
            bucket::create(&repl_bucket, &layout::head(repl_cell), repl_raw.clone()).await.unwrap();
            let rep_repl = sweep_bucket(&repl_bucket, None, fast_options()).await.unwrap();
            assert_eq!(rep_repl.failed.len(), 1);
            assert!(
                rep_repl.failed[0].reason.contains("peer replication"),
                "unexpected failure reason: {:?}",
                rep_repl.failed[0]
            );
            assert!(rep_repl.storage_versions_after.contains(&3));
            assert!(rep_repl.storage_versions_after.contains(&4));
            assert_eq!(
                bucket::get(&repl_bucket, &layout::head(repl_cell)).await.unwrap().unwrap().bytes,
                repl_raw,
                "replicated pre-39 head must be left untouched"
            );

            // 6. `shrink: false` ratchets and rewrites objects without shrinking `storage_versions`.
            let ns_store = Arc::new(object_store::memory::InMemory::new());
            let ns_bucket = ObjectBucket::new(ns_store, "");
            let ns_meta = Metadata::new(
                formats::Gates { storage: 11, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([1, 11]),
            );
            bucket::create(&ns_bucket, layout::METADATA, ns_meta.encode()).await.unwrap();
            let ns_cell = layout::test_cell(720);
            bucket::create(
                &ns_bucket,
                &layout::head(ns_cell),
                legacy::encode_legacy::head_v35(&pre_head),
            )
            .await
            .unwrap();
            let rep_ns =
                sweep_bucket(&ns_bucket, None, Options { shrink: false, ..fast_options() })
                    .await
                    .unwrap();
            assert!(rep_ns.failed.is_empty());
            assert_eq!(rep_ns.objects_rewritten, 1);
            assert!(!rep_ns.storage_versions_shrunk);
            assert!(rep_ns.storage_versions_after.contains(&1));
            assert!(rep_ns.storage_versions_after.contains(&CURRENT_STORAGE));
        });
    }

    /// Verifies that `settle_wait` pauses before verification so a late old-format object uploaded
    /// while a live daemon has not yet observed the ratcheted `metadata.json` is caught and
    /// rewritten before `storage_versions` shrinks.
    #[test]
    fn settle_wait_catches_late_old_format_write_before_shrinking() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let store = Arc::new(object_store::memory::InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let meta = Metadata::new(
                formats::Gates { storage: 11, removed_fxfs: CURRENT_REMOVED_FXFS },
                BTreeSet::from([8, 11]),
            );
            bucket::create(&*bucket, layout::METADATA, meta.encode()).await.unwrap();
            let cell = layout::test_cell(800);
            let rec = Record {
                format: 41,
                owner: 8001,
                made: Made::Own,
                kind: Some(CellKind::Disk),
                epoch: 1,
                holder: 1,
                token: 1,
                swaps: 1,
                opened: Some(1),
                paths_from: 1,
                level: Some(layout::Fsync::Ordered),
                ..Record::default()
            };
            bucket::create(&*bucket, &layout::head(cell), legacy::encode_legacy::record_v41(&rec))
                .await
                .unwrap();

            // Simulate a live daemon writing a layout-41 state shortly after round 0 ratchets
            // metadata.json (during the settle window).
            let late_bucket = bucket.clone();
            let late_key = layout::state(cell, 1, 0);
            let late_writer = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                let st = EpochState { format: 41, epoch: 1, n: 0, ..EpochState::default() };
                bucket::create(&*late_bucket, &late_key, legacy::encode_legacy::state_v41(&st))
                    .await
                    .unwrap();
            });

            let report = sweep_bucket(
                &*bucket,
                None,
                Options {
                    dry_run: false,
                    concurrency: 4,
                    settle_wait: std::time::Duration::from_millis(120),
                    shrink: true,
                },
            )
            .await
            .unwrap();
            late_writer.await.unwrap();

            assert!(report.failed.is_empty(), "{:?}", report.failed);
            assert_eq!(report.objects_rewritten, 2, "must rewrite both head and late state");
            assert_eq!(report.storage_versions_after, BTreeSet::from([CURRENT_STORAGE]));
            assert!(report.storage_versions_shrunk);
            let st_bytes =
                bucket::get(&*bucket, &layout::state(cell, 1, 0)).await.unwrap().unwrap().bytes;
            assert_eq!(legacy::leading_format(&st_bytes), Some(layout::FORMAT.current));
        });
    }

    /// Review #1604 #6627: refreshing `Writer::held` after an orthogonal same-taking CAS (e.g.
    /// `sweep-storage` upgrading a layout-43 head to layout 44) must preserve all in-memory
    /// counted epoch progress (prior-epoch runs, named versions, checkpoints, dropped versions,
    /// and state number) so subsequent `set_wal_peer` + periodic state publications never lose
    /// prior-epoch segments or named versions.
    #[test]
    fn same_taking_refresh_preserves_prior_epoch_runs_and_versions() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let store = Arc::new(object_store::memory::InMemory::new());
            let bucket = Arc::new(
                ObjectBucket::new(store.clone(), "").with_ratchet(Arc::new(
                    formats::Ratchet::from_gates(formats::Gates {
                        storage: formats::gates::OLDEST_WRITABLE_STORAGE,
                        removed_fxfs: CURRENT_REMOVED_FXFS,
                    })
                    .unwrap(),
                )),
            );
            let meta = Metadata::new(
                formats::Gates {
                    storage: formats::gates::OLDEST_WRITABLE_STORAGE,
                    removed_fxfs: CURRENT_REMOVED_FXFS,
                },
                BTreeSet::from([formats::gates::OLDEST_WRITABLE_STORAGE]),
            );
            bucket::create(&*bucket, layout::METADATA, meta.encode()).await.unwrap();
            let kms = make_kms(bucket.clone());
            let cell = layout::test_cell(801);
            crate::lifecycle::create(&*bucket, cell, 8010).await.unwrap();

            // Epoch 1: write two segments and cut a named version at segment 0.
            let w1 = crate::Writer::open_under(bucket.clone(), cell, (1, 1), &kms).await.unwrap();
            let seg0 = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell.id, 0), vec![0xAA; 4096])],
                ..crate::batch::Commit::default()
            })
            .cut(layout::NewVersion { id: 42, keep_last: None }, &mut w1.chain())
            .frame_as(w1.keys().encrypting(), w1.framing());
            let s0 = w1.add_segment(seg0).unwrap();
            w1.upload(s0).await.unwrap();
            let seg1 = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell.id, 1), vec![0xBB; 4096])],
                ..crate::batch::Commit::default()
            })
            .close(&mut w1.chain())
            .frame_as(w1.keys().encrypting(), w1.framing());
            let s1 = w1.add_segment(seg1).unwrap();
            w1.upload(s1).await.unwrap();
            w1.acknowledge().await.unwrap();
            w1.checkpoint().await.unwrap();
            drop(w1);

            // Epoch 2: take over at storage 11 (head is layout 43), write a segment and publish a
            // counted state so epoch 2 has both prior-epoch runs (epoch 1) and current-epoch runs.
            let w2 = crate::Writer::open_under(bucket.clone(), cell, (2, 2), &kms).await.unwrap();
            let seg2 = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell.id, 2), vec![0xCC; 4096])],
                ..crate::batch::Commit::default()
            })
            .close(&mut w2.chain())
            .frame_as(w2.keys().encrypting(), w2.framing());
            let s2 = w2.add_segment(seg2).unwrap();
            w2.upload(s2).await.unwrap();
            w2.acknowledge().await.unwrap();
            w2.checkpoint().await.unwrap();

            // Sweep the bucket to CURRENT_STORAGE (bumps <C>head from layout 43 to 44 & swaps+1).
            let report = sweep_bucket(
                &*bucket,
                Some(&kms),
                Options {
                    dry_run: false,
                    concurrency: 4,
                    settle_wait: std::time::Duration::ZERO,
                    shrink: true,
                },
            )
            .await
            .unwrap();
            assert!(report.failed.is_empty(), "{:?}", report.failed);

            // Simulate the live daemon observing the ratchet and calling `set_wal_peer`, which
            // hits an ETag mismatch on the swept head and runs `refresh_if_same_taking`.
            bucket.ratchet().advance(formats::Gates::current()).unwrap();
            let peer = layout::WalPeer {
                epoch: w2.epoch(),
                addr: "127.0.0.1:9000".to_owned(),
                incarnation: [
                    0x01, 0x9b, 0x76, 0xda, 0xa8, 0x00, 0x70, 0x01, 0x80, 0x01, 0x02, 0x03, 0x04,
                    0x05, 0x06, 0x07,
                ],
            };
            w2.set_wal_peer(Some(peer)).await.unwrap();

            // Publish another segment + state on w2.
            let seg3 = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell.id, 3), vec![0xDD; 4096])],
                ..crate::batch::Commit::default()
            })
            .close(&mut w2.chain())
            .frame_as(w2.keys().encrypting(), w2.framing());
            let s3 = w2.add_segment(seg3).unwrap();
            w2.upload(s3).await.unwrap();
            w2.acknowledge().await.unwrap();
            w2.checkpoint().await.unwrap();
            drop(w2);

            // Verify head::read and takeover recovery still see BOTH epoch-1 and epoch-2 runs,
            // named version 42, and every single extent across all 4 segments.
            let head = head::read(&*bucket, cell).await.unwrap().head().unwrap().unwrap();
            assert_eq!(head.end, 4);
            assert!(
                head.runs.len() >= 2 && head.runs[0] == (0, 1) && head.runs[1] == (2, 2),
                "prior-epoch runs were corrupted or dropped: {:?}",
                head.runs
            );
            assert!(
                head.versions.iter().any(|v| v.id == 42),
                "named version 42 was dropped: {:?}",
                head.versions
            );
            let w3 = crate::Writer::open_under(bucket.clone(), cell, (3, 3), &kms).await.unwrap();
            let state = w3.state();
            for seq in 0..4u64 {
                assert!(
                    state.extents.contains_key(&ExtentId::new(cell.id, seq)),
                    "extent {seq} missing after recovery"
                );
            }
        });
    }

    /// Review #1604 #6629: when a layout-43 object (epoch state, segment, or own extent) lands and
    /// `sweep-storage` upgrades it in place to layout 44 before a lost-response retry arrives,
    /// `states::create` and `Writer::upload` must accept the upgraded copy rather than stopping
    /// the writer with `Error::Corrupt`, while still rejecting genuinely different/corrupt bytes.
    #[test]
    fn lost_response_retry_survives_in_place_sweep_and_still_rejects_corrupt() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let store = Arc::new(object_store::memory::InMemory::new());
            let bucket = Arc::new(
                ObjectBucket::new(store.clone(), "").with_ratchet(Arc::new(
                    formats::Ratchet::from_gates(formats::Gates {
                        storage: formats::gates::OLDEST_WRITABLE_STORAGE,
                        removed_fxfs: CURRENT_REMOVED_FXFS,
                    })
                    .unwrap(),
                )),
            );
            let kms = make_kms(bucket.clone());
            let cell = layout::test_cell(802);
            crate::lifecycle::create(&*bucket, cell, 8020).await.unwrap();
            let writer =
                crate::Writer::open_under(bucket.clone(), cell, (1, 1), &kms).await.unwrap();

            // 1. State create retry after in-place sweep from layout 43 -> 44.
            let st = EpochState { format: 43, epoch: 1, n: 7, end: 1, ..EpochState::default() };
            let st_key = layout::state(cell, 1, 7);
            let (_, st_v44) = st.encode_for_storage(CURRENT_STORAGE).unwrap();
            bucket::create(&*bucket, &st_key, st_v44).await.unwrap();
            // Writer's bucket is still at storage 11 (layout 43); retrying `states::create` sees
            // the swept layout-44 state with identical semantic fields and succeeds.
            crate::states::create(&*bucket, cell, &st).await.unwrap();
            // A state with DIFFERENT fields at another slot must still fail with `Error::Corrupt`.
            let bad_key = layout::state(cell, 1, 8);
            let other_st =
                EpochState { format: 44, epoch: 1, n: 8, end: 99, ..EpochState::default() };
            let (_, other_bytes) = other_st.encode_for_storage(CURRENT_STORAGE).unwrap();
            bucket::create(&*bucket, &bad_key, other_bytes).await.unwrap();
            let want_st =
                EpochState { format: 43, epoch: 1, n: 8, end: 2, ..EpochState::default() };
            assert!(matches!(
                crate::states::create(&*bucket, cell, &want_st).await,
                Err(Error::Corrupt(_))
            ));

            // 2. Segment + own-extent upload retry after in-place sweep from layout 43 -> 44.
            let own_ext = ExtentId::new(cell.id, 0);
            let mut chain = writer.chain();
            let framing_v43 = layout::Framing { format: 43, paths: writer.paths() };
            let objs_v43 = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell.id, 1), vec![0xA5; 4096])],
                own: vec![(own_ext.sequence, vec![0x5Au8; 4096])],
                ..crate::batch::Commit::default()
            })
            .close(&mut chain)
            .frame_as(writer.keys().encrypting(), framing_v43);
            let seg_num = objs_v43.footer.segment;
            let (own_key, own_v43_body) = objs_v43.own[0].clone();
            let own_v43 = own_v43_body.read().await.unwrap();
            let seg_v43 = objs_v43.segment.read().await.unwrap();
            let seg_key = writer.paths().segment(cell, seg_num, 1);

            // Pre-populate S3 with in-place restamped layout-44 copies of both own extent & seg.
            let cell_keys = writer.keys().of(cell.id);
            let own_v44 = extent_frame::restamp(
                &own_v43,
                &layout::own_extent_footer_as(own_ext, 44),
                &cell_keys,
            )
            .unwrap();
            let seg_v44 = extent_frame::restamp(
                &seg_v43,
                &layout::encode_segment_footer_as(&objs_v43.footer, 44),
                &cell_keys,
            )
            .unwrap();
            bucket::create(&*bucket, &own_key, own_v44).await.unwrap();
            bucket::create(&*bucket, &seg_key, seg_v44).await.unwrap();

            // Admitting and uploading the layout-43 bodies sees `AlreadyExists`, verifies identical
            // encrypted payload + footer, and succeeds without stopping the writer.
            writer.add_segment(objs_v43).unwrap();
            writer.upload(seg_num).await.unwrap();

            // 3. A different segment payload at the next slot must still be rejected as Corrupt.
            let seg2_objs = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell.id, 2), vec![0x11; 4096])],
                ..crate::batch::Commit::default()
            })
            .close(&mut chain)
            .frame_as(writer.keys().encrypting(), writer.framing());
            let seg2_num = seg2_objs.footer.segment;
            let seg2_key = writer.paths().segment(cell, seg2_num, 1);
            let bogus_seg =
                layout::Segment { data: vec![0x22u8; 4096], footer: seg2_objs.footer.clone() }
                    .encode_as(writer.keys().encrypting(), 44);
            bucket::create(&*bucket, &seg2_key, bogus_seg).await.unwrap();
            writer.add_segment(seg2_objs).unwrap();
            assert!(matches!(writer.upload(seg2_num).await, Err(Error::Corrupt(_))));
        });
    }

    /// Review #1604 #6628:
    /// 1. A bucket already ratcheted to `CURRENT_STORAGE` whose `storage_versions` still lists
    ///    older versions must NOT skip `settle_wait` on round 0 even when round 0 finds 0 old
    ///    objects — catching an old object that arrives during the settle window.
    /// 2. `Writer::upload` must upgrade pre-ratchet layout-43 segments/own extents in place before
    ///    PUTting once `bucket.ratchet()` has advanced to `CURRENT_STORAGE`.
    #[test]
    fn rerun_after_prior_ratchet_still_settles_and_writer_upgrades_pre_ratchet_payloads() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // Part 1: bucket already at CURRENT_STORAGE, storage_versions still has [11, 12],
            // 0 old objects initially listed; an old object arrives 30ms later during settle_wait.
            let store = Arc::new(object_store::memory::InMemory::new());
            let bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let meta = Metadata::new(
                formats::Gates::current(),
                BTreeSet::from([formats::gates::OLDEST_WRITABLE_STORAGE, CURRENT_STORAGE]),
            );
            bucket::create(&*bucket, layout::METADATA, meta.encode()).await.unwrap();
            let cell = layout::test_cell(803);
            let rec = Record {
                format: layout::FORMAT.current,
                owner: 8030,
                made: Made::Own,
                kind: Some(CellKind::Disk),
                epoch: 1,
                holder: 1,
                token: 1,
                swaps: 1,
                opened: Some(1),
                paths_from: 1,
                level: Some(layout::Fsync::Ordered),
                ..Record::default()
            };
            let (_, head_bytes) = rec.encode_for_storage(CURRENT_STORAGE).unwrap();
            bucket::create(&*bucket, &layout::head(cell), head_bytes).await.unwrap();

            let late_bucket = bucket.clone();
            let late_key = layout::state(cell, 1, 0);
            let late_task = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                let st = EpochState { format: 43, epoch: 1, n: 0, ..EpochState::default() };
                let (_, st_v43) =
                    st.encode_for_storage(formats::gates::OLDEST_WRITABLE_STORAGE).unwrap();
                bucket::create(&*late_bucket, &late_key, st_v43).await.unwrap();
            });

            let report = sweep_bucket(
                &*bucket,
                None,
                Options {
                    dry_run: false,
                    concurrency: 4,
                    settle_wait: std::time::Duration::from_millis(120),
                    shrink: true,
                },
            )
            .await
            .unwrap();
            late_task.await.unwrap();

            assert!(report.failed.is_empty(), "{:?}", report.failed);
            assert_eq!(report.objects_rewritten, 1, "must catch late layout-43 state after settle");
            assert!(report.storage_versions_shrunk);
            let st_bytes =
                bucket::get(&*bucket, &layout::state(cell, 1, 0)).await.unwrap().unwrap().bytes;
            assert_eq!(legacy::leading_format(&st_bytes), Some(layout::FORMAT.current));

            // Part 2: Writer opened at storage 11, segment + own extent framed at layout 43 before
            // ratchet advances; once ratchet advances to CURRENT_STORAGE, Writer::upload upgrades
            // both to layout 44 before PUTting.
            let store2 = Arc::new(object_store::memory::InMemory::new());
            let bucket2 = Arc::new(
                ObjectBucket::new(store2, "").with_ratchet(Arc::new(
                    formats::Ratchet::from_gates(formats::Gates {
                        storage: formats::gates::OLDEST_WRITABLE_STORAGE,
                        removed_fxfs: CURRENT_REMOVED_FXFS,
                    })
                    .unwrap(),
                )),
            );
            let kms = make_kms(bucket2.clone());
            let cell2 = layout::test_cell(804);
            crate::lifecycle::create(&*bucket2, cell2, 8040).await.unwrap();
            let w = crate::Writer::open_under(bucket2.clone(), cell2, (1, 1), &kms).await.unwrap();
            let own_ext = ExtentId::new(cell2.id, 0);
            let mut chain = w.chain();
            let framing_v43 = layout::Framing { format: 43, paths: w.paths() };
            let objs_v43 = crate::batch::SegmentBuilder::from(crate::batch::Commit {
                extents: vec![(ExtentId::new(cell2.id, 1), vec![0x44; 4096])],
                own: vec![(own_ext.sequence, vec![0x33u8; 4096])],
                ..crate::batch::Commit::default()
            })
            .close(&mut chain)
            .frame_as(w.keys().encrypting(), framing_v43);
            let seg_num = objs_v43.footer.segment;
            let own_key = objs_v43.own[0].0.clone();
            let seg_key = w.paths().segment(cell2, seg_num, 1);

            // Ratchet advances BEFORE upload runs!
            bucket2.ratchet().advance(formats::Gates::current()).unwrap();
            w.add_segment(objs_v43).unwrap();
            w.upload(seg_num).await.unwrap();

            // Verify both landed objects in S3 are ALREADY at layout::FORMAT.current (44)!
            let cell_keys = w.keys().of(cell2.id);
            let landed_own = bucket::get(&*bucket2, &own_key).await.unwrap().unwrap().bytes;
            let own_footer = extent_frame::footer(&landed_own, &cell_keys).unwrap();
            assert_eq!(legacy::leading_format(own_footer), Some(layout::FORMAT.current));

            let landed_seg = bucket::get(&*bucket2, &seg_key).await.unwrap().unwrap().bytes;
            let seg_footer = extent_frame::footer(&landed_seg, &cell_keys).unwrap();
            assert_eq!(legacy::leading_format(seg_footer), Some(layout::FORMAT.current));
        });
    }
}
