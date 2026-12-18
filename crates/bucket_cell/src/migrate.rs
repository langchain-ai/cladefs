// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Metadata-only whole-bucket migration from pre-39 bucket layouts (`31..=38`, `storage` 1–5) to
//! layout `39+` (`storage >= 6`: taking records + per-epoch states, doc-33).
//!
//! Copies zero segment, checkpoint, or own-extent data and requires no KMS access:
//!
//! 1. Ratchets `metadata.json` (`formats` -> `metadata.json`) monotonically to `target_storage`
//!    (`>= STORAGE_EPOCH_STATES`), so live hosts immediately switch to writing layout `39+`.
//! 2. Rewrites pre-39 bucket-root metadata (`identity`, `buckets`, `objectid/*`) via conditional
//!    update (`PutMode::Update`) to `target_format`.
//! 3. Streams every cell under `tenants/` and migrates its unencrypted metadata in place:
//!    - `<C>head` (`layout 31..=38`):
//!      - **Deleted (`epoch == Head::FINAL`):** rewrites to a deleted `Record` with
//!        `paths_from = Head::FINAL - 2` so any standing fork references keep reading flat keys.
//!      - **Unclaimed (`epoch == 0`):** rewrites to an unclaimed `Record` with `paths_from = 1`.
//!      - **Claimed (`0 < epoch < Head::FINAL`):** CAS-claims `<C>head` to `epoch + 1` with
//!        `paths_from = epoch + 1` (preserving flat keys for all existing epochs `<= epoch`) and
//!        `legacy = Some(EpochState::of(&head, epoch, 0))`, then creates `<C>e/<epoch+1>/state/0`
//!        and verifies `<C>head` via GET so readers, forks, and `cladefs-gc` immediately see a
//!        trusted state.
//!    - `<C>gc/lease`, `<C>refs/*` (`Reference`, `Pin`, `Hold`, `ReaderPin`), `<C>retired/*`, and
//!      `<C>mirrors/*`: rewrites format tags `< 39` to `target_format` via CAS.
//!
//! Every write is validated by round-trip decoding before touching the bucket, and the entire run
//! is idempotent, crash-resumable, and supports `--dry-run`.

use crate::bucket::{self, Bucket, Updated};
use crate::layout::{self, CellId, EpochState, Head, Kind, Mirror, Record, Reference, Retired};
use crate::passed::CollectorLease;
use crate::{Error, cell, gates, identity, objectid, states};
use futures::stream::{self, StreamExt, TryStreamExt};

/// Maximum CAS conflict retries per metadata object before failing hard.
const CAS_RETRIES: usize = 16;

/// Default maximum concurrent per-cell / per-object migrations.
pub const DEFAULT_CONCURRENCY: usize = 16;

/// Options controlling a whole-bucket metadata-only migration to layout `39+`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Target `storage` ratchet version (`STORAGE_EPOCH_STATES..=CURRENT_STORAGE`). Never lowers
    /// an already-higher bucket ratchet.
    pub target_storage: u32,
    /// Inspects the bucket and reports what would change without writing any object.
    pub dry_run: bool,
    /// Maximum concurrent cell / objectid migrations (clamped to `>= 1`).
    pub concurrency: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            target_storage: formats::gates::CURRENT_STORAGE,
            dry_run: false,
            concurrency: DEFAULT_CONCURRENCY,
        }
    }
}

/// Summary of what [`migrate_bucket`] found and updated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub storage_from: u32,
    pub storage_to: u32,
    pub target_format: u32,
    pub dry_run: bool,
    pub identity_migrated: bool,
    pub buckets_migrated: bool,
    pub objectid_migrated: u64,
    pub objectid_already_39: u64,
    pub cells_scanned: u64,
    pub heads_live_migrated: u64,
    pub heads_unclaimed_migrated: u64,
    pub heads_deleted_migrated: u64,
    pub heads_already_39: u64,
    pub states_written: u64,
    pub collector_leases_migrated: u64,
    pub references_migrated: u64,
    pub retired_migrated: u64,
    pub mirrors_migrated: u64,
    pub metadata_already_39: u64,
}

impl Report {
    fn merge_cell(&mut self, other: CellReport) {
        self.cells_scanned += 1;
        self.heads_live_migrated += other.heads_live_migrated;
        self.heads_unclaimed_migrated += other.heads_unclaimed_migrated;
        self.heads_deleted_migrated += other.heads_deleted_migrated;
        self.heads_already_39 += other.heads_already_39;
        self.states_written += other.states_written;
        self.collector_leases_migrated += other.collector_leases_migrated;
        self.references_migrated += other.references_migrated;
        self.retired_migrated += other.retired_migrated;
        self.mirrors_migrated += other.mirrors_migrated;
        self.metadata_already_39 += other.metadata_already_39;
    }
}

#[derive(Clone, Debug, Default)]
struct CellReport {
    heads_live_migrated: u64,
    heads_unclaimed_migrated: u64,
    heads_deleted_migrated: u64,
    heads_already_39: u64,
    states_written: u64,
    collector_leases_migrated: u64,
    references_migrated: u64,
    retired_migrated: u64,
    mirrors_migrated: u64,
    metadata_already_39: u64,
}

/// Runs a metadata-only whole-bucket migration from pre-39 layouts (`31..=38`) to layout `39+`.
pub async fn migrate_bucket(bucket: &impl Bucket, options: Options) -> Result<Report, Error> {
    if options.target_storage < layout::STORAGE_EPOCH_STATES {
        return Err(Error::FormatGated {
            family: "storage",
            needed: layout::STORAGE_EPOCH_STATES,
            gated: options.target_storage,
        });
    }
    formats::Gates {
        storage: options.target_storage,
        removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
    }
    .validate()?;
    let concurrency = options.concurrency.max(1);

    // 1. Inspect / monotonically ratchet `metadata.json` first so live hosts immediately switch to
    //    layout 39+ and no new pre-39 objects are written while the sweep runs.
    let existing_gates = gates::get(bucket).await?;
    let storage_from = match existing_gates {
        Some(g) => g.storage,
        None => formats::gates::OLDEST_STORAGE,
    };
    let effective_storage = storage_from.max(options.target_storage);

    let (storage_from, storage_to) = if options.dry_run {
        (storage_from, effective_storage)
    } else {
        let ratcheted = gates::ratchet(
            bucket,
            Some(effective_storage),
            Some(formats::gates::CURRENT_REMOVED_FXFS),
        )
        .await?;
        bucket.ratchet().advance(ratcheted.to)?;
        (ratcheted.from.storage, ratcheted.to.storage)
    };
    let target_format = layout::format_for_storage(storage_to);
    debug_assert!(target_format >= layout::FORMAT_STORAGE_V6);

    let mut report = Report {
        storage_from,
        storage_to,
        target_format,
        dry_run: options.dry_run,
        ..Report::default()
    };

    // 2. Bucket-root metadata (`identity`, `buckets`, `objectid/*`).
    report.identity_migrated = migrate_identity(bucket, target_format, options.dry_run).await?;
    report.buckets_migrated = migrate_registry(bucket, target_format, options.dry_run).await?;

    let objectid_metas = bucket::list(bucket, layout::OBJECTIDS).await?;
    let objectid_results: Vec<bool> = stream::iter(objectid_metas)
        .map(|meta| migrate_objectid(bucket, meta.key, target_format, options.dry_run))
        .buffer_unordered(concurrency)
        .try_collect()
        .await?;
    for migrated in objectid_results {
        if migrated {
            report.objectid_migrated += 1;
        } else {
            report.objectid_already_39 += 1;
        }
    }

    // 3. Stream every cell under `tenants/` and migrate its head + small metadata objects.
    let cells: Vec<CellId> = cell::listed(bucket).map_err(Error::from).try_collect().await?;
    let mut results = stream::iter(cells)
        .map(|cell| migrate_cell(bucket, cell, storage_to, target_format, options.dry_run))
        .buffer_unordered(concurrency);
    while let Some(cell_report) = results.try_next().await? {
        report.merge_cell(cell_report);
    }

    Ok(report)
}

async fn migrate_identity(
    bucket: &impl Bucket,
    target_format: u32,
    dry_run: bool,
) -> Result<bool, Error> {
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, layout::IDENTITY).await? else {
            return Ok(false);
        };
        let mut id = identity::parse(&object.bytes)?;
        if id.format >= layout::FORMAT_STORAGE_V6 {
            return Ok(false);
        }
        if dry_run {
            return Ok(true);
        }
        id.format = target_format;
        let bytes = layout::encode(&id);
        identity::parse(&bytes)?;
        match bucket::update(bucket, layout::IDENTITY, bytes, &object.meta.version).await? {
            Updated::Updated(_) => return Ok(true),
            Updated::Changed => continue,
        }
    }
    Err(Error::Raced)
}

async fn migrate_registry(
    bucket: &impl Bucket,
    target_format: u32,
    dry_run: bool,
) -> Result<bool, Error> {
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, layout::BUCKETS).await? else {
            return Ok(false);
        };
        let mut registry = identity::parse_registry(&object.bytes)?;
        if registry.format >= layout::FORMAT_STORAGE_V6 {
            return Ok(false);
        }
        if dry_run {
            return Ok(true);
        }
        registry.format = target_format;
        let bytes = layout::encode(&registry);
        identity::parse_registry(&bytes)?;
        match bucket::update(bucket, layout::BUCKETS, bytes, &object.meta.version).await? {
            Updated::Updated(_) => return Ok(true),
            Updated::Changed => continue,
        }
    }
    Err(Error::Raced)
}

async fn migrate_objectid(
    bucket: &impl Bucket,
    key: String,
    target_format: u32,
    dry_run: bool,
) -> Result<bool, Error> {
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, &key).await? else {
            return Ok(false);
        };
        let mut taker = objectid::BlockTaker::decode(&object.bytes)?;
        if taker.format >= layout::FORMAT_STORAGE_V6 {
            return Ok(false);
        }
        if dry_run {
            return Ok(true);
        }
        taker.format = target_format;
        let bytes = layout::encode(&taker);
        objectid::BlockTaker::decode(&bytes)?;
        match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
            Updated::Updated(_) => return Ok(true),
            Updated::Changed => continue,
        }
    }
    Err(Error::Raced)
}

async fn migrate_cell(
    bucket: &impl Bucket,
    cell: CellId,
    target_storage: u32,
    target_format: u32,
    dry_run: bool,
) -> Result<CellReport, Error> {
    let mut report = CellReport::default();

    migrate_head(bucket, cell, target_storage, target_format, dry_run, &mut report).await?;
    migrate_collector_lease(bucket, cell, target_format, dry_run, &mut report).await?;
    migrate_refs(bucket, cell, target_format, dry_run, &mut report).await?;
    migrate_retired(bucket, cell, target_format, dry_run, &mut report).await?;
    migrate_mirrors(bucket, cell, target_format, dry_run, &mut report).await?;

    Ok(report)
}

async fn migrate_head(
    bucket: &impl Bucket,
    cell: CellId,
    target_storage: u32,
    target_format: u32,
    dry_run: bool,
    report: &mut CellReport,
) -> Result<(), Error> {
    let key = layout::head(cell);
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, &key).await? else {
            return Ok(());
        };
        if states::format_of(&object.bytes).is_some_and(|fmt| fmt >= layout::FORMAT_STORAGE_V6) {
            Record::decode(cell, &object.bytes)?;
            report.heads_already_39 += 1;
            return Ok(());
        }

        let head = Head::decode(cell, &object.bytes)?;
        let swaps = head
            .swaps
            .checked_add(1)
            .filter(|&s| s < u64::MAX)
            .ok_or_else(|| Error::Corrupt(format!("{cell}: head swaps exhausted")))?;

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
                // Keep all pre-39 epochs on flat keys so standing fork references stay readable.
                paths_from: Head::FINAL - 2,
                origin_paths_from: None,
                level: None,
                wal: None,
            };
            let (_, bytes) = record.encode_for_storage(target_storage)?;
            Record::decode(cell, &bytes)?;
            if dry_run {
                report.heads_deleted_migrated += 1;
                return Ok(());
            }
            match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
                Updated::Updated(_) => {
                    report.heads_deleted_migrated += 1;
                    return Ok(());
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
                return Err(Error::Corrupt(format!(
                    "{cell}: unclaimed pre-39 head carries non-empty state (end {})",
                    head.end
                )));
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
            };
            let (_, bytes) = record.encode_for_storage(target_storage)?;
            Record::decode(cell, &bytes)?;
            if dry_run {
                report.heads_unclaimed_migrated += 1;
                return Ok(());
            }
            match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
                Updated::Updated(_) => {
                    report.heads_unclaimed_migrated += 1;
                    return Ok(());
                }
                Updated::Changed => continue,
            }
        }

        // Claimed live/idle/shredded pre-39 cell (`0 < head.epoch < Head::FINAL`):
        // 1. CAS `<C>head` to `next_epoch = head.epoch + 1`, carrying `legacy` and setting
        //    `paths_from = next_epoch` so all pre-39 epochs keep their flat keys untouched.
        // 2. Write `<C>e/<next_epoch>/state/0` carrying the exact pre-39 progress so the cell is
        //    immediately `trusted` (`mid_take == false`) without waiting for a future writer.
        // 3. GET `<C>head` to verify our taking still stands (doc-33).
        let next_epoch = head
            .epoch
            .checked_add(1)
            .filter(|&e| e < Head::FINAL - 1)
            .ok_or_else(|| Error::Corrupt(format!("{cell}: head epoch exhausted")))?;
        let mut holder = bucket.random_u64();
        if holder == 0 || holder == head.holder {
            holder = head.holder.wrapping_add(1).max(1);
        }
        let legacy = EpochState::of(&head, head.epoch, 0);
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
            legacy: Some(legacy),
            paths_from: next_epoch,
            origin_paths_from: None,
            level: None,
            wal: None,
        };
        let open_state = EpochState::of(&head, next_epoch, 0);
        let (_, rec_bytes) = record.encode_for_storage(target_storage)?;
        let (_, state_bytes) = open_state.encode_for_storage(target_storage)?;
        Record::decode(cell, &rec_bytes)?;
        EpochState::decode(cell, next_epoch, 0, &state_bytes)?;

        if dry_run {
            report.heads_live_migrated += 1;
            report.states_written += 1;
            return Ok(());
        }

        match bucket::update(bucket, &key, rec_bytes, &object.meta.version).await? {
            Updated::Updated(_) => {}
            Updated::Changed => continue,
        }

        let state_key = layout::state(cell, next_epoch, 0);
        bucket::create(bucket, &state_key, state_bytes).await?;
        // Verify the taking record after writing `state/0` per doc-33; if a concurrent writer took
        // `next_epoch + 1` in between, it already recovered from `legacy` and runs on layout 39+.
        bucket::get(bucket, &key).await?;

        report.heads_live_migrated += 1;
        report.states_written += 1;
        return Ok(());
    }
    Err(Error::Raced)
}

async fn migrate_collector_lease(
    bucket: &impl Bucket,
    cell: CellId,
    target_format: u32,
    dry_run: bool,
    report: &mut CellReport,
) -> Result<(), Error> {
    let key = layout::collector_lease(cell);
    for _ in 0..CAS_RETRIES {
        let Some(object) = bucket::get(bucket, &key).await? else {
            return Ok(());
        };
        let mut lease = CollectorLease::decode(cell, &object.bytes)?;
        if lease.format >= layout::FORMAT_STORAGE_V6 {
            report.metadata_already_39 += 1;
            return Ok(());
        }
        if dry_run {
            report.collector_leases_migrated += 1;
            return Ok(());
        }
        lease.format = target_format;
        let bytes = layout::encode(&lease);
        CollectorLease::decode(cell, &bytes)?;
        match bucket::update(bucket, &key, bytes, &object.meta.version).await? {
            Updated::Updated(_) => {
                report.collector_leases_migrated += 1;
                return Ok(());
            }
            Updated::Changed => continue,
        }
    }
    Err(Error::Raced)
}

async fn migrate_refs(
    bucket: &impl Bucket,
    cell: CellId,
    target_format: u32,
    dry_run: bool,
    report: &mut CellReport,
) -> Result<(), Error> {
    let metas = bucket::list(bucket, &layout::references(cell)).await?;
    for meta in metas {
        match layout::kind(&meta.key) {
            Kind::Reference { .. }
            | Kind::Pin { .. }
            | Kind::Hold { .. }
            | Kind::ReaderPin { .. } => {
                for attempt in 0..CAS_RETRIES {
                    let Some(object) = bucket::get(bucket, &meta.key).await? else {
                        break;
                    };
                    let reference = Reference::decode(&object.bytes)?;
                    if reference.format >= layout::FORMAT_STORAGE_V6 {
                        report.metadata_already_39 += 1;
                        break;
                    }
                    if dry_run {
                        report.references_migrated += 1;
                        break;
                    }
                    let bytes =
                        layout::encode(&Reference::of_format(reference.owner, target_format));
                    Reference::decode(&bytes)?;
                    match bucket::update(bucket, &meta.key, bytes, &object.meta.version).await? {
                        Updated::Updated(_) => {
                            report.references_migrated += 1;
                            break;
                        }
                        Updated::Changed if attempt + 1 < CAS_RETRIES => continue,
                        Updated::Changed => return Err(Error::Raced),
                    }
                }
            }
            // Ephemeral references are 0-byte markers with no format header.
            Kind::Ephemeral { .. } => {}
            _ => {}
        }
    }
    Ok(())
}

async fn migrate_retired(
    bucket: &impl Bucket,
    cell: CellId,
    target_format: u32,
    dry_run: bool,
    report: &mut CellReport,
) -> Result<(), Error> {
    let metas = bucket::list(bucket, &layout::retired_prefix(cell)).await?;
    for meta in metas {
        if !matches!(layout::kind(&meta.key), Kind::Retired { .. }) {
            continue;
        }
        for attempt in 0..CAS_RETRIES {
            let Some(object) = bucket::get(bucket, &meta.key).await? else {
                break;
            };
            let retired = Retired::decode(&object.bytes)?;
            if retired.format >= layout::FORMAT_STORAGE_V6 {
                report.metadata_already_39 += 1;
                break;
            }
            if dry_run {
                report.retired_migrated += 1;
                break;
            }
            let bytes = layout::encode(&Retired::of_format(target_format));
            Retired::decode(&bytes)?;
            match bucket::update(bucket, &meta.key, bytes, &object.meta.version).await? {
                Updated::Updated(_) => {
                    report.retired_migrated += 1;
                    break;
                }
                Updated::Changed if attempt + 1 < CAS_RETRIES => continue,
                Updated::Changed => return Err(Error::Raced),
            }
        }
    }
    Ok(())
}

async fn migrate_mirrors(
    bucket: &impl Bucket,
    cell: CellId,
    target_format: u32,
    dry_run: bool,
    report: &mut CellReport,
) -> Result<(), Error> {
    let metas = bucket::list(bucket, &layout::mirrors(cell)).await?;
    for meta in metas {
        if !matches!(layout::kind(&meta.key), Kind::Mirror { .. }) {
            continue;
        }
        for attempt in 0..CAS_RETRIES {
            let Some(object) = bucket::get(bucket, &meta.key).await? else {
                break;
            };
            let mirror = Mirror::decode(&object.bytes)?;
            // Check raw on-disk header (not `mirror.format`): `Mirror::decode` normalizes v31..=33
            // 4-byte markers to `FORMAT.current`.
            if states::format_of(&object.bytes).is_some_and(|fmt| fmt >= layout::FORMAT_STORAGE_V6)
            {
                report.metadata_already_39 += 1;
                break;
            }
            if dry_run {
                report.mirrors_migrated += 1;
                break;
            }
            let bytes = layout::encode(&Mirror { format: target_format, state: mirror.state });
            Mirror::decode(&bytes)?;
            match bucket::update(bucket, &meta.key, bytes, &object.meta.version).await? {
                Updated::Updated(_) => {
                    report.mirrors_migrated += 1;
                    break;
                }
                Updated::Changed if attempt + 1 < CAS_RETRIES => continue,
                Updated::Changed => return Err(Error::Raced),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object_bucket::ObjectBucket;
    use crate::testing::{ratchet_at, versioned_by};
    use crate::{collector, lifecycle, writer};
    use extent_device::ExtentId;
    use futures::executor::block_on;
    use std::sync::Arc;

    #[test]
    fn migrates_pre_39_bucket_metadata_and_cells_without_copying_data() {
        block_on(async {
            let store = Arc::new(object_store::memory::InMemory::new());
            // Start as a storage-3 bucket (layout 37), like `hotbed-cladefs`.
            let old_bucket =
                Arc::new(ObjectBucket::new(store.clone(), "").with_ratchet(ratchet_at(3)));
            gates::spread(
                formats::Gates { storage: 3, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS },
                &*old_bucket,
            )
            .await
            .unwrap();

            // Seed format-31 `identity`, `buckets`, and `objectid` objects.
            let old_id = identity::Identity { format: 31, number: 1, id: 0x1234 };
            bucket::create(&*old_bucket, layout::IDENTITY, layout::encode(&old_id)).await.unwrap();
            let old_reg = identity::Registry {
                format: 31,
                version: 1,
                buckets: vec![identity::Entry {
                    number: 1,
                    id: 0x1234,
                    details: identity::Details::default(),
                }],
            };
            bucket::create(&*old_bucket, layout::BUCKETS, layout::encode(&old_reg)).await.unwrap();
            let old_block = objectid::BlockTaker::of_format(99, 31);
            bucket::create(&*old_bucket, &layout::objectid_block(1), layout::encode(&old_block))
                .await
                .unwrap();

            // 1. Live claimed cell with uploaded data + version + checkpoint + ref + retired +
            //    v31 4-byte mirror marker + collector lease at format 31.
            let live_cell = layout::test_cell(10);
            lifecycle::create(&*old_bucket, live_cell, 1).await.unwrap();
            let w = writer::Writer::open(old_bucket.clone(), live_cell, 7, 1).await.unwrap();
            let ext = ExtentId::new(live_cell.id, 1);
            let payload = b"hello pre-39 data stays untouched".to_vec();
            let at = versioned_by(&w, vec![(ext, payload.clone())], 42).await;
            assert_eq!(at, 0);
            w.checkpoint().await.unwrap();
            drop(w);

            // Capture raw segment bytes & key before migration to verify zero data copy/rewrite.
            let seg_key = layout::flat::segment(live_cell, 0, 1);
            let seg_before = bucket::get(&*old_bucket, &seg_key).await.unwrap().unwrap();

            // Seed pre-39 ref, retired, v31 4-byte mirror, and format-31 collector lease.
            let child = layout::test_cell(11);
            let ref_key = layout::reference(live_cell, 0, child);
            bucket::create(&*old_bucket, &ref_key, layout::encode(&Reference::of_format(55, 31)))
                .await
                .unwrap();
            let ret_key = layout::retired(live_cell, 0, layout::test_cell(12));
            bucket::create(&*old_bucket, &ret_key, layout::encode(&Retired::of_format(31)))
                .await
                .unwrap();
            let mir_key = layout::mirror(live_cell, 0);
            // v31..=v35 4-byte legacy mirror marker.
            bucket::create(&*old_bucket, &mir_key, 31u32.to_le_bytes().to_vec()).await.unwrap();
            let lease_key = layout::collector_lease(live_cell);
            let old_lease = CollectorLease {
                format: 31,
                epoch: 1,
                holder: 1,
                until: 0,
                ended: 10,
                passed: None,
            };
            bucket::create(&*old_bucket, &lease_key, layout::encode(&old_lease)).await.unwrap();

            // 2. Unclaimed pre-39 cell (epoch == 0).
            let unclaimed_cell = layout::test_cell(20);
            lifecycle::create(&*old_bucket, unclaimed_cell, 2).await.unwrap();

            // 3. Deleted pre-39 cell (epoch == Head::FINAL).
            let deleted_cell = layout::test_cell(30);
            lifecycle::create(&*old_bucket, deleted_cell, 3).await.unwrap();
            lifecycle::delete(&*old_bucket, deleted_cell, 9, 1).await.unwrap();

            // Verify all three heads are currently pre-39.
            for c in [live_cell, unclaimed_cell, deleted_cell] {
                let raw = bucket::get(&*old_bucket, &layout::head(c)).await.unwrap().unwrap();
                assert!(states::format_of(&raw.bytes).unwrap() < 39);
            }

            // Dry run reports everything and writes nothing.
            let migrator_bucket = Arc::new(ObjectBucket::new(store.clone(), ""));
            let dry = migrate_bucket(
                &*migrator_bucket,
                Options {
                    target_storage: formats::gates::CURRENT_STORAGE,
                    dry_run: true,
                    concurrency: 4,
                },
            )
            .await
            .unwrap();
            assert!(dry.dry_run);
            assert_eq!(dry.storage_from, 3);
            assert_eq!(dry.storage_to, formats::gates::CURRENT_STORAGE);
            assert!(dry.identity_migrated);
            assert!(dry.buckets_migrated);
            assert_eq!(dry.objectid_migrated, 1);
            assert_eq!(dry.cells_scanned, 3);
            assert_eq!(dry.heads_live_migrated, 1);
            assert_eq!(dry.heads_unclaimed_migrated, 1);
            assert_eq!(dry.heads_deleted_migrated, 1);
            assert_eq!(dry.states_written, 1);
            assert_eq!(dry.collector_leases_migrated, 1);
            assert_eq!(dry.references_migrated, 1);
            assert_eq!(dry.retired_migrated, 1);
            assert_eq!(dry.mirrors_migrated, 1);
            // Bucket still untouched at storage 3.
            assert_eq!(gates::get(&*migrator_bucket).await.unwrap().unwrap().storage, 3);

            // Real migration run.
            let done = migrate_bucket(
                &*migrator_bucket,
                Options {
                    target_storage: formats::gates::CURRENT_STORAGE,
                    dry_run: false,
                    concurrency: 4,
                },
            )
            .await
            .unwrap();
            assert!(!done.dry_run);
            assert_eq!(done.storage_from, 3);
            assert_eq!(done.storage_to, formats::gates::CURRENT_STORAGE);
            assert!(done.identity_migrated);
            assert!(done.buckets_migrated);
            assert_eq!(done.objectid_migrated, 1);
            assert_eq!(done.heads_live_migrated, 1);
            assert_eq!(done.heads_unclaimed_migrated, 1);
            assert_eq!(done.heads_deleted_migrated, 1);
            assert_eq!(done.states_written, 1);
            assert_eq!(done.collector_leases_migrated, 1);
            assert_eq!(done.references_migrated, 1);
            assert_eq!(done.retired_migrated, 1);
            assert_eq!(done.mirrors_migrated, 1);

            // Verify every migrated metadata object now has format == target_format (>= 39).
            let expected_fmt = layout::format_for_storage(formats::gates::CURRENT_STORAGE);
            assert_eq!(
                identity::get(&*migrator_bucket).await.unwrap().unwrap().format,
                expected_fmt
            );
            assert_eq!(
                identity::registry(&*migrator_bucket).await.unwrap().unwrap().format,
                expected_fmt
            );
            let block_raw =
                bucket::get(&*migrator_bucket, &layout::objectid_block(1)).await.unwrap().unwrap();
            assert_eq!(
                objectid::BlockTaker::decode(&block_raw.bytes).unwrap().format,
                expected_fmt
            );
            for c in [live_cell, unclaimed_cell, deleted_cell] {
                let raw = bucket::get(&*migrator_bucket, &layout::head(c)).await.unwrap().unwrap();
                assert_eq!(states::format_of(&raw.bytes), Some(expected_fmt));
                Record::decode(c, &raw.bytes).unwrap();
            }
            assert_eq!(
                CollectorLease::decode(
                    live_cell,
                    &bucket::get(&*migrator_bucket, &lease_key).await.unwrap().unwrap().bytes,
                )
                .unwrap()
                .format,
                expected_fmt
            );
            assert_eq!(
                Reference::decode(
                    &bucket::get(&*migrator_bucket, &ref_key).await.unwrap().unwrap().bytes,
                )
                .unwrap()
                .format,
                expected_fmt
            );
            assert_eq!(
                Retired::decode(
                    &bucket::get(&*migrator_bucket, &ret_key).await.unwrap().unwrap().bytes,
                )
                .unwrap()
                .format,
                expected_fmt
            );
            let mir_decoded = Mirror::decode(
                &bucket::get(&*migrator_bucket, &mir_key).await.unwrap().unwrap().bytes,
            )
            .unwrap();
            assert_eq!(mir_decoded.format, expected_fmt);
            assert!(mir_decoded.is_marked());

            // Verify segment object was NEVER copied or modified (identical version + bytes).
            let seg_after = bucket::get(&*migrator_bucket, &seg_key).await.unwrap().unwrap();
            assert_eq!(seg_after.meta.version, seg_before.meta.version);
            assert_eq!(seg_after.bytes, seg_before.bytes);

            // Live cell is immediately trusted, readable, recoverable, and collectable on 39+.
            let trusted = states::read_trusted(&*migrator_bucket, live_cell).await.unwrap();
            assert!(trusted.is_trusted());
            let trusted_head = trusted.head().unwrap().unwrap();
            assert_eq!(trusted_head.end, 1);
            assert_eq!(trusted_head.version(42).map(|v| v.at), Some(0));
            assert!(!trusted_head.mid_take());

            // Taking the migrated live cell recovers the pre-39 segment in place without copying
            // any data and preserves version 42.
            let w2 = writer::Writer::open(migrator_bucket.clone(), live_cell, 8, 2).await.unwrap();
            assert_eq!(w2.chain().next_segment(), 1);
            assert_eq!(w2.head().version(42).map(|v| v.at), Some(0));
            let state = w2.state();
            assert_eq!(&*state.extents.get(&ext).unwrap().key, seg_key);
            drop(w2);

            // Collector pass succeeds on all migrated cells.
            let mut gc = collector::Collector::new();
            gc.collect(&*migrator_bucket, 1).await.unwrap();

            // Second migration run is a clean idempotent no-op.
            let second = migrate_bucket(
                &*migrator_bucket,
                Options {
                    target_storage: formats::gates::CURRENT_STORAGE,
                    dry_run: false,
                    concurrency: 4,
                },
            )
            .await
            .unwrap();
            assert!(!second.identity_migrated);
            assert!(!second.buckets_migrated);
            assert_eq!(second.objectid_migrated, 0);
            assert_eq!(second.heads_live_migrated, 0);
            assert_eq!(second.heads_unclaimed_migrated, 0);
            assert_eq!(second.heads_deleted_migrated, 0);
            assert_eq!(second.states_written, 0);
            assert_eq!(second.collector_leases_migrated, 0);
            assert_eq!(second.references_migrated, 0);
            assert_eq!(second.retired_migrated, 0);
            assert_eq!(second.mirrors_migrated, 0);

            // Refuses target_storage < 6.
            let err = migrate_bucket(
                &*migrator_bucket,
                Options { target_storage: 5, dry_run: true, concurrency: 1 },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, Error::FormatGated { needed: 6, gated: 5, .. }));
        });
    }
}
