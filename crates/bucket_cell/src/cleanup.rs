// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Inline writer cleanup (board 18874; `docs/design/writer-inline-cleanup.md`).
//!
//! A layout-39+ writer deletes its own cell's dead [`layout::CellData`] objects (segments, own
//! extents, checkpoints, and superseded per-epoch states) inline during its uploader's checkpoint
//! round, and clears predecessor-epoch leftovers already listed by [`crate::states::freeze`] once
//! its first state is counted.
//!
//! Safety order:
//! 1. The state is written and counted by a [`crate::states::count`] GET (`writer_counts`).
//! 2. `<C>refs/` is listed by delimiter (`list_delimited`, `writer_lists_after` / `writerPrefixes`)
//!    so holder handoffs under the same `<C>refs/<at>/` prefix never vanish across listing pages.
//! 3. Every kept origin (`counted.head.versions` and every listed `<C>refs/<at>/`, including stale
//!    reader pins and unknown keys under `<at>/`) is recovered for both `named` and `touched`
//!    (`writer_keeps_recovery`). Any failed listing, unrecognized entry under `<C>refs/`,
//!    out-of-range `at >= head.end`, or failed origin recovery aborts all deletes for that round.
//! 4. Candidates come strictly from memory (keys known to this writer, never from listing the
//!    cell, and never ahead of the counted state) and are evaluated by the collector's own
//!    [`crate::collector::CellDataKeep::doomed`].

use crate::bucket::{self, Bucket};
use crate::collector::{CellDataKeep, Ended};
use crate::layout::{self, CellId, Head, Keys as _};
use crate::recovery::{self, Checkpoints, Extents};
use crate::{Error, Writer, rules};
use rustc_hash::FxHashSet;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// Bounded attempts for optional inline cleanup `LIST` and `DELETE` requests so transient
/// single-request hiccups succeed while sustained outages fail fast and retry next round without
/// stalling the uploader or failing commits.
const CLEANUP_ATTEMPTS: u32 = 2;

/// Simulated hold injected under BUGGIFY between state count and `<C>refs/` listing, and between
/// listing and deletion, to widen concurrent fork / reader / takeover races.
const CLEANUP_HOLD: Duration = Duration::from_secs(2);

/// Simulated hold injected under BUGGIFY immediately before a delete batch so a takeover can
/// complete before an already-decided delete lands.
const LATE_DELETE_HOLD: Duration = Duration::from_secs(5);

pub use crate::refs::{ListedRefs, parse_page as parse_refs_listing};

/// Lists `<C>refs/` by delimiter (`/`), paginating with bounded retries.
///
/// Delegates to [`crate::refs::list_bounded`] so handoffs between two holders of the same origin
/// `<C>refs/<at>/` never disappear across listing pages, and every keeper kind under `<at>/`
/// (including reader pins and unknown future keepers) retains `at`.
pub async fn list_refs(bucket: &impl Bucket, cell: CellId) -> Result<ListedRefs, bucket::Error> {
    crate::refs::list_bounded(bucket, cell, CLEANUP_ATTEMPTS).await
}

/// Own-cell object keys retained by a single kept origin `(cell, at)`.
#[derive(Clone, Debug, Default)]
pub struct OriginKeep {
    /// Own-cell objects holding live extents of the state at `at`.
    pub named: FxHashSet<String>,
    /// Own-cell objects (checkpoints and segments) read while recovering the state at `at`.
    pub touched: BTreeSet<String>,
}

/// Recovers the own-cell `named` and `touched` sets for origin `(writer.cell(), at)` under the
/// writer's counted `head`.
///
/// Refuses any `at >= head.end` conservatively so cleanup never acts on an origin outside the
/// counted state's view.
pub async fn recover_origin<B: Bucket, W: Bucket>(
    bucket: &B,
    writer: &Writer<W>,
    head: &Head,
    at: u64,
) -> Result<OriginKeep, Error> {
    let cell = writer.cell();
    if at >= head.end {
        return Err(Error::Lost(format!(
            "cell {cell}: kept origin {at:x} is at or past counted state end {:x}",
            head.end
        )));
    }
    let checkpoints = Checkpoints::new(bucket, 0).holding(writer.keys());
    let ats = BTreeSet::from([at]);
    let (named, touched) = recovery::keys_at(&checkpoints, cell, &ats, Some(head)).await?;
    let own = |key: &String| layout::cell_of(key) == Some(cell);
    Ok(OriginKeep {
        named: named.into_iter().filter(own).collect(),
        touched: touched.into_iter().filter(own).collect(),
    })
}

/// Exact snapshot of a layout-39+ writer's counted state (`head` and the extent map at `head.end`).
#[derive(Clone)]
pub struct CountedState {
    pub head: Head,
    pub extents: Extents,
}

/// Inputs snapshotted atomically from a writer for one inline cleanup round.
#[derive(Clone)]
pub struct CleanupSnapshot {
    pub counted: CountedState,
    /// In-memory candidate [`layout::CellData`] keys of `counted.head`'s cell that are already
    /// covered by `counted.head` (never ahead of it).
    pub candidates: Vec<String>,
}

impl CleanupSnapshot {
    /// Returns whether at least one candidate would be doomed against `counted.head` alone
    /// (ignoring kept origins). Because adding origins can only keep more objects, a `false`
    /// result proves no deletes are possible this round without issuing any bucket `LIST`.
    pub fn has_potential_doomed(&self, cell: CellId) -> bool {
        if self.candidates.is_empty() {
            return false;
        }
        let empty = BTreeMap::new();
        !decide_doomed(cell, self, &empty).is_empty()
    }
}

/// Outcome of executing the deletion phase of one inline cleanup round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CleanupResult {
    /// Number of dead objects deleted from the bucket in this round.
    pub deleted: usize,
    /// Number of delete batches that failed and remain queued for retry next round.
    pub failed_batches: usize,
}

/// Collects the own-cell `named` and `touched` sets of `counted` (without kept origins).
fn counted_sets(cell: CellId, counted: &CountedState) -> (FxHashSet<String>, BTreeSet<String>) {
    let mut named: FxHashSet<String> = FxHashSet::default();
    for loc in counted.extents.values() {
        if layout::cell_of(&loc.key) == Some(cell) && !named.contains(loc.key.as_ref()) {
            named.insert(loc.key.to_string());
        }
    }
    let mut touched = BTreeSet::new();
    if rules().writer_keeps_recovery {
        let head = &counted.head;
        let from = match head.checkpoint {
            Some((cp_seg, cp_epoch)) => {
                touched.insert(head.paths.checkpoint(cell, cp_seg, cp_epoch));
                cp_seg.saturating_add(1)
            }
            None => 0,
        };
        for (seg, seg_epoch) in head.segments(from) {
            touched.insert(head.paths.segment(cell, seg, seg_epoch));
        }
    }
    (named, touched)
}

/// Decides which candidate keys in `snapshot` may be deleted given the recovered `origins`,
/// delegating directly to the collector's shared [`CellDataKeep::doomed`].
pub fn decide_doomed<'a>(
    cell: CellId,
    snapshot: &'a CleanupSnapshot,
    origins: &BTreeMap<u64, Arc<OriginKeep>>,
) -> Vec<&'a str> {
    let (mut named, mut touched) = counted_sets(cell, &snapshot.counted);
    let keep_recovery = rules().writer_keeps_recovery;
    let head = &snapshot.counted.head;
    for (&at, origin) in origins {
        named.extend(origin.named.iter().cloned());
        if keep_recovery {
            touched.extend(origin.touched.iter().cloned());
            // Also keep the exact checkpoint at `at` even if it was written (by this writer or a
            // fork's `recovery::checkpoint_at`) after `origin` was first cached (review 1430 #6254).
            if let Some(seg_epoch) = head.epoch_of(at) {
                touched.insert(head.paths.checkpoint(cell, at, seg_epoch));
            }
        }
    }
    let ended = [Ended::of(&snapshot.counted.head)];
    let keep = CellDataKeep {
        cell,
        head: Some(&snapshot.counted.head),
        ended: &ended,
        dead: false,
        mid_take: snapshot.counted.head.mid_take(),
        touched: &touched,
        named: &named,
    };
    let doomed = keep.doomed(snapshot.candidates.iter().map(String::as_str));
    let mut keys: Vec<&'a str> = doomed.into_iter().collect();
    keys.sort_unstable();
    keys
}

/// BUGGIFY yield/hold between counting the writer's state and listing `<C>refs/`.
pub async fn before_list_refs() {
    crate::buggify::maybe_yield("cleanup::before_list_refs").await;
    if crate::buggify!(0.3) {
        crate::buggify::hold(CLEANUP_HOLD).await;
    }
}

/// Deletes every candidate key that [`decide_doomed`] marks dead, removing only successfully
/// deleted batches from `writer`'s in-memory candidate set so any failed batch retries next round.
pub async fn delete_doomed<B: Bucket, W: Bucket>(
    bucket: &B,
    writer: &Writer<W>,
    snapshot: &CleanupSnapshot,
    origins: &BTreeMap<u64, Arc<OriginKeep>>,
) -> CleanupResult {
    let cell = writer.cell();
    let doomed = decide_doomed(cell, snapshot, origins);
    if doomed.is_empty() {
        return CleanupResult::default();
    }
    // BUGGIFY site between listing/decision and deletes.
    crate::buggify::maybe_yield("cleanup::before_delete").await;
    if crate::buggify!(0.3) {
        crate::buggify::hold(CLEANUP_HOLD).await;
    }
    let mut result = CleanupResult::default();
    for chunk in doomed.chunks(bucket::DELETE_BATCH) {
        // BUGGIFY site holding a delete batch past a concurrent takeover.
        crate::buggify::maybe_yield("cleanup::before_delete_batch").await;
        if crate::buggify!(0.2) {
            crate::buggify::hold(LATE_DELETE_HOLD).await;
        }
        match delete_batch_bounded(bucket, chunk).await {
            Ok(()) => {
                writer.forget_deleted(chunk);
                result.deleted = result.deleted.saturating_add(chunk.len());
                crate::buggify::probe("writer_cleanup_deleted");
            }
            Err(err) => {
                log::warn!(
                    "cladefs: inline cleanup failed deleting {} objects for cell {cell}: {err}; \
                     will retry next round",
                    chunk.len()
                );
                result.failed_batches = result.failed_batches.saturating_add(1);
            }
        }
    }
    result
}

async fn delete_batch_bounded(bucket: &impl Bucket, keys: &[&str]) -> Result<(), bucket::Error> {
    let mut attempt = 0u32;
    loop {
        match bucket.delete_batch(keys).await {
            Ok(()) => return Ok(()),
            Err(err @ (bucket::Error::Refused(_) | bucket::Error::Unsupported)) => return Err(err),
            Err(err) => {
                attempt = attempt.saturating_add(1);
                if attempt >= CLEANUP_ATTEMPTS {
                    return Err(err);
                }
                bucket.pause(attempt).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::{Listing, Meta, Version};
    use crate::layout::{self, CellId, Head, Paths};

    const CELL: CellId = layout::test_cell(42);
    const OTHER: CellId = layout::test_cell(99);

    fn meta(key: String) -> Meta {
        Meta { key, size: 1, version: Version::default(), modified: 0 }
    }

    fn counted_head(epoch: u64, end: u64, checkpoint: Option<u64>, state_n: u64) -> Head {
        let mut head = Head::of(crate::record::Made::Root, 1);
        head.epoch = epoch;
        head.paths = Paths { from: 1 };
        head.state = Some((epoch, state_n));
        if end > 0 {
            head = head.holding(epoch, end);
        }
        head.checkpoint = checkpoint.map(|seg| (seg, epoch));
        head
    }

    #[test]
    fn parse_refs_listing_flags_direct_objects_and_malformed_prefixes() {
        let refs = layout::references(CELL);
        // Unknown key directly under `refs/` (no trailing `/<at>/` segment).
        let listing = Listing {
            prefixes: vec![layout::origin(CELL, 0)],
            objects: vec![meta(format!("{refs}unknown-direct-key"))],
            next: None,
        };
        let parsed = parse_refs_listing(CELL, &listing);
        assert_eq!(parsed.ats, BTreeSet::from([0]));
        assert_eq!(
            parsed.unrecognized.as_deref(),
            Some(format!("{refs}unknown-direct-key").as_str())
        );

        // Malformed `<at>` prefix (not padded base32, base32 overflow, or wrong cell).
        for bad in [
            format!("{refs}not-a-number/"),
            format!("{refs}zzzzzzzzzzzzz/"),
            format!("{refs}0/"),
            layout::origin(OTHER, 0),
        ] {
            let listing = Listing { prefixes: vec![bad.clone()], objects: Vec::new(), next: None };
            let parsed = parse_refs_listing(CELL, &listing);
            assert!(parsed.ats.is_empty(), "bad prefix {bad} must not parse as a valid origin");
            assert_eq!(parsed.unrecognized.as_deref(), Some(bad.as_str()));
        }
    }

    #[test]
    fn parse_refs_listing_handles_edge_origin_values() {
        let edges = [0u64, 1, 10, u64::MAX - 1, u64::MAX];
        let listing = Listing {
            prefixes: edges.iter().map(|&at| layout::origin(CELL, at)).collect(),
            objects: Vec::new(),
            next: None,
        };
        let parsed = parse_refs_listing(CELL, &listing);
        assert_eq!(parsed.unrecognized, None);
        assert_eq!(parsed.ats, edges.into_iter().collect());
    }

    #[tokio::test]
    async fn list_refs_captures_every_keeper_kind_including_reader_pin_and_unknown_under_at() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Direct(SimBucket::new());
        let child = layout::test_cell(7);
        let keys = [
            layout::reference(CELL, 0, child),
            layout::ephemeral_reference(CELL, 1, 55, child),
            layout::reader_pin(CELL, 2, 77),
            layout::hold(CELL, 3, 2, 88),
            layout::pin(CELL, 4, 99),
            // Unknown future keeper under a valid `<at>/` prefix still keeps `at = 5`.
            format!("{}future-keeper-v99", layout::origin(CELL, 5)),
        ];
        for key in &keys {
            bucket::create(&bucket, key, Vec::new()).await.unwrap();
        }
        let listed = list_refs(&bucket, CELL).await.unwrap();
        assert_eq!(listed.unrecognized, None);
        assert_eq!(listed.ats, BTreeSet::from([0, 1, 2, 3, 4, 5]));

        // A direct unknown key under `refs/` triggers `unrecognized = Some(...)`.
        let bogus = format!("{}bogus-direct", layout::references(CELL));
        bucket::create(&bucket, &bogus, Vec::new()).await.unwrap();
        let listed = list_refs(&bucket, CELL).await.unwrap();
        assert_eq!(listed.unrecognized.as_deref(), Some(bogus.as_str()));
    }

    #[tokio::test]
    async fn recover_origin_refuses_at_end_past_end_and_u64_max() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Arc::new(Direct(SimBucket::new()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let writer = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        let head = counted_head(1, 5, Some(4), 1);

        // `at` at `head.end`, past `head.end`, and `u64::MAX` must all be refused.
        for bad_at in [5u64, 6, u64::MAX - 1, u64::MAX] {
            let err = recover_origin(&*bucket, &writer, &head, bad_at).await.unwrap_err();
            assert!(
                matches!(err, Error::Lost(_)),
                "expected Error::Lost for out-of-range at={bad_at}, got {err:?}"
            );
        }
        // Empty cell (`end == 0`) refuses `at == 0` too.
        let empty = counted_head(1, 0, None, 0);
        let err = recover_origin(&*bucket, &writer, &empty, 0).await.unwrap_err();
        assert!(matches!(err, Error::Lost(_)), "expected Error::Lost for at=0 on empty cell");
    }

    #[test]
    fn decide_doomed_never_touches_non_cell_data_foreign_cell_or_ahead_objects() {
        let paths = Paths { from: 1 };
        let head = counted_head(2, 5, Some(4), 3);
        let dead_seg = paths.segment(CELL, 0, 2);
        let ahead_seg = paths.segment(CELL, 5, 2);
        let ahead_ext = paths.extent(CELL, 2, 5, extent_device::ExtentId::new(CELL.id, 1));
        let live_ckpt = paths.checkpoint(CELL, 4, 2);
        let dead_ckpt = paths.checkpoint(CELL, 2, 2);
        let ahead_ckpt = paths.checkpoint(CELL, 5, 2);
        let dead_state = layout::state(CELL, 2, 2);
        let live_state = layout::state(CELL, 2, 3);
        let ahead_state = layout::state(CELL, 2, 4);
        let prev_state = layout::state(CELL, 1, 9);
        let foreign_seg = paths.segment(OTHER, 0, 1);
        let head_key = layout::head(CELL);
        let ref_key = layout::reference(CELL, 0, OTHER);
        let retired_key = layout::retired(CELL, 0, OTHER);
        let reader_pin_key = layout::reader_pin(CELL, 0, 1);
        let mirror_key = layout::mirror(CELL, 0);
        let evidence_key = layout::evidence(CELL, 0, 0, 1);
        let lease_key = layout::collector_lease(CELL);

        let snapshot = CleanupSnapshot {
            counted: CountedState { head, extents: Extents::default() },
            candidates: vec![
                dead_seg.clone(),
                ahead_seg,
                ahead_ext,
                live_ckpt,
                dead_ckpt.clone(),
                ahead_ckpt,
                dead_state.clone(),
                live_state,
                ahead_state,
                prev_state.clone(),
                foreign_seg,
                head_key,
                ref_key,
                retired_key,
                reader_pin_key,
                mirror_key,
                evidence_key,
                lease_key,
            ],
        };
        let doomed = decide_doomed(CELL, &snapshot, &BTreeMap::new());
        let mut expected =
            vec![dead_seg.as_str(), dead_ckpt.as_str(), dead_state.as_str(), prev_state.as_str()];
        expected.sort_unstable();
        assert_eq!(doomed, expected);
    }

    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn range(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }
    }

    fn draw_edge_at(rng: &mut XorShift64) -> u64 {
        match rng.range(6) {
            0 => 0,
            1 => 1,
            2 => u64::MAX - 1,
            3 => u64::MAX,
            4 => rng.next_u64() % 64,
            _ => rng.next_u64(),
        }
    }

    fn draw_hostile_token(rng: &mut XorShift64) -> String {
        const CHARS: &[u8] = b"0123456789abcdefABCDEFgGzZ._-+/";
        let len = rng.range(24);
        (0..len).map(|_| CHARS[rng.range(CHARS.len())] as char).collect()
    }

    async fn write_commit<B: Bucket + 'static>(
        writer: &Writer<B>,
        extents: Vec<(extent_device::ExtentId, Vec<u8>)>,
        frees: Vec<extent_device::ExtentId>,
    ) -> u64 {
        use crate::batch::{Commit, SegmentBuilder};
        let batch = SegmentBuilder::from(Commit { extents, frees, ..Commit::default() });
        let framed =
            batch.close(&mut writer.chain()).frame_as(writer.keys().encrypting(), writer.framing());
        let at = writer.add_segment(framed).unwrap();
        writer.upload(at).await.unwrap();
        writer.acknowledge().await.unwrap();
        at
    }

    async fn run_cleanup<B: Bucket + 'static>(
        bucket: &B,
        writer: &Writer<B>,
    ) -> Result<CleanupResult, Error> {
        let Some(snapshot) = writer.cleanup_snapshot() else {
            return Ok(CleanupResult::default());
        };
        let listed =
            list_refs(bucket, writer.cell()).await.map_err(|err| Error::Read(err.to_string()))?;
        if listed.unrecognized.is_some() {
            return Ok(CleanupResult::default());
        }
        let mut origins = BTreeMap::new();
        for at in listed.ats {
            let keep = recover_origin(bucket, writer, &snapshot.counted.head, at).await?;
            origins.insert(at, Arc::new(keep));
        }
        Ok(delete_doomed(bucket, writer, &snapshot, &origins).await)
    }

    #[tokio::test]
    async fn take_leftovers_cleared_after_first_state_counts() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Arc::new(Direct(SimBucket::new()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let w1 = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        let e1 = extent_device::ExtentId::new(CELL.id, 1);
        let e2 = extent_device::ExtentId::new(CELL.id, 2);
        let b1 = vec![0x11; 4096];
        let b2 = vec![0x22; 4096];
        let s0 = write_commit(&w1, vec![(e1, b1.clone())], vec![]).await;
        w1.checkpoint().await.unwrap();
        let s1 = write_commit(&w1, vec![(e2, b2.clone())], vec![]).await;
        w1.checkpoint().await.unwrap();
        let s0_key = w1.paths().segment(CELL, s0, w1.epoch());
        let s1_key = w1.paths().segment(CELL, s1, w1.epoch());
        let ckpt1_key = w1.paths().checkpoint(CELL, s1, w1.epoch());
        let old_states: Vec<String> =
            crate::testing::states(&*bucket, CELL).await.into_iter().map(|m| m.key).collect();
        assert!(!old_states.is_empty());
        drop(w1);

        // Taker opens lazily in epoch 2 and freezes epoch 1.
        let w2 = Writer::open_lazily(bucket.clone(), CELL, 2, 2).await.unwrap();
        assert!(w2.has_take_leftovers(), "take must retain predecessor leftovers");
        // Before epoch 2's first state counts, cleanup cannot run.
        assert!(!w2.counted(), "new epoch's first state is lazy until acknowledged");
        assert!(w2.cleanup_snapshot().is_none(), "no cleanup before first state counts");

        // Free e1 in epoch 2 and checkpoint so epoch 2's state counts and supersedes epoch 1.
        write_commit(&w2, vec![], vec![e1]).await;
        w2.checkpoint().await.unwrap();
        assert!(w2.counted());

        let result = run_cleanup(&*bucket, &w2).await.unwrap();
        assert!(result.deleted > 0);
        assert_eq!(result.failed_batches, 0);

        // Predecessor's dead segment 0, superseded checkpoint 1 (touched by recovery), and old
        // states are gone; live s1 stays.
        assert!(bucket.head(&s0_key).await.is_err(), "dead predecessor segment must be deleted");
        assert!(
            bucket.head(&ckpt1_key).await.is_err(),
            "dead predecessor checkpoint must be deleted"
        );
        for old_state in &old_states {
            assert!(
                bucket.head(old_state).await.is_err(),
                "predecessor state {old_state} must be deleted"
            );
        }
        assert!(bucket.head(&s1_key).await.is_ok(), "live predecessor segment must stay");

        // Recovering the cell from the bucket reads live extent e2 byte-for-byte.
        let head = crate::head::get(&*bucket, CELL).await.unwrap().unwrap();
        let recovered = crate::recover(&*bucket, CELL, head.origin()).await.unwrap();
        assert_eq!(recovered.state.extents.len(), 1);
        let loc = recovered.state.extents.get(&e2).unwrap();
        assert_eq!(crate::testing::read(&bucket, e2, loc).await.unwrap(), b2);
    }

    #[tokio::test]
    async fn keeps_origin_recovery_touched_objects() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Arc::new(Direct(SimBucket::new()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let writer = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        let e1 = extent_device::ExtentId::new(CELL.id, 1);
        let e2 = extent_device::ExtentId::new(CELL.id, 2);
        let b1 = vec![0x33; 4096];
        let b2 = vec![0x44; 4096];

        // s0 holds e1, checkpoint at s0.
        let s0 = write_commit(&writer, vec![(e1, b1)], vec![]).await;
        writer.checkpoint().await.unwrap();
        let ckpt0_key = writer.paths().checkpoint(CELL, s0, writer.epoch());

        // s1 only frees e1 (NO new extents in s1!), NO checkpoint at s1: recovering origin `s1`
        // MUST read both `ckpt0` and `s1` (`touched`), even though `origin.named` is empty!
        let s1 = write_commit(&writer, vec![], vec![e1]).await;
        let s1_key = writer.paths().segment(CELL, s1, writer.epoch());

        // Pin origin `s1` with a fork reference.
        let child = layout::test_cell(88);
        let ref_key = layout::reference(CELL, s1, child);
        bucket::create(&*bucket, &ref_key, Vec::new()).await.unwrap();

        // Advance to s2 with e2 and checkpoint at s2 so `ckpt0` and `s1` are no longer needed by
        // the live head — ONLY by recovering origin `s1` (`touched`).
        let _s2 = write_commit(&writer, vec![(e2, b2)], vec![]).await;
        writer.checkpoint().await.unwrap();

        let _ = run_cleanup(&*bucket, &writer).await.unwrap();

        assert!(
            bucket.head(&ckpt0_key).await.is_ok(),
            "checkpoint touched when recovering pinned origin must stay"
        );
        assert!(
            bucket.head(&s1_key).await.is_ok(),
            "free-only segment touched when recovering pinned origin must stay"
        );
        // Recovery at the pinned origin must still succeed, reading ckpt0 and s1 (`touched`) with
        // no live extents (`named` empty).
        let head = crate::head::get(&*bucket, CELL).await.unwrap().unwrap();
        let origin_keep = recover_origin(&*bucket, &writer, &head, s1).await.unwrap();
        assert!(origin_keep.named.is_empty());
        assert!(origin_keep.touched.contains(&ckpt0_key));
        assert!(origin_keep.touched.contains(&s1_key));
    }

    #[tokio::test]
    async fn disabled_inline_cleanup_retains_no_uploaded_keys() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Arc::new(Direct(SimBucket::new()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let writer = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        writer.set_inline_cleanup(false);
        assert_eq!(writer.tracked_cleanup_keys(), 0);
        assert!(writer.cleanup_snapshot().is_none());

        for seq in 1..=5u64 {
            let ext = extent_device::ExtentId::new(CELL.id, seq);
            write_commit(&writer, vec![(ext, vec![seq as u8; 4096])], vec![]).await;
            writer.checkpoint().await.unwrap();
        }
        assert_eq!(
            writer.tracked_cleanup_keys(),
            0,
            "disabled inline cleanup must not retain uploaded segment, checkpoint, or state keys"
        );
        assert!(writer.cleanup_snapshot().is_none());
    }

    #[tokio::test]
    async fn recovery_and_handoff_respect_cleanup_cap_and_disable_flag() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Arc::new(Direct(SimBucket::new()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let w1 = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        let e1 = extent_device::ExtentId::new(CELL.id, 1);
        write_commit(&w1, vec![(e1, vec![0x11; 4096])], vec![]).await;
        w1.checkpoint().await.unwrap();
        drop(w1);

        let kms = crate::keys::testing::host_kms();
        let cap = crate::states::MAX_CLEANUP_CANDIDATES;
        let overflow: BTreeSet<String> =
            (0..cap + 32).map(|n| layout::state(CELL, 1, n as u64)).collect();

        // Disabled up front: neither freeze/recovery nor handoff leftovers allocate tracked keys.
        let read = crate::head::read(&*bucket, CELL).await.unwrap();
        let taking = crate::head::Taking { holder: 2, token: 2, ..crate::head::Taking::default() };
        let (mut held, keys) =
            crate::keys::taking(&*bucket, &kms, CELL, read, taking).await.unwrap();
        let ring = crate::keys::ring(&*bucket, &keys, CELL, &held.head, true).await.unwrap();
        held.take_leftovers = overflow.clone();
        let disabled = Writer::holding_with_cleanup(
            bucket.clone(),
            CELL,
            held,
            None,
            ring,
            crate::writer::Open::Eager,
            false,
        )
        .await
        .unwrap();
        assert_eq!(disabled.tracked_cleanup_keys(), 0);
        assert!(!disabled.has_take_leftovers());
        drop(disabled);

        // Enabled: recovery, freeze leftovers, and handoff all enforce MAX_CLEANUP_CANDIDATES.
        let read = crate::head::read(&*bucket, CELL).await.unwrap();
        let taking = crate::head::Taking { holder: 3, token: 3, ..crate::head::Taking::default() };
        let (mut held, keys) =
            crate::keys::taking(&*bucket, &kms, CELL, read, taking).await.unwrap();
        let ring = crate::keys::ring(&*bucket, &keys, CELL, &held.head, true).await.unwrap();
        held.take_leftovers = overflow;
        let enabled = Writer::holding_with_cleanup(
            bucket.clone(),
            CELL,
            held,
            None,
            ring.clone(),
            crate::writer::Open::Eager,
            true,
        )
        .await
        .unwrap();
        assert_eq!(enabled.tracked_cleanup_keys(), cap);
        assert!(enabled.has_take_leftovers());

        let handed = enabled.held_for_handoff().await.unwrap();
        assert!(handed.take_leftovers.len() <= cap);
        let reopened = Writer::holding_with_cleanup(
            bucket.clone(),
            CELL,
            handed,
            None,
            ring,
            crate::writer::Open::Eager,
            true,
        )
        .await
        .unwrap();
        assert!(reopened.tracked_cleanup_keys() <= cap);
    }

    /// Board 18895: when a cell accumulates more dead candidates than `MAX_CLEANUP_CANDIDATES`
    /// (65,536), inline cleanup must not stall writes or checkpoint rounds: it deletes the tracked
    /// set in `DELETE_BATCH` chunks, frees tracking slots for new writes, and leaves the overflow
    /// safely to the collector's backstop sweep.
    #[tokio::test]
    async fn cleanup_cap_overflow_deletes_tracked_without_stalling_and_collector_reclaims_rest() {
        use crate::testing::{Direct, SimBucket};
        let bucket = Arc::new(Direct(SimBucket::new()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let w1 = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        let e1 = extent_device::ExtentId::new(CELL.id, 1);
        let e2 = extent_device::ExtentId::new(CELL.id, 2);
        let e3 = extent_device::ExtentId::new(CELL.id, 3);
        let b1 = vec![0x11; 4096];
        let b2 = vec![0x22; 4096];
        let b3 = vec![0x33; 4096];
        write_commit(&w1, vec![(e1, b1)], vec![]).await;
        w1.checkpoint().await.unwrap();
        let paths = w1.paths();
        drop(w1);

        let cap = crate::states::MAX_CLEANUP_CANDIDATES;
        let overflow_count = 32usize;
        let keys_all: Vec<String> =
            (0..cap + overflow_count).map(|n| paths.segment(CELL, n as u64, 0)).collect();
        // Seed real dead epoch-0 segment objects at both ends of the sorted key set: the first 32
        // fall inside the tracked cap, and the last 32 overflow past `MAX_CLEANUP_CANDIDATES`.
        let tracked_sample: Vec<String> = keys_all[..overflow_count].to_vec();
        let untracked_overflow: Vec<String> = keys_all[cap..].to_vec();
        for key in tracked_sample.iter().chain(untracked_overflow.iter()) {
            bucket::create(&*bucket, key, vec![0u8; 16]).await.unwrap();
        }

        let kms = crate::keys::testing::host_kms();
        let read = crate::head::read(&*bucket, CELL).await.unwrap();
        let taking = crate::head::Taking { holder: 2, token: 2, ..crate::head::Taking::default() };
        let (mut held, keys) =
            crate::keys::taking(&*bucket, &kms, CELL, read, taking).await.unwrap();
        let ring = crate::keys::ring(&*bucket, &keys, CELL, &held.head, true).await.unwrap();
        held.take_leftovers = keys_all.into_iter().collect();

        let writer = Writer::holding_with_cleanup(
            bucket.clone(),
            CELL,
            held,
            None,
            ring,
            crate::writer::Open::Eager,
            true,
        )
        .await
        .unwrap();
        assert_eq!(writer.tracked_cleanup_keys(), cap);

        // Writes and checkpoints must proceed without stalling even while the candidate set is full.
        write_commit(&writer, vec![(e2, b2.clone())], vec![e1]).await;
        writer.checkpoint().await.unwrap();
        assert!(writer.counted());

        // Inline cleanup deletes the tracked `cap` candidates in batches and frees tracking slots.
        let result = run_cleanup(&*bucket, &writer).await.unwrap();
        assert_eq!(result.failed_batches, 0);
        assert!(result.deleted >= cap, "expected at least {cap} deleted, got {}", result.deleted);
        assert!(
            writer.tracked_cleanup_keys() < cap,
            "tracking slots must free after batch deletion: {}",
            writer.tracked_cleanup_keys()
        );
        for key in &tracked_sample {
            assert!(bucket.head(key).await.is_err(), "tracked dead object {key} must be deleted");
        }
        for key in &untracked_overflow {
            assert!(
                bucket.head(key).await.is_ok(),
                "overflow object {key} past cap should remain for the collector backstop"
            );
        }

        // Subsequent writes are tracked normally once slots free up.
        let tracked_before_new = writer.tracked_cleanup_keys();
        write_commit(&writer, vec![(e3, b3.clone())], vec![]).await;
        writer.checkpoint().await.unwrap();
        assert!(
            writer.tracked_cleanup_keys() > tracked_before_new,
            "writer must resume tracking new uploads once cap slots free"
        );

        // Collector backstop sweep reclaims every overflow object while keeping live data intact.
        let mut gc = crate::collector::Collector::new();
        let _ = gc.collect(&*bucket, 1).await.unwrap();
        for key in &untracked_overflow {
            assert!(
                bucket.head(key).await.is_err(),
                "collector backstop must reclaim overflow dead object {key}"
            );
        }
        let head = crate::head::get(&*bucket, CELL).await.unwrap().unwrap();
        let recovered = crate::recover(&*bucket, CELL, head.origin()).await.unwrap();
        assert_eq!(recovered.state.extents.len(), 2);
        let loc2 = recovered.state.extents.get(&e2).unwrap();
        let loc3 = recovered.state.extents.get(&e3).unwrap();
        assert_eq!(crate::testing::read(&bucket, e2, loc2).await.unwrap(), b2);
        assert_eq!(crate::testing::read(&bucket, e3, loc3).await.unwrap(), b3);
    }

    #[tokio::test]
    async fn stale_reader_pin_and_unrecognized_ref_keep_origin() {
        use crate::testing::{Direct, SimBucket};
        let sim = SimBucket::new();
        let bucket = Arc::new(Direct(sim.clone()));
        crate::lifecycle::create(&*bucket, CELL, 1).await.unwrap();
        let writer = Writer::open(bucket.clone(), CELL, 1, 1).await.unwrap();
        let e1 = extent_device::ExtentId::new(CELL.id, 1);
        let e2 = extent_device::ExtentId::new(CELL.id, 2);
        let b1 = vec![0xaa; 4096];
        let b2 = vec![0xbb; 4096];
        let s0 = write_commit(&writer, vec![(e1, b1.clone())], vec![]).await;
        writer.checkpoint().await.unwrap();
        let s0_key = writer.paths().segment(CELL, s0, writer.epoch());

        // Free e1 and checkpoint at s1 so s0 would normally be dead.
        write_commit(&writer, vec![(e2, b2.clone())], vec![e1]).await;
        writer.checkpoint().await.unwrap();

        // Install an ALREADY-EXPIRED (stale) reader pin at s0.
        let pin = crate::reader_pin::ReaderPin::acquire(&*bucket, CELL, s0).await.unwrap();
        sim.advance(crate::reader_pin::PIN_STALE + 1);
        let pin_meta = bucket.head(pin.key()).await.unwrap();
        assert!(crate::reader_pin::stale(&*bucket, &pin_meta));

        // Writer inline cleanup is conservative: even stale reader pins keep s0.
        let _ = run_cleanup(&*bucket, &writer).await.unwrap();
        assert!(
            bucket.head(&s0_key).await.is_ok(),
            "stale reader pin must keep its origin's segment"
        );

        // Remove the pin, add an unrecognized direct key under refs/: cleanup must abort.
        bucket.delete(pin.key()).await.unwrap();
        let bogus = format!("{}future-direct-key", layout::references(CELL));
        bucket::create(&*bucket, &bogus, Vec::new()).await.unwrap();
        let result = run_cleanup(&*bucket, &writer).await.unwrap();
        assert_eq!(result.deleted, 0);
        assert!(
            bucket.head(&s0_key).await.is_ok(),
            "unrecognized key under refs/ must abort all deletes for that round"
        );

        // Remove the unrecognized key: cleanup now deletes dead s0 while keeping live e2 intact.
        bucket.delete(&bogus).await.unwrap();
        let result = run_cleanup(&*bucket, &writer).await.unwrap();
        assert!(result.deleted > 0);
        assert_eq!(result.failed_batches, 0);
        assert!(bucket.head(&s0_key).await.is_err(), "unpinned dead segment must be deleted");

        let head = crate::head::get(&*bucket, CELL).await.unwrap().unwrap();
        let recovered = crate::recover(&*bucket, CELL, head.origin()).await.unwrap();
        assert_eq!(recovered.state.extents.len(), 1);
        let loc = recovered.state.extents.get(&e2).unwrap();
        assert_eq!(crate::testing::read(&bucket, e2, loc).await.unwrap(), b2);
    }

    #[test]
    fn hostile_refs_listing_edges() {
        let mut rng = XorShift64(0x1887_4001_beef_cafe);
        let refs = layout::references(CELL);
        for case in 0..512u32 {
            let valid_count = rng.range(16);
            let valid_ats: Vec<u64> = (0..valid_count).map(|_| draw_edge_at(&mut rng)).collect();
            let mut prefixes: Vec<String> =
                valid_ats.iter().map(|&at| layout::origin(CELL, at)).collect();
            let bad_count = rng.range(4);
            let direct_count = rng.range(4);
            let mut expected_bad = direct_count > 0;
            for _ in 0..bad_count {
                let candidate = format!("{refs}{}/", draw_hostile_token(&mut rng));
                if layout::referenced_at(CELL, &candidate).is_none() {
                    expected_bad = true;
                }
                prefixes.push(candidate);
            }
            let objects: Vec<Meta> = (0..direct_count)
                .map(|i| meta(format!("{refs}{}-{i}", draw_hostile_token(&mut rng))))
                .collect();
            let listing = Listing { prefixes, objects, next: None };
            let parsed = parse_refs_listing(CELL, &listing);
            assert_eq!(
                parsed.unrecognized.is_some(),
                expected_bad,
                "case {case}: parsed={parsed:?}"
            );
            for at in valid_ats {
                assert!(parsed.ats.contains(&at), "case {case}: missing valid at={at}");
            }
        }
    }
}
