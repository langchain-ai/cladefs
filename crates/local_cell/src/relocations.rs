// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: writers compact (doc-27, Writers compact; board 6214) and delete their own cell's
//! dead data inline (board 18874, `docs/design/writer-inline-cleanup.md`). At each checkpoint
//! round the uploader:
//!
//! 1. Snapshots its last counted layout-39 state and in-memory candidates (`writer_counts`),
//!    lists `<C>refs/` once by delimiter (`bucket_cell::cleanup::list_refs`, `writer_lists_after`),
//!    recovers each kept origin once into [`Pins`] (both `named` and `touched`,
//!    `writer_keeps_recovery`), and deletes dead [`bucket_cell::layout::CellData`] objects when
//!    inline cleanup is enabled.
//! 2. Relocates the live extents of its cell's sparse segments, under half live
//!    ([`LocalCell::sparse`]), into the cell's open segment, in a commit of the open cell's own
//!    ([`LocalCell::relocate`]), within a budget ([`Credit`]): no more bytes copied than the cell
//!    uploaded of its own since, at most [`MOST`] a round, and none while the cell's disk is under
//!    pressure.

use crate::{Dir, Host, LocalCell, PartlyRelocated, Relocated, Relocating};
use bucket_cell::cleanup::{self, OriginKeep};
use bucket_cell::fetch::{Budget, Fetcher, Limits, Memory, Priority};
use bucket_cell::layout::{CellId, Head};
use bucket_cell::{Bucket, Writer, recovery};
use futures::{StreamExt as _, TryStreamExt as _};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// The most bytes a round relocates: what it holds read meanwhile (doc-27: `UPLOAD_BYTES / 4`).
pub(crate) const MOST: u64 = crate::upload::UPLOAD_BYTES / 4;

/// How many extents a round reads at once, and, with no budget of the host's fetchers, how many
/// GETs it has in flight, of a part each ([`Budgets`]).
const AT_ONCE: usize = 8;

/// Which background checkpoint-round work to execute in [`round`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct RoundMode {
    /// Relocate live extents out of sparse/small segments within `allowance`.
    pub relocate: bool,
    /// Delete dead own-cell [`bucket_cell::layout::CellData`] objects inline (board 18874).
    pub inline_cleanup: bool,
    /// This round is also clearing predecessor-epoch leftovers from `states::freeze` (step 4).
    pub take_leftovers: bool,
}

/// What a round's reads go within: a place in the budget of the host's uploads for what it holds
/// read until relocated, behind the uploads; and its fetcher's, the host's fetchers' budget,
/// memory and cache, if it has them (doc-27; Codex's reviews of fa1912379 and 10149e8e3), so that
/// what it fetches is governed and shared; else its own, of [`AT_ONCE`] parts, keeping none: the
/// tests' and tools', which read each extent's parts anew.
pub(crate) struct Budgets<'a> {
    pub uploads: &'a Arc<Budget>,
    pub fetching: Option<crate::upload::Fetching>,
    pub cache: Option<Arc<bucket_cell::cache::Cache>>,
}

/// What a cell's rounds may copy: the bytes it uploaded of its own since, less those its rounds
/// copied. What a round relocated, uploaded in the segments after, counts as none of its own.
#[derive(Debug, Default)]
pub(crate) struct Credit {
    credit: u64,
    /// Relocated bytes not yet counted off the uploads that carry them.
    owed: u64,
}

impl Credit {
    /// A segment of `len` bytes of data is uploaded.
    pub(crate) fn uploaded(&mut self, len: u64) {
        let relocated = self.owed.min(len);
        self.owed -= relocated;
        self.credit = self.credit.saturating_add(len - relocated);
    }

    /// What the next round may copy, taken from the credit.
    pub(crate) fn take(&mut self) -> u64 {
        let allowance = self.credit.min(MOST);
        self.credit -= allowance;
        allowance
    }

    /// A round given `allowance` relocated `relocated` of it, failing or not: the rest goes back.
    pub(crate) fn spent(&mut self, allowance: u64, relocated: u64) {
        let relocated = relocated.min(allowance);
        self.credit = self.credit.saturating_add(allowance - relocated);
        self.owed = self.owed.saturating_add(relocated);
    }
}

/// Result of resolving kept origins through [`Pins`].
struct PinsLoaded {
    keeps: BTreeMap<u64, Arc<OriginKeep>>,
    /// Origins that failed recovery or were out of range. Relocation tolerates them (best effort);
    /// inline cleanup aborts all deletes for the round when non-empty.
    failed: Vec<(u64, String)>,
}

/// The own-cell keys (`named` and `touched`) the states a cell keeps read, by the segment each is
/// at, cached along with the writer's checkpoint segment when cached: an origin's logical state
/// (`named`) never changes, but its recovery path (`touched`) can change if a new checkpoint at or
/// below `at` appears later (review 1430 #6254).
#[derive(Default)]
pub(crate) struct Pins {
    at: Mutex<HashMap<u64, (Option<u64>, Arc<OriginKeep>)>>,
}

impl Pins {
    /// Loads the own-cell `named` and `touched` sets for every origin in `ats`, reading each
    /// uncached origin once (and refreshing if a newer checkpoint at or below `at` appeared since
    /// caching) and evicting origins no longer in `ats`.
    async fn of<B: Bucket>(
        &self,
        bucket: &B,
        writer: &Writer<B>,
        counted_head: Option<&Head>,
        ats: &BTreeSet<u64>,
    ) -> PinsLoaded {
        let cell = writer.cell();
        let current_cp = counted_head.and_then(|h| h.checkpoint.map(|(cp, _)| cp));
        self.at.lock().unwrap().retain(|at, _| ats.contains(at));
        let mut keeps = BTreeMap::new();
        let mut failed = Vec::new();
        for &at in ats {
            if let Some(head) = counted_head
                && at >= head.end
            {
                let msg = format!("origin {at:x} is at or past counted end {:x}", head.end);
                log::warn!("cladefs: cell {cell}'s state at {at:x}, kept: {msg}");
                failed.push((at, msg));
                continue;
            }
            let known = self.at.lock().unwrap().get(&at).and_then(|(cached_cp, keep)| {
                // Re-recover if the writer wrote a newer checkpoint after a fallback recovery
                // cached while `checkpoint < at`, since a checkpoint at or below `at` may now
                // exist and be required by forks/collectors (review 1430 #6254).
                let stale = *cached_cp != current_cp && cached_cp.is_none_or(|old| old < at);
                (!stale).then(|| keep.clone())
            });
            let keep = match known {
                Some(keep) => keep,
                None => {
                    let recovered = match counted_head {
                        Some(head) => cleanup::recover_origin(bucket, writer, head, at).await,
                        None => recovery::recover_version(bucket, cell, at, writer.keys())
                            .await
                            .map(|read| origin_keep_from_recovered(cell, &read)),
                    };
                    match recovered {
                        Ok(keep) => {
                            let keep = Arc::new(keep);
                            self.at.lock().unwrap().insert(at, (current_cp, keep.clone()));
                            keep
                        }
                        Err(error) => {
                            log::warn!("cladefs: cell {cell}'s state at {at:x}, kept: {error}");
                            failed.push((at, error.to_string()));
                            continue;
                        }
                    }
                }
            };
            keeps.insert(at, keep);
        }
        PinsLoaded { keeps, failed }
    }
}

/// Converts a [`bucket_cell::Recovered`] into [`OriginKeep`] for relocation pins.
fn origin_keep_from_recovered(cell: CellId, read: &bucket_cell::Recovered) -> OriginKeep {
    let own = |key: &str| bucket_cell::layout::cell_of(key) == Some(cell);
    let named = read
        .state
        .extents
        .values()
        .map(|at| at.key.as_ref())
        .filter(|key| own(key))
        .map(str::to_owned)
        .collect();
    let touched = read.touched.iter().filter(|key| own(key)).cloned().collect();
    OriginKeep { named, touched }
}

/// What a round that ended as `ended` relocated: what it says it did, or, if it failed, what its
/// relocation committed before ([`PartlyRelocated`]); nothing else.
pub(crate) fn relocated(ended: &anyhow::Result<Relocated>) -> Relocated {
    match ended {
        Ok(relocated) => *relocated,
        Err(error) => error
            .downcast_ref::<PartlyRelocated>()
            .map_or_else(Relocated::default, |partly| partly.0),
    }
}

/// One checkpoint round over `cell`, `writer`'s, in `bucket`: inline cleanup (when enabled in
/// `mode`) and relocation of `allowance` bytes at most out of the segments sparsest first, none
/// pinned ([`Pins`]). Both share a single delimiter listing of `<C>refs/` and a single pass of
/// origin recoveries. An extent read gone, freed or relocated since it was listed, is passed over;
/// any other failure ends the round, failing nothing but it (relocation and inline cleanup are
/// optional and never fail commits).
pub(crate) async fn round<D: Dir, B: Bucket>(
    cell: &LocalCell<D>,
    writer: &Writer<B>,
    (bucket, Budgets { uploads, fetching, cache }): (&Arc<B>, Budgets<'_>),
    pins: &Pins,
    host: Option<&Arc<Host>>,
    allowance: u64,
    mode: RoundMode,
) -> anyhow::Result<Relocated> {
    // No more than a relocation would take now, none while it would take nothing; and no more than
    // a quarter of the uploads' budget, so that a round's hold of it keeps no upload waiting long
    // (the verifying review of fa1912379).
    let allowance = if mode.relocate {
        allowance.min(uploads.limits().bytes / 4).min(cell.relocation_room()?)
    } else {
        0
    };

    // Rule `writer_lists_after`: snapshot the counted state BEFORE listing `<C>refs/`.
    // Only when the rule is explicitly turned off in simulation does listing precede the snapshot.
    let (snapshot, listed_refs) = if bucket_cell::rules().writer_lists_after {
        let snapshot = if mode.inline_cleanup { writer.cleanup_snapshot() } else { None };
        let needs_cleanup =
            snapshot.as_ref().is_some_and(|snap| snap.has_potential_doomed(writer.cell()));
        if snapshot.is_some() && !needs_cleanup && mode.take_leftovers {
            writer.clear_take_leftovers();
        }
        if !needs_cleanup && allowance == 0 {
            return Ok(Relocated::default());
        }
        if needs_cleanup {
            cleanup::before_list_refs().await;
        }
        let listed_refs = match cleanup::list_refs(&**bucket, writer.cell()).await {
            Ok(listed) => listed,
            Err(err) => {
                if needs_cleanup {
                    log::warn!(
                        "cladefs: inline cleanup listing refs for cell {} failed: {err}; \
                         skipping deletes this round",
                        writer.cell()
                    );
                    if let Some(host) = host {
                        host.upload_metrics.record_cleanup_list_error();
                    }
                }
                return Err(anyhow::Error::new(err));
            }
        };
        (snapshot.filter(|_| needs_cleanup), listed_refs)
    } else {
        let listed_refs = match cleanup::list_refs(&**bucket, writer.cell()).await {
            Ok(listed) => listed,
            Err(err) => {
                if mode.inline_cleanup {
                    if let Some(host) = host {
                        host.upload_metrics.record_cleanup_list_error();
                    }
                }
                return Err(anyhow::Error::new(err));
            }
        };
        cleanup::before_list_refs().await;
        let snapshot = if mode.inline_cleanup { writer.cleanup_snapshot() } else { None };
        let needs_cleanup =
            snapshot.as_ref().is_some_and(|snap| snap.has_potential_doomed(writer.cell()));
        if !needs_cleanup && allowance == 0 {
            return Ok(Relocated::default());
        }
        (snapshot.filter(|_| needs_cleanup), listed_refs)
    };

    let counted_head = snapshot.as_ref().map(|snap| &snap.counted.head);
    let mut ats: BTreeSet<u64> = match counted_head {
        Some(head) => head.versions.iter().map(|version| version.at).collect(),
        None => writer.versions().iter().map(|version| version.at).collect(),
    };
    ats.extend(listed_refs.ats.iter().copied());
    let loaded = pins.of(&**bucket, writer, counted_head, &ats).await;

    if let Some(snap) = &snapshot {
        if let Some(bad) = &listed_refs.unrecognized {
            log::warn!(
                "cladefs: inline cleanup for cell {} saw unrecognized key under refs/: {bad}; \
                 skipping deletes this round",
                writer.cell()
            );
            if let Some(host) = host {
                host.upload_metrics.record_cleanup_unrecognized_ref();
            }
        } else if !loaded.failed.is_empty() {
            log::warn!(
                "cladefs: inline cleanup for cell {} could not recover kept origins {:?}; \
                 skipping deletes this round",
                writer.cell(),
                loaded.failed
            );
            if let Some(host) = host {
                host.upload_metrics.record_cleanup_origin_error();
            }
        } else {
            let outcome = cleanup::delete_doomed(&**bucket, writer, snap, &loaded.keeps).await;
            if let Some(host) = host {
                host.upload_metrics.record_cleanup_round(outcome.deleted, outcome.failed_batches);
            }
            if outcome.failed_batches == 0 && mode.take_leftovers {
                writer.clear_take_leftovers();
            }
        }
    }

    if allowance == 0 {
        return Ok(Relocated::default());
    }

    let pinned: HashSet<&str> = loaded
        .keeps
        .values()
        .flat_map(|keep| keep.named.iter().chain(&keep.touched))
        .map(String::as_str)
        .collect();
    let sparse = cell.sparse(|key| pinned.contains(key))?;
    let small = cell.coalescable_small(|key| pinned.contains(key))?;
    if sparse.is_empty() && small.is_empty() {
        return Ok(Relocated::default());
    }
    let keys: HashSet<String> =
        sparse.iter().chain(&small).map(|candidate| candidate.key.clone()).collect();
    let mut held = cell.held_in(&keys)?;
    // Sparsest first, as many whole segments as the allowance takes, and of the next as much.
    let mut chosen = Vec::new();
    let mut left = allowance;
    'segments: for sparse in &sparse {
        for (extent, at) in held.remove(&sparse.key).unwrap_or_default() {
            if at.len > left {
                break 'segments;
            }
            left -= at.len;
            chosen.push((extent, at));
        }
    }
    // Board 16875: after reclaiming dead space from sparse segments, coalesce accumulated small
    // fully-live segments (smallest first) when remaining allowance fits at least 2 whole small
    // segments (so coalescing strictly reduces bucket object count and never re-copies 1 -> 1).
    if small.len() >= 2 {
        let mut small_chosen: Vec<(extent_device::ExtentId, extent_frame::segment::Location)> =
            Vec::new();
        let mut small_segments_packed = 0usize;
        let mut small_left = left;
        for candidate in &small {
            let extents = held.remove(&candidate.key).unwrap_or_default();
            if extents.is_empty() {
                continue;
            }
            let seg_bytes: u64 = extents.iter().map(|(_, at)| at.len).sum();
            if seg_bytes > small_left {
                break;
            }
            small_left -= seg_bytes;
            small_segments_packed += 1;
            small_chosen.extend(extents);
        }
        if small_segments_packed >= 2 {
            chosen.extend(small_chosen);
        }
    }
    if chosen.is_empty() {
        return Ok(Relocated::default());
    }
    // What it reads it holds until relocated: in the budget of the host's uploads, behind them.
    let bytes = chosen.iter().map(|(_, at)| at.len).sum();
    let _held = uploads.hold(Priority::Ahead, bytes).await;
    let (budgets, memory, cache) = match fetching {
        Some(crate::upload::Fetching { budgets, memory }) => (budgets, memory, cache),
        None => {
            let parts = Limits { requests: AT_ONCE, bytes: AT_ONCE as u64 * extent_frame::PART };
            (Budget::new(parts).into(), Memory::new(), None)
        }
    };
    // Its cell's keys, held among its memory's while it reads.
    let _keys = memory.keys().hold(writer.keys().clone());
    let fetcher = Fetcher::new(bucket.clone(), budgets, memory, cache);
    let read = futures::stream::iter(chosen)
        .map(|(extent, from)| {
            let fetcher = &fetcher;
            async move {
                match fetcher.read_chunks(extent, &from, 0, from.len, Priority::Ahead).await {
                    Ok(data) => Ok(Some(Relocating { extent, from, data })),
                    // Freed, or relocated, since: the collector may have deleted its object.
                    Err(bucket_cell::Error::Lost(_)) => Ok(None),
                    Err(err) => Err(err),
                }
            }
        })
        .buffered(AT_ONCE)
        .try_filter_map(|read| async move { Ok(read) })
        .try_collect::<Vec<_>>()
        .await?;
    let relocated = cell.relocate(read).await?;
    if relocated.commit.is_some() {
        crate::written::relocation_committed();
    }
    Ok(relocated)
}

#[cfg(all(test, not(feature = "shuttle")))]
mod tests {
    use super::*;
    use crate::{Description, MemDir};
    use bucket_cell::batch::{Commit, SegmentBuilder};
    use bucket_cell::bucket::{
        self, Bucket, ByteRange, Error as BucketError, Listing, Meta, Object, Page, PutMode,
        Version,
    };
    use bucket_cell::layout::{self, CellId, Keys as _};
    use bucket_cell::testing::{Direct, SimBucket};
    use extent_device::ExtentId;
    use std::future::Future;
    use std::sync::Mutex;

    /// A bucket wrapper that intercepts the first delimited listing of `<C>refs/` and awaits an
    /// async hook (creating a reference and advancing the writer's counted state) AFTER the empty
    /// pre-ref listing completes and BEFORE returning it to the caller, deterministically
    /// exercising a holder and state update racing a premature listing.
    type AsyncHook = Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>;

    struct RaceBucket {
        inner: Direct,
        hook: Mutex<Option<AsyncHook>>,
    }

    impl RaceBucket {
        fn new(sim: Arc<SimBucket>) -> Arc<Self> {
            Arc::new(Self { inner: Direct(sim), hook: Mutex::new(None) })
        }

        fn on_next_list_delimited<F, Fut>(&self, f: F)
        where
            F: FnOnce() -> Fut + Send + 'static,
            Fut: Future<Output = ()> + Send + 'static,
        {
            *self.hook.lock().unwrap() = Some(Box::new(move || Box::pin(f())));
        }
    }

    impl Bucket for RaceBucket {
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, BucketError>> + Send {
            self.inner.get(key)
        }
        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, BucketError>> + Send {
            self.inner.get_range(key, range)
        }
        fn head(&self, key: &str) -> impl Future<Output = Result<Meta, BucketError>> + Send {
            self.inner.head(key)
        }
        fn list(
            &self,
            prefix: &str,
        ) -> impl Future<Output = Result<Vec<Meta>, BucketError>> + Send {
            self.inner.list(prefix)
        }
        async fn list_delimited(
            &self,
            prefix: &str,
            page: Page<'_>,
        ) -> Result<Listing, BucketError> {
            let listing = self.inner.list_delimited(prefix, page).await?;
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook().await;
            }
            Ok(listing)
        }
        fn put(
            &self,
            key: &str,
            bytes: bucket_cell::Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<Version, BucketError>> + Send {
            self.inner.put(key, bytes, mode)
        }
        fn delete(&self, key: &str) -> impl Future<Output = Result<(), BucketError>> + Send {
            self.inner.delete(key)
        }
        fn now(&self) -> u64 {
            self.inner.now()
        }
        fn stopping(&self) -> impl Future<Output = ()> + Send {
            self.inner.stopping()
        }
        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }
        fn ratchet_shared(&self) -> std::sync::Arc<formats::Ratchet> {
            self.inner.ratchet_shared()
        }
    }

    async fn commit_seg<B: Bucket + 'static>(
        writer: &Writer<B>,
        extents: Vec<(ExtentId, Vec<u8>)>,
        frees: Vec<ExtentId>,
    ) -> u64 {
        let batch = SegmentBuilder::from(Commit { extents, frees, ..Commit::default() });
        let framed =
            batch.close(&mut writer.chain()).frame_as(writer.keys().encrypting(), writer.framing());
        let at = writer.add_segment(framed).unwrap();
        writer.upload(at).await.unwrap();
        writer.acknowledge().await.unwrap();
        at
    }

    /// Rule `writer_lists_after`: inline cleanup must snapshot the writer's counted state BEFORE
    /// listing `<C>refs/`. If a premature listing ran before the counted state was snapshotted,
    /// a reference created and a newer counted state written in between would let cleanup delete
    /// the referenced segment out from under the holder.
    #[tokio::test]
    async fn writer_lists_after_count_keeps_concurrent_ref() {
        let cell_id: CellId = layout::test_cell(71);
        let sim = SimBucket::new();
        let bucket = RaceBucket::new(sim);
        bucket_cell::lifecycle::create(&*bucket, cell_id, 1).await.unwrap();
        let writer = Arc::new(Writer::open(bucket.clone(), cell_id, 1, 1).await.unwrap());

        let e1 = ExtentId::new(cell_id.id, 1);
        let e2 = ExtentId::new(cell_id.id, 2);
        let s0 = commit_seg(&writer, vec![(e1, vec![0x55; 4096])], vec![]).await;
        writer.checkpoint().await.unwrap();
        // Write & free a dummy extent so `S0` already has a doomed candidate and `round()`
        // performs `list_refs` under `S0` while `s0` is still live.
        let e_tmp = ExtentId::new(cell_id.id, 99);
        let _s_tmp = commit_seg(&writer, vec![(e_tmp, vec![0x66; 4096])], vec![]).await;
        let _s_free_tmp = commit_seg(&writer, vec![], vec![e_tmp]).await;
        writer.checkpoint().await.unwrap();

        let s0_key = writer.paths().segment(cell_id, s0, writer.epoch());

        // Hook `list_delimited` of `<C>refs/`: right after the empty listing completes, a fork
        // creates `<C>refs/<s0>/<child>` AND the writer advances to `S1` (freeing `e1` and
        // checkpointing so `s0` becomes unreferenced by `S1`).
        let hook_bucket = bucket.clone();
        let hook_writer = writer.clone();
        let child = layout::test_cell(72);
        bucket.on_next_list_delimited(move || async move {
            let ref_key = layout::reference(cell_id, s0, child);
            bucket::create(&*hook_bucket, &ref_key, Vec::new()).await.unwrap();
            commit_seg(&hook_writer, vec![(e2, vec![0x77; 4096])], vec![e1]).await;
            hook_writer.checkpoint().await.unwrap();
        });

        let dir = MemDir::new();
        let desc = Description { block_size: 4096, capacity: 1 << 24, cell: cell_id };
        LocalCell::make(&dir, desc, None, None).unwrap();
        let cell = LocalCell::recover_unmade(dir)
            .unwrap()
            .open(crate::Options::default(), crate::Opening::new(cell_id))
            .unwrap();
        cell.made().unwrap();
        let uploads = Budget::new(Limits::UNBOUNDED);
        let budgets = Budgets { uploads: &uploads, fetching: None, cache: None };
        let pins = Pins::default();
        let mode = RoundMode { relocate: false, inline_cleanup: true, take_leftovers: false };

        let _ = round(&cell, &writer, (&bucket, budgets), &pins, None, 0, mode).await.unwrap();

        assert!(
            bucket.head(&s0_key).await.is_ok(),
            "segment {s0_key} kept by a ref written after listing must NOT be deleted"
        );
    }

    /// Review 1430 #6254: with one persistent `Pins` instance, if origin `B > A` is first cached
    /// via checkpoint `A` + segments, then the writer checkpoints `B` (which a fork relies on
    /// directly) and later checkpoints `C > B`, inline cleanup must keep checkpoint `B` instead of
    /// deleting it based on the stale cached recovery path.
    #[tokio::test]
    async fn pins_refresh_keeps_later_checkpoint_at_kept_origin() {
        let cell_id: CellId = layout::test_cell(73);
        let sim = SimBucket::new();
        let bucket = RaceBucket::new(sim);
        bucket_cell::lifecycle::create(&*bucket, cell_id, 1).await.unwrap();
        let writer = Arc::new(Writer::open(bucket.clone(), cell_id, 1, 1).await.unwrap());

        let e1 = ExtentId::new(cell_id.id, 1);
        let e2 = ExtentId::new(cell_id.id, 2);
        let e3 = ExtentId::new(cell_id.id, 3);

        // Segment A (s0) + checkpoint A.
        let _s_a = commit_seg(&writer, vec![(e1, vec![0x11; 4096])], vec![]).await;
        writer.checkpoint().await.unwrap();

        // Segment B (s1 > A), pinned by a fork ref before checkpoint B exists.
        let s_b = commit_seg(&writer, vec![(e2, vec![0x22; 4096])], vec![]).await;
        let child = layout::test_cell(74);
        let ref_b = layout::reference(cell_id, s_b, child);
        bucket::create(&*bucket, &ref_b, Vec::new()).await.unwrap();
        // Publish a state naming B (with checkpoint still at A), then run cleanup with a
        // persistent `Pins` instance so `Pins` caches `B` via fallback recovery from `A`.
        writer.state_now().await.unwrap();

        let dir = MemDir::new();
        let desc = Description { block_size: 4096, capacity: 1 << 24, cell: cell_id };
        LocalCell::make(&dir, desc, None, None).unwrap();
        let cell = LocalCell::recover_unmade(dir)
            .unwrap()
            .open(crate::Options::default(), crate::Opening::new(cell_id))
            .unwrap();
        cell.made().unwrap();
        let uploads = Budget::new(Limits::UNBOUNDED);
        let pins = Pins::default();
        let mode = RoundMode { relocate: false, inline_cleanup: true, take_leftovers: false };

        let budgets = Budgets { uploads: &uploads, fetching: None, cache: None };
        let _ = round(&cell, &writer, (&bucket, budgets), &pins, None, 0, mode).await.unwrap();

        // Writer now checkpoints B (fork opens via exact checkpoint B), then frees e1/e2, writes
        // C > B, and checkpoints C.
        writer.checkpoint().await.unwrap();
        let ckpt_b = writer.paths().checkpoint(cell_id, s_b, writer.epoch());
        assert!(bucket.head(&ckpt_b).await.is_ok(), "checkpoint B must exist");

        let _s_c = commit_seg(&writer, vec![(e3, vec![0x33; 4096])], vec![e1, e2]).await;
        writer.checkpoint().await.unwrap();

        // Run cleanup after C reusing the SAME persistent `Pins` instance: checkpoint B MUST stay!
        let budgets = Budgets { uploads: &uploads, fetching: None, cache: None };
        let _ = round(&cell, &writer, (&bucket, budgets), &pins, None, 0, mode).await.unwrap();

        assert!(
            bucket.head(&ckpt_b).await.is_ok(),
            "checkpoint B ({ckpt_b}) required by a live fork must NOT be deleted after checkpoint C"
        );
    }
}
