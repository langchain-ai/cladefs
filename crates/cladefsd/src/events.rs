// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: background poller for the root bucket's global control-plane `events` object
//! (`bucket_cell::events`).
//!
//! Every extent daemon polls `events` via conditional GET (`If-None-Match` -> 304 Not Modified)
//! every [`DEFAULT_POLL`] (~20 s, overridable with `CLADEFSD_EVENTS_POLL_MS` for tests) and
//! applies global control-plane state without host fan-out:
//! - `shredded_tenants` -> [`crate::bucket::forget`] for each newly observed shredded tenant;
//! - `CellShredded` events -> [`crate::bucket::forget`] for the shredded cell;
//! - `decommissioned_hosts` -> logs an error if this daemon's ephemeral incarnation was
//!   decommissioned;
//! - `bucket_peers` -> updates [`super::peers::set`] when this bucket's peer generation advances.

use crate::Daemon;
use bucket_cell::events::{self, EventKind, Poller, Update};
use bucket_cell::keys::Scope;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

/// Default polling interval for the global `events` object (20 seconds).
pub(crate) const DEFAULT_POLL: Duration = Duration::from_secs(20);

/// Per-cell head GET timeout during post-gap reconciliation so an unavailable member bucket
/// cannot stall root `events` polling for healthy buckets (hotbed review 140 finding 519).
#[cfg(not(test))]
const RECONCILE_CELL_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(test)]
const RECONCILE_CELL_TIMEOUT: Duration = Duration::from_millis(150);

/// Bounded timeout for root authority resolution and root `events` polling so an unavailable root
/// bucket cannot block home/foreign `formats` polling, ephemeral pruning, or deferred scrub
/// retries (review 293 finding 1708).
#[cfg(not(test))]
const ROOT_POLL_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const ROOT_POLL_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum concurrent head GETs during post-gap reconciliation.
const RECONCILE_CONCURRENCY: usize = 16;

/// Starts the process default daemon's background `events` poller with `poll_interval` (or
/// [`DEFAULT_POLL`] when `None`).
#[cfg(not(madsim))]
pub fn start_with(poll_interval: Option<Duration>) -> anyhow::Result<()> {
    start_on(Daemon::process(), poll_interval)
}

/// Starts the process default daemon's background `events` poller.
#[cfg(not(madsim))]
pub fn start() -> anyhow::Result<()> {
    start_on(Daemon::process(), None)
}

/// Starts the daemon's background `events` poller as a supervised service.
pub(super) fn start_on(
    daemon: &Arc<Daemon>,
    poll_interval: Option<Duration>,
) -> anyhow::Result<()> {
    let bucket = match crate::storage::daemon_bucket_on(daemon) {
        Ok(bucket) => bucket,
        Err(err) => {
            log::warn!("cladefsd: events poller disabled, no daemon bucket: {err:?}");
            return Ok(());
        }
    };
    let interval = poll_interval.unwrap_or(DEFAULT_POLL);
    let polled = Arc::clone(daemon);
    crate::run::service(daemon, "cladefsd events", move || async move {
        run(polled, bucket, interval).await;
    })?;
    Ok(())
}

/// Polls `events` on the root authority bucket forever at `interval`.
async fn run(
    daemon: Arc<Daemon>,
    bucket: Arc<bucket_cell::object_bucket::RoutedBucket>,
    interval: Duration,
) {
    let mut runner = EventsRunner::new();
    loop {
        runner.tick(&daemon, &bucket).await;
        tokio::time::sleep(interval).await;
    }
}

/// Stateful runner for the background `events` and home-bucket `formats` ratchet polling loop.
struct EventsRunner {
    poller: Poller,
    gates_poller: bucket_cell::gates::Poller,
    state: Applied,
    resolved: Option<(Arc<bucket_cell::object_bucket::ObjectBucket>, u32)>,
}

impl EventsRunner {
    fn new() -> Self {
        Self {
            poller: Poller::new(),
            gates_poller: bucket_cell::gates::Poller::new(),
            state: Applied::default(),
            resolved: None,
        }
    }

    async fn tick(&mut self, daemon: &Daemon, bucket: &bucket_cell::object_bucket::RoutedBucket) {
        // Poll root `events` FIRST with bounded timeouts so a root outage cannot block home/foreign
        // `formats` polling, ephemeral pruning, or deferred scrub retries, and a failed authority
        // refresh never falls through to a stale provisional `(home, 0)` log (review 291 #1681,
        // review 293 #1708/#1709).
        // board 11661: an unformatted bucket reports `my_bucket == 0`. Never permanently cache
        // `0`; re-resolve until the bucket has a formatted non-zero identity number, and reset the
        // conditional poller on the `0 -> non-zero` transition so `PeersUpdated` entries already
        // present in `events` are not skipped via 304 Not Modified.
        let mut authority_ok = true;
        if self.resolved.as_ref().is_none_or(|(_, number)| *number == 0) {
            let was_zero = self.resolved.as_ref().is_some_and(|(_, number)| *number == 0);
            match tokio::time::timeout(ROOT_POLL_TIMEOUT, events::resolve_authority(bucket)).await {
                Ok(Ok((auth, number))) => {
                    if was_zero && number != 0 {
                        self.poller = Poller::new();
                        self.state.peers_generation = None;
                    }
                    self.resolved = Some((auth, number));
                }
                Ok(Err(err)) => {
                    authority_ok = false;
                    log::warn!("cladefsd: resolving events authority bucket: {err}");
                }
                Err(_) => {
                    authority_ok = false;
                    log::warn!("cladefsd: resolving events authority bucket: timed out");
                }
            }
        }
        if authority_ok && let Some((auth, my_bucket)) = &self.resolved {
            match tokio::time::timeout(ROOT_POLL_TIMEOUT, self.poller.poll(&**auth)).await {
                Ok(Ok(Some(update))) => self.state.apply(daemon, bucket, update, *my_bucket).await,
                Ok(Ok(None)) if !self.state.reconcile_pending.is_empty() => {
                    self.state.reconcile(daemon, bucket).await;
                }
                Ok(Ok(None)) => {}
                Ok(Err(err)) => {
                    log::warn!("cladefsd: polling events: {err}");
                }
                Err(_) => {
                    log::warn!("cladefsd: polling events: timed out");
                }
            }
        }
        // cladefs: poll the home bucket's `formats` ratchet via single-shot `If-None-Match` with a
        // bounded timeout so live ratchets take effect without daemon restarts and a home/foreign
        // bucket outage cannot stall root `events` polling (doc-28, review 290 #1663/#1673,
        // review 291 #1681).
        match tokio::time::timeout(
            Duration::from_secs(2),
            self.gates_poller.poll_once(&*bucket.own()),
        )
        .await
        {
            Ok(Ok(Some(gates))) => {
                let host_ratchet = daemon.host.bucket_host().ratchet();
                match host_ratchet.advance(gates) {
                    Ok(true) => {
                        log::info!(
                            "cladefsd: advanced storage-version ratchet (storage={}, fxfs={})",
                            gates.storage,
                            gates.removed_fxfs
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        log::error!(
                            "cladefsd: home bucket format gates incompatible with this build: {err}"
                        );
                    }
                }
                let bucket_ratchet = bucket_cell::Bucket::ratchet(bucket);
                if !std::ptr::eq(bucket_ratchet, host_ratchet.as_ref()) {
                    let _ = bucket_ratchet.advance(gates);
                }
            }
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                log::warn!("cladefsd: polling home bucket format gates: {err}");
            }
            Err(_) => {
                log::warn!("cladefsd: polling home bucket format gates: timed out");
            }
        }
        // Also poll cached non-home URL buckets concurrently within a shared bounded budget so
        // live operator ratchets advance their independent ratchets without stalling root `events`
        // (review 288 #1653, review 290 #1663, review 291 #1681).
        cladefs_core::host_cell::poll_cached_gates_on(&daemon.host).await;
        // Periodically prune stale ephemeral provenance markers even between event gaps so
        // short-lived ephemeral cells never accumulate unboundedly (review 290 #1665/#1666).
        if let Some(snapshot_gen) = cladefs_core::halt::ephemeral_generation_on(&daemon.host) {
            let live = Applied::live_and_cached_cells(daemon);
            cladefs_core::halt::prune_ephemeral_on(&daemon.host, &live, snapshot_gen);
        }
        // Periodic fallback consumer for deferred slab scrubs in case spawning the dedicated retry
        // thread failed transiently. Propagate panics into `cladefsd events` service supervision
        // rather than discarding them (review 291 #1684, review 293 #1711).
        if daemon.host.slabs().has_pending_scrubs() {
            let slabs = Arc::clone(daemon.host.slabs());
            if let Err(err) =
                crate::run::off_the_runtime(move || slabs.retry_pending_scrubs()).await
            {
                panic!("cladefsd: deferred slab scrub retry panicked: {err}");
            }
        }
    }
}

/// Local applied state tracked by the poller so each change is applied once.
#[derive(Default)]
struct Applied {
    shredded_tenants: BTreeSet<u64>,
    peers_generation: Option<(u32, u64)>,
    decommissioned_logged: bool,
    seen_initial: bool,
    reconcile_pending: BTreeSet<cladefs_core::CellId>,
}

impl Applied {
    fn live_and_cached_cells(daemon: &Daemon) -> BTreeSet<cladefs_core::CellId> {
        let mut cells = BTreeSet::new();
        cells.extend(cladefs_core::halt::live_cells_on(&daemon.host));
        cells.extend(daemon.host.bucket_state().keys().cells());
        cells.extend(daemon.host.cache().cached_cells());
        cells
    }

    async fn apply(
        &mut self,
        daemon: &Daemon,
        bucket: &bucket_cell::object_bucket::RoutedBucket,
        update: Update,
        my_bucket: u32,
    ) {
        let trimmed_before_start = !self.seen_initial && update.log.oldest_seq > 1;
        self.seen_initial = true;
        for tenant in update.log.shredded_set() {
            if self.shredded_tenants.insert(tenant) {
                let why = format!("tenant {tenant}: shredded (bucket events)");
                cladefs_core::bucket::forget_on(&daemon.host, Scope::Tenant(tenant), &why);
            }
        }
        for event in update.new_events {
            if let Some(EventKind::CellShredded(shredded)) = event.kind {
                let cell = shredded.cell_id();
                let why = bucket_cell::keys::shredded(cell).to_string();
                cladefs_core::bucket::forget_on(&daemon.host, Scope::Cell(cell), &why);
                self.reconcile_pending.remove(&cell);
            }
        }
        if !self.decommissioned_logged
            && let Ok(host) = cladefs_core::ephemeral_host::host_on(&daemon.host)
            && update.log.decommissioned_hosts.binary_search(&host.incarnation()).is_ok()
        {
            self.decommissioned_logged = true;
            log::error!(
                "cladefsd: this host's ephemeral incarnation {} has been decommissioned (bucket events)",
                cladefs_core::ephemeral_host::said(host.incarnation())
            );
        }
        let seen_gen = self
            .peers_generation
            .and_then(|(bucket, generation)| (bucket == my_bucket).then_some(generation))
            .unwrap_or(0);
        if let Some(peers) = update.log.peers_for(my_bucket)
            && peers.generation > seen_gen
        {
            if cladefs_core::bucket::peers_on(&daemon.host).is_some()
                && crate::peers::site_on(daemon).is_empty()
            {
                match crate::peers::set_generation_on(
                    daemon,
                    my_bucket,
                    peers.generation,
                    peers.addresses.clone(),
                ) {
                    Ok(crate::peers::ApplyGeneration::Applied) => {
                        log::info!(
                            "cladefsd: updated peers for bucket {my_bucket} to generation {} ({} addresses)",
                            peers.generation,
                            peers.addresses.len()
                        );
                    }
                    Ok(
                        crate::peers::ApplyGeneration::Stale
                        | crate::peers::ApplyGeneration::Scoped,
                    ) => {}
                    Err(errno) => {
                        log::warn!(
                            "cladefsd: ignoring peers generation {} for bucket {my_bucket}: {errno:?}",
                            peers.generation
                        );
                    }
                }
            }
            self.peers_generation = Some((my_bucket, peers.generation));
        }
        // cladefs: `CellShredded` events are only retained in the bounded `events` tail, so when
        // events were trimmed between polls (or before our first poll), queue every live or cached
        // cell for bounded-timeout reconciliation against its authoritative bucket head
        // (board 11665, hotbed review 140 finding 519).
        if update.skipped || trimmed_before_start {
            // Conservatively evict idle cached extents whose closed-holder set previously
            // overflowed `MAX_CLOSED_HOLDERS`, since discarded closed holder IDs are not returned
            // by `cached_cells()` and cannot be head-checked individually (review 290 #1667).
            let _ = daemon.host.cache().forget_closed_overflow();
            self.reconcile_pending.extend(Self::live_and_cached_cells(daemon));
        }
        if !self.reconcile_pending.is_empty() {
            self.reconcile(daemon, bucket).await;
        }
    }

    /// Reconciles pending live/cached cells on `daemon` against their bucket heads
    /// (`head.shredded`), forgetting any shredded cell whose `CellShredded` event was trimmed
    /// before this daemon saw it (board 11665). Uses bounded concurrency and a per-cell timeout so
    /// an unavailable member bucket cannot stall future root `events` polling; cells whose bucket
    /// failed or timed out remain queued for the next poll (hotbed review 140 finding 519).
    async fn reconcile(
        &mut self,
        daemon: &Daemon,
        bucket: &bucket_cell::object_bucket::RoutedBucket,
    ) {
        let snapshot_gen = cladefs_core::halt::ephemeral_generation_on(&daemon.host);
        let live = Self::live_and_cached_cells(daemon);
        if let Some(snapshot_gen) = snapshot_gen {
            cladefs_core::halt::prune_ephemeral_on(&daemon.host, &live, snapshot_gen);
        }
        self.reconcile_pending.retain(|cell| live.contains(cell));
        if self.reconcile_pending.is_empty() {
            return;
        }
        let pending: Vec<cladefs_core::CellId> = self.reconcile_pending.iter().copied().collect();
        let mut recheck = Vec::new();
        for chunk in pending.chunks(RECONCILE_CONCURRENCY) {
            let checks = chunk.iter().map(|&cell| {
                // Capture ephemeral provenance BEFORE starting `head::get`: if `cell` was
                // ephemeral when the lookup started and is promoted before `join_all` processes
                // the `None` result, we must recheck the head rather than fencing a healthy
                // newly promoted cell (review 291 finding 1679).
                let was_ephemeral = cladefs_core::halt::is_ephemeral_on(&daemon.host, cell);
                async move {
                    let res = tokio::time::timeout(
                        RECONCILE_CELL_TIMEOUT,
                        bucket_cell::head::get(bucket, cell),
                    )
                    .await;
                    (cell, was_ephemeral, res)
                }
            });
            for (cell, was_ephemeral, res) in futures::future::join_all(checks).await {
                self.handle_reconcile_result(daemon, cell, was_ephemeral, res, Some(&mut recheck));
            }
        }
        for chunk in recheck.chunks(RECONCILE_CONCURRENCY) {
            let checks = chunk.iter().map(|&cell| {
                let was_ephemeral = cladefs_core::halt::is_ephemeral_on(&daemon.host, cell);
                async move {
                    let res = tokio::time::timeout(
                        RECONCILE_CELL_TIMEOUT,
                        bucket_cell::head::get(bucket, cell),
                    )
                    .await;
                    (cell, was_ephemeral, res)
                }
            });
            for (cell, was_ephemeral, res) in futures::future::join_all(checks).await {
                self.handle_reconcile_result(daemon, cell, was_ephemeral, res, None);
            }
        }
    }

    fn handle_reconcile_result(
        &mut self,
        daemon: &Daemon,
        cell: cladefs_core::CellId,
        was_ephemeral: bool,
        res: Result<
            Result<Option<bucket_cell::layout::Head>, bucket_cell::Error>,
            tokio::time::error::Elapsed,
        >,
        recheck: Option<&mut Vec<cladefs_core::CellId>>,
    ) {
        match res {
            Ok(Ok(Some(head))) if head.shredded => {
                let why = bucket_cell::keys::shredded(cell).to_string();
                cladefs_core::bucket::forget_on(&daemon.host, Scope::Cell(cell), &why);
                self.reconcile_pending.remove(&cell);
            }
            // A bucket-backed cell whose `Head` is gone was deleted and collected (and possibly
            // shredded before GC removed its head, board 15202): fence it locally so a missed
            // `CellShredded` event cannot leave its handles/keys alive.
            // Host-local ephemeral cells (live, opening, or closed with cached extents or rings,
            // review 288 #1649) legitimately have no bucket `Head`. If `cell` transitioned from
            // ephemeral to promoted while `head::get` was in flight (`was_ephemeral` was true,
            // `is_ephemeral_on` is now false), recheck its head before deciding (review 291 #1679).
            Ok(Ok(None)) => {
                let now_ephemeral = cladefs_core::halt::is_ephemeral_on(&daemon.host, cell);
                if !was_ephemeral && !now_ephemeral {
                    let why = format!("cell {cell}: head removed (events gap reconcile)");
                    cladefs_core::bucket::forget_on(&daemon.host, Scope::Cell(cell), &why);
                    self.reconcile_pending.remove(&cell);
                } else if was_ephemeral && !now_ephemeral {
                    if let Some(recheck) = recheck {
                        recheck.push(cell);
                    }
                } else {
                    self.reconcile_pending.remove(&cell);
                }
            }
            Ok(Ok(_)) | Ok(Err(bucket_cell::Error::NoBucket(_))) => {
                self.reconcile_pending.remove(&cell);
            }
            Ok(Err(err)) => {
                log::warn!(
                    "cladefsd: reconciling shredded state of cell {cell} after events gap: {err}"
                );
            }
            // Transient timeout on an unavailable member bucket: keep cell queued in
            // `reconcile_pending` so the next poll retries without stalling healthy buckets.
            Err(_elapsed) => {
                log::warn!(
                    "cladefsd: timed out reconciling shredded state of cell {cell} after \
                     events gap; will retry on next poll"
                );
            }
        }
    }
}

#[cfg(all(test, not(madsim)))]
mod tests {
    use super::*;
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    use bucket_cell::routed::Resolve;
    use futures::future::BoxFuture;

    struct OutageResolve {
        member1: Arc<ObjectBucket>,
        member2: Arc<ObjectBucket>,
    }

    impl Resolve<ObjectBucket> for OutageResolve {
        fn open<'a>(
            &'a self,
            _home: &'a ObjectBucket,
            number: u16,
        ) -> BoxFuture<'a, Result<Arc<ObjectBucket>, bucket_cell::Error>> {
            let member1 = Arc::clone(&self.member1);
            let member2 = Arc::clone(&self.member2);
            Box::pin(async move {
                match number {
                    2 => Ok(member1),
                    3 => Ok(member2),
                    other => Err(bucket_cell::Error::NoBucket(other)),
                }
            })
        }
    }

    /// Hotbed review 140 finding 519: an unavailable member bucket during post-gap reconciliation
    /// must time out cleanly instead of stalling the root `events` poller, so healthy member
    /// cells still get reconciled and subsequent `CellShredded` events fence them promptly.
    #[test]
    fn unavailable_member_bucket_does_not_stall_reconciliation_or_healthy_shred() {
        let daemon = Daemon::new();
        daemon.block_on(async {
            let home = Arc::new(ObjectBucket::new(
                Arc::new(object_store::memory::InMemory::new()),
                "events-outage-home",
            ));
            let faults = bucket_cell::faults::Faults::new(Duration::ZERO, None);
            faults.set(bucket_cell::faults::Fault {
                failing: bucket_cell::faults::Failing::Unavailable,
                ..Default::default()
            });
            let member1 = Arc::new(ObjectBucket::new(
                Arc::new(bucket_cell::faults::Faulty::new(
                    Arc::new(object_store::memory::InMemory::new()),
                    faults,
                )),
                "events-outage-member1",
            ));
            let member2 = Arc::new(ObjectBucket::new(
                Arc::new(object_store::memory::InMemory::new()),
                "events-outage-member2",
            ));
            bucket_cell::identity::format(&*home, &bucket_cell::identity::Details::default())
                .await
                .unwrap();
            let routed = RoutedBucket::new(
                Arc::clone(&home),
                Arc::new(OutageResolve {
                    member1: Arc::clone(&member1),
                    member2: Arc::clone(&member2),
                }),
            );

            // `identity::format` assigns bucket 1 to `home`; use member buckets 2 and 3 so
            // `RoutedBucket` routes `cell1` through the unavailable member and `cell2` through the
            // healthy member rather than keeping `cell1` on `home`.
            let cell1 = cladefs_core::CellId { tenant: 0, id: (2u64 << 48) | 1 };
            let cell2 = cladefs_core::CellId { tenant: 0, id: (3u64 << 48) | 2 };
            // Seed a healthy live head for `cell2` in member 2 so gap reconciliation leaves it
            // unhalted until the follow-up `CellShredded` event arrives (review 288 finding 1658).
            bucket_cell::lifecycle::create(&*member2, cell2, 0).await.unwrap();
            let _halt1 = cladefs_core::halt::Halt::new_on(
                &daemon.host,
                std::path::Path::new("/tmp/c1"),
                cell1,
            );
            let halt2 = cladefs_core::halt::Halt::new_on(
                &daemon.host,
                std::path::Path::new("/tmp/c2"),
                cell2,
            );

            let mut state = Applied::default();
            let gap = Update {
                log: bucket_cell::events::EventLog::default(),
                new_events: Vec::new(),
                skipped: true,
            };
            tokio::time::timeout(Duration::from_secs(2), state.apply(&daemon, &routed, gap, 0))
                .await
                .expect("unavailable member bucket stalled events reconciliation");
            assert!(
                state.reconcile_pending.contains(&cell1),
                "unavailable member cell should stay pending for retry"
            );
            assert!(
                !state.reconcile_pending.contains(&cell2),
                "reachable member cell should have completed reconciliation"
            );
            assert!(
                !halt2.is_halted(),
                "healthy member cell with live head must stay unhalted before CellShredded"
            );

            // A subsequent `CellShredded` event for the healthy member must still fence `cell2`
            // even while member 1 remains unavailable.
            let mut poller = Poller::new();
            events::publish(&*home, events::Publish::CellShredded(cell2)).await.unwrap();
            let update = poller.poll(&*home).await.unwrap().expect("expected events update");
            tokio::time::timeout(Duration::from_secs(2), state.apply(&daemon, &routed, update, 0))
                .await
                .expect("unavailable member bucket stalled follow-up event processing");
            assert!(halt2.is_halted(), "healthy member cell should be fenced by CellShredded");
        });
    }

    struct DummyLink;

    impl cladefs_core::bucket::peers::Link for DummyLink {
        fn get(
            &self,
            _asked: cladefs_core::bucket::peers::Asked,
        ) -> BoxFuture<'static, Result<Option<Vec<u8>>, cladefs_core::bucket::peers::Refusal>>
        {
            Box::pin(async { Ok(None) })
        }
    }

    /// board 11661: starting the `events` poller against an unformatted bucket must not cache
    /// `my_bucket = 0` forever; once the bucket is formatted as bucket `1`, the poller must
    /// re-resolve its bucket number and apply `PeersUpdated` for bucket `1` (both already-present
    /// updates despite a cached ETag and subsequent updates).
    #[test]
    fn unformatted_bucket_learns_number_and_applies_peers_after_format() {
        let daemon = Daemon::new();
        daemon.block_on(async {
            let routed = Arc::new(
                ObjectBucket::new(
                    Arc::new(object_store::memory::InMemory::new()),
                    "events-unformatted-home",
                )
                .unrouted(),
            );
            let home = routed.own();
            let peers =
                cladefs_core::bucket::peers::Peers::new("10.0.0.1:9000", |_| Arc::new(DummyLink));
            cladefs_core::bucket::ask_peers_on(
                &daemon.host,
                Arc::clone(&routed),
                Arc::clone(&peers),
            )
            .unwrap();

            // Publish `PeersUpdated` for bucket 1 BEFORE formatting `home`, so the initial poll on
            // the unformatted bucket caches `events`'s ETag with `my_bucket = 0`.
            events::publish(
                &*home,
                events::Publish::PeersUpdated {
                    bucket: 1,
                    addresses: vec!["10.0.0.1:9000".into(), "10.0.0.2:9000".into()],
                },
            )
            .await
            .unwrap();

            let mut runner = EventsRunner::new();
            runner.tick(&daemon, &routed).await;
            assert_eq!(runner.resolved.as_ref().map(|(_, n)| *n), Some(0));
            assert_eq!(peers.addresses(), vec!["10.0.0.1:9000"]);

            // Format `home` as bucket 1 without changing `events`; the next tick must re-resolve
            // `my_bucket = 1`, reset the conditional poller, and apply generation 1.
            bucket_cell::identity::format(&*home, &bucket_cell::identity::Details::default())
                .await
                .unwrap();
            runner.tick(&daemon, &routed).await;
            assert_eq!(runner.resolved.as_ref().map(|(_, n)| *n), Some(1));
            assert_eq!(peers.addresses(), vec!["10.0.0.1:9000", "10.0.0.2:9000"]);

            // Subsequent `PeersUpdated` for bucket 1 continues to apply normally.
            events::publish(
                &*home,
                events::Publish::PeersUpdated {
                    bucket: 1,
                    addresses: vec!["10.0.0.1:9000".into(), "10.0.0.3:9000".into()],
                },
            )
            .await
            .unwrap();
            runner.tick(&daemon, &routed).await;
            assert_eq!(peers.addresses(), vec!["10.0.0.1:9000", "10.0.0.3:9000"]);
        });
    }

    #[test]
    fn poller_loads_home_bucket_format_gates_and_ignores_future_gates() {
        let daemon = Daemon::new();
        daemon.block_on(async {
            let routed = Arc::new(
                ObjectBucket::new(
                    Arc::new(object_store::memory::InMemory::new()),
                    "events-format-gates-home",
                )
                .unrouted(),
            );
            let home = routed.own();
            bucket_cell::identity::format(&*home, &bucket_cell::identity::Details::default())
                .await
                .unwrap();

            let mut runner = EventsRunner::new();
            runner.tick(&daemon, &routed).await;
            assert_eq!(daemon.host.bucket_host().ratchet().snapshot(), formats::Gates::current());

            // Overwriting `formats` with an unsupported future version logs a warning/error
            // without panicking or corrupting the daemon's active ratchet.
            let future = formats::Gates {
                storage: formats::gates::CURRENT_STORAGE + 1,
                removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS,
            };
            bucket_cell::bucket::overwrite(
                &*home,
                bucket_cell::layout::FORMATS,
                future.encode().into(),
            )
            .await
            .unwrap();
            runner.tick(&daemon, &routed).await;
            assert_eq!(daemon.host.bucket_host().ratchet().snapshot(), formats::Gates::current());
        });
    }

    /// Reproducer: once GC removes a shredded+deleted root cell's `Head` object (`Head::removable`
    /// returns true even when `shredded`), a daemon reconciling after a trimmed `events` gap sees
    /// `head::get == Ok(None)`, clears `reconcile_pending` without calling `forget_on`, and leaves
    /// the shredded cell unfenced with its live handles and DEKs intact.
    #[test]
    fn post_gap_reconcile_forgets_shredded_cell_after_gc_removes_head() {
        let daemon = Daemon::new();
        daemon.block_on(async {
            let routed = Arc::new(
                ObjectBucket::new(
                    Arc::new(object_store::memory::InMemory::new()),
                    "events-shred-gc-home",
                )
                .unrouted(),
            );
            let home = routed.own();
            bucket_cell::identity::format(&*home, &bucket_cell::identity::Details::default())
                .await
                .unwrap();

            let cell = cladefs_core::CellId { tenant: 0, id: (1u64 << 48) | 1 };
            bucket_cell::lifecycle::create(&*home, cell, 1).await.unwrap();
            let halt = cladefs_core::halt::Halt::new_on(
                &daemon.host,
                std::path::Path::new("/tmp/shred-gc-cell"),
                cell,
            );

            // Shred and delete the cell, then let GC remove the dead head before this daemon
            // finishes catching up after a trimmed `events` gap.
            bucket_cell::keys::shred(&*home, cell).await.unwrap();
            bucket_cell::lifecycle::delete_existing(&*home, cell, 1, u64::MAX).await.unwrap();
            bucket_cell::collector::Collector::new().collect_cell(&*home, cell, 1).await.unwrap();
            assert!(
                bucket_cell::head::get(&*home, cell).await.unwrap().is_none(),
                "GC removed the shredded cell's head"
            );

            let mut state = Applied::default();
            let gap = Update {
                log: bucket_cell::events::EventLog::default(),
                new_events: Vec::new(),
                skipped: true,
            };
            state.apply(&daemon, &routed, gap, 1).await;
            assert!(
                halt.is_halted(),
                "post-gap reconciliation must fence a shredded cell even after GC removed its head"
            );
        });
    }

    /// Board 15442 (review 295 #1725): peer generations applied while the bucket is unformatted
    /// (provisional bucket `0`) must not mask generation 1 after the bucket is formatted to a
    /// non-zero identity number.
    #[test]
    fn provisional_bucket_zero_peer_generation_does_not_mask_formatted_bucket() {
        struct NoopLink;
        impl cladefs_core::bucket::peers::Link for NoopLink {
            fn get(
                &self,
                _asked: cladefs_core::bucket::peers::Asked,
            ) -> futures::future::BoxFuture<
                'static,
                Result<Option<Vec<u8>>, cladefs_core::bucket::peers::Refusal>,
            > {
                Box::pin(std::future::ready(Ok(None)))
            }
        }

        let daemon = Daemon::new();
        daemon.block_on(async {
            let routed = Arc::new(
                ObjectBucket::new(
                    Arc::new(object_store::memory::InMemory::new()),
                    "events-provisional-peers",
                )
                .unrouted(),
            );
            let home = routed.own();
            let peers =
                cladefs_core::bucket::peers::Peers::new("127.0.0.1:9000", |_| Arc::new(NoopLink));
            cladefs_core::bucket::ask_peers_on(&daemon.host, routed.clone(), peers.clone())
                .unwrap();

            // Publish two updates on unformatted provisional bucket 0 (reaches generation 2).
            bucket_cell::events::publish(
                &*home,
                bucket_cell::events::Publish::PeersUpdated {
                    bucket: 0,
                    addresses: vec!["127.0.0.1:9001".into()],
                },
            )
            .await
            .unwrap();
            bucket_cell::events::publish(
                &*home,
                bucket_cell::events::Publish::PeersUpdated {
                    bucket: 0,
                    addresses: vec!["127.0.0.1:9002".into()],
                },
            )
            .await
            .unwrap();

            let mut runner = EventsRunner::new();
            runner.tick(&daemon, &routed).await;
            assert_eq!(
                peers.addresses(),
                vec!["127.0.0.1:9000".to_owned(), "127.0.0.1:9002".to_owned()]
            );

            // Format bucket to identity number 1 and publish generation 1 for bucket 1.
            bucket_cell::identity::format(&*home, &bucket_cell::identity::Details::default())
                .await
                .unwrap();
            let log = bucket_cell::events::publish(
                &*home,
                bucket_cell::events::Publish::PeersUpdated {
                    bucket: 1,
                    addresses: vec!["127.0.0.1:9010".into()],
                },
            )
            .await
            .unwrap();
            assert_eq!(log.peers_for(1).map(|p| p.generation), Some(1));

            runner.tick(&daemon, &routed).await;
            assert_eq!(
                peers.addresses(),
                vec!["127.0.0.1:9000".to_owned(), "127.0.0.1:9010".to_owned()],
                "generation 1 on formatted bucket 1 must not be masked by provisional bucket 0 generation 2"
            );

            // A stale racing provisional bucket 0 update must not overwrite formatted bucket 1.
            assert_eq!(
                crate::peers::set_generation_on(&daemon, 0, 99, vec!["127.0.0.1:9999".into()]),
                Ok(crate::peers::ApplyGeneration::Stale)
            );
            assert_eq!(
                peers.addresses(),
                vec!["127.0.0.1:9000".to_owned(), "127.0.0.1:9010".to_owned()]
            );
        });
    }

    /// Site-scoped daemons (`[peers].site` non-empty) must never pull flat bucket-wide
    /// `PeersUpdated` addresses from the global `events` log (regression for multi-DC buckets
    /// where home Tailscale peers were leaked onto cloud nodes via `events`).
    #[test]
    fn site_scoped_daemon_ignores_bucket_global_events_peers() {
        let daemon = Daemon::new();
        let _ = daemon.peer_site.set("vultr-cdg".to_owned());
        daemon.block_on(async {
            let routed = Arc::new(
                ObjectBucket::new(
                    Arc::new(object_store::memory::InMemory::new()),
                    "events-site-scoped-peers",
                )
                .unrouted(),
            );
            let home = routed.own();
            bucket_cell::identity::format(&*home, &bucket_cell::identity::Details::default())
                .await
                .unwrap();
            let peers =
                cladefs_core::bucket::peers::Peers::new("10.1.0.19:9185", |_| Arc::new(DummyLink));
            cladefs_core::bucket::ask_peers_on(&daemon.host, routed.clone(), peers.clone())
                .unwrap();

            bucket_cell::events::publish(
                &*home,
                bucket_cell::events::Publish::PeersUpdated {
                    bucket: 1,
                    addresses: vec!["100.73.156.10:9185".into()],
                },
            )
            .await
            .unwrap();

            let mut runner = EventsRunner::new();
            runner.tick(&daemon, &routed).await;
            assert_eq!(
                peers.addresses(),
                vec!["10.1.0.19:9185".to_owned()],
                "site-scoped daemon must ignore flat bucket-global PeersUpdated events"
            );
        });
    }
}
