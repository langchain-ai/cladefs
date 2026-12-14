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

    async fn tick(
        &mut self,
        daemon: &Arc<Daemon>,
        bucket: &bucket_cell::object_bucket::RoutedBucket,
    ) {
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
                // Log the timeout and retry on the next poll.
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
                // Log the timeout and retry on the next poll.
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
                    if let Err(err) = bucket_ratchet.advance(gates) {
                        log::error!("cladefsd: incompatible bucket format gates: {err}");
                    }
                }
            }
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                log::warn!("cladefsd: polling home bucket format gates: {err}");
            }
            // Log the timeout and retry on the next poll.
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
        daemon: &Arc<Daemon>,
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
        if let Some(inc) = daemon.versions.incarnation()
            && update.log.decommissioned_hosts.binary_search(&inc).is_ok()
        {
            daemon.versions.retire(daemon);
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
