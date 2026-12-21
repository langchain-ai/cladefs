// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Writer-side Peer WAL replication controller (`f = 1`), implementing the Stateright-verified
//! state machine from `spec_models::peer_wal` (`docs/design/peer-wal.md`):
//! - Steady-state replication (`Attached(B1)`): `O_DIRECT` peer append + S3 `Uploaded` disjunction.
//! - Zero-pause controlled backup shutdown handoff (`B1 -> B2`): tee commits `>= watermark` to
//!   both peers, urge background S3 upload of `< watermark`, CAS `B1 -> B2` while dual-acking,
//!   then `Drop(B1)`.
//! - Uncontrolled backup failure (`Failover`): fall back to S3 `Uploaded` until
//!   `cold >= max_peer_acked`, clear `B1`, and attach a fresh peer `B2`.
//! - Clean writer shutdown (`Detach`): wait for `cold >= committed`, clear `wal_peer = None`,
//!   and `Drop(B1)`.

use super::{PeerWalClient, PeerWalError, PeerWalStream, ReplicaRecord};
use bucket_cell::layout::{CellId, WalPeer};
use futures::future::BoxFuture;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// Bucket `<C>head.wal_peer` conditional-write seam (implemented by `bucket_cell::Writer` in
/// production and by deterministic mocks in Shuttle/unit tests).
pub trait WalPeerHead: Send + Sync {
    /// Current `wal_peer` cached from `<C>head`.
    fn current_wal_peer(&self) -> Option<WalPeer>;
    /// Conditionally sets `<C>head.wal_peer = next`.
    fn set_wal_peer(
        &self,
        next: Option<WalPeer>,
    ) -> BoxFuture<'static, Result<bool, bucket_cell::Error>>;
    /// Conditionally swaps `<C>head.wal_peer` from `expected` to `next`.
    fn swap_wal_peer(
        &self,
        expected: Option<WalPeer>,
        next: Option<WalPeer>,
    ) -> BoxFuture<'static, Result<bool, bucket_cell::Error>>;
}

/// Adapter exposing `Arc<bucket_cell::Writer<B>>` as [`WalPeerHead`].
pub struct WriterWalHead<B: bucket_cell::Bucket>(pub Arc<bucket_cell::Writer<B>>);

impl<B: bucket_cell::Bucket + 'static> WalPeerHead for WriterWalHead<B> {
    fn current_wal_peer(&self) -> Option<WalPeer> {
        self.0.wal_peer()
    }

    fn set_wal_peer(
        &self,
        next: Option<WalPeer>,
    ) -> BoxFuture<'static, Result<bool, bucket_cell::Error>> {
        let writer = Arc::clone(&self.0);
        Box::pin(async move { writer.set_wal_peer(next).await })
    }

    fn swap_wal_peer(
        &self,
        expected: Option<WalPeer>,
        next: Option<WalPeer>,
    ) -> BoxFuture<'static, Result<bool, bucket_cell::Error>> {
        let writer = Arc::clone(&self.0);
        Box::pin(async move { writer.swap_wal_peer(expected.as_ref(), next).await })
    }
}

/// Callback telling the cell's background uploader to eagerly close and upload commits up to
/// `wanted_commit` (used during handoff, failover, and clean detach).
pub type UrgeUpload = Arc<dyn Fn(u64) + Send + Sync>;

/// Active backup peer stream paired with the set of local segment numbers whose opening record
/// (`!record.log_header.is_empty()`, written at offset `LOG_RECORDS`) has been durably appended to
/// this stream without an intervening append failure.
///
/// `stage_recovered_records` requires every recovered segment to begin with its 4 KiB `LogHeader`
/// and contiguous records from `LOG_RECORDS` (so per-offset MACs verify). A stream therefore must
/// never receive a continuation record (`log_header.is_empty()`) for a segment it has not seen
/// from the start (review #1552 #6510).
struct TrackedStream {
    stream: Arc<dyn PeerWalStream>,
    seen_segments: Mutex<BTreeSet<u64>>,
}

impl TrackedStream {
    fn new(stream: Arc<dyn PeerWalStream>) -> Arc<Self> {
        Arc::new(Self { stream, seen_segments: Mutex::new(BTreeSet::new()) })
    }

    fn peer(&self) -> &WalPeer {
        self.stream.peer()
    }

    fn can_accept(&self, record: &ReplicaRecord) -> bool {
        if !record.log_header.is_empty() {
            return true;
        }
        self.seen_segments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&record.segment)
    }

    fn note_appended(&self, record: &ReplicaRecord) {
        if !record.log_header.is_empty() {
            self.seen_segments
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(record.segment);
        }
    }

    fn invalidate_segment(&self, segment: u64) {
        self.seen_segments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&segment);
    }

    fn trim(&self, through_segment: u64) {
        self.seen_segments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|&seg| seg > through_segment);
        self.stream.trim(through_segment);
    }

    fn append(&self, record: Arc<ReplicaRecord>) -> BoxFuture<'static, Result<(), PeerWalError>> {
        self.stream.append(record)
    }

    fn drain_requested(&self) -> BoxFuture<'static, bool> {
        self.stream.drain_requested()
    }

    fn close(&self, drop_replica: bool) -> BoxFuture<'static, ()> {
        self.stream.close(drop_replica)
    }
}

/// Active control state of a writer's backup peer attachment (`spec_models::peer_wal::PeerCtrl`).
#[derive(Clone)]
enum Ctrl {
    /// No backup attached (commits wait on S3 `Uploaded`).
    Detached,
    /// Steady state: `<C>head.wal_peer == Some(stream.peer())`.
    Attached { stream: Arc<TrackedStream> },
    /// Controlled backup drain handoff `old -> new_stream`:
    /// - commits `>= watermark` whose segment `new_stream` can decode from its 4 KiB header tee to
    ///   both `old` and `new_stream` (dual-acked until CAS lands),
    /// - mid-segment continuations of a segment started before `new_stream` attached go to `old`
    ///   alone (zero pause!) and extend `need_cold` so S3 holds that entire segment before CAS
    ///   (review #1552 #6510),
    /// - background S3 upload drains `<= need_cold`,
    /// - once `cold >= need_cold`, CAS swaps `old -> new_stream` while dual-acking continues,
    /// - after CAS lands, `old` is dropped (`drop_after_cas`).
    Handoff {
        old: Arc<TrackedStream>,
        new_stream: Arc<TrackedStream>,
        watermark: u64,
        need_cold: u64,
        cas_issued: bool,
    },
    /// Uncontrolled failure or drain fallback of `old`: waiting for S3 `cold >= max_peer_acked`
    /// before clearing `old` from `<C>head` and dropping it. Keeps `old_stream` open while S3
    /// catches up so a draining backup peer does not see an early disconnect and self-drain
    /// (fencing the live writer) before `Drop` arrives (review #1550 #6509).
    Failover { old: WalPeer, old_stream: Option<Arc<TrackedStream>> },
}

enum ReplicatePlan {
    NeedAttach,
    Attached(Arc<TrackedStream>),
    HandoffDual { old: Arc<TrackedStream>, new_stream: Arc<TrackedStream> },
    HandoffOldOnly { old: Arc<TrackedStream>, urge: bool },
    ColdOnly,
}

struct Shared {
    ctrl: Ctrl,
    /// Highest commit number acknowledged to a guest via a backup peer.
    max_peer_acked: u64,
    /// Highest commit number submitted to `replicate`.
    last_submitted: u64,
    /// True once `detach_and_close` has begun.
    closing: bool,
}

/// Monotonic `u64` watermark with deterministic waiter wakeup (avoids `tokio::sync::watch`'s
/// `BigNotify`, which hashes waiters onto shards with `thread_rng_n(8)` and breaks madsim
/// determinism when multiple tasks wait on the same watermark).
struct Watermark {
    value: AtomicU64,
    changed: Notify,
}

impl Watermark {
    fn new(initial: u64) -> Self {
        Self { value: AtomicU64::new(initial), changed: Notify::new() }
    }

    fn current(&self) -> u64 {
        self.value.load(Ordering::Acquire)
    }

    fn advance(&self, next: u64) {
        if self.value.fetch_max(next, Ordering::AcqRel) < next {
            self.changed.notify_waiters();
        }
    }

    async fn wait_for(&self, target: u64) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.current() >= target {
                return;
            }
            notified.await;
        }
    }
}

/// Writer-side Peer WAL replicator owned by an open `Fsync::Wal` cell.
pub struct PeerWalReplicator {
    cell: CellId,
    writer_epoch: u64,
    client: Arc<dyn PeerWalClient>,
    head: Arc<dyn WalPeerHead>,
    urge_upload: UrgeUpload,
    cold: Watermark,
    durable: Watermark,
    state: Mutex<Shared>,
    /// Serializes `<C>head.wal_peer` transitions (attach, handoff CAS, failover clear, detach).
    transition_lock: tokio::sync::Mutex<()>,
    state_changed: Notify,
}

impl PeerWalReplicator {
    /// Creates a new replicator for `(cell, writer_epoch)` starting at S3 acknowledged commit
    /// `initial_cold`.
    pub fn new(
        cell: CellId,
        writer_epoch: u64,
        initial_cold: u64,
        client: Arc<dyn PeerWalClient>,
        head: Arc<dyn WalPeerHead>,
        urge_upload: UrgeUpload,
    ) -> Arc<Self> {
        Arc::new(Self {
            cell,
            writer_epoch,
            client,
            head,
            urge_upload,
            cold: Watermark::new(initial_cold),
            durable: Watermark::new(initial_cold),
            state: Mutex::new(Shared {
                ctrl: Ctrl::Detached,
                max_peer_acked: initial_cold,
                last_submitted: initial_cold,
                closing: false,
            }),
            transition_lock: tokio::sync::Mutex::new(()),
            state_changed: Notify::new(),
        })
    }

    /// Advances the S3 acknowledged commit watermark (`cold`) and trims active backup peer(s)
    /// through `through_segment`.
    ///
    /// Trims are queued BEFORE waking `cold` waiters so a `B1 -> B2` handoff never issues its
    /// head CAS while an already-uploaded segment's trim is still unqueued.
    pub fn note_cold_ack(&self, cold_commit: u64, through_segment: Option<u64>) {
        if let Some(seg) = through_segment {
            let streams = {
                let g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                match &g.ctrl {
                    Ctrl::Attached { stream } => vec![Arc::clone(stream)],
                    Ctrl::Handoff { old, new_stream, .. } => {
                        vec![Arc::clone(old), Arc::clone(new_stream)]
                    }
                    Ctrl::Detached | Ctrl::Failover { .. } => Vec::new(),
                }
            };
            for stream in streams {
                stream.trim(seg);
            }
        }
        self.cold.advance(cold_commit);
        self.note_durable(cold_commit);
    }

    fn note_durable(&self, seq: u64) {
        self.durable.advance(seq);
    }

    /// Highest commit number known durable on either a backup peer or object storage.
    pub fn durable_through(&self) -> u64 {
        self.durable.current()
    }

    /// Waits until `durable_through() >= target`.
    pub async fn wait_durable(&self, target: u64) {
        self.durable.wait_for(target).await;
    }

    /// Registers a predecessor backup peer `old` preserved across takeover (`preserve_peer_on_take`)
    /// whose recovered commits up through `recovered_commit` must be uploaded to object storage
    /// before clearing `<C>head.wal_peer` and sending `Drop(old)` (`upload_before_clear`).
    pub fn start_recovery_cleanup(self: &Arc<Self>, old: WalPeer, recovered_commit: u64) {
        {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            g.max_peer_acked = g.max_peer_acked.max(recovered_commit);
            g.last_submitted = g.last_submitted.max(recovered_commit);
            g.ctrl = Ctrl::Failover { old: old.clone(), old_stream: None };
        }
        (self.urge_upload)(recovered_commit);
        let this = Arc::clone(self);
        drop(tokio::spawn(async move {
            this.run_failover(old, false).await;
        }));
    }

    /// Current attached backup peer (if steady-state `Attached`).
    pub fn attached_peer(&self) -> Option<WalPeer> {
        let g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &g.ctrl {
            Ctrl::Attached { stream } => Some(stream.peer().clone()),
            Ctrl::Handoff { old, .. } => Some(old.peer().clone()),
            Ctrl::Failover { old, .. } => Some(old.clone()),
            Ctrl::Detached => None,
        }
    }

    /// Attaches an initial backup peer (if currently `Detached`), enforcing `cas_before_ack`:
    /// `<C>head.wal_peer = Some(peer)` MUST land before any commit ACKs via that peer.
    ///
    /// Returns `Ok(true)` if attached, `Ok(false)` if no peer is currently available (commits will
    /// complete via S3 `Uploaded`), or `Err` on fatal bucket fencing.
    pub async fn ensure_attached(self: &Arc<Self>) -> Result<bool, bucket_cell::Error> {
        let _guard = self.transition_lock.lock().await;
        {
            let g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.closing {
                return Ok(false);
            }
            if matches!(g.ctrl, Ctrl::Attached { .. } | Ctrl::Handoff { .. }) {
                return Ok(true);
            }
        }
        self.attach_locked(&[]).await
    }

    async fn attach_locked(
        self: &Arc<Self>,
        exclude: &[String],
    ) -> Result<bool, bucket_cell::Error> {
        let mut tried: Vec<String> = exclude.to_vec();
        let base_commit = self.cold.current();
        loop {
            let Some(addr) = self.client.pick_peer(&tried) else {
                return Ok(false);
            };
            tried.push(addr.clone());
            let stream = match self
                .client
                .open_stream(self.cell, self.writer_epoch, base_commit, &addr)
                .await
            {
                Ok(s) => TrackedStream::new(s),
                Err(
                    PeerWalError::Draining
                    | PeerWalError::ResourceExhausted
                    | PeerWalError::Unavailable(_),
                ) => {
                    continue;
                }
                Err(PeerWalError::Fenced { .. }) => return Err(bucket_cell::Error::Fenced),
                // Any other candidate-specific error (e.g. WrongIncarnation / Io) skips this peer
                // and tries the next peer; if none succeed we fall back cleanly to S3 upload.
                Err(err) => {
                    log::warn!("peer WAL: skipping candidate peer {addr}: {err}");
                    continue;
                }
            };
            let peer = stream.peer().clone();
            if bucket_cell::buggify!(0.25) {
                bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
            }
            // Rule `cas_before_ack`: publish `wal_peer` in `<C>head` BEFORE using `stream` to ACK.
            if let Err(err) = self.head.set_wal_peer(Some(peer)).await {
                stream.close(true).await;
                return Err(err);
            }
            let closing = {
                let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.closing {
                    true
                } else {
                    g.ctrl = Ctrl::Attached { stream: Arc::clone(&stream) };
                    false
                }
            };
            if closing {
                // Closing concurrently with attach: best-effort clear of unused `wal_peer`;
                // `detach_and_close` also clears `<C>head.wal_peer` once cold upload completes.
                let _ = self.head.set_wal_peer(None).await;
                stream.close(true).await;
                return Ok(false);
            }
            self.state_changed.notify_waiters();
            self.spawn_drain_watcher(stream);
            return Ok(true);
        }
    }

    fn spawn_drain_watcher(self: &Arc<Self>, stream: Arc<TrackedStream>) {
        let this = Arc::clone(self);
        let watched_peer = stream.peer().clone();
        drop(tokio::spawn(async move {
            if stream.drain_requested().await {
                this.handle_drain_requested(watched_peer).await;
            }
        }));
    }

    fn plan_replicate(&self, record: &ReplicaRecord, allow_attach: bool) -> ReplicatePlan {
        let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        g.last_submitted = g.last_submitted.max(record.commit_seq);
        match &mut g.ctrl {
            Ctrl::Detached => {
                if allow_attach {
                    ReplicatePlan::NeedAttach
                } else {
                    ReplicatePlan::ColdOnly
                }
            }
            Ctrl::Failover { .. } => ReplicatePlan::ColdOnly,
            Ctrl::Attached { stream } => {
                if stream.can_accept(record) {
                    ReplicatePlan::Attached(Arc::clone(stream))
                } else {
                    ReplicatePlan::ColdOnly
                }
            }
            Ctrl::Handoff { old, new_stream, watermark, need_cold, cas_issued } => {
                let seq = record.commit_seq;
                if seq >= *watermark && new_stream.can_accept(record) {
                    if old.can_accept(record) {
                        ReplicatePlan::HandoffDual {
                            old: Arc::clone(old),
                            new_stream: Arc::clone(new_stream),
                        }
                    } else {
                        ReplicatePlan::ColdOnly
                    }
                } else if old.can_accept(record) && !*cas_issued {
                    // Mid-segment continuation of a segment started before `new_stream` attached
                    // (or `seq < watermark`): replicate to `old` alone (zero pause!) and extend
                    // `need_cold` atomically so S3 holds this entire segment before CAS swaps to
                    // `new_stream` and drops `old` (review #1552 #6510).
                    *need_cold = (*need_cold).max(seq);
                    ReplicatePlan::HandoffOldOnly { old: Arc::clone(old), urge: seq >= *watermark }
                } else {
                    ReplicatePlan::ColdOnly
                }
            }
        }
    }

    /// Replicates one `Fsync::Wal` commit record and waits until it is durable—either via the
    /// active backup peer(s) (`Attached` / `Handoff` dual-ack) **or** via S3 `Uploaded`
    /// (`cold >= record.commit_seq`).
    pub async fn replicate(
        self: &Arc<Self>,
        record: Arc<ReplicaRecord>,
    ) -> Result<(), bucket_cell::Error> {
        let seq = record.commit_seq;
        let completes_commit = record.completes_commit;
        if self.cold.current() >= seq {
            return Ok(());
        }

        let plan = match self.plan_replicate(&record, true) {
            ReplicatePlan::NeedAttach => {
                if self.ensure_attached().await? {
                    self.plan_replicate(&record, false)
                } else {
                    ReplicatePlan::ColdOnly
                }
            }
            other => other,
        };

        match plan {
            ReplicatePlan::Attached(stream) => {
                if bucket_cell::buggify!(0.15) {
                    bucket_cell::buggify::hold(std::time::Duration::from_millis(200)).await;
                }
                let peer_fut = stream.append(Arc::clone(&record));
                let cold_fut = self.cold.wait_for(seq);
                tokio::select! {
                    biased;
                    _ = cold_fut => Ok(()),
                    res = peer_fut => match res {
                        Ok(()) => {
                            stream.note_appended(&record);
                            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            g.max_peer_acked = g.max_peer_acked.max(seq);
                            drop(g);
                            if completes_commit {
                                self.note_durable(seq);
                            }
                            Ok(())
                        }
                        Err(PeerWalError::Fenced { .. }) => Err(bucket_cell::Error::Fenced),
                        Err(err) => {
                            stream.invalidate_segment(record.segment);
                            log::warn!(
                                "cladefs: peer WAL backup {} failed on cell {}: {err}; falling back to bucket upload",
                                stream.peer().addr,
                                self.cell
                            );
                            let failed_peer = stream.peer().clone();
                            self.enter_failover(failed_peer, seq);
                            self.cold.wait_for(seq).await;
                            Ok(())
                        }
                    }
                }
            }
            ReplicatePlan::HandoffDual { old, new_stream } => {
                // Rule `dual_ack_until_cas_done`: tee commits `>= watermark` whose segment
                // `new_stream` holds from its 4 KiB header to BOTH `old` and `new_stream` and wait
                // for BOTH ACKs (still 1 peer RTT — zero pause!).
                let dual_fut = futures::future::join(
                    old.append(Arc::clone(&record)),
                    new_stream.append(Arc::clone(&record)),
                );
                let cold_fut = self.cold.wait_for(seq);
                tokio::select! {
                    biased;
                    _ = cold_fut => Ok(()),
                    (r1, r2) = dual_fut => match (r1, r2) {
                        (Ok(()), Ok(())) => {
                            old.note_appended(&record);
                            new_stream.note_appended(&record);
                            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            g.max_peer_acked = g.max_peer_acked.max(seq);
                            drop(g);
                            if completes_commit {
                                self.note_durable(seq);
                            }
                            Ok(())
                        }
                        (Err(PeerWalError::Fenced { .. }), _)
                        | (_, Err(PeerWalError::Fenced { .. })) => Err(bucket_cell::Error::Fenced),
                        (r1, r2) => {
                            if r1.is_err() {
                                old.invalidate_segment(record.segment);
                            } else {
                                old.note_appended(&record);
                            }
                            if r2.is_err() {
                                new_stream.invalidate_segment(record.segment);
                                let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Ctrl::Handoff { need_cold, cas_issued, .. } = &mut g.ctrl
                                    && !*cas_issued
                                {
                                    *need_cold = (*need_cold).max(seq);
                                }
                            } else {
                                new_stream.note_appended(&record);
                            }
                            let err = r1.and(r2).unwrap_err();
                            log::warn!(
                                "cladefs: peer WAL handoff append error on cell {}: {err}; waiting for bucket upload",
                                self.cell
                            );
                            (self.urge_upload)(seq);
                            self.cold.wait_for(seq).await;
                            Ok(())
                        }
                    }
                }
            }
            ReplicatePlan::HandoffOldOnly { old, urge } => {
                if urge {
                    (self.urge_upload)(seq);
                }
                let peer_fut = old.append(Arc::clone(&record));
                let cold_fut = self.cold.wait_for(seq);
                tokio::select! {
                    biased;
                    _ = cold_fut => Ok(()),
                    res = peer_fut => match res {
                        Ok(()) => {
                            old.note_appended(&record);
                            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                            g.max_peer_acked = g.max_peer_acked.max(seq);
                            drop(g);
                            if completes_commit {
                                self.note_durable(seq);
                            }
                            Ok(())
                        }
                        Err(PeerWalError::Fenced { .. }) => Err(bucket_cell::Error::Fenced),
                        Err(err) => {
                            old.invalidate_segment(record.segment);
                            log::warn!(
                                "cladefs: peer WAL handoff old-peer append error on cell {}: {err}; waiting for bucket upload",
                                self.cell
                            );
                            (self.urge_upload)(seq);
                            self.cold.wait_for(seq).await;
                            Ok(())
                        }
                    }
                }
            }
            ReplicatePlan::NeedAttach | ReplicatePlan::ColdOnly => {
                (self.urge_upload)(seq);
                self.cold.wait_for(seq).await;
                if completes_commit {
                    self.note_durable(seq);
                }
                Ok(())
            }
        }
    }

    /// Triggered when the active backup peer pushes `DrainRequested` (`SIGTERM` controlled
    /// shutdown): performs a zero-pause make-before-break handoff `B1 -> B2`.
    async fn handle_drain_requested(self: &Arc<Self>, draining_peer: WalPeer) {
        let _guard = self.transition_lock.lock().await;
        let old = {
            let g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.closing {
                return;
            }
            match &g.ctrl {
                Ctrl::Attached { stream } if stream.peer() == &draining_peer => Arc::clone(stream),
                _ => return,
            }
        };

        // Pick a fresh non-draining replacement peer `B2` (excluding `B1`) while commits continue
        // at full speed on `B1`. Pass the current cold floor as `base_commit`; the exact handoff
        // `watermark` is computed atomically under `self.state` AFTER `open_stream` returns so
        // commits ACKed on `B1` during `open_stream` are covered by S3 before CAS (review #1550
        // #6507).
        let mut tried = vec![draining_peer.addr.clone()];
        let mut opened_new: Option<Arc<TrackedStream>> = None;
        let base_commit = self.cold.current();
        while let Some(addr) = self.client.pick_peer(&tried) {
            tried.push(addr.clone());
            match self.client.open_stream(self.cell, self.writer_epoch, base_commit, &addr).await {
                Ok(stream) => {
                    opened_new = Some(TrackedStream::new(stream));
                    break;
                }
                // Try the next peer; if none is available we fall through to clean S3 detach.
                Err(err) => {
                    log::warn!("peer WAL: handoff candidate {addr} failed: {err}");
                    continue;
                }
            }
        }

        let Some(new_stream) = opened_new else {
            // No healthy replacement peer available: stop routing new commits to `old` BEFORE
            // snapshotting `target` so no concurrent `replicate()` can ACK a commit > `target` on
            // `old` while we wait for S3 to catch up and drop `old` (review #1540 #6486). Keep
            // `old` stream open in `Ctrl::Failover` until `swap_wal_peer` clears the head so `B1`
            // does not see an early disconnect (review #1550 #6509).
            let target = {
                let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.closing {
                    return;
                }
                if !matches!(&g.ctrl, Ctrl::Attached { stream } if stream.peer() == &draining_peer)
                {
                    return;
                }
                g.ctrl = Ctrl::Failover {
                    old: draining_peer.clone(),
                    old_stream: Some(Arc::clone(&old)),
                };
                g.last_submitted.max(g.max_peer_acked)
            };
            (self.urge_upload)(target);
            if !self.wait_cold_or_closing(target).await {
                return;
            }
            if self.head.swap_wal_peer(Some(draining_peer), None).await.is_ok() {
                {
                    let mut g =
                        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if matches!(g.ctrl, Ctrl::Failover { .. }) {
                        g.ctrl = Ctrl::Detached;
                    }
                }
                old.close(true).await;
            }
            return;
        };

        let new_peer = new_stream.peer().clone();
        if bucket_cell::buggify!(0.25) {
            bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
        }
        // Enter `Handoff` and compute `watermark` / initial `need_cold` in the SAME lock section
        // so every commit that snapshotted `Ctrl::Attached { old }` during `open_stream` has
        // `seq < watermark` and is guaranteed uploaded to S3 (`need_cold >= watermark - 1`) before
        // CAS swaps `B1 -> B2`, while commits `>= watermark` on segments `new_stream` holds from
        // their 4 KiB header dual-ack on both `old` and `new_stream` (review #1550 #6507, review
        // #1552 #6510).
        let entered = {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.closing
                || !matches!(&g.ctrl, Ctrl::Attached { stream } if stream.peer() == &draining_peer)
            {
                false
            } else {
                let watermark = g.last_submitted.max(g.max_peer_acked).saturating_add(1);
                g.ctrl = Ctrl::Handoff {
                    old: Arc::clone(&old),
                    new_stream: Arc::clone(&new_stream),
                    watermark,
                    need_cold: watermark.saturating_sub(1),
                    cas_issued: false,
                };
                true
            }
        };
        if !entered {
            new_stream.close(true).await;
            return;
        }

        // Rule `handoff_waits_cold_watermark`: urge background S3 upload of `<= need_cold` while
        // commits keep flying at peer-RTT speed! Loop because mid-segment continuations routed to
        // `old` only (review #1552 #6510) may advance `need_cold` before `cas_issued` becomes true.
        // Check `self.cold.current() >= *need_cold` and set `*cas_issued = true` atomically under
        // `self.state` (rule `abort_only_before_cas`).
        loop {
            enum WaitStep {
                Ready,
                Wait(u64),
                Closing,
                Aborted,
            }
            let step = {
                let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.closing {
                    WaitStep::Closing
                } else {
                    match &mut g.ctrl {
                        Ctrl::Handoff { need_cold, cas_issued, .. } => {
                            let cold = self.cold.current();
                            let lag = need_cold.saturating_sub(cold);
                            bucket_cell::buggify::probe("peer_wal.handoff_wait_check");
                            bucket_cell::buggify::probe_max("peer_wal.handoff_cold_lag", lag);
                            bucket_cell::buggify::sometimes("peer_wal.handoff_under_lag", lag > 0);
                            if cold >= *need_cold {
                                *cas_issued = true;
                                WaitStep::Ready
                            } else {
                                WaitStep::Wait(*need_cold)
                            }
                        }
                        _ => WaitStep::Aborted,
                    }
                }
            };
            match step {
                WaitStep::Ready => break,
                WaitStep::Closing => return,
                WaitStep::Aborted => {
                    new_stream.close(true).await;
                    return;
                }
                WaitStep::Wait(wait_target) => {
                    (self.urge_upload)(wait_target);
                    if !self.wait_cold_or_closing(wait_target).await {
                        return;
                    }
                }
            }
        }

        if bucket_cell::buggify!(0.25) {
            bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
        }
        // Swap `<C>head.wal_peer: old -> new_peer` while dual-acking continues (`zero pause`).
        match self.head.swap_wal_peer(Some(draining_peer.clone()), Some(new_peer)).await {
            Ok(true) => {
                {
                    let mut g =
                        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    g.ctrl = Ctrl::Attached { stream: Arc::clone(&new_stream) };
                }
                self.state_changed.notify_waiters();
                if bucket_cell::buggify!(0.25) {
                    bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
                }
                // Rule `drop_after_cas`: only drop `old` AFTER the CAS succeeded!
                old.close(true).await;
                self.spawn_drain_watcher(new_stream);
            }
            Ok(false) => {
                // Head changed under us: drop the unused `new_stream` and transition out of
                // `Handoff` into `Failover` (keeping `old` stream open until S3 catches up and
                // `old` is dropped; review #1540 #6490, review #1550 #6509).
                new_stream.close(true).await;
                self.abort_handoff_to_failover(draining_peer, old);
            }
            Err(err) => {
                // Fenced or transient bucket failure: drop the unused `new_stream` and transition
                // out of `Handoff` into `Failover` so commits don't stay stuck dual-acking while
                // `old` stays open until S3 catches up (review #1540 #6490, review #1550 #6509).
                log::warn!("peer WAL: handoff swap_wal_peer failed: {err}");
                new_stream.close(true).await;
                self.abort_handoff_to_failover(draining_peer, old);
            }
        }
    }

    fn abort_handoff_to_failover(
        self: &Arc<Self>,
        draining_peer: WalPeer,
        old_stream: Arc<TrackedStream>,
    ) {
        let should_spawn = {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.closing {
                false
            } else if matches!(g.ctrl, Ctrl::Handoff { .. }) {
                g.ctrl =
                    Ctrl::Failover { old: draining_peer.clone(), old_stream: Some(old_stream) };
                true
            } else {
                false
            }
        };
        if should_spawn {
            let this = Arc::clone(self);
            drop(tokio::spawn(async move {
                this.run_failover(draining_peer, true).await;
            }));
        }
    }

    /// Transitions to `Failover` after uncontrolled failure of `failed_peer`, spawns background
    /// S3 drain + re-attach (`failover_waits_cold_ack`). Keeps `old_stream` open in `Failover`
    /// until `<C>head.wal_peer` is cleared so a draining `B1` does not observe an early disconnect
    /// and fence the live writer (review #1550 #6509).
    fn enter_failover(self: &Arc<Self>, failed_peer: WalPeer, urge_seq: u64) {
        let should_spawn = {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match &g.ctrl {
                Ctrl::Attached { stream } if stream.peer() == &failed_peer => {
                    let old_stream = Arc::clone(stream);
                    g.ctrl =
                        Ctrl::Failover { old: failed_peer.clone(), old_stream: Some(old_stream) };
                    true
                }
                _ => false,
            }
        };
        (self.urge_upload)(urge_seq);
        if should_spawn {
            let this = Arc::clone(self);
            drop(tokio::spawn(async move {
                this.run_failover(failed_peer, true).await;
            }));
        }
    }

    async fn run_failover(self: &Arc<Self>, failed_peer: WalPeer, exclude_peer: bool) {
        let _guard = self.transition_lock.lock().await;
        let target_cold = {
            let g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.closing {
                return;
            }
            g.max_peer_acked.max(g.last_submitted)
        };
        // Rule `failover_waits_cold_ack` / `upload_before_clear`: wait until S3 holds everything
        // ever ACKed on `failed_peer` (aborting early if `detach_and_close` takes over shutdown).
        let lag = target_cold.saturating_sub(self.cold.current());
        bucket_cell::buggify::probe("peer_wal.failover_entered");
        bucket_cell::buggify::probe_max("peer_wal.failover_cold_lag", lag);
        bucket_cell::buggify::sometimes("peer_wal.failover_under_lag", lag > 0);
        (self.urge_upload)(target_cold);
        if !self.wait_cold_or_closing(target_cold).await {
            return;
        }
        if bucket_cell::buggify!(0.25) {
            bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
        }

        if self.head.swap_wal_peer(Some(failed_peer.clone()), None).await.is_err() {
            return;
        }
        let old_stream = {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match &mut g.ctrl {
                Ctrl::Failover { old_stream, .. } => {
                    let s = old_stream.take();
                    g.ctrl = Ctrl::Detached;
                    s
                }
                _ => None,
            }
        };
        // Best-effort drop on `failed_peer` AFTER CAS clears it (`drop_after_cas`).
        if let Some(stream) = old_stream {
            stream.close(true).await;
        }
        // Best-effort RPC drop: peer may already be down or dropped via `old_stream.close(true)`.
        let _ = self.client.drop_replica(self.cell, &failed_peer).await;
        // When recovering a predecessor's peer on open (`!reattach`), stay `Detached` until the
        // next commit instead of eagerly bumping `<C>head` on an idle or drain-only open; after
        // a live backup crash/handoff failure (`reattach`), eagerly attach a healthy replacement
        // peer excluding `failed_peer`.
        if exclude_peer {
            let exclude = vec![failed_peer.addr];
            if let Err(err) = self.attach_locked(&exclude).await {
                log::warn!("peer WAL: re-attach after failover failed: {err}");
            }
        }
    }

    /// Clean writer shutdown (`Detach`): waits for S3 `cold >= committed` (`detach_waits_cold_ack`),
    /// clears `<C>head.wal_peer = None`, and drops the backup peer (`drop_after_cas`).
    pub async fn detach_and_close(
        self: &Arc<Self>,
        committed: u64,
    ) -> Result<(), bucket_cell::Error> {
        let target = {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            g.closing = true;
            committed.max(g.max_peer_acked)
        };
        self.state_changed.notify_waiters();
        let _guard = self.transition_lock.lock().await;
        if self.cold.current() < target {
            (self.urge_upload)(target);
            self.cold.wait_for(target).await;
        }
        let (streams, failover_old) = {
            let mut g = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match std::mem::replace(&mut g.ctrl, Ctrl::Detached) {
                Ctrl::Attached { stream } => (vec![stream], None),
                Ctrl::Handoff { old, new_stream, .. } => (vec![old, new_stream], None),
                Ctrl::Failover { old, old_stream } => (old_stream.into_iter().collect(), Some(old)),
                Ctrl::Detached => (Vec::new(), None),
            }
        };
        if bucket_cell::buggify!(0.25) {
            bucket_cell::buggify::hold(std::time::Duration::from_millis(500)).await;
        }
        let res = self.head.set_wal_peer(None).await;
        if res.is_ok() {
            for stream in streams {
                stream.close(true).await;
            }
            if let Some(old) = failover_old {
                // Best-effort drop on recovered/failed peer after head clear (`drop_after_cas`).
                let _ = self.client.drop_replica(self.cell, &old).await;
            }
        }
        res.map(drop)
    }

    async fn wait_cold_or_closing(&self, target: u64) -> bool {
        loop {
            let cold_notified = self.cold.changed.notified();
            let state_notified = self.state_changed.notified();
            tokio::pin!(cold_notified);
            tokio::pin!(state_notified);
            cold_notified.as_mut().enable();
            state_notified.as_mut().enable();
            if self.cold.current() >= target {
                return true;
            }
            if self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).closing {
                return false;
            }
            tokio::select! {
                biased;
                () = cold_notified => {}
                () = state_notified => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct MockHead {
        peer: Mutex<Option<WalPeer>>,
        swaps: Mutex<Vec<Option<WalPeer>>>,
        fail_next_swap: AtomicBool,
    }

    impl WalPeerHead for MockHead {
        fn current_wal_peer(&self) -> Option<WalPeer> {
            self.peer.lock().unwrap().clone()
        }
        fn set_wal_peer(
            &self,
            next: Option<WalPeer>,
        ) -> BoxFuture<'static, Result<bool, bucket_cell::Error>> {
            let mut p = self.peer.lock().unwrap();
            let changed = *p != next;
            *p = next.clone();
            self.swaps.lock().unwrap().push(next);
            Box::pin(async move { Ok(changed) })
        }
        fn swap_wal_peer(
            &self,
            expected: Option<WalPeer>,
            next: Option<WalPeer>,
        ) -> BoxFuture<'static, Result<bool, bucket_cell::Error>> {
            if self.fail_next_swap.swap(false, Ordering::AcqRel) {
                return Box::pin(async { Ok(false) });
            }
            let mut p = self.peer.lock().unwrap();
            if *p != expected {
                return Box::pin(async { Ok(false) });
            }
            *p = next.clone();
            self.swaps.lock().unwrap().push(next);
            Box::pin(async { Ok(true) })
        }
    }

    struct MockStream {
        peer: WalPeer,
        appended: Mutex<Vec<u64>>,
        dropped: AtomicBool,
        fail_next: AtomicBool,
        drain_tx: crate::peer_wal::DrainSender,
    }

    impl PeerWalStream for MockStream {
        fn peer(&self) -> &WalPeer {
            &self.peer
        }
        fn append(
            &self,
            record: Arc<ReplicaRecord>,
        ) -> BoxFuture<'static, Result<(), PeerWalError>> {
            if self.fail_next.load(Ordering::Acquire) {
                return Box::pin(async { Err(PeerWalError::Unavailable("peer died".into())) });
            }
            self.appended.lock().unwrap().push(record.commit_seq);
            Box::pin(async { Ok(()) })
        }
        fn trim(&self, _through_segment: u64) {}
        fn drain_requested(&self) -> BoxFuture<'static, bool> {
            let rx = self.drain_tx.subscribe();
            Box::pin(async move { rx.wait_draining().await })
        }
        fn close(&self, drop_replica: bool) -> BoxFuture<'static, ()> {
            if drop_replica {
                self.dropped.store(true, Ordering::Release);
            }
            Box::pin(async {})
        }
    }

    struct MockClient {
        peers: Vec<String>,
        streams: Mutex<HashMap<String, Arc<MockStream>>>,
    }

    impl PeerWalClient for MockClient {
        fn pick_peer(&self, exclude: &[String]) -> Option<String> {
            self.peers.iter().find(|p| !exclude.contains(p)).cloned()
        }
        fn check_peer(
            &self,
            _cell: CellId,
            _peer: &WalPeer,
        ) -> BoxFuture<'static, Result<bool, PeerWalError>> {
            Box::pin(async { Ok(true) })
        }
        fn fence_and_read(
            &self,
            _cell: CellId,
            _new_epoch: u64,
            _peer: &WalPeer,
        ) -> BoxFuture<'static, Result<Vec<ReplicaRecord>, PeerWalError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn open_stream(
            &self,
            _cell: CellId,
            writer_epoch: u64,
            _base_commit: u64,
            addr: &str,
        ) -> BoxFuture<'static, Result<Arc<dyn PeerWalStream>, PeerWalError>> {
            let (drain_tx, _) = crate::peer_wal::drain_channel();
            let stream = Arc::new(MockStream {
                peer: WalPeer {
                    epoch: writer_epoch,
                    incarnation: bucket_cell::layout::new_wal_uuid_v7(),
                    addr: addr.to_owned(),
                },
                appended: Mutex::new(Vec::new()),
                dropped: AtomicBool::new(false),
                fail_next: AtomicBool::new(false),
                drain_tx,
            });
            self.streams.lock().unwrap().insert(addr.to_owned(), Arc::clone(&stream));
            Box::pin(async move { Ok(stream as Arc<dyn PeerWalStream>) })
        }
        fn drop_replica(
            &self,
            _cell: CellId,
            peer: &WalPeer,
        ) -> BoxFuture<'static, Result<(), PeerWalError>> {
            if let Some(s) = self.streams.lock().unwrap().get(&peer.addr) {
                s.dropped.store(true, Ordering::Release);
            }
            Box::pin(async { Ok(()) })
        }
    }

    fn rec_in_seg(seq: u64, segment: u64, has_header: bool) -> Arc<ReplicaRecord> {
        Arc::new(ReplicaRecord {
            commit_seq: seq,
            segment,
            log_header: if has_header { vec![0x42; 16] } else { Vec::new() },
            framed_record: vec![0xaa; 32],
            own_extents: Vec::new(),
            completes_commit: true,
        })
    }

    fn rec(seq: u64) -> Arc<ReplicaRecord> {
        rec_in_seg(seq, seq, true)
    }

    #[test]
    fn zero_pause_handoff_tees_commits_and_drops_old_peer_after_cas() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let client = Arc::new(MockClient {
                peers: vec!["peer1:9100".into(), "peer2:9100".into()],
                streams: Mutex::new(HashMap::new()),
            });
            let urged = Arc::new(Mutex::new(Vec::new()));
            let urge_clone = Arc::clone(&urged);
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 7 },
                1,
                0,
                client.clone(),
                head.clone(),
                Arc::new(move |c| urge_clone.lock().unwrap().push(c)),
            );

            // Steady state: commit 1 replicates to peer1 with zero S3 upload!
            rep.replicate(rec(1)).await.unwrap();
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer1:9100");
            let s1 = client.streams.lock().unwrap().get("peer1:9100").unwrap().clone();
            assert_eq!(*s1.appended.lock().unwrap(), vec![1]);

            // Trigger controlled shutdown drain on peer1!
            s1.drain_tx.trigger();
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;

            // Commit 2 arrives BEFORE S3 uploads commit 1: must complete immediately (zero pause!)
            // by teeing to BOTH peer1 and peer2!
            rep.replicate(rec(2)).await.unwrap();
            let s2 = client.streams.lock().unwrap().get("peer2:9100").unwrap().clone();
            assert_eq!(*s1.appended.lock().unwrap(), vec![1, 2]);
            assert_eq!(*s2.appended.lock().unwrap(), vec![2]);
            // Head STILL points to peer1 because cold < 1!
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer1:9100");
            assert!(!s1.dropped.load(Ordering::Acquire));

            // Background S3 upload acknowledges commit 1 -> handoff CAS lands -> peer1 dropped!
            rep.note_cold_ack(1, Some(0));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer2:9100");
            assert!(s1.dropped.load(Ordering::Acquire));

            // Commit 3 goes solely to peer2!
            rep.replicate(rec(3)).await.unwrap();
            assert_eq!(*s2.appended.lock().unwrap(), vec![2, 3]);
        });
    }

    #[test]
    fn no_replacement_drain_routes_new_commits_to_cold_before_dropping_b1() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let client = Arc::new(MockClient {
                peers: vec!["peer1:9100".into()],
                streams: Mutex::new(HashMap::new()),
            });
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 8 },
                1,
                0,
                client.clone(),
                head.clone(),
                Arc::new(|_| {}),
            );
            rep.replicate(rec(1)).await.unwrap();
            let s1 = client.streams.lock().unwrap().get("peer1:9100").unwrap().clone();

            // Trigger drain with no replacement peer (review #1540 #6486).
            s1.drain_tx.trigger();
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }

            // A new commit 2 arriving during drain must wait for cold upload and MUST NOT be
            // sent to or ACKed by draining peer1.
            let rep2 = Arc::clone(&rep);
            let commit2 = tokio::spawn(async move { rep2.replicate(rec(2)).await });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(!commit2.is_finished(), "commit 2 must wait for S3, not ack on draining B1");
            assert_eq!(*s1.appended.lock().unwrap(), vec![1]);

            // Cold catches up to 1 -> peer1 cleared and dropped, while commit 2 still waits for 2.
            rep.note_cold_ack(1, Some(0));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert!(head.current_wal_peer().is_none());
            assert!(s1.dropped.load(Ordering::Acquire));
            assert!(!commit2.is_finished());

            rep.note_cold_ack(2, Some(0));
            commit2.await.unwrap().unwrap();
        });
    }

    #[test]
    fn split_commit_advances_durable_through_only_on_final_fragment() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let client = Arc::new(MockClient {
                peers: vec!["peer1:9100".into()],
                streams: Mutex::new(HashMap::new()),
            });
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 9 },
                1,
                0,
                client,
                head,
                Arc::new(|_| {}),
            );
            let part1 = Arc::new(ReplicaRecord {
                commit_seq: 5,
                segment: 0,
                log_header: vec![0x42; 16],
                framed_record: vec![0xaa; 32],
                own_extents: Vec::new(),
                completes_commit: false,
            });
            let part2 = Arc::new(ReplicaRecord {
                commit_seq: 5,
                segment: 1,
                log_header: vec![0x42; 16],
                framed_record: vec![0xbb; 32],
                own_extents: Vec::new(),
                completes_commit: true,
            });
            rep.replicate(part1).await.unwrap();
            assert_eq!(
                rep.durable_through(),
                0,
                "non-final fragment must not advance durable_through (review #1540 #6488)"
            );
            rep.replicate(part2).await.unwrap();
            assert_eq!(rep.durable_through(), 5);
        });
    }

    #[test]
    fn failed_handoff_swap_recovers_via_failover_and_drops_b1() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let client = Arc::new(MockClient {
                peers: vec!["peer1:9100".into(), "peer2:9100".into()],
                streams: Mutex::new(HashMap::new()),
            });
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 10 },
                1,
                0,
                client.clone(),
                head.clone(),
                Arc::new(|_| {}),
            );
            rep.replicate(rec(1)).await.unwrap();
            let s1 = client.streams.lock().unwrap().get("peer1:9100").unwrap().clone();

            // Inject swap_wal_peer returning Ok(false) during handoff (review #1540 #6490).
            head.fail_next_swap.store(true, Ordering::Release);
            s1.drain_tx.trigger();
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            // Cold catches up to watermark - 1 (1) -> handoff issues swap -> Ok(false) -> Failover!
            rep.note_cold_ack(1, Some(0));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            // Failover must clear/drop peer1 and re-attach peer2 instead of getting stuck in Handoff!
            assert!(s1.dropped.load(Ordering::Acquire), "B1 must be dropped after failed handoff");
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer2:9100");
        });
    }

    #[test]
    fn handoff_watermark_covers_commits_acked_during_open_stream() {
        struct GatedOpenClient {
            inner: MockClient,
            gate_addr: String,
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        impl PeerWalClient for GatedOpenClient {
            fn pick_peer(&self, exclude: &[String]) -> Option<String> {
                self.inner.pick_peer(exclude)
            }
            fn check_peer(
                &self,
                cell: CellId,
                peer: &WalPeer,
            ) -> BoxFuture<'static, Result<bool, PeerWalError>> {
                self.inner.check_peer(cell, peer)
            }
            fn fence_and_read(
                &self,
                cell: CellId,
                new_epoch: u64,
                peer: &WalPeer,
            ) -> BoxFuture<'static, Result<Vec<ReplicaRecord>, PeerWalError>> {
                self.inner.fence_and_read(cell, new_epoch, peer)
            }
            fn open_stream(
                &self,
                cell: CellId,
                writer_epoch: u64,
                base_commit: u64,
                addr: &str,
            ) -> BoxFuture<'static, Result<Arc<dyn PeerWalStream>, PeerWalError>> {
                let fut = self.inner.open_stream(cell, writer_epoch, base_commit, addr);
                if addr == self.gate_addr {
                    let entered = Arc::clone(&self.entered);
                    let release = Arc::clone(&self.release);
                    Box::pin(async move {
                        entered.notify_one();
                        release.notified().await;
                        fut.await
                    })
                } else {
                    fut
                }
            }
            fn drop_replica(
                &self,
                cell: CellId,
                peer: &WalPeer,
            ) -> BoxFuture<'static, Result<(), PeerWalError>> {
                self.inner.drop_replica(cell, peer)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let client = Arc::new(GatedOpenClient {
                inner: MockClient {
                    peers: vec!["peer1:9100".into(), "peer2:9100".into()],
                    streams: Mutex::new(HashMap::new()),
                },
                gate_addr: "peer2:9100".into(),
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            });
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 11 },
                1,
                0,
                client.clone(),
                head.clone(),
                Arc::new(|_| {}),
            );
            rep.replicate(rec(1)).await.unwrap();
            let s1 = client.inner.streams.lock().unwrap().get("peer1:9100").unwrap().clone();

            // Trigger drain on B1 and pause B2's `open_stream` in flight (review #1550 #6507).
            s1.drain_tx.trigger();
            entered.notified().await;

            // Commits 2 and 3 ACK on B1 alone while B2's `open_stream` is still in flight.
            rep.replicate(rec(2)).await.unwrap();
            rep.replicate(rec(3)).await.unwrap();
            assert_eq!(*s1.appended.lock().unwrap(), vec![1, 2, 3]);

            // Now let B2's `open_stream` finish. Watermark must be 4 (not 2!), so cold = 1 or 2
            // MUST NOT trigger CAS swap or drop B1!
            release.notify_one();
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            let s2 = client.inner.streams.lock().unwrap().get("peer2:9100").unwrap().clone();

            // Commit 4 dual-acks on both B1 and B2.
            rep.replicate(rec(4)).await.unwrap();
            assert_eq!(*s1.appended.lock().unwrap(), vec![1, 2, 3, 4]);
            assert_eq!(*s2.appended.lock().unwrap(), vec![4]);

            rep.note_cold_ack(2, Some(0));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                head.current_wal_peer().unwrap().addr,
                "peer1:9100",
                "CAS must not swap B1->B2 while commit 3 (acked only on B1) is not yet in S3"
            );
            assert!(!s1.dropped.load(Ordering::Acquire));

            // Once S3 acknowledges commit 3 (`watermark - 1`), CAS swaps cleanly to B2 and drops B1.
            rep.note_cold_ack(3, Some(0));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer2:9100");
            assert!(s1.dropped.load(Ordering::Acquire));
        });
    }

    #[test]
    fn handoff_mid_segment_routes_to_old_and_extends_need_cold_before_swap() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let client = Arc::new(MockClient {
                peers: vec!["peer1:9100".into(), "peer2:9100".into()],
                streams: Mutex::new(HashMap::new()),
            });
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 12 },
                1,
                0,
                client.clone(),
                head.clone(),
                Arc::new(|_| {}),
            );

            // Commit 1 opens segment 1 (with 4 KiB header) on B1.
            rep.replicate(rec_in_seg(1, 1, true)).await.unwrap();
            let s1 = client.streams.lock().unwrap().get("peer1:9100").unwrap().clone();

            // B1 triggers drain -> enters Handoff with B2 (initial watermark = 2, need_cold = 1).
            s1.drain_tx.trigger();
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            let s2 = client.streams.lock().unwrap().get("peer2:9100").unwrap().clone();

            // Commit 2 continues segment 1 (NO header!) during Handoff (review #1552 #6510):
            // - MUST ACK on B1 alone (zero pause),
            // - MUST NOT be sent to B2 (which lacks segment 1's header),
            // - MUST extend `need_cold` to 2 so `note_cold_ack(1)` does NOT swap to B2!
            rep.replicate(rec_in_seg(2, 1, false)).await.unwrap();
            assert_eq!(*s1.appended.lock().unwrap(), vec![1, 2]);
            assert!(s2.appended.lock().unwrap().is_empty());

            // Commit 3 opens segment 2 (with header) and commit 4 continues segment 2:
            // BOTH dual-ack on B1 and B2 because B2 received segment 2's header on commit 3!
            rep.replicate(rec_in_seg(3, 2, true)).await.unwrap();
            rep.replicate(rec_in_seg(4, 2, false)).await.unwrap();
            assert_eq!(*s1.appended.lock().unwrap(), vec![1, 2, 3, 4]);
            assert_eq!(*s2.appended.lock().unwrap(), vec![3, 4]);

            // S3 acknowledging commit 1 alone MUST NOT swap because commit 2 (mid-segment on B1
            // only) extended `need_cold` to 2.
            rep.note_cold_ack(1, Some(0));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer1:9100");
            assert!(!s1.dropped.load(Ordering::Acquire));

            // Once S3 uploads segment 1 (cold >= 2), CAS swaps cleanly to B2 and drops B1.
            rep.note_cold_ack(2, Some(1));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert_eq!(head.current_wal_peer().unwrap().addr, "peer2:9100");
            assert!(s1.dropped.load(Ordering::Acquire));

            // Commit 5 continues segment 2 on B2 directly (`seen_segments` survived promotion).
            rep.replicate(rec_in_seg(5, 2, false)).await.unwrap();
            assert_eq!(*s2.appended.lock().unwrap(), vec![3, 4, 5]);
        });
    }

    #[test]
    fn attached_peer_skips_headerless_mid_segment_and_waits_cold() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let head = Arc::new(MockHead::default());
            let client = Arc::new(MockClient {
                peers: vec!["peer1:9100".into()],
                streams: Mutex::new(HashMap::new()),
            });
            let rep = PeerWalReplicator::new(
                CellId { tenant: 1, id: 13 },
                1,
                0,
                client.clone(),
                head.clone(),
                Arc::new(|_| {}),
            );
            assert!(rep.ensure_attached().await.unwrap());
            let s1 = client.streams.lock().unwrap().get("peer1:9100").unwrap().clone();

            // A headerless mid-segment continuation for segment 1 (never seen from offset 4096 on
            // this stream) MUST NOT be sent to `s1` and MUST wait for S3 cold ack.
            let rep2 = Arc::clone(&rep);
            let pending =
                tokio::spawn(async move { rep2.replicate(rec_in_seg(2, 1, false)).await });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(!pending.is_finished());
            assert!(s1.appended.lock().unwrap().is_empty());

            rep.note_cold_ack(2, Some(1));
            pending.await.unwrap().unwrap();

            // Subsequent fresh segment 2 (with header) replicates to `s1` at peer speed.
            rep.replicate(rec_in_seg(3, 2, true)).await.unwrap();
            rep.replicate(rec_in_seg(4, 2, false)).await.unwrap();
            assert_eq!(*s1.appended.lock().unwrap(), vec![3, 4]);
        });
    }
}
