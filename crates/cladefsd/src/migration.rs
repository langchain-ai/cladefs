// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified bucket-fenced cell handover (storage v11 / bucket layout 43).
//!
//! Both persistent cells and ephemeral/promoting cells migrate through [`handover`] using
//! `<cell>head` + `layout::Transfer` CAS as the sole commit point:
//! 1. Pre-copy rounds stream delta files peer-to-peer (`ReadCellTail` / `PreCopyEphemeralHandover`).
//! 2. Source quiesces, computes the closed cell manifest digest, and CASes `<cell>head` to set
//!    `transfer = Some(Transfer::Pending { target_inc })` (`handover::start`).
//! 3. Target stages & fsyncs files, verifies the digest, and atomically CASes `<cell>head`
//!    (`Decision::Accept` moving `ephemeral_owner` or `promoting` to `Some(target_inc)` and
//!    clearing `transfer = None`), then renames the staged directory into place and serves.
//! 4. Abort CASes `<cell>head` to `Decision::Abort`; if the target won the CAS race, the source
//!    deletes its local directory and returns `EEXIST`.

use crate::Daemon;
use crate::control::proto::{CellHandover, HandoverCell};
use crate::control::status as control_errno;
use crate::peers::proto::{
    CancelEphemeralPreCopyRequest, MigrateFileRequest, PeerIncarnationRequest,
    PreCopyEphemeralHandoverRequest, Range, ReceiveEphemeralHandoverRequest,
};
use cladefs_core::{CellId, Errno, ephemeral_host};
use prost::Message as _;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tonic::Status;

#[doc(hidden)]
pub mod fuzz_hooks {
    use super::target;
    use crate::peers;
    use crate::peers::proto::{Formats, MigrateFileRequest, Range};
    use std::path::{Path, PathBuf};

    pub fn within(staged: &Path, path: &str) -> Option<PathBuf> {
        target::within(staged, path)
    }

    pub fn cell_path_in_roots(roots: &[PathBuf], to: &str) -> Option<PathBuf> {
        target::cell_path_in_roots(roots, to)
    }

    pub fn max_file_len(path: &str) -> u64 {
        target::max_file_len(path)
    }

    pub fn is_segment(relative: &str) -> bool {
        super::is_segment(relative)
    }

    pub fn gaps(data: &[(u64, u64)], len: u64) -> Vec<Range> {
        super::gaps(data, len)
    }

    pub fn validate_file_request(staged: &Path, request: &MigrateFileRequest) -> Result<bool, ()> {
        target::validate_file_request(staged, request).map(|dir| dir.is_some()).map_err(|_| ())
    }

    pub fn check_site(site: &str) -> Result<(), String> {
        peers::check_site(site)
    }

    pub fn check_migration_formats(migration: u64, theirs: Option<Formats>) -> Result<(), ()> {
        peers::check_migration_formats(migration, theirs).map_err(|_| ())
    }
}

/// Chunk size for peer cell tail transfers (1 MiB).
pub(super) const PIECE: usize = 1 << 20;

/// Bounds the number of hole punches a peer can request in one piece.
const HOLES_MOST: usize = 4096;

/// Default idle timeout for pre-copy scratch and grants.
pub(super) const IDLE: Duration = Duration::from_secs(300);

/// Interval between background ephemeral pre-copy rounds while a guest runs.
const ROUND: Duration = Duration::from_millis(500);

/// Timeout for peer incarnation lookup and pre-copy cancellation.
const PREPARE_BOUND: Duration = Duration::from_secs(45);

/// Timeout for a target handover receive RPC (also bounds wedged-target handover wait).
const PIECE_BOUND: Duration = Duration::from_secs(30);

/// Result of an incoming ephemeral handover returned by [`wait_hand_over_on`].
pub(super) struct HandedOver {
    pub(super) migration: u64,
    pub(super) cell: CellId,
}

/// Per-target fault injection for deterministic madsim handover crash/timeout tests.
#[cfg(madsim)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetFault {
    /// Interrupts the target immediately after publishing `Decision::Accept` (before local
    /// install) and holds off `handover::reap` staging recovery while armed so restart-recovery
    /// tests cannot race a periodic reaper tick before `restart_host` (board 19223).
    AfterAccept,
    FileUnanswered,
}

#[cfg(madsim)]
pub fn target_fault(daemon: &Daemon, fault: Option<TargetFault>) {
    *daemon.migrations.fault.lock().unwrap() = fault;
}

/// State of an outgoing ephemeral migration tracked by canonical cell path.
enum Underway {
    Preparing,
    Moving(Arc<Outgoing>),
    Handing(Arc<Outgoing>),
    Deleting,
}

struct Outgoing {
    cell: CellId,
    peer: String,
    plan: CellHandover,
    handed: std::sync::atomic::AtomicBool,
    stop: watch::Sender<bool>,
    rounds: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Per-daemon handover and ephemeral migration state (no process-wide statics).
pub(super) struct State {
    pub(super) pre_copy: handover::PreCopy,
    #[cfg(madsim)]
    pub(super) fault: Mutex<Option<TargetFault>>,
    outgoing: Mutex<BTreeMap<PathBuf, Underway>>,
    pub(super) taking: Mutex<HashMap<CellId, Arc<tokio::sync::Mutex<()>>>>,
    installed: Mutex<HashMap<CellId, u64>>,
    installed_gen: watch::Sender<u64>,
    pending_installs: Mutex<BTreeMap<CellId, (Arc<crate::disks::ManagedDisk>, PathBuf)>>,
}

impl State {
    pub(super) fn new() -> Self {
        let (installed_gen, _) = watch::channel(0u64);
        Self {
            pre_copy: handover::PreCopy::default(),
            #[cfg(madsim)]
            fault: Mutex::new(None),
            outgoing: Mutex::new(BTreeMap::new()),
            taking: Mutex::new(HashMap::new()),
            installed: Mutex::new(HashMap::new()),
            installed_gen,
            pending_installs: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn note_pending_install(
        &self,
        cell: CellId,
        disk: Arc<crate::disks::ManagedDisk>,
        stage: PathBuf,
    ) {
        self.pending_installs.lock().unwrap().insert(cell, (disk, stage));
    }

    pub(super) fn clear_pending_install(&self, cell: CellId) {
        self.pending_installs.lock().unwrap().remove(&cell);
    }

    pub(super) fn pending_install(
        &self,
        cell: CellId,
    ) -> Option<(Arc<crate::disks::ManagedDisk>, PathBuf)> {
        self.pending_installs.lock().unwrap().get(&cell).cloned()
    }

    pub(super) fn note_installed(&self, cell: CellId, migration: u64) {
        {
            let mut installed = self.installed.lock().unwrap();
            if installed.len() >= 1024 {
                installed.clear();
            }
            installed.insert(cell, migration);
        }
        let next = self.installed_gen.borrow().wrapping_add(1);
        // No waiter may be subscribed yet; watch::Sender::send fails only when no receivers exist.
        let _ = self.installed_gen.send(next);
    }
}

/// Returns the canonical cell path of an in-flight outgoing migration for `cell`, even if its
/// local directory was just unlinked before a retried cleanup `sync_dir` failed.
pub(super) fn outgoing_path(daemon: &Daemon, cell: CellId) -> Option<PathBuf> {
    let map = daemon.migrations.outgoing.lock().unwrap();
    map.iter().find_map(|(path, state)| match state {
        Underway::Moving(out) | Underway::Handing(out) if out.cell == cell => Some(path.clone()),
        _ => None,
    })
}

/// Process-wide migration counters exported on `/metrics`.
#[derive(Default)]
pub(super) struct Counts {
    pub prepared: AtomicU64,
    pub aborted: AtomicU64,
    pub rounds: AtomicU64,
    pub sent_bytes: AtomicU64,
    pub accepted: AtomicU64,
    pub refused: AtomicU64,
    pub given_up: AtomicU64,
    pub taken_bytes: AtomicU64,
    pub taken_given_up: AtomicU64,
}

// The process's counts, every simulated host's together, as a process's metrics are.
pub(super) static COUNTS: Counts = Counts {
    prepared: AtomicU64::new(0),
    aborted: AtomicU64::new(0),
    rounds: AtomicU64::new(0),
    sent_bytes: AtomicU64::new(0),
    accepted: AtomicU64::new(0),
    refused: AtomicU64::new(0),
    given_up: AtomicU64::new(0),
    taken_bytes: AtomicU64::new(0),
    taken_given_up: AtomicU64::new(0),
};

fn count(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

pub(super) fn under_way_on(daemon: &Daemon) -> (usize, usize, usize) {
    let outgoing = daemon.migrations.outgoing.lock().unwrap();
    let preparing = outgoing.values().filter(|u| matches!(u, Underway::Preparing)).count();
    let moving = outgoing
        .values()
        .filter(|u| matches!(u, Underway::Moving(_) | Underway::Handing(_)))
        .count();
    (preparing, moving, target::being_taken(daemon))
}

struct Reserved {
    daemon: Arc<Daemon>,
    path: PathBuf,
}

impl Reserved {
    fn new(daemon: &Arc<Daemon>, path: &Path) -> Result<Self, Errno> {
        let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
        if outgoing.contains_key(path) {
            return Err(Errno::EBUSY);
        }
        outgoing.insert(path.to_owned(), Underway::Preparing);
        Ok(Reserved { daemon: Arc::clone(daemon), path: path.to_owned() })
    }

    fn begin(self, outgoing: Arc<Outgoing>) {
        self.daemon
            .migrations
            .outgoing
            .lock()
            .unwrap()
            .insert(self.path.clone(), Underway::Moving(outgoing));
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let mut outgoing = self.daemon.migrations.outgoing.lock().unwrap();
        if let Some(Underway::Preparing) = outgoing.get(&self.path) {
            outgoing.remove(&self.path);
        }
    }
}

pub(super) type DeleteGuard = crate::cells::PathSlot<Deleting>;
pub(super) struct Deleting(());

pub(super) fn guard_delete(daemon: &Arc<Daemon>, path: &Path) -> Result<DeleteGuard, Errno> {
    let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
    if outgoing.contains_key(path) {
        return Err(Errno::EBUSY);
    }
    outgoing.insert(path.to_owned(), Underway::Deleting);
    Ok(DeleteGuard::new(daemon, path, Deleting(())))
}

impl crate::cells::DeleteReservation for Deleting {
    fn release_delete(&self, daemon: &Daemon, path: &Path) {
        let mut outgoing = daemon.migrations.outgoing.lock().unwrap();
        if let Some(Underway::Deleting) = outgoing.get(path) {
            outgoing.remove(path);
        }
    }
}

fn status(what: impl std::fmt::Display, err: impl std::fmt::Display) -> Status {
    Status::internal(format!("{what}: {err:#}"))
}

async fn within<T>(
    bound: Duration,
    call: impl std::future::Future<Output = Result<tonic::Response<T>, Status>>,
) -> Result<T, Status> {
    match tokio::time::timeout(bound, call).await {
        Ok(answered) => answered.map(tonic::Response::into_inner),
        Err(_) => Err(Status::deadline_exceeded(format!("no answer within {bound:?}"))),
    }
}

fn client(
    daemon: &Daemon,
    address: &str,
) -> Result<(crate::peers::Client, crate::peers::PeerChannel), Errno> {
    crate::peers::client_on(daemon, address).map_err(|err| {
        log::warn!("cladefsd: migrating to {address}: {err}");
        Errno::EINVAL
    })
}

pub(super) fn idle_on(daemon: &Daemon) -> Duration {
    daemon.migration_idle.get().copied().unwrap_or(IDLE)
}

fn bucket_backed_refusal(rpc: &str) -> Status {
    crate::control::saying(
        Errno::ENOTSUP,
        format!(
            "{rpc} serves ephemeral cells only; move bucket-backed cells via persistent \
             CellHandover or through the bucket"
        ),
    )
}

async fn bucket_backed(path: PathBuf) -> Result<bool, Errno> {
    host_fs::blocking_async(move || match local_cell::host_ephemeral(&path) {
        Ok(ephemeral) => Ok(!ephemeral),
        Err(err)
            if err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(false)
        }
        Err(err) => {
            log::warn!("cladefsd: reading {} description: {err:#}", path.display());
            Err(Errno::EIO)
        }
    })
    .await
}

fn map_peer_transport(err: Status) -> Status {
    match err.code() {
        tonic::Code::Unavailable
        | tonic::Code::DeadlineExceeded
        | tonic::Code::Cancelled
        | tonic::Code::Unknown => crate::control::saying(Errno::ENOTCONN, err.message().to_owned()),
        _ => err,
    }
}

fn random_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    for chunk in secret.chunks_exact_mut(8) {
        let word = node_local::sim_random_u64().unwrap_or_else(rand::random);
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    if secret.iter().all(|&b| b == 0) {
        secret[0] = 1;
    }
    secret
}

/// Begins live migration of an ephemeral cell at `path` to `peer` using unified bucket-fenced
/// `Transfer` handover (`handover::allow` + background `PreCopyEphemeralHandover` rounds).
pub(super) async fn migrate_on(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    peer: String,
) -> Result<u64, Status> {
    if bucket_backed(path.clone()).await.map_err(control_errno)? {
        return Err(bucket_backed_refusal("MigrateEphemeralCell"));
    }
    crate::peers::check_on(daemon, std::slice::from_ref(&peer)).map_err(control_errno)?;
    let own_address = crate::peers::address_on(daemon)
        .filter(|addr| !addr.is_empty())
        .ok_or_else(|| control_errno(Errno::ENOTSUP))?
        .to_owned();
    let source_inc = ephemeral_host::host_on(&daemon.host).map_err(control_errno)?.incarnation();
    let cell = host_fs::blocking_async({
        let p = path.clone();
        move || local_cell::host_cell(&p).map_err(|_| Errno::ENOENT)
    })
    .await
    .map_err(control_errno)?;
    let key = crate::cells::cell_dir_key(&path);
    let _promote_guard = crate::promote::guard_delete(daemon, &key).map_err(control_errno)?;
    let reserved = Reserved::new(daemon, &key).map_err(control_errno)?;

    let (mut peer_client, _channel) = client(daemon, &peer).map_err(control_errno)?;
    let inc_reply = within(
        PREPARE_BOUND,
        peer_client.peer_incarnation(PeerIncarnationRequest {
            site: crate::peers::site_on(daemon).to_owned(),
        }),
    )
    .await
    .map_err(map_peer_transport)?;
    if inc_reply.site != crate::peers::site_on(daemon) {
        return Err(Status::failed_precondition("different peer sites"));
    }
    let target_inc = inc_reply.incarnation;
    if target_inc == 0 || target_inc == source_inc {
        return Err(control_errno(Errno::EINVAL));
    }

    let secret = random_secret();
    let migration = u64::from_le_bytes(*secret.first_chunk::<8>().expect("32 bytes")) | 1;
    let plan = CellHandover {
        secret: secret.to_vec(),
        tenant: cell.tenant,
        cells: vec![HandoverCell {
            cell: cell.id,
            source_token: 0,
            target_token: 0,
            target_wal: Vec::new(),
            committed: 0,
            writer_epoch: 0,
            source_incarnation: source_inc,
            target_incarnation: target_inc,
        }],
        source_memory_cell: 0,
    };
    handover::allow(daemon, Some(plan.clone())).await?;
    count(&COUNTS.prepared, 1);

    let (stop, mut stop_rx) = watch::channel(false);
    let bg_daemon = Arc::clone(daemon);
    let bg_peer = peer.clone();
    let bg_plan_bytes = plan.encode_to_vec();
    let bg_own = own_address;
    let handle = daemon.spawn(async move {
        loop {
            if *stop_rx.borrow() {
                break;
            }
            if let Ok((mut pc, _ch)) = client(&bg_daemon, &bg_peer) {
                let req = PreCopyEphemeralHandoverRequest {
                    site: crate::peers::site_on(&bg_daemon).to_owned(),
                    plan: bg_plan_bytes.clone(),
                    peer: bg_own.clone(),
                    max_rounds: 1,
                    stop_below_bytes: 0,
                };
                match tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    res = within(PREPARE_BOUND, pc.pre_copy_ephemeral_handover(req)) => res,
                } {
                    Ok(resp) => {
                        count(&COUNTS.rounds, u64::from(resp.rounds));
                        count(&COUNTS.sent_bytes, resp.transferred_bytes);
                    }
                    Err(err) => {
                        log::debug!("cladefsd: ephemeral pre-copy round to {bg_peer}: {err}");
                    }
                }
            }
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                () = tokio::time::sleep(ROUND) => {}
            }
        }
    });

    let outgoing = Arc::new(Outgoing {
        cell,
        peer,
        plan,
        handed: std::sync::atomic::AtomicBool::new(false),
        stop,
        rounds: tokio::sync::Mutex::new(Some(handle)),
    });
    reserved.begin(outgoing);
    Ok(migration)
}

async fn stop_rounds(outgoing: &Outgoing) {
    // Background round task may have exited already; ignore disconnected watch channel.
    let _ = outgoing.stop.send(true);
    if let Some(handle) = outgoing.rounds.lock().await.take() {
        // Best-effort join of stopped pre-copy task; panic/cancellation is non-fatal here.
        let _ = handle.await;
    }
}

/// Quiesces the ephemeral cell at `path`, reserves `<cell>head` with `Transfer::Pending`, and
/// asks the target to stage, verify, CAS-commit, and rename into place.
pub(super) async fn hand_over_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    if bucket_backed(path.clone()).await.map_err(control_errno)? {
        return Err(bucket_backed_refusal("HandOverEphemeralCell"));
    }
    let key = crate::cells::cell_dir_key(&path);
    let outgoing = {
        let mut map = daemon.migrations.outgoing.lock().unwrap();
        match map.get(&key) {
            Some(Underway::Moving(out)) | Some(Underway::Handing(out)) => {
                let out = Arc::clone(out);
                map.insert(key.clone(), Underway::Handing(Arc::clone(&out)));
                out
            }
            Some(Underway::Preparing | Underway::Deleting) => {
                return Err(control_errno(Errno::EBUSY));
            }
            None => return Err(control_errno(Errno::ENOENT)),
        }
    };
    stop_rounds(&outgoing).await;

    let own_address = crate::peers::address_on(daemon)
        .filter(|addr| !addr.is_empty())
        .ok_or_else(|| control_errno(Errno::ENOTSUP))?
        .to_owned();

    // Check if an earlier retried handover already committed ownership to the target. If so, skip
    // `handover::start` (head is already transferred) but still call `receive_ephemeral_handover`
    // so the target finishes installing `.handover-*` into `cells/` (e.g. after a transient disk
    // fault during post-commit rename/sync) before reporting success to the caller.
    let bucket = crate::storage::daemon_bucket_on(daemon).map_err(control_errno)?;
    let target_inc = outgoing.plan.cells[0].target_incarnation;
    let already_committed = bucket_cell::head::get(&*bucket, outgoing.cell)
        .await
        .map_err(|e| status("reading head", e))?
        .is_some_and(|head| {
            head.transfer.is_none()
                && (head.ephemeral_owner == Some(target_inc) || head.promoting == Some(target_inc))
        });

    let digests = if already_committed {
        outgoing.handed.store(true, Ordering::Release);
        vec![vec![0u8; 32]]
    } else {
        match handover::start(daemon, Some(outgoing.plan.clone()), Vec::new()).await {
            Ok(digests) => {
                outgoing.handed.store(true, Ordering::Release);
                digests
            }
            Err(err) => {
                // If `start` failed before reserving `<cell>head.transfer`, revert state to `Moving`
                // so a subsequent `AbortEphemeralMigration` knows handover never fenced the cell.
                if !outgoing.handed.load(Ordering::Acquire) {
                    let mut map = daemon.migrations.outgoing.lock().unwrap();
                    if matches!(map.get(&key), Some(Underway::Handing(_))) {
                        map.insert(key.clone(), Underway::Moving(Arc::clone(&outgoing)));
                    }
                }
                return Err(err);
            }
        }
    };
    let (mut peer_client, _channel) = client(daemon, &outgoing.peer).map_err(control_errno)?;
    let receive_req = ReceiveEphemeralHandoverRequest {
        site: crate::peers::site_on(daemon).to_owned(),
        plan: outgoing.plan.encode_to_vec(),
        peer: own_address,
        digests,
    };
    let reply = within(PIECE_BOUND, peer_client.receive_ephemeral_handover(receive_req)).await;
    match reply {
        Ok(resp) => {
            count(&COUNTS.sent_bytes, resp.transferred_bytes);
            handover::remove_local_ephemeral(daemon, outgoing.cell).await?;
            daemon.migrations.outgoing.lock().unwrap().remove(&key);
            count(&COUNTS.accepted, 1);
            Ok(())
        }
        Err(err) if err.code() == tonic::Code::FailedPrecondition => {
            // Target refused (or handover was already aborted): resolve `<cell>head` so we know
            // whether target won or source keeps the cell.
            match handover::abort(daemon, Some(outgoing.plan.clone())).await {
                Ok(()) => {
                    daemon.migrations.outgoing.lock().unwrap().remove(&key);
                    count(&COUNTS.refused, 1);
                    Err(control_errno(Errno::EAGAIN))
                }
                Err(abort_err) if crate::control::errno(&abort_err) == Some(Errno::EEXIST) => {
                    daemon.migrations.outgoing.lock().unwrap().remove(&key);
                    count(&COUNTS.accepted, 1);
                    Ok(())
                }
                Err(abort_err) => Err(abort_err),
            }
        }
        Err(err) => {
            count(&COUNTS.refused, 1);
            Err(map_peer_transport(err))
        }
    }
}

/// Aborts an ephemeral migration at `path`. If the target already won the bucket `Transfer` CAS,
/// deletes the source's local directory and returns `EEXIST`. If handover had already fenced
/// `<cell>head` and the abort succeeded, returns `EAGAIN` (cell served here again).
pub(super) async fn abort_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    if bucket_backed(path.clone()).await.map_err(control_errno)? {
        return Err(bucket_backed_refusal("AbortEphemeralMigration"));
    }
    let key = crate::cells::cell_dir_key(&path);
    let outgoing = {
        let map = daemon.migrations.outgoing.lock().unwrap();
        match map.get(&key) {
            Some(Underway::Moving(out)) | Some(Underway::Handing(out)) => Some(Arc::clone(out)),
            Some(Underway::Preparing | Underway::Deleting) => {
                return Err(control_errno(Errno::EBUSY));
            }
            None => None,
        }
    };
    let Some(outgoing) = outgoing else {
        // Crash-recovery abort path: check `<cell>head` directly if no in-memory state exists.
        let cell = host_fs::blocking_async({
            let p = path.clone();
            move || local_cell::host_cell(&p).map_err(|_| Errno::ENOENT)
        })
        .await
        .map_err(control_errno)?;
        let bucket = crate::storage::daemon_bucket_on(daemon).map_err(control_errno)?;
        let my_inc = ephemeral_host::incarnation_on(&daemon.host);
        let Some(head) =
            bucket_cell::head::get(&*bucket, cell).await.map_err(|e| status("reading head", e))?
        else {
            return Err(control_errno(Errno::ENOENT));
        };
        if let Some(transfer) = head.transfer.as_ref() {
            let outcome = bucket_cell::head::handover::resolve_single(
                &*bucket,
                cell,
                transfer.group(),
                bucket_cell::layout::Decision::Abort,
                my_inc,
                transfer.target_incarnation(),
            )
            .await
            .map_err(|e| status("aborting handover", e))?;
            if outcome == bucket_cell::layout::Decision::Accept {
                handover::remove_local_ephemeral(daemon, cell).await?;
                return Err(control_errno(Errno::EEXIST));
            }
            count(&COUNTS.aborted, 1);
            return Err(control_errno(Errno::EAGAIN));
        }
        if head.ephemeral_owner != Some(my_inc) && head.promoting != Some(my_inc) && !head.deleted()
        {
            handover::remove_local_ephemeral(daemon, cell).await?;
            return Err(control_errno(Errno::EEXIST));
        }
        return Err(control_errno(Errno::ENOENT));
    };

    stop_rounds(&outgoing).await;
    if let Ok((mut pc, _ch)) = client(daemon, &outgoing.peer) {
        let cancel_req = CancelEphemeralPreCopyRequest {
            site: crate::peers::site_on(daemon).to_owned(),
            plan: outgoing.plan.encode_to_vec(),
        };
        // Best-effort cleanup of pre-copy scratch on target; bucket CAS below is authoritative.
        if let Err(err) = within(PREPARE_BOUND, pc.cancel_ephemeral_pre_copy(cancel_req)).await {
            log::debug!("cladefsd: canceling ephemeral pre-copy on {}: {err}", outgoing.peer);
        }
    }

    let was_handed = outgoing.handed.load(Ordering::Acquire);
    let res = handover::abort(daemon, Some(outgoing.plan.clone())).await;
    daemon.migrations.outgoing.lock().unwrap().remove(&key);
    match res {
        Ok(()) => {
            count(&COUNTS.aborted, 1);
            if was_handed { Err(control_errno(Errno::EAGAIN)) } else { Ok(()) }
        }
        Err(err) => Err(err),
    }
}

/// Waits for an incoming ephemeral handover of `cell` (optionally matching `requested` ID) to
/// complete on `daemon`.
pub(super) async fn wait_hand_over_on(
    daemon: &Arc<Daemon>,
    cell: CellId,
    requested: u64,
) -> Result<HandedOver, Status> {
    let mut rx = daemon.migrations.installed_gen.subscribe();
    let bucket = crate::storage::daemon_bucket_on(daemon).map_err(control_errno)?;
    let my_inc = ephemeral_host::incarnation_on(&daemon.host);
    loop {
        if let Some(&migration) = daemon.migrations.installed.lock().unwrap().get(&cell)
            && (requested == 0 || migration == requested)
        {
            return Ok(HandedOver { migration, cell });
        }
        if requested == 0
            && let Some(pool) = daemon.disk_pool()
        {
            handover::finish_pending_install(daemon, cell).await.map_err(control_errno)?;
            if crate::cells::find_managed_cell(pool, cell).await.map_err(control_errno)?.is_some()
                && let Ok(Some(head)) = bucket_cell::head::get(&*bucket, cell).await
                && head.transfer.is_none()
                && (head.ephemeral_owner == Some(my_inc) || head.promoting == Some(my_inc))
            {
                return Ok(HandedOver { migration: 0, cell });
            }
        }
        tokio::select! {
            biased;
            () = crate::drain::started(daemon) => {
                return Err(Status::unavailable("daemon is draining"));
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    return Err(Status::unavailable("daemon stopped"));
                }
            }
        }
    }
}

fn is_segment(relative: &str) -> bool {
    relative.starts_with("segments/")
        && !relative.rsplit('/').next().unwrap_or_default().starts_with("framing-")
}

async fn files(path: &Path) -> std::io::Result<Vec<(String, u64)>> {
    Ok(list_cell(path, false).await?.1)
}

async fn list_cell(path: &Path, live: bool) -> std::io::Result<(Vec<String>, Vec<(String, u64)>)> {
    use std::io::ErrorKind::NotFound;
    let mut directories = Vec::new();
    let mut found = Vec::new();
    let mut pending = vec![String::new()];
    while let Some(dir) = pending.pop() {
        let mut entries = match host_fs::aio::read_dir(path.join(&dir)).await {
            Err(e) if live && !dir.is_empty() && e.kind() == NotFound => continue,
            result => result?,
        };
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if matches!(relative.as_str(), "store.deleted") {
                continue;
            }
            let metadata = match entry.metadata().await {
                Err(e) if live && e.kind() == NotFound => continue,
                result => result?,
            };
            if metadata.is_dir() {
                directories.push(relative.clone());
                pending.push(relative);
            } else {
                found.push((relative, metadata.len()));
            }
        }
    }
    directories.sort();
    found.sort();
    Ok((directories, found))
}

fn gaps(data: &[(u64, u64)], len: u64) -> Vec<Range> {
    let mut holes = Vec::new();
    let mut at = 0u64;
    for &(start, end) in data {
        let start = start.min(len);
        let end = end.min(len);
        if start > at {
            holes.push(Range { offset: at, len: start - at });
        }
        at = at.max(end);
    }
    if at < len {
        holes.push(Range { offset: at, len: len - at });
    }
    holes
}

pub(crate) mod handover;
#[cfg(madsim)]
pub use handover::stalled_pre_copy;
pub(super) mod target;

#[cfg(all(test, not(madsim)))]
mod description_tests {
    use super::*;

    #[tokio::test]
    async fn unreadable_or_corrupt_kind_cannot_begin_hand_over_or_abort() {
        let daemon = Daemon::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let store = path.join("store");
        assert_eq!(bucket_backed(path.clone()).await, Ok(false));
        for corrupt in [true, false] {
            if corrupt {
                std::fs::write(&store, b"broken description").unwrap();
            } else {
                std::fs::remove_file(&store).unwrap();
                std::fs::create_dir(&store).unwrap();
            }
            for result in
                [abort_on(&daemon, path.clone()).await, hand_over_on(&daemon, path.clone()).await]
            {
                assert_eq!(crate::control::errno(&result.unwrap_err()), Some(Errno::EIO));
            }
        }
    }
}
