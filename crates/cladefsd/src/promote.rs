// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: promoting an ephemeral cell (disk or memory) into its home bucket (board 14975).
//!
//! Supports:
//! 1. **Quiesced promotion** ([`promote_on`]): when the cell is closed (or its VM is paused via
//!    `Device::release_cell`), re-packs live own extents from its sector-encrypted, hole-punched
//!    local segments into framed bucket segments under a single multi-segment commit, writes the
//!    initial bucket checkpoint (preserving `Spent`), swaps `Head` atomically, flips the local cell
//!    directory to bucket-backed, and retires the ephemeral reference.
//! 2. **Background pre-copy + fast cutover** ([`prepare_on`] / [`promote_on`] / [`abort_on`]):
//!    while the VM continues running, pre-copy rounds periodically read live sealed own extents and
//!    upload them as `Contents::continued` segments under an un-swapped `Head` (`end == 0`). At
//!    cutover, `promote_on` stops the rounds, uploads only the delta written since the last round
//!    (freeing any pre-copied extents the guest freed in the meantime), swaps `Head` atomically,
//!    and flips the local directory so `Device::reopen_cell` resumes as a bucket-backed cell.
//! 3. **Live memory-cell promotion** ([`promote_on`] on a `Kind::Memory` cell served by
//!    `ServeMemory`): validates and pre-copies live own extents while Firecracker stays live, then
//!    briefly pauses the `ServeMemory` handler across the final delta upload, atomic head swap,
//!    and local directory flip, reopens the promoted bucket-backed cell in the same tenant arena,
//!    rebinds placed cached extents, and resumes the handler without killing Firecracker.

use crate::Daemon;
use crate::control::saying;
use bucket_cell::Bucket as _;
use bucket_cell::Writer;
use bucket_cell::batch::{Commit, SegmentBuilder};
use bucket_cell::cell::Kind;
use bucket_cell::fetch::Priority;
use bucket_cell::keys::RingHold;
use bucket_cell::layout::{CellId, Chain, Origin};
use bucket_cell::lifecycle::{self, PromoteKeys, Promoted};
use bucket_cell::object_bucket::RoutedBucket;
use cladefs_core::Errno;
use cladefs_core::ephemeral_host;
use local_cell::upload::{self, Failure};
use local_cell::{Dir as _, HostDir, LocalCell};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage_device::ExtentId;
use tokio::sync::watch;
use tonic::Status;

/// Target raw payload size per bucket segment packed during promotion (32 MiB).
const PROMOTE_SEGMENT_BYTES: u64 = 32 << 20;

/// Interval between background pre-copy rounds while the guest is running.
const PRECOPY_INTERVAL: Duration = Duration::from_millis(500);

/// Result of a completed promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PromoteResult {
    pub cell: CellId,
    pub segments_uploaded: u64,
    pub extents_uploaded: u64,
    pub bytes_uploaded: u64,
}

impl PromoteResult {
    fn empty(cell: CellId) -> Self {
        Self { cell, segments_uploaded: 0, extents_uploaded: 0, bytes_uploaded: 0 }
    }
}

/// Per-daemon active promotion registry (lives on [`Daemon`], never in statics).
pub(super) struct State {
    entries: Mutex<HashMap<PathBuf, Entry>>,
}

impl State {
    pub(super) fn new() -> Self {
        Self { entries: Mutex::new(HashMap::new()) }
    }

    /// Whether `path` currently has a promotion preparing, pre-copying, cutting over, or deleting.
    pub(super) fn is_busy(&self, path: &Path) -> bool {
        self.entries.lock().unwrap().contains_key(path)
    }
}

enum Entry {
    Preparing,
    Active(Arc<ActivePromotion>),
    Promoting,
    Deleting,
}

struct ActivePromotion {
    cell: CellId,
    /// Explicit placement token requested at `PrepareEphemeralPromotion` time (0 if default), so
    /// a subsequent default-token `PromoteEphemeralCell` publishes it (board 15005, review 236
    /// finding 1224).
    requested_token: u64,
    writer: Mutex<Option<Arc<Writer<RoutedBucket>>>>,
    _ring_hold: RingHold,
    commit_tag: u64,
    chain: tokio::sync::Mutex<Chain>,
    uploaded: tokio::sync::Mutex<BTreeSet<ExtentId>>,
    stats: Mutex<Progress>,
    /// Set to `false` if any pre-copy round fails so cutover takes a fresh writer at the next
    /// epoch instead of reusing a writer that may hold an un-uploaded pending segment.
    healthy: AtomicBool,
    stop: watch::Sender<bool>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Progress {
    segments: u64,
    extents: u64,
    bytes: u64,
}

/// RAII guard preventing promotion from racing with cell deletion (`DeleteCell` / `DropCell`).
pub(super) struct DeleteGuard {
    daemon: Arc<Daemon>,
    path: PathBuf,
}

pub(super) fn guard_delete(daemon: &Arc<Daemon>, path: &Path) -> Result<DeleteGuard, Errno> {
    let mut entries = daemon.promotions.entries.lock().unwrap();
    if entries.contains_key(path) {
        return Err(Errno::EBUSY);
    }
    entries.insert(path.to_owned(), Entry::Deleting);
    Ok(DeleteGuard { daemon: Arc::clone(daemon), path: path.to_owned() })
}

impl Drop for DeleteGuard {
    fn drop(&mut self) {
        let mut entries = self.daemon.promotions.entries.lock().unwrap();
        if let Some(Entry::Deleting) = entries.get(&self.path) {
            entries.remove(&self.path);
        }
    }
}

/// RAII guard for a transient `Preparing` or `Promoting` entry in `daemon.promotions`.
struct SlotGuard {
    daemon: Arc<Daemon>,
    path: PathBuf,
    armed: bool,
}

impl SlotGuard {
    fn new(daemon: &Arc<Daemon>, path: PathBuf, entry: Entry) -> Result<Self, Errno> {
        let mut entries = daemon.promotions.entries.lock().unwrap();
        if entries.contains_key(&path) {
            return Err(Errno::EBUSY);
        }
        entries.insert(path.clone(), entry);
        Ok(Self { daemon: Arc::clone(daemon), path, armed: true })
    }

    fn take_over(
        daemon: &Arc<Daemon>,
        path: PathBuf,
    ) -> Result<(Self, Option<Arc<ActivePromotion>>), Errno> {
        let mut entries = daemon.promotions.entries.lock().unwrap();
        let active = match entries.get(&path) {
            None => None,
            Some(Entry::Active(active)) => Some(Arc::clone(active)),
            Some(Entry::Preparing | Entry::Promoting | Entry::Deleting) => {
                return Err(Errno::EBUSY);
            }
        };
        entries.insert(path.clone(), Entry::Promoting);
        Ok((Self { daemon: Arc::clone(daemon), path, armed: true }, active))
    }

    fn replace(mut self, active: Arc<ActivePromotion>) {
        let mut entries = self.daemon.promotions.entries.lock().unwrap();
        entries.insert(self.path.clone(), Entry::Active(active));
        self.armed = false;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.daemon.promotions.entries.lock().unwrap().remove(&self.path);
        }
    }
}

/// Stops all active background pre-copy promotion tasks during daemon drain.
pub(super) async fn stop_all(daemon: &Arc<Daemon>) {
    let active: Vec<Arc<ActivePromotion>> = {
        let mut entries = daemon.promotions.entries.lock().unwrap();
        let mut taken = Vec::new();
        entries.retain(|_, entry| match entry {
            Entry::Active(active) => {
                taken.push(Arc::clone(active));
                false
            }
            _ => true,
        });
        taken
    };
    for promo in active {
        stop_active(&promo).await;
    }
}

async fn stop_active(promo: &ActivePromotion) {
    // Receiver may already have exited; sending is best-effort.
    let _ = promo.stop.send(true);
    if let Some(handle) = promo.task.lock().await.take()
        && let Err(err) = handle.await
    {
        log::warn!("cladefsd: promotion pre-copy task for {} ended with {err}", promo.cell);
    }
}

fn bucket_backed_refusal(rpc: &str) -> Status {
    saying(
        Errno::ENOTSUP,
        format!("{rpc} serves ephemeral cells only; cell is already bucket-backed"),
    )
}

fn control_errno(errno: Errno) -> Status {
    crate::control::status(errno)
}

fn failure_status(what: &str, err: Failure) -> Status {
    let errno = cladefs_core::bucket::errno(&err).unwrap_or(Errno::EIO);
    log::warn!("cladefsd: {what}: {err:#}");
    saying(errno, format!("{what}: {err:#}"))
}

fn bucket_err_status(what: &str, err: bucket_cell::Error) -> Status {
    failure_status(what, Failure::Bucket(err))
}

fn resolve_token(daemon: &Daemon, requested: u64) -> Result<u64, Status> {
    if requested != 0 {
        return Ok(requested);
    }
    cladefs_core::host_cell::token_on(&daemon.host)
        .map_err(|err| failure_status("resolving placement token", err))
}

/// Verifies up front that `path` shares a filesystem with one of `daemon`'s part-cache shards
/// (when a part cache is configured), so reopening the promoted cell as bucket-backed cannot fail
/// with `EXDEV` after promotion (AGENTS.md: fail hard up front).
fn check_part_cache_fs(daemon: &Daemon, path: &Path) -> Result<(), Status> {
    let Some(cache) = crate::storage::part_cache(daemon).map_err(control_errno)? else {
        return Ok(());
    };
    let dir = HostDir::new_on(daemon.host.local(), path).map_err(|err| {
        log::warn!("cladefsd: opening {} for disk check: {err:#}", path.display());
        control_errno(Errno::EIO)
    })?;
    if let Some(dev) = dir.disk().and_then(|disk| disk.dev())
        && !cache.has_disk(dev)
    {
        return Err(saying(
            Errno::EXDEV,
            format!(
                "cell directory {} is not on any part-cache filesystem ({})",
                path.display(),
                cache.dirs_display()
            ),
        ));
    }
    Ok(())
}

/// Inspects an ephemeral cell directory's metadata without holding `hold_cell_alone`.
struct EphemeralMeta {
    cell: CellId,
    kind: Kind,
    bucket_url: String,
    origin: Option<Origin>,
    promote_keys: PromoteKeys,
    ephemeral: bool,
    promoting: bool,
    promoted: bool,
}

fn read_meta(daemon: &Daemon, path: &Path) -> Result<EphemeralMeta, Status> {
    let local = daemon.host.local();
    if crate::cells::exists(&path.join(crate::migration::MARKER)).map_err(control_errno)? {
        return Err(control_errno(Errno::EBUSY));
    }
    if local_cell::unmade_host_on(local, path)
        .map_err(|err| control_errno(crate::cells::stat_failed(path, err)))?
    {
        return Err(control_errno(Errno::ENOENT));
    }
    let promoting =
        crate::cells::exists(&path.join(local_cell::PROMOTING_MARKER)).map_err(control_errno)?;
    let promoted =
        crate::cells::exists(&path.join(local_cell::PROMOTED_MARKER)).map_err(control_errno)?;
    let ephemeral = local_cell::host_ephemeral(path).map_err(|_| control_errno(Errno::ENOENT))?;
    let cell = local_cell::host_cell(path).map_err(|_| control_errno(Errno::ENOENT))?;
    let kind = local_cell::host_kind(path)
        .map_err(|_| control_errno(Errno::EINVAL))?
        .ok_or_else(|| control_errno(Errno::EINVAL))?;
    let bucket_url = local_cell::host_bucket(path)
        .map_err(|_| control_errno(Errno::EINVAL))?
        .ok_or_else(|| saying(Errno::EINVAL, format!("{} names no bucket", path.display())))?;
    if !ephemeral {
        return Ok(EphemeralMeta {
            cell,
            kind,
            bucket_url,
            origin: None,
            promote_keys: PromoteKeys {
                owner: 0,
                kek: None,
                deks: Vec::new(),
                inherited: Vec::new(),
            },
            ephemeral: false,
            promoting,
            promoted,
        });
    }
    let checkpoint = local_cell::host_local_checkpoint_on(local, path)
        .map_err(|err| {
            log::warn!("cladefsd: reading local checkpoint of {}: {err:#}", path.display());
            control_errno(Errno::EIO)
        })?
        .ok_or_else(|| control_errno(Errno::EINVAL))?;
    let promote_keys = upload::ephemeral_promote_keys(&checkpoint)
        .map_err(|err| failure_status("decoding ephemeral keys", err))?;
    let origin = checkpoint.parent().map(|parent| Origin {
        parent: parent.cell,
        at: parent.at,
        epoch: parent.epoch,
    });
    // Refuse promoting an ephemeral cell whose journal entry still records an incoming
    // (`Receiving`, renamed into place before `host.accept()`) or outgoing (`HandedOver`) peer
    // migration, or a forked ephemeral cell whose ownership entry is missing from the host journal
    // (board 15005, review 236 finding 1216, review 323 finding 1894). Forked cells require
    // `CLADEFSD_EPHEMERAL`; standalone disk cells may be created and promoted even when
    // `CLADEFSD_EPHEMERAL` is unset (board 15048, review 241 finding 1247).
    let host_res = ephemeral_host::host_on(&daemon.host);
    match host_res {
        Ok(host) => {
            let entry = host.entry(cell).map_err(|err| {
                log::warn!("cladefsd: reading ephemeral journal for {cell}: {err:#}");
                control_errno(Errno::EIO)
            })?;
            match entry {
                Some(e)
                    if crate::cells::same_dir_checked(&e.path, path).map_err(control_errno)? =>
                {
                    if e.migrating.is_some() {
                        return Err(control_errno(Errno::EBUSY));
                    }
                }
                Some(_) => {
                    return Err(control_errno(Errno::EBUSY));
                }
                None if origin.is_some() => {
                    return Err(control_errno(Errno::EBUSY));
                }
                None => {}
            }
        }
        Err(Errno::ENOTSUP) if origin.is_none() => {}
        Err(err) => return Err(control_errno(err)),
    }
    Ok(EphemeralMeta {
        cell,
        kind,
        bucket_url,
        origin,
        promote_keys,
        ephemeral: true,
        promoting,
        promoted,
    })
}

async fn open_bucket(daemon: &Daemon, url: &str) -> Result<Arc<RoutedBucket>, Status> {
    cladefs_core::host_cell::bucket_loaded_on(&daemon.host, url).await.map_err(|err| {
        log::warn!("cladefsd: opening bucket {url}: {err:#}");
        let errno = cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO);
        control_errno(errno)
    })
}

fn ephemeral_incarnation(daemon: &Daemon, origin: Option<Origin>) -> Result<u64, Status> {
    match ephemeral_host::host_on(&daemon.host) {
        Ok(host) => Ok(host.incarnation()),
        // Standalone ephemeral disk cells can be created and promoted on daemons without
        // `CLADEFSD_EPHEMERAL` (board 15048, review 241 finding 1247).
        Err(Errno::ENOTSUP) if origin.is_none() => Ok(0),
        Err(err) => Err(control_errno(err)),
    }
}

/// Checks that `cell`'s owning bucket storage format ratchet supports v36 `Head::promoting`
/// BEFORE writing any local prepare markers or tokens (board 15048, review 241 finding 1248,
/// board 15200).
async fn check_storage_gate(
    bucket: &RoutedBucket,
    cell: bucket_cell::layout::CellId,
    context: &str,
) -> Result<(), Status> {
    let storage = bucket.storage_for(cell).await.map_err(|err| bucket_err_status(context, err))?;
    if storage < bucket_cell::layout::STORAGE_PROMOTING_HEAD {
        return Err(bucket_err_status(
            context,
            bucket_cell::Error::FormatGated {
                family: "storage",
                needed: bucket_cell::layout::STORAGE_PROMOTING_HEAD,
                gated: storage,
            },
        ));
    }
    Ok(())
}

/// Conservative upload-budget reservation for one staged promotion segment: accounts for raw
/// extents, segment footer metadata (extents, frees, spent set, root, framing overhead), and the
/// 3x concurrent memory peak during encrypted framing (`extent_frame::pack_parts` + output copy;
/// board 15048 #1252, board 15127 / review 243 #1276).
fn segment_budget_bytes(
    raw_extent_bytes: u64,
    extents: usize,
    frees: usize,
    spent_runs: usize,
    root_len: usize,
) -> u64 {
    let footer_est = (extents as u64)
        .saturating_mul(64)
        .saturating_add((frees as u64).saturating_mul(32))
        .saturating_add((spent_runs as u64).saturating_mul(24))
        .saturating_add(root_len as u64)
        .saturating_add(4096);
    raw_extent_bytes.saturating_add(footer_est).saturating_mul(3).max(1)
}

fn spawn_mirror_if_needed(
    daemon: &Arc<Daemon>,
    bucket: &Arc<RoutedBucket>,
    cell: CellId,
    origin: Option<Origin>,
) {
    let Some(origin) = origin else { return };
    let bucket = Arc::clone(bucket);
    let _task = daemon.spawn(async move {
        match bucket.mirror_wanted(cell, origin).await {
            Ok(Some(mirrored)) => {
                log::info!("cladefsd: promoted {cell} mirror of {}: {mirrored:?}", origin.parent);
            }
            Ok(None) => {}
            Err(err) => {
                log::warn!("cladefsd: mirroring promoted {cell}'s origin {}: {err}", origin.parent);
            }
        }
    });
}

/// Begins background pre-copy promotion of the ephemeral disk cell at `path` into its home bucket
/// while the VM may continue running (`PrepareEphemeralPromotion`, board 14975). Runs to
/// completion in a detached daemon task so cancelling the gRPC caller never drops `mig_guard` or
/// `slot` while `mark_promote_prepared_on` or `lifecycle::promote_ephemeral` is still in flight
/// (board 15163, review 246 finding 1319).
pub async fn prepare_on(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<CellId, Status> {
    let work = bucket_cell::trace::Parent::current().around(prepare_inner(
        Arc::clone(daemon),
        path,
        requested_token,
    ));
    daemon.spawn(work).await.map_err(|err| {
        saying(Errno::EIO, format!("prepare promotion task ended unexpectedly: {err}"))
    })?
}

async fn prepare_inner(
    daemon: Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<CellId, Status> {
    let daemon = &daemon;
    let path = crate::cells::cell_dir_key(&path);
    // Serialize against outgoing peer migrations.
    let mig_guard = crate::migration::guard_delete(daemon, &path).map_err(control_errno)?;
    let slot = SlotGuard::new(daemon, path.clone(), Entry::Preparing).map_err(control_errno)?;
    let _token = resolve_token(daemon, requested_token)?;

    let read_path = path.clone();
    let d_check = Arc::clone(daemon);
    let meta = crate::cells::blocking(move || {
        // Defer error conversion outside blocking via Result<Result<_, Status>, Errno>.
        Ok(match read_meta(&d_check, &read_path) {
            Ok(meta) => match check_part_cache_fs(&d_check, &read_path) {
                Ok(()) => Ok(meta),
                Err(status) => Err(status),
            },
            Err(status) => Err(status),
        })
    })
    .await
    .map_err(control_errno)??;

    if !meta.ephemeral {
        return Err(bucket_backed_refusal("PrepareEphemeralPromotion"));
    }
    if meta.promoting {
        return Err(control_errno(Errno::EBUSY));
    }

    let bucket = open_bucket(daemon, &meta.bucket_url).await?;
    check_storage_gate(&bucket, meta.cell, &format!("preparing promotion of {}", meta.cell))
        .await?;
    let incarnation = ephemeral_incarnation(daemon, meta.origin)?;
    let runtime = cladefs_core::bucket::runtime_on(&daemon.host)
        .map_err(|err| failure_status("opening bucket runtime", err))?;

    // Mark promote-prepared (and persist any explicit `requested_token`) under `blocking_guarded`
    // before creating the bucket Head so deleting after an abort always knows to end any unpromoted
    // Head, a subsequent default-token cutover publishes the prepared token even across restarts,
    // and cancelling this RPC cannot release `_mig_guard`/`slot` while the blocking marker replace
    // is still in flight (board 14975, board 15005 #1224, board 15127 / review 243 #1274).
    let mark_path = path.clone();
    let local = Arc::clone(daemon.host.local());
    let persisted_token = (requested_token != 0).then_some(requested_token);
    let ((_mig_guard, slot), ()) = blocking_guarded((mig_guard, slot), move || {
        local_cell::mark_promote_prepared_on(&local, &mark_path, persisted_token).map_err(|err| {
            log::warn!("cladefsd: marking promote-prepared on {}: {err:#}", mark_path.display());
            Errno::EIO
        })
    })
    .await
    .map_err(control_errno)?;

    let promoted = lifecycle::promote_ephemeral(
        &*bucket,
        meta.cell,
        meta.kind,
        meta.origin,
        incarnation,
        &meta.promote_keys,
    )
    .await
    .map_err(|err| bucket_err_status(&format!("preparing promotion of {}", meta.cell), err))?;

    if matches!(promoted, Promoted::AlreadyUploaded(_)) {
        return Err(saying(
            Errno::EEXIST,
            format!(
                "cell {} is already uploaded in the bucket; finish with PromoteEphemeralCell",
                meta.cell
            ),
        ));
    }

    spawn_mirror_if_needed(daemon, &bucket, meta.cell, meta.origin);

    let (writer, ring_hold) = upload::promote_take_writer(bucket, &runtime, meta.cell, meta.kind)
        .await
        .map_err(|err| failure_status(&format!("taking head to pre-copy {}", meta.cell), err))?;
    let chain = writer.chain();
    let commit_tag = chain.tag(1);
    let (stop_tx, stop_rx) = watch::channel(false);
    let active = Arc::new(ActivePromotion {
        cell: meta.cell,
        requested_token,
        writer: Mutex::new(Some(Arc::new(writer))),
        _ring_hold: ring_hold,
        commit_tag,
        chain: tokio::sync::Mutex::new(chain),
        uploaded: tokio::sync::Mutex::new(BTreeSet::new()),
        stats: Mutex::new(Progress::default()),
        healthy: AtomicBool::new(true),
        stop: stop_tx,
        task: tokio::sync::Mutex::new(None),
    });

    let task_daemon = Arc::clone(daemon);
    let task_active = Arc::clone(&active);
    let task_path = path.clone();
    let handle = daemon.spawn(async move {
        precopy_loop(task_daemon, task_active, task_path, stop_rx).await;
    });
    *active.task.lock().await = Some(handle);
    slot.replace(active);
    Ok(meta.cell)
}

async fn precopy_loop(
    daemon: Arc<Daemon>,
    active: Arc<ActivePromotion>,
    path: PathBuf,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        if *stop.borrow() || crate::drain::draining(&daemon) {
            break;
        }
        if let Err(err) = precopy_round(&daemon, &active, &path).await {
            active.healthy.store(false, Ordering::Release);
            // Drop the failed writer immediately so it retains no segment buffers while waiting
            // for abort or cutover (board 15048, review 241 finding 1253).
            *active.writer.lock().unwrap() = None;
            log::warn!("cladefsd: pre-copy round for {} stopped: {err}", active.cell);
            break;
        }
        tokio::select! {
            _ = stop.changed() => break,
            _ = crate::drain::started(&daemon) => break,
            _ = tokio::time::sleep(PRECOPY_INTERVAL) => {}
        }
    }
}

/// Runs one pre-copy pass without ever holding an `Arc<OpenCell>` across bucket uploads or
/// dropping one synchronously (review 231 finding 1174): every `OpenCell` reference acquired from
/// `daemon.table.instance` is returned from `blocking` and released via `open_cell::release`.
async fn precopy_round(
    daemon: &Arc<Daemon>,
    active: &ActivePromotion,
    path: &Path,
) -> Result<(), String> {
    let Some(writer) = active.writer.lock().unwrap().clone() else {
        return Ok(());
    };
    let Some(oc) = daemon.table.instance(path) else {
        return Ok(());
    };
    let (oc, live_res) = crate::cells::blocking(move || {
        let res = oc.ephemeral_live_own().map_err(|err| {
            log::warn!("cladefsd: listing live extents for pre-copy: {err}");
            err.errno().unwrap_or(Errno::EIO)
        });
        Ok((oc, res))
    })
    .await
    .map_err(|errno| format!("listing live extents: {errno}"))?;
    cladefs_core::open_cell::release(oc).await;
    let live = live_res.map_err(|errno| format!("listing live extents: {errno}"))?;

    let pending: Vec<(ExtentId, u64)> = {
        let uploaded = active.uploaded.lock().await;
        live.into_iter().filter(|(ext, _)| !uploaded.contains(ext)).collect()
    };
    if pending.is_empty() {
        return Ok(());
    }

    let segment_limit = PROMOTE_SEGMENT_BYTES.min((writer.budget().limits().bytes / 3).max(1));
    let mut chunks: Vec<Vec<(ExtentId, u64)>> = Vec::new();
    let mut cur: Vec<(ExtentId, u64)> = Vec::new();
    let mut cur_bytes = 0u64;
    for (extent, len) in pending {
        if cur_bytes > 0 && cur_bytes.saturating_add(len) > segment_limit {
            chunks.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(len);
        cur.push((extent, len));
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }

    for chunk in chunks {
        if *active.stop.borrow() {
            break;
        }
        let est_bytes: u64 = chunk.iter().map(|(_, len)| *len).sum();
        let grant_bytes = segment_budget_bytes(est_bytes, chunk.len(), 0, 0, 0);
        let slot = writer.budget().hold(Priority::Ahead, grant_bytes).await;
        let mut batch: Vec<(ExtentId, Vec<u8>)> = Vec::with_capacity(chunk.len());
        for (extent, len) in chunk {
            if *active.stop.borrow() {
                break;
            }
            let Some(oc) = daemon.table.instance(path) else {
                break;
            };
            let (oc, read_res) = crate::cells::blocking(move || {
                let res = match usize::try_from(len) {
                    Err(_) => Err(Errno::EOVERFLOW),
                    Ok(n) => {
                        let mut buf = vec![0u8; n];
                        match oc.read_ephemeral_own(extent, &mut buf) {
                            Ok(()) => Ok(Some(buf)),
                            Err(err) if err.errno() == Some(Errno::ENOENT) => Ok(None),
                            Err(err) => Err(err.errno().unwrap_or(Errno::EIO)),
                        }
                    }
                };
                Ok((oc, res))
            })
            .await
            .map_err(|errno| format!("reading extent {extent:?}: {errno}"))?;
            cladefs_core::open_cell::release(oc).await;
            let read_res =
                read_res.map_err(|errno| format!("reading extent {extent:?}: {errno}"))?;
            if let Some(bytes) = read_res {
                batch.push((extent, bytes));
            }
        }
        if !batch.is_empty() && !*active.stop.borrow() {
            upload_continued_batch(active, &writer, batch, slot).await?;
        }
    }
    Ok(())
}

async fn upload_continued_batch(
    active: &ActivePromotion,
    writer: &Writer<RoutedBucket>,
    batch: Vec<(ExtentId, Vec<u8>)>,
    slot: bucket_cell::fetch::Slot,
) -> Result<(), String> {
    let batch_ids: Vec<ExtentId> = batch.iter().map(|(id, _)| *id).collect();
    let batch_bytes: u64 = batch.iter().map(|(_, b)| b.len() as u64).sum();
    let encrypting =
        writer.keys().try_encrypting().map_err(|err| format!("getting encrypting key: {err}"))?;
    let bucket_format = writer.bucket_format();
    let objects = {
        let mut chain = active.chain.lock().await;
        let unframed = SegmentBuilder::continued(active.commit_tag, batch, &mut chain);
        unframed.frame_as(encrypting, bucket_format)
    };
    let segment =
        writer.add_segment(objects).map_err(|err| format!("staging pre-copy segment: {err}"))?;
    if bucket_cell::buggify_fault!("promote::precopy_upload_err", 0.10) {
        return Err("buggify: precopy upload failed".to_owned());
    }
    writer
        .upload_pregranted(segment, slot)
        .await
        .map_err(|err| format!("uploading pre-copy segment {segment}: {err}"))?;
    {
        let mut uploaded = active.uploaded.lock().await;
        uploaded.extend(batch_ids.iter().copied());
    }
    {
        let mut stats = active.stats.lock().unwrap();
        stats.segments += 1;
        stats.extents += batch_ids.len() as u64;
        stats.bytes += batch_bytes;
    }
    Ok(())
}

/// Promotes an ephemeral cell at `path` into its home bucket (`PromoteEphemeralCell`, board
/// 14975). For disk cells, refuses with `EBUSY` while a VM has the cell open or a peer live
/// migration is active. For `Kind::Memory` cells currently served by `ServeMemory`, validates and
/// pre-copies live own extents while Firecracker stays live, then briefly pauses the `ServeMemory`
/// handler across the final delta upload, atomic head swap, and local directory flip before
/// reopening the promoted bucket-backed cell in place. Runs to completion in a detached daemon task
/// so canceling the gRPC caller never releases `_mig_guard`, `_slot`, or `_hold` while the
/// blocking directory flip is still running (review 231 finding 1173).
pub async fn promote_on(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<PromoteResult, Status> {
    let work = bucket_cell::trace::Parent::current().around(cladefs_core::caller::inherit(
        promote_inner(Arc::clone(daemon), path, requested_token),
    ));
    daemon
        .spawn(work)
        .await
        .map_err(|err| saying(Errno::EIO, format!("promotion task ended unexpectedly: {err}")))?
}

struct StagedWriter {
    writer: Arc<Writer<RoutedBucket>>,
    _ring_hold: Option<RingHold>,
    chain: Chain,
    commit_tag: u64,
    precopied: BTreeSet<ExtentId>,
    stats: Progress,
}

async fn resolve_effective_token(
    daemon: &Arc<Daemon>,
    path: &Path,
    requested_token: u64,
    active: Option<&Arc<ActivePromotion>>,
) -> Result<(u64, u64), Status> {
    // Honor `requested_token` if non-zero, else any token stored at `PrepareEphemeralPromotion`
    // time (in-memory or persisted in `promote-prepared`), else the host default (board 15005,
    // review 236 finding 1224).
    let effective_requested = if requested_token != 0 {
        requested_token
    } else if let Some(t) = active.map(|a| a.requested_token).filter(|&t| t != 0) {
        t
    } else {
        let tok_path = path.to_owned();
        let local = Arc::clone(daemon.host.local());
        crate::cells::blocking(move || {
            local_cell::read_promote_prepared_token_on(&local, &tok_path).map_err(|err| {
                log::warn!(
                    "cladefsd: reading promote-prepared token on {}: {err:#}",
                    tok_path.display()
                );
                Errno::EIO
            })
        })
        .await
        .map_err(control_errno)?
        .unwrap_or(0)
    };
    let token = resolve_token(daemon, effective_requested)?;
    Ok((effective_requested, token))
}

async fn take_or_reuse_writer(
    active: Option<&Arc<ActivePromotion>>,
    bucket: &Arc<RoutedBucket>,
    runtime: &upload::Runtime,
    meta: &EphemeralMeta,
) -> Result<StagedWriter, Status> {
    // Reuse active pre-copy writer if it is healthy; otherwise take a fresh writer at the next
    // epoch (cleanly discarding any stopped/fenced/failed pre-copy).
    let reusable = active.and_then(|p| {
        if !p.healthy.load(Ordering::Acquire) {
            return None;
        }
        let writer = p.writer.lock().unwrap().clone()?;
        writer.stopped().is_none().then_some((p, writer))
    });
    match reusable {
        Some((promo, writer)) => {
            let chain = *promo.chain.lock().await;
            let precopied = promo.uploaded.lock().await.clone();
            let stats = *promo.stats.lock().unwrap();
            Ok(StagedWriter {
                writer,
                _ring_hold: None,
                chain,
                commit_tag: promo.commit_tag,
                precopied,
                stats,
            })
        }
        None => {
            let (writer, ring_hold) =
                upload::promote_take_writer(Arc::clone(bucket), runtime, meta.cell, meta.kind)
                    .await
                    .map_err(|err| {
                        failure_status(&format!("taking head for {}", meta.cell), err)
                    })?;
            let chain = writer.chain();
            let commit_tag = chain.tag(1);
            Ok(StagedWriter {
                writer: Arc::new(writer),
                _ring_hold: Some(ring_hold),
                chain,
                commit_tag,
                precopied: BTreeSet::new(),
                stats: Progress::default(),
            })
        }
    }
}

/// Uploads currently live own sealed extents of an open ephemeral cell into `staged` as
/// `Continued` segments before pausing its live `ServeMemory` handler, so aborting on S3 errors
/// leaves the VM untouched and cutover only has to upload any tiny delta written since.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn precopy_live_pass(
    daemon: &Arc<Daemon>,
    path: &Path,
    staged: &mut StagedWriter,
) -> Result<(), Status> {
    let Some(oc) = daemon.table.instance(path) else {
        return Ok(());
    };
    let (oc, live_res) = crate::cells::blocking(move || {
        let res = oc.ephemeral_live_own().map_err(|err| {
            log::warn!("cladefsd: listing live extents for memory promotion pre-copy: {err}");
            err.errno().unwrap_or(Errno::EIO)
        });
        Ok((oc, res))
    })
    .await
    .map_err(control_errno)?;
    cladefs_core::open_cell::release(oc).await;
    let live = live_res.map_err(control_errno)?;
    let pending: Vec<(ExtentId, u64)> =
        live.into_iter().filter(|(ext, _)| !staged.precopied.contains(ext)).collect();
    if pending.is_empty() {
        return Ok(());
    }

    let segment_limit =
        PROMOTE_SEGMENT_BYTES.min((staged.writer.budget().limits().bytes / 3).max(1));
    let mut chunks: Vec<Vec<(ExtentId, u64)>> = Vec::new();
    let mut cur: Vec<(ExtentId, u64)> = Vec::new();
    let mut cur_bytes = 0u64;
    for (extent, len) in pending {
        if cur_bytes > 0 && cur_bytes.saturating_add(len) > segment_limit {
            chunks.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(len);
        cur.push((extent, len));
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }

    let encrypting = staged
        .writer
        .keys()
        .try_encrypting()
        .map_err(|err| bucket_err_status("getting encrypting key", err))?;
    let bucket_format = staged.writer.bucket_format();

    for chunk in chunks {
        let est_bytes: u64 = chunk.iter().map(|(_, len)| *len).sum();
        let grant_bytes = segment_budget_bytes(est_bytes, chunk.len(), 0, 0, 0);
        let slot = staged.writer.budget().hold(Priority::Demand, grant_bytes).await;
        let mut batch: Vec<(ExtentId, Vec<u8>)> = Vec::with_capacity(chunk.len());
        for (extent, len) in chunk {
            let Some(oc) = daemon.table.instance(path) else {
                break;
            };
            let (oc, read_res) = crate::cells::blocking(move || {
                let res = match usize::try_from(len) {
                    Err(_) => Err(Errno::EOVERFLOW),
                    Ok(n) => {
                        let mut buf = vec![0u8; n];
                        match oc.read_ephemeral_own(extent, &mut buf) {
                            Ok(()) => Ok(Some(buf)),
                            Err(err) if err.errno() == Some(Errno::ENOENT) => Ok(None),
                            Err(err) => Err(err.errno().unwrap_or(Errno::EIO)),
                        }
                    }
                };
                Ok((oc, res))
            })
            .await
            .map_err(control_errno)?;
            cladefs_core::open_cell::release(oc).await;
            let read_res = read_res.map_err(control_errno)?;
            if let Some(bytes) = read_res {
                batch.push((extent, bytes));
            }
        }
        if batch.is_empty() {
            drop(slot);
            continue;
        }
        let batch_ids: Vec<ExtentId> = batch.iter().map(|(id, _)| *id).collect();
        let batch_bytes: u64 = batch.iter().map(|(_, b)| b.len() as u64).sum();
        let objects = SegmentBuilder::continued(staged.commit_tag, batch, &mut staged.chain)
            .frame_as(&encrypting, bucket_format);
        let seg = staged
            .writer
            .add_segment(objects)
            .map_err(|err| bucket_err_status("staging live memory promotion segment", err))?;
        staged
            .writer
            .upload_pregranted(seg, slot)
            .await
            .map_err(|err| bucket_err_status("uploading live memory promotion segment", err))?;
        staged.precopied.extend(batch_ids.iter().copied());
        staged.stats.segments += 1;
        staged.stats.extents += batch_ids.len() as u64;
        staged.stats.bytes += batch_bytes;
    }
    Ok(())
}

/// Runs the quiesced cutover (delta upload -> `PROMOTING_MARKER` -> atomic bucket head swap ->
/// local `store` flip) while the caller holds exclusive access to `path`. Returns `(result,
/// crossed_barrier)` where `crossed_barrier` is `true` iff `PROMOTING_MARKER` was written and the
/// directory did not complete flipping to bucket-backed.
#[allow(clippy::too_many_arguments)]
async fn finish_cutover(
    daemon: &Arc<Daemon>,
    path: &Path,
    meta: &EphemeralMeta,
    bucket: &Arc<RoutedBucket>,
    runtime: &upload::Runtime,
    token: u64,
    promoted: Promoted,
    staged: Option<StagedWriter>,
) -> (Result<PromoteResult, Status>, bool) {
    let mut crossed_barrier = false;
    let res: Result<PromoteResult, Status> = async {
        let (final_commit, final_capacity, final_token, stats) = match promoted {
            Promoted::AlreadyUploaded(head) => {
                // Only treat an already-uploaded bucket head as our own crash recovery if this
                // host previously crossed the durable `PROMOTING_MARKER` commit barrier AND the
                // head actually holds committed segments (`head.end > 0`; review 231 #1171,
                // review 241 #1238).
                if !meta.promoting || head.end == 0 {
                    return Err(saying(
                        Errno::EEXIST,
                        format!(
                            "cell {} is already present in the bucket without a recoverable committed promotion",
                            meta.cell
                        ),
                    ));
                }
                crossed_barrier = true;
                recover_already_uploaded(daemon, bucket, runtime, meta, head).await?
            }
            Promoted::Ready(_) => {
                let StagedWriter {
                    writer,
                    _ring_hold: _fresh_hold,
                    mut chain,
                    commit_tag,
                    precopied,
                    mut stats,
                } = staged.expect("StagedWriter initialized for Promoted::Ready");

                let ring = Arc::clone(writer.keys());
                let delta_path = path.to_owned();
                let local = Arc::clone(daemon.host.local());
                let mut delta = crate::cells::blocking(move || {
                    let dir = HostDir::new_on(&local, &delta_path).map_err(|err| {
                        log::warn!(
                            "cladefsd: opening {} for promotion: {err:#}",
                            delta_path.display()
                        );
                        Errno::EIO
                    })?;
                    let recovering = LocalCell::recover(dir).map_err(|err| {
                        log::warn!(
                            "cladefsd: recovering {} for promotion: {err:#}",
                            delta_path.display()
                        );
                        Errno::EIO
                    })?;
                    recovering.open_ephemeral_delta(ring).map_err(|err| {
                        log::warn!(
                            "cladefsd: extracting delta of {}: {err:#}",
                            delta_path.display()
                        );
                        Errno::EIO
                    })
                })
                .await
                .map_err(control_errno)?;

                let all_own = delta.own_extents();
                let remaining: Vec<(ExtentId, u64)> =
                    all_own.into_iter().filter(|(ext, _)| !precopied.contains(ext)).collect();
                let mut final_frees: Vec<ExtentId> = delta.freed().to_vec();
                for &ext in &precopied {
                    if !delta.contains_own(ext) {
                        final_frees.push(ext);
                    }
                }
                let root = delta.root().map(ToOwned::to_owned);
                let capacity = delta.capacity();
                let next_sequence = delta.next_sequence();
                let spent = delta.spent().clone();

                let encrypting = writer
                    .keys()
                    .try_encrypting()
                    .map_err(|err| bucket_err_status("getting encrypting key", err))?;
                let bucket_format = writer.bucket_format();

                // Partition `remaining` into budget-bounded segment chunks. Every chunk except the
                // last is an intermediate `Continued` segment; the last chunk (even if empty) ends
                // `commit_tag` with `final_frees`, `root`, `capacity`, and `next_sequence`.
                let segment_limit =
                    PROMOTE_SEGMENT_BYTES.min((writer.budget().limits().bytes / 3).max(1));
                let mut chunks: Vec<Vec<(ExtentId, u64)>> = Vec::new();
                let mut cur: Vec<(ExtentId, u64)> = Vec::new();
                let mut cur_bytes = 0u64;
                for (ext, len) in remaining {
                    if cur_bytes > 0 && cur_bytes.saturating_add(len) > segment_limit {
                        chunks.push(std::mem::take(&mut cur));
                        cur_bytes = 0;
                    }
                    cur_bytes = cur_bytes.saturating_add(len);
                    cur.push((ext, len));
                }
                let last_chunk = cur;

                // Stream each segment under `writer.budget()` BEFORE reading or framing its extents
                // (board 15005, review 236 finding 1223; board 15048, review 241 finding 1252) so
                // cutover accounts for framed bodies, footer metadata, and concurrent PUT copies.
                let mut uploads: VecDeque<tokio::task::JoinHandle<Result<(), Status>>> =
                    VecDeque::new();
                let mut first_err: Option<Status> = None;

                for chunk in chunks {
                    let est_bytes: u64 = chunk.iter().map(|(_, len)| *len).sum();
                    let grant_bytes = segment_budget_bytes(est_bytes, chunk.len(), 0, 0, 0);
                    let slot = writer.budget().hold(Priority::Demand, grant_bytes).await;
                    let (delta_back, extents) = match read_chunk_blocking(delta, chunk).await {
                        Ok(pair) => pair,
                        Err(err) => {
                            drop(slot);
                            drain_uploads(&mut uploads, &mut first_err).await;
                            return Err(first_err.unwrap_or(err));
                        }
                    };
                    delta = delta_back;
                    let chunk_extents = extents.len() as u64;
                    let chunk_bytes: u64 = extents.iter().map(|(_, b)| b.len() as u64).sum();
                    let objects = SegmentBuilder::continued(commit_tag, extents, &mut chain)
                        .frame_as(&encrypting, bucket_format);
                    let seg = match writer.add_segment(objects) {
                        Ok(seg) => seg,
                        Err(err) => {
                            drop(slot);
                            drain_uploads(&mut uploads, &mut first_err).await;
                            return Err(first_err.unwrap_or_else(|| {
                                bucket_err_status("staging promotion segment", err)
                            }));
                        }
                    };
                    stats.segments += 1;
                    stats.extents += chunk_extents;
                    stats.bytes += chunk_bytes;
                    let w = Arc::clone(&writer);
                    uploads.push_back(daemon.spawn(bucket_cell::trace::Parent::current().around(
                        async move {
                            w.upload_pregranted(seg, slot)
                                .await
                                .map_err(|err| bucket_err_status("uploading promotion segment", err))
                        },
                    )));
                    if uploads.len() >= local_cell::upload::IN_FLIGHT
                        && let Some(handle) = uploads.pop_front()
                    {
                        collect_upload(handle, &mut first_err).await;
                        if let Some(err) = first_err.take() {
                            drain_uploads(&mut uploads, &mut first_err).await;
                            return Err(err);
                        }
                    }
                }

                // Read & stage the final commit-ending segment under `writer.budget()`, including
                // its frees, spent runs, and root metadata in the budget grant (review 241 #1252).
                let last_est: u64 = last_chunk.iter().map(|(_, len)| *len).sum();
                let last_grant = segment_budget_bytes(
                    last_est,
                    last_chunk.len(),
                    final_frees.len(),
                    spent.runs().count(),
                    root.as_ref().map_or(0, Vec::len),
                );
                let last_slot = writer.budget().hold(Priority::Demand, last_grant).await;
                let (delta_back, last_extents) = match read_chunk_blocking(delta, last_chunk).await
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        drop(last_slot);
                        drain_uploads(&mut uploads, &mut first_err).await;
                        return Err(first_err.unwrap_or(err));
                    }
                };
                // Release all open files and the directory lock held by `delta` before flipping
                // `dir`.
                drop(delta_back);
                let last_count = last_extents.len() as u64;
                let last_bytes: u64 = last_extents.iter().map(|(_, b)| b.len() as u64).sum();
                let final_commit = Commit {
                    tag: commit_tag,
                    extents: last_extents,
                    own: Vec::new(),
                    own_preframed: Vec::new(),
                    frees: final_frees,
                    root,
                    capacity: Some(capacity),
                    next_sequence,
                };
                let objects = SegmentBuilder::from(final_commit)
                    .close(&mut chain)
                    .frame_as(encrypting, bucket_format);
                let last_seg = match writer.add_segment(objects) {
                    Ok(seg) => seg,
                    Err(err) => {
                        drop(last_slot);
                        drain_uploads(&mut uploads, &mut first_err).await;
                        return Err(first_err.unwrap_or_else(|| {
                            bucket_err_status("staging final promotion segment", err)
                        }));
                    }
                };
                stats.segments += 1;
                stats.extents += last_count;
                stats.bytes += last_bytes;
                let w = Arc::clone(&writer);
                uploads.push_back(daemon.spawn(bucket_cell::trace::Parent::current().around(
                    async move {
                        w.upload_pregranted(last_seg, last_slot).await.map_err(|err| {
                            bucket_err_status("uploading final promotion segment", err)
                        })
                    },
                )));

                drain_uploads(&mut uploads, &mut first_err).await;
                if let Some(err) = first_err {
                    return Err(err);
                }

                // Freeze the local ephemeral directory (`PROMOTING_MARKER` -> `Opening::open`
                // refuses with `EBUSY`) *before* swapping `Head` in the bucket: if the daemon
                // crashes between the bucket head swap and the local `store` flip, no VM can
                // reopen the ephemeral cell and append local commits that would be lost when retry
                // sees `AlreadyUploaded`.
                let mark_path = path.to_owned();
                let local = Arc::clone(daemon.host.local());
                crate::cells::blocking(move || {
                    local_cell::mark_promoting_on(&local, &mark_path).map_err(|err| {
                        log::warn!(
                            "cladefsd: marking promoting on {}: {err:#}",
                            mark_path.display()
                        );
                        Errno::EIO
                    })
                })
                .await
                .map_err(control_errno)?;
                crossed_barrier = true;

                if bucket_cell::buggify_fault!("promote::after_marker_err", 0.10) {
                    return Err(saying(
                        Errno::EIO,
                        "buggify: failed after writing PROMOTING_MARKER".to_owned(),
                    ));
                }

                // Atomically write the initial bucket checkpoint (preserving `spent`) and swap
                // `Head`, clearing `Head::promoting = None` and publishing `token`.
                match writer.acknowledge_with_checkpoint(&spent, token).await {
                    Ok(Some(_)) => (Some(commit_tag), Some(capacity), token, stats),
                    Ok(None) => {
                        return Err(saying(
                            Errno::EIO,
                            format!(
                                "acknowledging promotion of {} produced no head swap",
                                meta.cell
                            ),
                        ));
                    }
                    Err(ack_err) => {
                        // If the head swap actually landed in object storage despite the returned
                        // error (e.g. lost HTTP reply), recover and finish the local flip cleanly.
                        if let Ok(Some(head)) = bucket_cell::head::get(&**bucket, meta.cell).await
                            && head.end > 0
                            && head.promoting.is_none()
                        {
                            recover_already_uploaded(daemon, bucket, runtime, meta, head).await?
                        } else {
                            return Err(bucket_err_status(
                                &format!("acknowledging promotion of {}", meta.cell),
                                ack_err,
                            ));
                        }
                    }
                }
            }
        };

        // Clear host-local ephemeral provenance once the bucket Head is durably published (even if
        // the local directory flip below fails partway through), so post-gap reconciliation does
        // not exempt a promoted cell from missing-head fencing (review 290 #1664, review 291
        // #1680).
        cladefs_core::halt::clear_ephemeral_on(&daemon.host, meta.cell);

        if bucket_cell::buggify_fault!("promote::before_clear_marker_err", 0.10) {
            return Err(saying(
                Errno::EIO,
                "buggify: failed before clearing PROMOTING_MARKER".to_owned(),
            ));
        }

        // Crash-safe local cell directory conversion from ephemeral to bucket-backed.
        let flip_path = path.to_owned();
        let local = Arc::clone(daemon.host.local());
        crate::cells::blocking(move || {
            local_cell::promote_host_dir_on(
                &local,
                &flip_path,
                final_commit,
                Some(final_token),
                final_capacity,
            )
            .map_err(|err| {
                log::warn!("cladefsd: flipping promoted dir {}: {err:#}", flip_path.display());
                Errno::EIO
            })
        })
        .await
        .map_err(control_errno)?;

        Ok(PromoteResult {
            cell: meta.cell,
            segments_uploaded: stats.segments,
            extents_uploaded: stats.extents,
            bytes_uploaded: stats.bytes,
        })
    }
    .await;
    if res.is_ok() {
        crossed_barrier = false;
    }
    (res, crossed_barrier)
}

async fn recover_already_uploaded(
    daemon: &Daemon,
    bucket: &Arc<RoutedBucket>,
    runtime: &upload::Runtime,
    meta: &EphemeralMeta,
    head: bucket_cell::layout::Head,
) -> Result<(Option<u64>, Option<u64>, u64, Progress), Status> {
    bucket_cell::buggify::probe("promote_recover_already_uploaded");
    // Durable bucket ownership is confirmed for this committed head; clear stale ephemeral
    // provenance before fallible key-unwrap / recovery steps (review 293 finding 1710).
    cladefs_core::halt::clear_ephemeral_on(&daemon.host, meta.cell);
    // Authoritative token already committed in the bucket head (board 15048, review 241 #1250).
    let committed_token = head.token;
    let ring =
        upload::open_ephemeral_ring(bucket, runtime, meta.cell, meta.origin, &meta.promote_keys)
            .await
            .map_err(|err| failure_status("unwrapping ephemeral keys", err))?;
    let recovered =
        bucket_cell::recovery::recover_from(&**bucket, meta.cell, head.origin(), Some(head), &ring)
            .await
            .map_err(|err| bucket_err_status("recovering already-uploaded promoted cell", err))?;
    let capacity = recovered.state.capacity;
    Ok((recovered.state.last_commit, capacity, committed_token, Progress::default()))
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn promote_live_memory_inner(
    daemon: Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
    live: crate::memory_backend::LiveBackendHandle,
) -> Result<PromoteResult, Status> {
    let _mig_guard = crate::migration::guard_delete(&daemon, &path).map_err(control_errno)?;
    let (_slot, active) = SlotGuard::take_over(&daemon, path.clone()).map_err(control_errno)?;

    if let Some(ref promo) = active {
        stop_active(promo).await;
    }

    let (effective_requested, token) =
        resolve_effective_token(&daemon, &path, requested_token, active.as_ref()).await?;
    let read_path = path.clone();
    let d_check = Arc::clone(&daemon);
    let meta = crate::cells::blocking(move || Ok(read_meta(&d_check, &read_path)))
        .await
        .map_err(control_errno)??;

    // Already bucket-backed while live: idempotent retry if previously promoted, else ENOTSUP,
    // without disturbing the running VM. Hold `taking(meta.cell)` across `retire_if_noted` so
    // concurrent acceptance retries / releases cannot recreate a retired journal entry (review 357
    // #2108).
    if !meta.ephemeral {
        cladefs_core::halt::clear_ephemeral_on(&daemon.host, meta.cell);
        let _taking = crate::migration::target::taking(&daemon, meta.cell).await;
        let retired = retire_if_noted(&daemon, meta.cell).await?;
        if meta.promoted || retired {
            return Ok(PromoteResult::empty(meta.cell));
        }
        return Err(bucket_backed_refusal("PromoteEphemeralCell"));
    }

    // All validation, bucket head creation, and live own-extent pre-copy run while the VM keeps
    // running unpaused, so any failure before cutover is 100% abort-safe and zero-downtime.
    let fs_path = path.clone();
    let d_fs = Arc::clone(&daemon);
    crate::cells::blocking(move || Ok(check_part_cache_fs(&d_fs, &fs_path)))
        .await
        .map_err(control_errno)??;

    let bucket = open_bucket(&daemon, &meta.bucket_url).await?;
    check_storage_gate(&bucket, meta.cell, &format!("promoting {}", meta.cell)).await?;
    let incarnation = ephemeral_incarnation(&daemon, meta.origin)?;
    let runtime = cladefs_core::bucket::runtime_on(&daemon.host)
        .map_err(|err| failure_status("opening bucket runtime", err))?;

    if !meta.promoting {
        let mark_path = path.clone();
        let local = Arc::clone(daemon.host.local());
        let persisted_token = (effective_requested != 0).then_some(effective_requested);
        crate::cells::blocking(move || {
            local_cell::mark_promote_prepared_on(&local, &mark_path, persisted_token).map_err(
                |err| {
                    log::warn!(
                        "cladefsd: marking promote-prepared on {}: {err:#}",
                        mark_path.display()
                    );
                    Errno::EIO
                },
            )
        })
        .await
        .map_err(control_errno)?;
    }

    let promoted = lifecycle::promote_ephemeral(
        &*bucket,
        meta.cell,
        meta.kind,
        meta.origin,
        incarnation,
        &meta.promote_keys,
    )
    .await
    .map_err(|err| bucket_err_status(&format!("promoting {}", meta.cell), err))?;

    let mut staged = match &promoted {
        Promoted::AlreadyUploaded(_) => None,
        Promoted::Ready(_) => {
            Some(take_or_reuse_writer(active.as_ref(), &bucket, &runtime, &meta).await?)
        }
    };
    if let Some(ref mut writer) = staged {
        precopy_live_pass(&daemon, &path, writer).await?;
    }

    // Acquire `taking(meta.cell)` BEFORE pausing the handler / `hold_cell_alone` and hold it
    // across `finish_cutover` and `retire_if_noted` so concurrent `finish_accepted` / `release`
    // retries cannot race `host.retire` and recreate a retired ephemeral journal entry (review 357
    // #2108).
    let _taking = crate::migration::target::taking(&daemon, meta.cell).await;

    // Briefly pause the live `ServeMemory` handler so it hands over its `EmbeddedCell` (keeping
    // its `CellTable` `Hold` continuously owned across cutover and reopen so no competing opener
    // can acquire the cell during either handoff; review 541 #3502, #3503, review 550 #3558).
    // Caller cancellation is honored while acquiring the swap; once the handoff is accepted, run
    // cutover and reopen/resume to completion under `finish_to_end` so the parked VM is never left
    // interrupted by a late caller disconnect.
    let mut paused = live.pause_for_swap().await.map_err(control_errno)?;
    cladefs_core::caller::finish_to_end(async move {
        let hold_res = if let Some(ref mut p) = paused {
            match p.take_embedded() {
                Some(embedded) => embedded.release_for_swap(&path).await,
                None => crate::cells::hold_cell_alone(&daemon, &path)
                    .await
                    .map_err(|errno| (errno, None)),
            }
        } else {
            crate::cells::hold_cell_alone(&daemon, &path).await.map_err(|errno| (errno, None))
        };
        let (cutover, crossed_barrier, hold) = match hold_res {
            Ok(hold) => {
                let (out, crossed) = finish_cutover(
                    &daemon, &path, &meta, &bucket, &runtime, token, promoted, staged,
                )
                .await;
                (out, crossed, Some(hold))
            }
            // Retain `hold` (if acquired) on close timeout/error so recovery reopens under the
            // continuous reservation without exposing a handoff gap (review 550 #3557).
            Err((errno, hold)) => (Err(control_errno(errno)), false, hold),
        };

        match cutover {
            Ok(result) => {
                if let Some(paused) = paused {
                    let reopened = match hold {
                        Some(hold) => {
                            crate::embedded::embed_with_hold(
                                &daemon,
                                &path,
                                hold,
                                paused.arena().clone(),
                            )
                            .await
                        }
                        None => {
                            crate::embedded::embed_at(&daemon, &path, paused.arena().clone()).await
                        }
                    };
                    match reopened {
                        Ok(embedded) => {
                            if let Err(err) = paused.resume(embedded).await {
                                return Err(saying(
                                    Errno::EIO,
                                    format!("reattaching promoted memory cell {}: {err}", meta.cell),
                                ));
                            }
                        }
                        Err(errno) => {
                            let msg =
                                format!("reopening promoted memory cell {}: {errno}", meta.cell);
                            paused.abort(msg.clone());
                            return Err(saying(errno, msg));
                        }
                    }
                } else {
                    drop(hold);
                }
                if meta.origin.is_some() {
                    retire_if_noted(&daemon, meta.cell).await?;
                }
                spawn_mirror_if_needed(&daemon, &bucket, meta.cell, meta.origin);
                Ok(result)
            }
            Err(status) => {
                if let Some(paused) = paused {
                    if !crossed_barrier {
                        let reopened = match hold {
                            Some(hold) => {
                                // Wait for any still-closing handle under our retained `Hold`
                                // before transferring back to `Entry::Writer` (review 550 #3557).
                                match hold.wait_closed_async(crate::cells::CLOSING_WAIT).await {
                                    Ok(()) => match local_cell::unclaimed_on(
                                        daemon.host.local(),
                                        &path,
                                    )
                                    .await
                                    {
                                        Ok(()) => {
                                            crate::embedded::embed_with_hold(
                                                &daemon,
                                                &path,
                                                hold,
                                                paused.arena().clone(),
                                            )
                                            .await
                                        }
                                        Err(err) => {
                                            drop(hold);
                                            log::warn!(
                                                "cladefsd: waiting for {} to unclaim during swap \
                                                 recovery: {err}",
                                                path.display()
                                            );
                                            Err(Errno::EBUSY)
                                        }
                                    },
                                    Err(errno) => {
                                        drop(hold);
                                        Err(errno)
                                    }
                                }
                            }
                            None => {
                                crate::embedded::embed_at(&daemon, &path, paused.arena().clone())
                                    .await
                            }
                        };
                        match reopened {
                            Ok(embedded) => {
                                if let Err(err) = paused.resume(embedded).await {
                                    log::error!(
                                        "cladefsd: resuming memory cell {} after aborted \
                                         promotion: {err}",
                                        meta.cell
                                    );
                                }
                            }
                            Err(errno) => {
                                paused.abort(format!(
                                    "reopening ephemeral memory cell {} after aborted promotion: \
                                     {errno}",
                                    meta.cell
                                ));
                            }
                        }
                    } else {
                        drop(hold);
                        paused.abort(format!(
                            "promotion of memory cell {} failed after commit barrier: {status}",
                            meta.cell
                        ));
                    }
                } else {
                    drop(hold);
                }
                Err(status)
            }
        }
    })
    .await
}

/// Reads the cell ID stored at `path` (failing on missing, unreadable, or corrupt metadata rather
/// than returning `None`) so [`hold_for_promote`] NEVER returns without holding
/// `migration::target::taking(child)` (review 357 #2108, review 358 #2114).
async fn read_cell_id(daemon: &Daemon, path: &Path) -> Result<CellId, Errno> {
    let peek = path.to_owned();
    let local = Arc::clone(daemon.host.local());
    crate::cells::blocking(move || {
        if crate::cells::exists(&peek.join(crate::migration::MARKER))? {
            return Err(Errno::EBUSY);
        }
        if local_cell::unmade_host_on(&local, &peek)
            .map_err(|err| crate::cells::stat_failed(&peek, err))?
        {
            return Err(Errno::ENOENT);
        }
        local_cell::host_cell(&peek).map_err(|err| {
            if let Some(io_err) = err.chain().find_map(|c| c.downcast_ref::<std::io::Error>()) {
                if io_err.kind() == std::io::ErrorKind::NotFound {
                    Errno::ENOENT
                } else {
                    Errno::EIO
                }
            } else {
                Errno::EINVAL
            }
        })
    })
    .await
}

/// Acquires `migration::target::taking(child)` BEFORE `cells::hold_cell_alone(path)` so disk
/// promotion cutover and `retire_if_noted` are always serialized by child ID against concurrent
/// `migration::target::finish_accepted` and `migration::target::release` retries (review 357
/// #2108, review 358 #2114). Always requires a readable cell ID and returns a live `Taking` guard.
pub(crate) async fn hold_for_promote(
    daemon: &Arc<Daemon>,
    path: &Path,
) -> Result<(crate::migration::target::Taking, crate::cells::Hold), Errno> {
    loop {
        let child = read_cell_id(daemon, path).await?;
        let taking = crate::migration::target::taking(daemon, child).await;
        let held = crate::cells::hold_cell_alone(daemon, path).await?;
        if read_cell_id(daemon, path).await? == child {
            return Ok((taking, held));
        }
    }
}

async fn promote_inner(
    daemon: Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<PromoteResult, Status> {
    let path = crate::cells::cell_dir_key(&path);
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    if let Some(live) = daemon.memory_backends.get(&path) {
        return promote_live_memory_inner(daemon, path, requested_token, live).await;
    }

    // Serialize against migrations and deletes first (`migration::guard_delete`), then acquire
    // `taking(child)` -> `hold_cell_alone(path)` (matching `cells::delete_alone` and
    // `migration::hold_outgoing`) before stopping pre-copy so cutover and `retire_if_noted` cannot
    // race concurrent `finish_accepted` / `release` retries (review 357 #2108). Because
    // `precopy_round` never holds `Arc<OpenCell>` across bucket uploads and releases it
    // asynchronously via `open_cell::release` (review 231 #1174), `hold_cell_alone` cannot stall
    // behind a bucket PUT and fails fast with `EBUSY` if a VM is open without disturbing the
    // active pre-copy.
    let _mig_guard = crate::migration::guard_delete(&daemon, &path).map_err(control_errno)?;
    let (_taking, _hold) = hold_for_promote(&daemon, &path).await.map_err(control_errno)?;
    let (_slot, active) = SlotGuard::take_over(&daemon, path.clone()).map_err(control_errno)?;

    if let Some(ref promo) = active {
        stop_active(promo).await;
    }

    let (effective_requested, token) =
        resolve_effective_token(&daemon, &path, requested_token, active.as_ref()).await?;
    let read_path = path.clone();
    let d_check = Arc::clone(&daemon);
    let meta = crate::cells::blocking(move || Ok(read_meta(&d_check, &read_path)))
        .await
        .map_err(control_errno)??;

    // Crash recovery or idempotent lost-reply retry after `store` flipped to `ephemeral: false`
    // (review 231 finding 1176, review 236 finding 1221):
    if !meta.ephemeral {
        // Clear any stale host-local ephemeral provenance immediately before fallible recovery
        // steps now that durable bucket-backed state is confirmed (review 291 #1680, review 293
        // #1710).
        cladefs_core::halt::clear_ephemeral_on(&daemon.host, meta.cell);
        if meta.promoting {
            let flip_path = path.clone();
            let local = Arc::clone(daemon.host.local());
            crate::cells::blocking(move || {
                local_cell::promote_host_dir_on(&local, &flip_path, None, Some(token), None)
                    .map_err(|err| {
                        log::warn!(
                            "cladefsd: finishing promoted dir {}: {err:#}",
                            flip_path.display()
                        );
                        Errno::EIO
                    })
            })
            .await
            .map_err(control_errno)?;
            retire_if_noted(&daemon, meta.cell).await?;
            return Ok(PromoteResult::empty(meta.cell));
        }
        // Always attempt ephemeral reference + journal cleanup before returning `Ok` so a retry
        // after a transient retirement failure completes cleanup instead of short-circuiting on
        // `meta.promoted` (review 236 finding 1221).
        let retired = retire_if_noted(&daemon, meta.cell).await?;
        if meta.promoted || retired {
            return Ok(PromoteResult::empty(meta.cell));
        }
        return Err(bucket_backed_refusal("PromoteEphemeralCell"));
    }

    let fs_path = path.clone();
    let d_fs = Arc::clone(&daemon);
    crate::cells::blocking(move || Ok(check_part_cache_fs(&d_fs, &fs_path)))
        .await
        .map_err(control_errno)??;

    let bucket = open_bucket(&daemon, &meta.bucket_url).await?;
    check_storage_gate(&bucket, meta.cell, &format!("promoting {}", meta.cell)).await?;
    let incarnation = ephemeral_incarnation(&daemon, meta.origin)?;
    let runtime = cladefs_core::bucket::runtime_on(&daemon.host)
        .map_err(|err| failure_status("opening bucket runtime", err))?;

    // Mark promote-prepared before creating the bucket Head so deleting after a failed upload
    // always knows to end any unpromoted Head (`promoting.is_some()`) and retire its clone ref.
    // Skip overwriting `promote-prepared` once `meta.promoting` is already set (cutover already
    // crossed the commit barrier; board 15048, review 241 finding 1250).
    if !meta.promoting {
        let mark_path = path.clone();
        let local = Arc::clone(daemon.host.local());
        let persisted_token = (effective_requested != 0).then_some(effective_requested);
        crate::cells::blocking(move || {
            local_cell::mark_promote_prepared_on(&local, &mark_path, persisted_token).map_err(
                |err| {
                    log::warn!(
                        "cladefsd: marking promote-prepared on {}: {err:#}",
                        mark_path.display()
                    );
                    Errno::EIO
                },
            )
        })
        .await
        .map_err(control_errno)?;
    }

    let promoted = lifecycle::promote_ephemeral(
        &*bucket,
        meta.cell,
        meta.kind,
        meta.origin,
        incarnation,
        &meta.promote_keys,
    )
    .await
    .map_err(|err| bucket_err_status(&format!("promoting {}", meta.cell), err))?;

    let staged = match &promoted {
        Promoted::AlreadyUploaded(_) => None,
        Promoted::Ready(_) => {
            Some(take_or_reuse_writer(active.as_ref(), &bucket, &runtime, &meta).await?)
        }
    };

    let (result, _) =
        finish_cutover(&daemon, &path, &meta, &bucket, &runtime, token, promoted, staged).await;
    let result = result?;

    // Retire the ephemeral reference & journal entry now that the bucket Head + clone ref + local
    // bucket-backed directory are all durably in place.
    if meta.origin.is_some() {
        retire_if_noted(&daemon, meta.cell).await?;
    }
    spawn_mirror_if_needed(&daemon, &bucket, meta.cell, meta.origin);

    Ok(result)
}

async fn read_chunk_blocking(
    mut delta: local_cell::EphemeralDelta<HostDir>,
    chunk: Vec<(ExtentId, u64)>,
) -> Result<(local_cell::EphemeralDelta<HostDir>, Vec<(ExtentId, Vec<u8>)>), Status> {
    crate::cells::blocking(move || {
        let mut out = Vec::with_capacity(chunk.len());
        for (ext, _) in chunk {
            let bytes = delta.read_own(ext).map_err(|err| {
                log::warn!("cladefsd: reading ephemeral extent {ext:?} for promotion: {err:#}");
                Errno::EIO
            })?;
            out.push((ext, bytes));
        }
        Ok((delta, out))
    })
    .await
    .map_err(control_errno)
}

async fn collect_upload(
    handle: tokio::task::JoinHandle<Result<(), Status>>,
    first_err: &mut Option<Status>,
) {
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            if first_err.is_none() {
                *first_err = Some(err);
            }
        }
        Err(err) => {
            if first_err.is_none() {
                *first_err =
                    Some(saying(Errno::EIO, format!("promotion upload task ended: {err}")));
            }
        }
    }
}

async fn drain_uploads(
    uploads: &mut VecDeque<tokio::task::JoinHandle<Result<(), Status>>>,
    first_err: &mut Option<Status>,
) {
    while let Some(handle) = uploads.pop_front() {
        collect_upload(handle, first_err).await;
    }
}

async fn retire_if_noted(daemon: &Daemon, cell: CellId) -> Result<bool, Status> {
    let Ok(host) = ephemeral_host::host_on(&daemon.host) else {
        return Ok(false);
    };
    let entry = upload::blocking(|| host.entry(cell)).map_err(|err| {
        log::warn!("cladefsd: reading ephemeral journal for {cell}: {err:#}");
        control_errno(Errno::EIO)
    })?;
    let Some(entry) = entry else {
        return Ok(false);
    };
    host.retire(&entry).await.map_err(|err| {
        log::warn!("cladefsd: retiring ephemeral reference of promoted {cell}: {err:#}");
        control_errno(Errno::EIO)
    })?;
    Ok(true)
}

/// Runs blocking filesystem work while transferring ownership of `guard` into the blocking closure
/// and returning it on completion, so cancelling the awaiting RPC future can never drop a
/// `SlotGuard` / `DeleteGuard` before the blocking write finishes (review 231 #1173, review 241
/// #1257, board 15127 / review 243 #1274).
async fn blocking_guarded<G, T>(
    guard: G,
    work: impl FnOnce() -> Result<T, Errno> + Send + 'static,
) -> Result<(G, T), Errno>
where
    G: Send + 'static,
    T: Send + 'static,
{
    crate::cells::blocking(move || {
        let res = work();
        res.map(|value| (guard, value))
    })
    .await
}

pub async fn abort_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    let path = crate::cells::cell_dir_key(&path);
    // Hold `Entry::Deleting` for both active and post-restart abort paths so concurrent
    // `prepare_on` / `promote_on` / `migrate_on` cannot race with abort cleanup (board 15048,
    // review 241 findings 1249 & 1257).
    let (slot, active) = {
        let mut entries = daemon.promotions.entries.lock().unwrap();
        match entries.get(&path) {
            Some(Entry::Active(active)) => {
                let promo = Arc::clone(active);
                entries.insert(path.clone(), Entry::Deleting);
                (
                    SlotGuard { daemon: Arc::clone(daemon), path: path.clone(), armed: true },
                    Some(promo),
                )
            }
            Some(Entry::Promoting) => return Err(control_errno(Errno::EEXIST)),
            Some(Entry::Preparing | Entry::Deleting) => return Err(control_errno(Errno::EBUSY)),
            None => {
                entries.insert(path.clone(), Entry::Deleting);
                (SlotGuard { daemon: Arc::clone(daemon), path: path.clone(), armed: true }, None)
            }
        }
    };
    let had_active = active.is_some();
    if let Some(promo) = active {
        stop_active(&promo).await;
    }
    let reset_path = path.clone();
    let local = Arc::clone(daemon.host.local());
    let (_slot, ()) = blocking_guarded(slot, move || {
        if had_active {
            // Clear any persisted prepare token while keeping `promote-prepared` on disk so
            // `DeleteCell` still cleans up the unpromoted Head, without leaking the aborted
            // prepare's token into a later fresh promote (board 15005, review 236 finding 1224).
            if crate::cells::exists(&reset_path.join(local_cell::PROMOTE_PREPARED_MARKER))? {
                local_cell::mark_promote_prepared_on(&local, &reset_path, None).map_err(|err| {
                    log::warn!(
                        "cladefsd: clearing prepared token on {}: {err:#}",
                        reset_path.display()
                    );
                    Errno::EIO
                })?;
            }
            return Ok(());
        }
        if crate::cells::exists(&reset_path.join(local_cell::PROMOTING_MARKER))?
            || crate::cells::exists(&reset_path.join(local_cell::PROMOTED_MARKER))?
        {
            return Err(Errno::EEXIST);
        }
        // After daemon restart (no in-memory `Active` entry), still allow aborting a persisted
        // prepare token so the next default-token promotion uses the host default (board 15048,
        // review 241 finding 1249).
        let persisted =
            local_cell::read_promote_prepared_token_on(&local, &reset_path).map_err(|err| {
                log::warn!(
                    "cladefsd: reading prepared token on {} during abort: {err:#}",
                    reset_path.display()
                );
                Errno::EIO
            })?;
        if persisted.is_some() {
            local_cell::mark_promote_prepared_on(&local, &reset_path, None).map_err(|err| {
                log::warn!(
                    "cladefsd: clearing persisted prepared token on {}: {err:#}",
                    reset_path.display()
                );
                Errno::EIO
            })?;
            return Ok(());
        }
        Err(Errno::ENOENT)
    })
    .await
    .map_err(control_errno)?;
    Ok(())
}

/// Test helper: waits until an active pre-copy promotion on `path` has uploaded at least `count`
/// extents, so pre-copy tests verify the reuse/delta/final_frees path deterministically instead of
/// sleeping (review 231 finding 1170).
#[cfg(test)]
pub(crate) async fn wait_precopied(daemon: &Daemon, path: &Path, count: usize) -> usize {
    let key = crate::cells::cell_dir_key(path);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let active = {
            let entries = daemon.promotions.entries.lock().unwrap();
            match entries.get(&key) {
                Some(Entry::Active(active)) => Some(Arc::clone(active)),
                _ => None,
            }
        };
        if let Some(active) = active {
            let uploaded = active.uploaded.lock().await.len();
            if uploaded >= count {
                return uploaded;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pre-copy on {} did not upload {count} extents within 5s",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Test helper: removes any in-memory active promotion entry for `path` (simulating a daemon
/// restart while on-disk markers remain; board 15048, review 241 finding 1249).
#[cfg(test)]
pub(crate) async fn clear_active_for_test(daemon: &Daemon, path: &Path) {
    let key = crate::cells::cell_dir_key(path);
    let active = {
        let mut entries = daemon.promotions.entries.lock().unwrap();
        match entries.remove(&key) {
            Some(Entry::Active(active)) => Some(active),
            other => {
                if let Some(other) = other {
                    entries.insert(key, other);
                }
                None
            }
        }
    };
    if let Some(promo) = active {
        stop_active(&promo).await;
    }
}

#[cfg(test)]
mod unit_tests {
    use super::segment_budget_bytes;

    /// Review 241 #1252 & review 243 #1276: memory budget grant covers 3x peak during encrypted
    /// framing (`pack_parts` + output copy) and non-trivial final-segment metadata even with 0 raw
    /// extent bytes.
    #[test]
    fn segment_budget_bytes_accounts_for_copies_and_metadata() {
        let raw = 1 << 20;
        let with_extents = segment_budget_bytes(raw, 16, 0, 0, 0);
        assert!(with_extents > raw * 3, "must cover 3x raw bytes plus footer overhead (#1276)");
        let frees_only = segment_budget_bytes(0, 0, 10_000, 100, 512);
        assert!(
            frees_only >= 10_000 * 96,
            "final segment with 10k frees and 0 new extents must reserve proportional footer budget"
        );
    }
}
