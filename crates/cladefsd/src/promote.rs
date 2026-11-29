// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: promoting an ephemeral disk cell into its home bucket (board 14975).
//!
//! Supports both:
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

use crate::Daemon;
use crate::control::saying;
use bucket_cell::Writer;
use bucket_cell::batch::{Commit, SegmentBuilder};
use bucket_cell::cell::Kind;
use bucket_cell::keys::RingHold;
use bucket_cell::layout::{CellId, Chain, Origin};
use bucket_cell::lifecycle::{self, PromoteKeys, Promoted};
use bucket_cell::object_bucket::RoutedBucket;
use cladefs_core::Errno;
use cladefs_core::ephemeral_host;
use futures::StreamExt as _;
use futures::TryStreamExt as _;
use local_cell::upload::{self, Failure};
use local_cell::{Dir as _, HostDir, LocalCell};
use std::collections::{BTreeSet, HashMap};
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
    writer: Arc<Writer<RoutedBucket>>,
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
        format!("{rpc} serves ephemeral disk cells only; cell is already bucket-backed"),
    )
}

fn memory_cell_refusal(rpc: &str) -> Status {
    saying(
        Errno::ENOTSUP,
        format!("{rpc} serves ephemeral disk cells only; ephemeral memory cells are not supported"),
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

fn resolve_token(requested: u64) -> Result<u64, Status> {
    if requested != 0 {
        return Ok(requested);
    }
    cladefs_core::host_cell::token().map_err(|err| failure_status("resolving placement token", err))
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

fn read_meta(daemon: &Daemon, path: &Path, rpc: &str) -> Result<EphemeralMeta, Status> {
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
    if kind == Kind::Memory {
        return Err(memory_cell_refusal(rpc));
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

fn open_bucket(daemon: &Daemon, url: &str) -> Result<Arc<RoutedBucket>, Status> {
    cladefs_core::host_cell::bucket_on(&daemon.host, url).map_err(|err| {
        log::warn!("cladefsd: opening bucket {url}: {err:#}");
        control_errno(Errno::EIO)
    })
}

fn ephemeral_incarnation(daemon: &Daemon, origin: Option<Origin>) -> Result<Option<u64>, Status> {
    if origin.is_none() {
        return Ok(None);
    }
    let host = ephemeral_host::host_on(&daemon.host).map_err(control_errno)?;
    Ok(Some(host.incarnation()))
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
/// while the VM may continue running (`PrepareEphemeralPromotion`, board 14975).
pub async fn prepare_on(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<CellId, Status> {
    let path = crate::cells::cell_dir_key(&path);
    // Serialize against outgoing peer migrations.
    let _mig_guard = crate::migration::guard_delete(daemon, &path).map_err(control_errno)?;
    let slot = SlotGuard::new(daemon, path.clone(), Entry::Preparing).map_err(control_errno)?;
    let _token = resolve_token(requested_token)?;

    let read_path = path.clone();
    let d_check = Arc::clone(daemon);
    let meta = crate::cells::blocking(move || {
        // Defer error conversion outside blocking via Result<Result<_, Status>, Errno>.
        Ok(match read_meta(&d_check, &read_path, "PrepareEphemeralPromotion") {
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

    let bucket = open_bucket(daemon, &meta.bucket_url)?;
    let incarnation = ephemeral_incarnation(daemon, meta.origin)?;
    let runtime = cladefs_core::bucket::runtime_on(&daemon.host)
        .map_err(|err| failure_status("opening bucket runtime", err))?;

    // Mark promote-prepared before creating the bucket Head so deleting after an abort always
    // knows to end any unpromoted Head.
    let mark_path = path.clone();
    let local = Arc::clone(daemon.host.local());
    crate::cells::blocking(move || {
        local_cell::mark_promote_prepared_on(&local, &mark_path).map_err(|err| {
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
        writer: Arc::new(writer),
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

    let mut batch: Vec<(ExtentId, Vec<u8>)> = Vec::new();
    let mut batch_bytes = 0u64;
    for (extent, len) in pending {
        if *active.stop.borrow() {
            break;
        }
        if batch_bytes > 0 && batch_bytes.saturating_add(len) > PROMOTE_SEGMENT_BYTES {
            upload_continued_batch(active, std::mem::take(&mut batch)).await?;
            batch_bytes = 0;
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
        let read_res = read_res.map_err(|errno| format!("reading extent {extent:?}: {errno}"))?;
        if let Some(bytes) = read_res {
            batch_bytes = batch_bytes.saturating_add(bytes.len() as u64);
            batch.push((extent, bytes));
        }
    }
    if !batch.is_empty() && !*active.stop.borrow() {
        upload_continued_batch(active, batch).await?;
    }
    Ok(())
}

async fn upload_continued_batch(
    active: &ActivePromotion,
    batch: Vec<(ExtentId, Vec<u8>)>,
) -> Result<(), String> {
    let batch_ids: Vec<ExtentId> = batch.iter().map(|(id, _)| *id).collect();
    let batch_bytes: u64 = batch.iter().map(|(_, b)| b.len() as u64).sum();
    let encrypting = active
        .writer
        .keys()
        .try_encrypting()
        .map_err(|err| format!("getting encrypting key: {err}"))?;
    let objects = {
        let mut chain = active.chain.lock().await;
        let unframed = SegmentBuilder::continued(active.commit_tag, batch, &mut chain);
        unframed.frame(encrypting)
    };
    let segment = active
        .writer
        .add_segment(objects)
        .map_err(|err| format!("staging pre-copy segment: {err}"))?;
    active
        .writer
        .upload(segment)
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

/// Promotes a quiesced ephemeral disk cell at `path` into its home bucket (`PromoteEphemeralCell`,
/// board 14975). Refuses with `EBUSY` while a VM has the cell open or a peer live migration is
/// active. Runs to completion in a detached daemon task so canceling the gRPC caller never
/// releases `_mig_guard`, `_slot`, or `_hold` while the blocking directory flip is still running
/// (review 231 finding 1173).
pub async fn promote_on(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<PromoteResult, Status> {
    let work = bucket_cell::trace::Parent::current().around(promote_inner(
        Arc::clone(daemon),
        path,
        requested_token,
    ));
    daemon
        .spawn(work)
        .await
        .map_err(|err| saying(Errno::EIO, format!("promotion task ended unexpectedly: {err}")))?
}

async fn promote_inner(
    daemon: Arc<Daemon>,
    path: PathBuf,
    requested_token: u64,
) -> Result<PromoteResult, Status> {
    let path = crate::cells::cell_dir_key(&path);
    // Serialize against migrations and deletes first (`migration::guard_delete`), then wait for
    // any closing VM writer and claim exclusive cell access (`hold_cell_alone`) before stopping
    // pre-copy. Because `precopy_round` never holds `Arc<OpenCell>` across bucket uploads and
    // releases it asynchronously via `open_cell::release` (review 231 #1174), `hold_cell_alone`
    // cannot stall behind a bucket PUT and fails fast with `EBUSY` if a VM is open without
    // disturbing the active pre-copy.
    let _mig_guard = crate::migration::guard_delete(&daemon, &path).map_err(control_errno)?;
    let _hold = crate::cells::hold_cell_alone(&daemon, &path).await.map_err(control_errno)?;
    let (_slot, active) = SlotGuard::take_over(&daemon, path.clone()).map_err(control_errno)?;

    if let Some(ref promo) = active {
        stop_active(promo).await;
    }

    let token = resolve_token(requested_token)?;
    let read_path = path.clone();
    let d_check = Arc::clone(&daemon);
    let meta =
        crate::cells::blocking(move || Ok(read_meta(&d_check, &read_path, "PromoteEphemeralCell")))
            .await
            .map_err(control_errno)??;

    // Crash recovery or idempotent lost-reply retry after `store` flipped to `ephemeral: false`
    // (review 231 finding 1176):
    if !meta.ephemeral {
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
        if meta.promoted || retire_if_noted(&daemon, meta.cell).await? {
            return Ok(PromoteResult::empty(meta.cell));
        }
        return Err(bucket_backed_refusal("PromoteEphemeralCell"));
    }

    let fs_path = path.clone();
    let d_fs = Arc::clone(&daemon);
    crate::cells::blocking(move || Ok(check_part_cache_fs(&d_fs, &fs_path)))
        .await
        .map_err(control_errno)??;

    let bucket = open_bucket(&daemon, &meta.bucket_url)?;
    let incarnation = ephemeral_incarnation(&daemon, meta.origin)?;
    let runtime = cladefs_core::bucket::runtime_on(&daemon.host)
        .map_err(|err| failure_status("opening bucket runtime", err))?;

    // Mark promote-prepared before creating the bucket Head so deleting after a failed upload
    // always knows to end any unpromoted Head (`end == 0`) and retire its clone ref.
    let mark_path = path.clone();
    let local = Arc::clone(daemon.host.local());
    crate::cells::blocking(move || {
        local_cell::mark_promote_prepared_on(&local, &mark_path).map_err(|err| {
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
    .map_err(|err| bucket_err_status(&format!("promoting {}", meta.cell), err))?;

    let (final_commit, final_capacity, stats) = match promoted {
        Promoted::AlreadyUploaded(head) => {
            // Only treat an already-uploaded bucket head as our own crash recovery if this host
            // previously crossed the durable `PROMOTING_MARKER` commit barrier (review 231 #1171).
            if !meta.promoting {
                return Err(saying(
                    Errno::EEXIST,
                    format!(
                        "cell {} is already uploaded in the bucket without a local promoting marker",
                        meta.cell
                    ),
                ));
            }
            let ring = upload::open_ephemeral_ring(
                &bucket,
                &runtime,
                meta.cell,
                meta.origin,
                &meta.promote_keys,
            )
            .await
            .map_err(|err| failure_status("unwrapping ephemeral keys", err))?;
            let recovered = bucket_cell::recovery::recover_from(
                &*bucket,
                meta.cell,
                head.origin(),
                Some(head),
                &ring,
            )
            .await
            .map_err(|err| bucket_err_status("recovering already-uploaded promoted cell", err))?;
            let capacity = recovered.state.capacity;
            (recovered.state.last_commit, capacity, Progress::default())
        }
        Promoted::Ready(_) => {
            // Reuse active pre-copy writer if it is healthy; otherwise take a fresh writer at the
            // next epoch (cleanly discarding any stopped/fenced/failed pre-copy).
            let reusable = active
                .as_ref()
                .filter(|p| p.healthy.load(Ordering::Acquire) && p.writer.stopped().is_none());
            let (writer, _fresh_hold, mut chain, commit_tag, precopied, mut stats) = match reusable
            {
                Some(promo) => {
                    let chain = *promo.chain.lock().await;
                    let precopied = promo.uploaded.lock().await.clone();
                    let stats = *promo.stats.lock().unwrap();
                    (Arc::clone(&promo.writer), None, chain, promo.commit_tag, precopied, stats)
                }
                None => {
                    let (writer, ring_hold) = upload::promote_take_writer(
                        Arc::clone(&bucket),
                        &runtime,
                        meta.cell,
                        meta.kind,
                    )
                    .await
                    .map_err(|err| {
                        failure_status(&format!("taking head for {}", meta.cell), err)
                    })?;
                    let chain = writer.chain();
                    let commit_tag = chain.tag(1);
                    (
                        Arc::new(writer),
                        Some(ring_hold),
                        chain,
                        commit_tag,
                        BTreeSet::new(),
                        Progress::default(),
                    )
                }
            };

            let ring = Arc::clone(writer.keys());
            let delta_path = path.clone();
            let local = Arc::clone(daemon.host.local());
            let mut delta = crate::cells::blocking(move || {
                let dir = HostDir::new_on(&local, &delta_path).map_err(|err| {
                    log::warn!("cladefsd: opening {} for promotion: {err:#}", delta_path.display());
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
                    log::warn!("cladefsd: extracting delta of {}: {err:#}", delta_path.display());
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

            // Partition `remaining` into segment-sized chunks. Every chunk except the last is an
            // intermediate `Continued` segment; the last chunk (even if empty) ends `commit_tag`
            // with `final_frees`, `root`, `capacity`, and `next_sequence`.
            let mut chunks: Vec<Vec<(ExtentId, u64)>> = Vec::new();
            let mut cur: Vec<(ExtentId, u64)> = Vec::new();
            let mut cur_bytes = 0u64;
            for (ext, len) in remaining {
                if cur_bytes > 0 && cur_bytes.saturating_add(len) > PROMOTE_SEGMENT_BYTES {
                    chunks.push(std::mem::take(&mut cur));
                    cur_bytes = 0;
                }
                cur_bytes = cur_bytes.saturating_add(len);
                cur.push((ext, len));
            }
            let last_chunk = cur;

            // Upload intermediate `Continued` chunks in bounded parallel batches.
            let mut in_flight: Vec<u64> = Vec::new();
            for chunk in chunks {
                let (delta_back, extents) = read_chunk_blocking(delta, chunk).await?;
                delta = delta_back;
                let chunk_extents = extents.len() as u64;
                let chunk_bytes: u64 = extents.iter().map(|(_, b)| b.len() as u64).sum();
                let objects =
                    SegmentBuilder::continued(commit_tag, extents, &mut chain).frame(&encrypting);
                let seg = writer
                    .add_segment(objects)
                    .map_err(|err| bucket_err_status("staging promotion segment", err))?;
                in_flight.push(seg);
                stats.segments += 1;
                stats.extents += chunk_extents;
                stats.bytes += chunk_bytes;
                if in_flight.len() >= local_cell::upload::IN_FLIGHT {
                    upload_segments(&writer, std::mem::take(&mut in_flight)).await?;
                }
            }

            // Read & stage the final commit-ending segment.
            let (delta_back, last_extents) = read_chunk_blocking(delta, last_chunk).await?;
            // Release all open files and the directory lock held by `delta` before flipping `dir`.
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
            let objects = SegmentBuilder::from(final_commit).close(&mut chain).frame(encrypting);
            let last_seg = writer
                .add_segment(objects)
                .map_err(|err| bucket_err_status("staging final promotion segment", err))?;
            in_flight.push(last_seg);
            stats.segments += 1;
            stats.extents += last_count;
            stats.bytes += last_bytes;

            upload_segments(&writer, in_flight).await?;

            // Freeze the local ephemeral directory (`PROMOTING_MARKER` -> `Opening::open` refuses
            // with `EBUSY`) *before* swapping `Head` in the bucket: if the daemon crashes between
            // the bucket head swap and the local `store` flip, no VM can reopen the ephemeral cell
            // and append local commits that would be lost when retry sees `AlreadyUploaded`.
            let mark_path = path.clone();
            let local = Arc::clone(daemon.host.local());
            crate::cells::blocking(move || {
                local_cell::mark_promoting_on(&local, &mark_path).map_err(|err| {
                    log::warn!("cladefsd: marking promoting on {}: {err:#}", mark_path.display());
                    Errno::EIO
                })
            })
            .await
            .map_err(control_errno)?;

            // Atomically write the initial bucket checkpoint (preserving `spent`) and swap `Head`
            // from the `u64::MAX` pre-cutover sentinel token to `token`.
            let acked = writer.acknowledge_with_checkpoint(&spent, token).await.map_err(|err| {
                bucket_err_status(&format!("acknowledging promotion of {}", meta.cell), err)
            })?;
            if acked.is_none() {
                return Err(saying(
                    Errno::EIO,
                    format!("acknowledging promotion of {} produced no head swap", meta.cell),
                ));
            }

            (Some(commit_tag), Some(capacity), stats)
        }
    };

    // Crash-safe local cell directory conversion from ephemeral to bucket-backed.
    let flip_path = path.clone();
    let local = Arc::clone(daemon.host.local());
    crate::cells::blocking(move || {
        local_cell::promote_host_dir_on(
            &local,
            &flip_path,
            final_commit,
            Some(token),
            final_capacity,
        )
        .map_err(|err| {
            log::warn!("cladefsd: flipping promoted dir {}: {err:#}", flip_path.display());
            Errno::EIO
        })
    })
    .await
    .map_err(control_errno)?;

    // Retire the ephemeral reference & journal entry now that the bucket Head + clone ref + local
    // bucket-backed directory are all durably in place.
    if meta.origin.is_some() {
        retire_if_noted(&daemon, meta.cell).await?;
    }
    spawn_mirror_if_needed(&daemon, &bucket, meta.cell, meta.origin);

    Ok(PromoteResult {
        cell: meta.cell,
        segments_uploaded: stats.segments,
        extents_uploaded: stats.extents,
        bytes_uploaded: stats.bytes,
    })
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

async fn upload_segments(writer: &Writer<RoutedBucket>, segments: Vec<u64>) -> Result<(), Status> {
    if segments.is_empty() {
        return Ok(());
    }
    futures::stream::iter(segments)
        .map(|seg| writer.upload(seg))
        .buffer_unordered(local_cell::upload::IN_FLIGHT)
        .try_collect::<()>()
        .await
        .map_err(|err| bucket_err_status("uploading promotion segments", err))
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

/// Cancels an in-progress `PrepareEphemeralPromotion` on `path` while the ephemeral cell keeps
/// running ephemerally (`AbortEphemeralPromotion`, board 14975).
pub async fn abort_on(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Status> {
    let path = crate::cells::cell_dir_key(&path);
    let active = {
        let mut entries = daemon.promotions.entries.lock().unwrap();
        match entries.get(&path) {
            Some(Entry::Active(_)) => match entries.remove(&path) {
                Some(Entry::Active(active)) => Some(active),
                _ => unreachable!(),
            },
            Some(Entry::Promoting) => return Err(control_errno(Errno::EEXIST)),
            Some(Entry::Preparing | Entry::Deleting) => return Err(control_errno(Errno::EBUSY)),
            None => None,
        }
    };
    if let Some(promo) = active {
        stop_active(&promo).await;
        return Ok(());
    }
    let check = path.clone();
    let promoting = crate::cells::blocking(move || {
        crate::cells::exists(&check.join(local_cell::PROMOTING_MARKER))
    })
    .await
    .map_err(control_errno)?;
    if promoting {
        return Err(control_errno(Errno::EEXIST));
    }
    Err(control_errno(Errno::ENOENT))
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
