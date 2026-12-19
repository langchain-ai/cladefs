// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Persistent hand-over. The manager keeps the plan until every directory
//! is installed. Only the receiver decides Accept, after syncing the whole
//! group. Install before settling: even after a crash no ordinary take can
//! open an empty cell in place of a WAL that is still being installed.

use super::{PIECE, files, status, target};
use crate::{
    Daemon, cells,
    control::{proto::CellHandover, status as errno},
    disks::{DiskPool, ManagedDisk},
    peers::{
        self,
        proto::{CellTailChunk, CheckCellHandoverRequest, MigrateFileRequest, ReadCellTailRequest},
    },
    storage::daemon_bucket_on,
};
use bucket_cell::{
    head::{
        self,
        handover::{self, Member},
    },
    layout::{CellId, Decision, Fsync},
    object_bucket::RoutedBucket,
};
use cladefs_core::Errno;
use host_fs::aio;
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tonic::Status;

mod pre_copy;
use pre_copy::{Counts, Have};
pub(crate) use pre_copy::{PreCopy, allow, cancel, pre_copy, reap};

type Group = [u8; 16];
type Sender = tokio::sync::mpsc::Sender<Result<CellTailChunk, Status>>;
pub(crate) type Tail = tokio_stream::wrappers::ReceiverStream<Result<CellTailChunk, Status>>;
// Bound even an endless stream of empty entries. At 1 MiB per full
// piece this leaves 64K entries in addition to the 64 GiB byte limit.
const MAX_PIECES: usize = 128 << 10;
const LIMIT: Duration = Duration::from_secs(30);
fn stale() -> Status {
    errno(Errno::ESTALE)
}
fn invalid() -> Status {
    errno(Errno::EINVAL)
}
fn failed(e: impl std::fmt::Display) -> Status {
    status("persistent hand-over", e)
}

#[derive(Clone, Copy)]
struct Placement {
    cell: CellId,
    source: u64,
    committed: u64,
    writer_epoch: u64,
    token: u64,
    wal: Option<[u8; 16]>,
}
struct Plan {
    live: [u8; 32],
    key: [u8; 32],
    group: Group,
    first: CellId,
    memory: Option<CellId>,
    cells: Vec<Placement>,
}

fn group(key: &[u8]) -> Group {
    *Sha256::digest(key).first_chunk().expect("fixed digest prefix")
}

impl Plan {
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn decode(req: Option<&CellHandover>) -> Result<Self, Status> {
        let req = req.ok_or_else(invalid)?;
        if req.secret.len() != 32
            || req.secret.iter().all(|&v| v == 0)
            || req.cells.len() > 64
            || !req.cells.is_sorted_by(|a, b| a.cell < b.cell)
        {
            return Err(invalid());
        }
        let key: [u8; 32] = Sha256::digest(req.encode_to_vec()).into();
        let mut cells = Vec::new();
        for c in &req.cells {
            if c.cell == 0
                || c.cell == req.source_memory_cell
                || c.source_token == 0
                || c.source_token >= c.target_token
                || (c.committed != 0 && c.writer_epoch == 0)
            {
                return Err(invalid());
            }
            let wal = if c.target_wal.is_empty() {
                None
            } else {
                let id = c.target_wal.as_slice().try_into().map_err(|_| invalid())?;
                if !bucket_cell::layout::is_valid_wal_uuid(id) {
                    return Err(invalid());
                }
                Some(id)
            };
            cells.push(Placement {
                cell: CellId { tenant: req.tenant, id: c.cell },
                source: c.source_token,
                committed: c.committed,
                writer_epoch: c.writer_epoch,
                token: c.target_token,
                wal,
            });
        }
        let first = cells.first().ok_or_else(invalid)?.cell;
        let memory = (req.source_memory_cell != 0)
            .then_some(CellId { tenant: req.tenant, id: req.source_memory_cell });
        Ok(Self { live: pre_copy::key(req), key, group: group(&key), first, memory, cells })
    }
}

fn pool(d: &Daemon) -> Result<&Arc<DiskPool>, Status> {
    d.disk_pool().ok_or_else(|| errno(Errno::ENOTSUP))
}
async fn held(b: &RoutedBucket, c: CellId) -> Result<head::Held, Status> {
    head::read(b, c).await.map_err(failed)?.into_held().map_err(failed)?.ok_or_else(stale)
}
fn bound(h: &head::Held, id: Group) -> Result<&bucket_cell::layout::Transfer, Status> {
    h.head.transfer.as_ref().filter(|t| t.group() == id).ok_or_else(stale)
}

struct LocalLog {
    committed: u64,
    has_wal: bool,
}

impl LocalLog {
    fn check(&self, m: &Placement) -> Result<(), Status> {
        // Quiesce is a lower bound on the closed log. Detach drains
        // outstanding ordered commits and relocation can advance it too.
        // The source's writer epoch fences intervening takes. The digest
        // binds the destination to the complete closed log, byte for byte.
        if self.committed < m.committed {
            return Err(Status::data_loss(format!(
                "recovered through commit {}, need quiesced commit {}",
                self.committed, m.committed
            )));
        }
        Ok(())
    }
}

async fn validate(d: &Daemon, path: &Path, c: CellId, token: u64) -> Result<LocalLog, Status> {
    let host = d.host.clone();
    let path = path.to_owned();
    host_fs::blocking_async(move || {
        let dir = local_cell::HostDir::new_on(host.local(), &path).map_err(failed)?;
        let r = local_cell::LocalCell::recover(dir).map_err(failed)?;
        let configured = cladefs_core::bucket::Host::from_host(&host).map_err(failed)?;
        if r.cell() != c
            || r.version().is_some()
            || r.token().unwrap_or(configured.token) != token
            || r.bucket().is_some_and(|url| url != configured.bucket)
            || !matches!(
                r.kind(),
                Some(bucket_cell::cell::Kind::Disk | bucket_cell::cell::Kind::Sqlite)
            )
            || local_cell::host_ephemeral(&path).map_err(failed)?
        {
            return Err(stale());
        }
        Ok(LocalLog {
            committed: r
                .last_commit_held()
                .or(r.start())
                .map_or(0, extent_frame::segment::epoch_of),
            has_wal: r.has_wal(),
        })
    })
    .await
}

pub(crate) async fn start(
    d: &Arc<Daemon>,
    req: Option<CellHandover>,
    transfer: Vec<u8>,
) -> Result<Vec<Vec<u8>>, Status> {
    let p = Plan::decode(req.as_ref())?;
    match (p.memory, transfer.as_slice()) {
        (None, []) => {}
        (None, _) | (Some(_), []) => return Err(invalid()),
        #[cfg(any(target_os = "linux", madsim))]
        (Some(memory), ticket) => {
            d.ram_exports().bind_plan(ticket, memory, p.key).map_err(errno)?
        }
        #[cfg(not(any(target_os = "linux", madsim)))]
        (Some(_), _) => return Err(errno(Errno::ENOTSUP)),
    }
    pre_copy::revoke(d, &p).await;
    peers::check_on(d, &[]).map_err(errno)?;
    let b = daemon_bucket_on(d).map_err(errno)?;
    let _preparing = target::taking(d, p.first).await;
    let mut holds = Vec::new();
    let mut members = Vec::new();
    let mut digests = Vec::new();
    for m in &p.cells {
        let path = cells::managed_cell_dir(pool(d)?, m.cell).await.map_err(errno)?;
        holds.push(cells::hold_cell_alone(d, &path).await.map_err(errno)?);
        let local = validate(d, &path, m.cell, m.source).await?;
        let source = held(&b, m.cell).await?;
        // An intervening take may have the same token, even after force-drop.
        if source.head.token != m.source
            || (m.writer_epoch != 0 && source.head.epoch != m.writer_epoch)
            || (source.head.level == Some(Fsync::Wal)) != m.wal.is_some()
            // As on ordinary reopen, never resurrect a force-dropped WAL
            // by giving its remaining local files a new volume identity.
            || (m.wal.is_some() && source.head.wal.is_none() && local.has_wal)
            || source.head.wal.is_some_and(|w| d.wal_for_path(&path).map(|v| v.id()) != Some(w))
        {
            return Err(stale());
        }
        local.check(m)?;
        let digest = walk(&path, Pass::Source).await?;
        let holder = holder(&p.key, &digest)?;
        members.push(Member { cell: m.cell, source, holder, token: m.token, wal: m.wal });
        digests.push(digest);
    }
    if members.iter().all(|m| m.source.head.transfer.is_none()) {
        handover::prepare(&*b, p.group, &members).await.map_err(failed)?;
    } else {
        // A partially prepared plan must be aborted before a new attempt.
        for m in members {
            let t = bound(&m.source, p.group)?;
            if t.decision().is_some() || t.target() != (m.holder, m.token, m.wal) {
                return Err(stale());
            }
        }
    }
    #[cfg(any(target_os = "linux", madsim))]
    if !transfer.is_empty() {
        d.ram_exports().prepared(&transfer, receipt(&p, &digests)).map_err(errno)?;
    }
    Ok(digests)
}

fn receipt(p: &Plan, digests: &[Vec<u8>]) -> [u8; 32] {
    let mut hash = Sha256::new().chain_update(b"installed").chain_update(p.key);
    for digest in digests {
        hash.update(digest);
    }
    hash.finalize().into()
}

fn holder(key: &[u8], digest: &[u8]) -> Result<u64, Status> {
    let hash = Sha256::new().chain_update(key).chain_update(digest).finalize();
    Ok(u64::from_le_bytes(hash.first_chunk().copied().ok_or_else(invalid)?))
}

pub(crate) async fn abort(d: &Arc<Daemon>, req: Option<CellHandover>) -> Result<(), Status> {
    let p = Plan::decode(req.as_ref())?;
    let b = daemon_bucket_on(d).map_err(errno)?;
    // Serialize with preparation on the source and staging on the target.
    // Every receive holds its first member until its last rename is durable.
    pre_copy::revoke(d, &p).await;
    let mut locks = Vec::new();
    for m in &p.cells {
        locks.push(target::taking(d, m.cell).await);
    }
    let anchor = held(&b, p.first).await?;
    if anchor.head.transfer.is_some() {
        handover::publish(&*b, p.first, p.group, Decision::Abort).await.map_err(failed)?;
        handover::recover(&*b, p.first, p.group).await.map_err(failed)?;
    } else {
        // A lost abort reply or a failed first prepare. Fence a conditional
        // write still on its way only on the source while the anchor cell is
        // still closed at the plan's taking; never bump the head under a
        // reopened writer or during destination cleanup.
        use bucket_cell::Bucket as _;
        for m in &p.cells {
            let h = held(&b, m.cell).await?.head;
            if h.transfer.is_some()
                || h.token != m.source
                || (m.writer_epoch != 0 && h.epoch < m.writer_epoch)
                || h.deleted()
                || h.shredded
            {
                return Err(stale());
            }
        }
        let first = p.cells.first().ok_or_else(invalid)?;
        if (first.writer_epoch == 0 || anchor.head.epoch == first.writer_epoch)
            && let Some(path) = cells::find_managed_cell(pool(d)?, p.first).await.map_err(errno)?
        {
            match cells::hold_cell_alone(d, &path).await {
                Ok(_closed) => {
                    let current = held(&b, p.first).await?;
                    if current.head.transfer.is_some() {
                        handover::publish(&*b, p.first, p.group, Decision::Abort)
                            .await
                            .map_err(failed)?;
                        handover::recover(&*b, p.first, p.group).await.map_err(failed)?;
                    } else if current.head.token != first.source
                        || (first.writer_epoch != 0 && current.head.epoch < first.writer_epoch)
                        || current.head.deleted()
                        || current.head.shredded
                    {
                        return Err(stale());
                    } else if first.writer_epoch == 0 || current.head.epoch == first.writer_epoch {
                        b.rewritable(&bucket_cell::layout::head(p.first)).await;
                        head::swap(&*b, p.first, &current, current.head.clone())
                            .await
                            .map_err(failed)?;
                    }
                }
                Err(Errno::EBUSY) => {
                    // A live writer is already open on the source cell; skip
                    // the fencing swap so we never fence it.
                }
                Err(err) => return Err(errno(err)),
            }
        }
    }
    for m in &p.cells {
        pre_copy::forget(d, m.cell, p.live).await?;
        for disk in pool(d)?.disks() {
            let stage = stage_path(disk, m.cell, p.group);
            target::drop_staged(d.host.local(), &stage).await.map_err(failed)?;
        }
    }
    Ok(())
}

// Hash the same canonical sequence at source, in transit and on disk. The
// trusted control channel conveys the expected digest separately from data.
async fn piece(
    tx: Option<(&Sender, &Have)>,
    hash: &mut Sha256,
    mut msg: MigrateFileRequest,
) -> Result<(), Status> {
    hash.update(msg.encode_length_delimited_to_vec());
    if let Some((tx, have)) = tx {
        let reused = if have.matches(&msg) {
            let n = msg.bytes.len() as u32;
            msg.bytes = Vec::new();
            n
        } else {
            0
        };
        tx.send(Ok(CellTailChunk { piece: Some(msg), reused, ..Default::default() }))
            .await
            .map_err(|_| stale())?;
    }
    Ok(())
}

enum Pass<'a> {
    Source,
    Send(&'a Sender, &'a Have),
    Staged,
}

async fn walk(root: &Path, pass: Pass<'_>) -> Result<Vec<u8>, Status> {
    let tx = match pass {
        Pass::Send(tx, have) => Some((tx, have)),
        _ => None,
    };
    let mut hash = Sha256::new();
    let live = tx.is_some_and(|(_, have)| have.live);
    if matches!(pass, Pass::Staged) {
        for name in [super::MARKER, super::MARKER_STAGED, "store.deleted"] {
            if aio::exists(root.join(name)).await.map_err(failed)? {
                return Err(Status::data_loss("reserved control file in staged cell"));
            }
        }
    }
    let (directories, documents) = super::list_cell(root, live).await.map_err(failed)?;
    for dir in directories {
        piece(tx, &mut hash, MigrateFileRequest { path: format!("{dir}/"), ..Default::default() })
            .await?;
    }
    for (path, len) in documents {
        // Include all staged files in the final check, even ones a correct
        // sender would never send.
        if !matches!(pass, Pass::Staged) && local_cell::disposable_on_handover(&path) {
            continue;
        }
        let full = root.join(&path);
        let f = match aio::File::open(&full).await {
            Err(e) if live && e.kind() == std::io::ErrorKind::NotFound => continue,
            result => result.map_err(failed)?,
        };
        bucket_cell::direct::aio::bypass(&f, &full).await.map_err(failed)?;
        let mut offset = 0;
        loop {
            let n = (len - offset).min(PIECE as u64);
            let mut bytes = vec![0; n as usize];
            if n != 0 {
                bucket_cell::direct::aio::read_at(&f, &mut bytes, offset).await.map_err(failed)?;
            }
            piece(
                tx,
                &mut hash,
                MigrateFileRequest { path: path.clone(), len, offset, bytes, ..Default::default() },
            )
            .await?;
            offset += n;
            if offset == len {
                break;
            }
        }
    }
    Ok(hash.finalize().to_vec())
}

pub(crate) async fn read(d: &Arc<Daemon>, req: ReadCellTailRequest) -> Result<Tail, Status> {
    if req.secret.len() != 32 || req.cell == 0 {
        return Err(invalid());
    }
    let cell = CellId { tenant: req.tenant, id: req.cell };
    let path = cells::managed_cell_dir(pool(d)?, cell).await.map_err(errno)?;
    let have = Have::decode(&req.have, req.live)?;
    let b = daemon_bucket_on(d).map_err(errno)?;
    let mut revoked = None;
    let hold = if req.live {
        let (token, epoch, mut stop) = pre_copy::authorized(d, cell, &req.secret)?;
        let acquire = async {
            let h = held(&b, cell).await?.head;
            if h.token != token
                || h.epoch != epoch
                || h.transfer.is_some()
                || h.deleted()
                || h.shredded
            {
                return Err(stale());
            }
            cells::pre_copy_hold(d, &path, cell, token, epoch).await.map_err(errno)
        };
        let live = tokio::select! {
            biased;
            _ = stop.changed() => return Err(stale()),
            result = acquire => result?,
        };
        revoked = Some(stop);
        (Some(live), None)
    } else {
        let closed = cells::hold_cell_alone(d, &path).await.map_err(errno)?;
        let h = held(&b, cell).await?;
        bound(&h, group(&req.secret))?;
        validate(d, &path, cell, h.head.token).await?;
        (None, Some(closed))
    };
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let versions = peers::formats_for_host(&d.host);
    let tracked = d.peers_work.track();
    drop(d.spawn(async move {
        // Drop the cell hold before notifying revoke that the reader is gone.
        let mut revoked = revoked;
        let (_hold, _tracked) = (hold, tracked);
        let send = async {
            tx.send(Ok(CellTailChunk { versions: Some(versions), ..Default::default() }))
                .await
                .map_err(|_| stale())?;
            let digest = walk(&path, Pass::Send(&tx, &have)).await?;
            tx.send(Ok(CellTailChunk { digest, ..Default::default() })).await.map_err(|_| stale())
        };
        let limit = if req.live { Duration::from_secs(300) } else { LIMIT };
        let result = tokio::select! {
            biased;
            _ = async { if let Some(stop) = &mut revoked { stop.changed().await } else { std::future::pending().await } } => return,
            result = tokio::time::timeout(limit, send) => result,
        };
        if let Ok(Err(err)) = result {
            // A cancelled receiver has no one left to notify.
            let _ = tx.try_send(Err(err));
        }
    }));
    Ok(tokio_stream::wrappers::ReceiverStream::new(rx))
}

struct Install {
    disk: Arc<ManagedDisk>,
    placement: Placement,
    stage: PathBuf,
    path: PathBuf,
}

fn stage_path(disk: &ManagedDisk, cell: CellId, group: Group) -> PathBuf {
    let name = format!(".handover-{:032x}-{:016x}", u128::from_le_bytes(group), cell.id);
    DiskPool::cell_path(disk, cell).with_file_name(name)
}

impl Install {
    async fn locate(d: &Daemon, m: Placement, p: &Plan) -> Result<Self, Status> {
        let pool = pool(d)?;
        let at = |disk: &Arc<ManagedDisk>| {
            let path = DiskPool::cell_path(disk, m.cell);
            let stage = stage_path(disk, m.cell, p.group);
            Self { disk: disk.clone(), placement: m, stage, path }
        };
        let scratch = pre_copy::scratch(d, m.cell, p.live);
        let mut selected = None;
        for disk in pool.disks() {
            let candidate = at(disk);
            let committed = aio::exists(&candidate.stage).await.map_err(failed)?
                || aio::exists(&candidate.path).await.map_err(failed)?;
            let staged =
                scratch.as_ref().is_some_and(|tmp| tmp.parent() == candidate.path.parent());
            if staged && !committed && !disk.accepts_new_cells() {
                return Err(Status::resource_exhausted("live copy disk no longer takes cells"));
            }
            if committed || staged {
                if selected.is_some() {
                    return Err(stale());
                }
                selected = Some(candidate);
            }
        }
        let out = match selected {
            Some(out) => out,
            None => match m.wal {
                None => at(&pool.pick_disk().map_err(errno)?),
                Some(w) => at(pool
                    .disks()
                    .iter()
                    .find(|disk| {
                        disk.accepts_new_cells()
                            && d.disk_wal(&disk.id).is_some_and(|v| v.id() == w)
                    })
                    .ok_or_else(stale)?),
            },
        };
        if m.wal.is_some_and(|w| d.wal_for_path(&out.path).map(|v| v.id()) != Some(w)) {
            return Err(stale());
        }
        Ok(out)
    }

    async fn prepare(
        &self,
        d: &Daemon,
        p: &Plan,
        peer: &str,
        expected: &[u8],
    ) -> Result<Counts, Status> {
        let mut counts = Counts::default();
        let m = self.placement;
        if aio::exists(&self.path).await.map_err(failed)? {
            return Err(errno(Errno::EEXIST));
        }
        if aio::exists(&self.stage).await.map_err(failed)? {
            // A retry after a lost response may find a previous staging
            // attempt. A valid store description says nothing about its WAL.
            if walk(&self.stage, Pass::Staged).await? != expected {
                return Err(Status::data_loss("staged cell differs from source"));
            }
        } else {
            let tmp = match pre_copy::scratch(d, m.cell, p.live) {
                Some(tmp) => tmp,
                None => {
                    let tmp = host_fs::blocking_async(|| {
                        DiskPool::staging_path(&self.disk, m.cell.tenant)
                    })
                    .await
                    .map_err(errno)?;
                    aio::create_dir(&tmp).await.map_err(failed)?;
                    tmp
                }
            };
            let result = tokio::time::timeout(LIMIT, self.pull(d, p, peer, Some(expected), &tmp))
                .await
                .map_err(|_| Status::deadline_exceeded("staging cell tail"))
                .and_then(std::convert::identity);
            if result.is_err() {
                if pre_copy::scratch(d, m.cell, p.live).is_some() {
                    pre_copy::forget(d, m.cell, p.live).await?;
                } else {
                    pre_copy::discard(d, &tmp).await?;
                }
            }
            counts = result?;
            aio::rename(&tmp, &self.stage).await.map_err(failed)?;
            pre_copy::forget(d, m.cell, p.live).await?;
        }
        aio::sync_dir(self.stage.parent().ok_or_else(invalid)?).await.map_err(failed)?;
        let local = validate(d, &self.stage, m.cell, m.source).await?;
        local.check(&m)?;
        Ok(counts)
    }

    async fn pull(
        &self,
        d: &Daemon,
        p: &Plan,
        peer: &str,
        expected: Option<&[u8]>,
        tmp: &Path,
    ) -> Result<Counts, Status> {
        use local_cell::{Dir as _, File as _};
        let m = self.placement;
        let (mut client, _channel) = super::client(d, peer).map_err(errno)?;
        let mut stream = super::within(
            LIMIT,
            client.read_cell_tail(ReadCellTailRequest {
                tenant: m.cell.tenant,
                cell: m.cell.id,
                site: peers::site_on(d).to_owned(),
                secret: if expected.is_some() { p.key } else { p.live }.to_vec(),
                live: expected.is_none(),
                have: pre_copy::hints(d, m.cell, p.live),
            }),
        )
        .await?;
        let first = stream.message().await?.ok_or_else(stale)?;
        peers::check_migration_formats(m.cell.id, first.versions)?;
        let dir = host_fs::blocking_async(|| local_cell::HostDir::new_on(d.host.local(), tmp))
            .await
            .map_err(failed)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut counts = Counts::default();
        let mut hash = Sha256::new();
        let mut pieces = 0..MAX_PIECES;
        loop {
            let chunk = stream.message().await?.ok_or_else(stale)?;
            let Some(msg) = chunk.piece else {
                if chunk.digest.len() != 32
                    || chunk.reused != 0
                    || expected.is_some_and(|digest| chunk.digest != digest)
                    || (counts.reused == 0 && chunk.digest != hash.finalize().as_slice())
                    || stream.message().await?.is_some()
                {
                    return Err(Status::data_loss("cell tail digest mismatch"));
                }
                break;
            };
            if pieces.next().is_none()
                || msg.path.len() > 512
                || msg.path.split('/').count() > 8
                || msg.migration != 0
                || !msg.holes.is_empty()
            {
                return Err(invalid());
            }
            if counts.reused == 0 && chunk.reused == 0 {
                hash.update(msg.encode_length_delimited_to_vec());
            }
            seen.insert(msg.path.clone());
            let n = pre_copy::piece_len(&msg, chunk.reused)?;
            counts.reused += u64::from(chunk.reused);
            counts.sent += msg.bytes.len() as u64;
            host_fs::blocking_async(|| {
                let last = !msg.path.ends_with('/') && msg.offset.checked_add(n) == Some(msg.len);
                let name = msg.path.clone();
                // A reference needs no write, except to reconcile a file's length
                // on its first piece. Never take its bytes on trust: the closed
                // manifest below covers the actual reconstructed files.
                if chunk.reused == 0 || msg.offset == 0 {
                    target::write(&dir, msg)?;
                }
                if last {
                    dir.open(&name, false).map_err(failed)?.sync().map_err(failed)?;
                }
                Ok::<_, Status>(())
            })
            .await?;
        }
        pre_copy::prune(&dir, &seen).await?;
        drop(dir);
        if let Some(expected) = expected {
            if walk(tmp, Pass::Staged).await? != expected {
                return Err(Status::data_loss("staged cell differs from source"));
            }
            target::sync_tree(tmp).await.map_err(failed)?;
        } else {
            pre_copy::index(d, m.cell, tmp).await?;
        }
        Ok(counts)
    }

    async fn install(&self, d: &Daemon) -> Result<(), Status> {
        let m = self.placement;
        if aio::exists(&self.stage).await.map_err(failed)? {
            if aio::exists(&self.path).await.map_err(failed)? {
                return Err(stale());
            }
            // Keep the source digest reproducible up to the decision. The
            // atomic store replacement can be replayed after any crash.
            host_fs::blocking_async(|| {
                local_cell::place_host_local_on(d.host.local(), &self.stage, m.token, false)
            })
            .await
            .map_err(failed)?;
            validate(d, &self.stage, m.cell, m.token).await?;
            aio::rename(&self.stage, &self.path).await.map_err(failed)?;
        }
        validate(d, &self.path, m.cell, m.token).await?;
        aio::sync_dir(self.path.parent().ok_or_else(invalid)?).await.map_err(failed)?;
        pool(d)?.register_cell(m.cell, self.path.clone());
        Ok(())
    }
}

pub(crate) async fn receive(
    d: &Arc<Daemon>,
    req: Option<CellHandover>,
    peer: String,
    digests: Vec<Vec<u8>>,
) -> Result<(Vec<u8>, u64, u64), Status> {
    let p = Plan::decode(req.as_ref())?;
    if digests.len() != p.cells.len() || digests.iter().any(|v| v.len() != 32) {
        return Err(invalid());
    }
    peers::check_on(d, std::slice::from_ref(&peer)).map_err(errno)?;
    let daemon = d.clone();
    let installed = receipt(&p, &digests);
    let n = target::to_the_end(d, async move { accept(&daemon, p, &peer, digests).await }).await?;
    Ok((installed.to_vec(), n.sent, n.reused))
}

async fn accept(
    d: &Arc<Daemon>,
    p: Plan,
    peer: &str,
    digests: Vec<Vec<u8>>,
) -> Result<Counts, Status> {
    let mut counts = Counts::default();
    let b = daemon_bucket_on(d).map_err(errno)?;
    let mut guards = Vec::new();
    let mut installs = Vec::new();
    for m in &p.cells {
        let taking = target::taking(d, m.cell).await;
        let reservation = pool(d)?.reserve_cell(m.cell).map_err(errno)?;
        let install = Install::locate(d, *m, &p).await?;
        let hold = cells::hold_cell_alone(d, &install.path).await.map_err(errno)?;
        guards.push((taking, reservation, hold));
        installs.push(install);
    }
    let anchor = held(&b, p.first).await?;
    let decision = if anchor.head.transfer.is_none() {
        // A lost final response. Do not treat an unrelated later take as this decision.
        for (i, digest) in installs.iter().zip(&digests) {
            let m = i.placement;
            if settled(&b, m).await? != holder(&p.key, digest)? {
                return Err(stale());
            }
            validate(d, &i.path, m.cell, m.token).await?;
        }
        return Ok(counts);
    } else {
        bound(&anchor, p.group)?.decision()
    };
    if decision == Some(Decision::Abort) {
        return Err(stale());
    }
    for (i, digest) in installs.iter().zip(&digests) {
        let m = i.placement;
        let h = held(&b, m.cell).await?;
        let owner = holder(&p.key, digest)?;
        if decision.is_some() && h.head.transfer.is_none() {
            // A previous attempt settled a prefix of the followers.
            if settled(&b, m).await? != owner {
                return Err(stale());
            }
        } else if bound(&h, p.group)?.target() != (owner, m.token, m.wal) {
            return Err(stale());
        }
        if decision.is_none() {
            counts.add(i.prepare(d, &p, peer, digest).await?);
        }
    }
    if decision.is_none() {
        if installs.iter().any(|i| !i.disk.accepts_new_cells()) {
            return Err(Status::resource_exhausted("hand-over disk no longer takes cells"));
        }
        handover::publish(&*b, p.first, p.group, Decision::Accept).await.map_err(failed)?;
    }
    #[cfg(madsim)]
    if *d.migrations.fault.lock().unwrap() == Some(super::TargetFault::AfterAccept) {
        return Err(Status::unavailable("interrupted after acceptance"));
    }
    for i in installs {
        i.install(d).await?;
    }
    handover::recover(&*b, p.first, p.group).await.map_err(failed)?;
    Ok(counts)
}

async fn settled(b: &RoutedBucket, m: Placement) -> Result<u64, Status> {
    let h = held(b, m.cell).await?.head;
    if h.transfer.is_some()
        || h.deleted()
        || h.shredded
        || h.token != m.token
        || h.wal.is_some_and(|w| Some(w) != m.wal)
        || (h.level == Some(Fsync::Wal)) != m.wal.is_some()
    {
        return Err(stale());
    }
    Ok(h.holder)
}

pub(crate) async fn check(d: &Arc<Daemon>, req: CheckCellHandoverRequest) -> Result<(), Status> {
    let cell = CellId { tenant: req.tenant, id: req.cell };
    let path = cells::managed_cell_dir(pool(d)?, cell).await.map_err(errno)?;
    #[cfg(any(target_os = "linux", madsim))]
    if !d.ram_exports().received(&req.receiver, cell.tenant) {
        return Err(Status::failed_precondition("receiver is no longer live"));
    }
    #[cfg(not(any(target_os = "linux", madsim)))]
    if !req.receiver.is_empty() {
        return Err(stale());
    }
    // The bucket reservation settled before the first open. StatCell
    // needs that opening's first state, even for an idle SQLite cell.
    // Check the installed placement directly, also when a VM has it open.
    host_fs::blocking_async(|| {
        if local_cell::host_cell(&path).map_err(failed)? != cell
            || local_cell::host_token(&path).map_err(failed)? != Some(req.token)
            || local_cell::host_ephemeral(&path).map_err(failed)?
            || local_cell::deleting_host(&path).map_err(failed)?
        {
            return Err(stale());
        }
        Ok(())
    })
    .await
}

#[cfg(any(target_os = "linux", madsim))]
pub(crate) async fn confirmed(
    d: &Arc<Daemon>,
    req: &CellHandover,
    peer: &str,
    receiver: &[u8],
) -> Result<(), Status> {
    let p = Plan::decode(Some(req))?;
    let b = daemon_bucket_on(d).map_err(errno)?;
    let (mut client, _channel) = super::client(d, peer).map_err(errno)?;
    for m in p.cells {
        settled(&b, m).await?;
        super::within(
            LIMIT,
            client.check_cell_handover(CheckCellHandoverRequest {
                site: peers::site_on(d).to_owned(),
                tenant: m.cell.tenant,
                cell: m.cell.id,
                token: m.token,
                receiver: receiver.to_vec(),
            }),
        )
        .await?;
    }
    Ok(())
}

/// Keep a real peer stream open without consuming its first message.
/// The one-slot channel must unblock on revocation even if no one reads.
#[cfg(madsim)]
pub async fn stalled_pre_copy(
    d: &Arc<Daemon>,
    plan: CellHandover,
) -> Result<impl Fn() -> bool + Send + use<>, Status> {
    let p = Plan::decode(Some(&plan))?;
    let stream = read(
        d,
        ReadCellTailRequest {
            live: true,
            tenant: p.first.tenant,
            cell: p.first.id,
            secret: p.live.to_vec(),
            site: peers::site_on(d).to_owned(),
            have: vec![],
        },
    )
    .await?
    .into_inner();
    Ok(move || stream.is_closed())
}
