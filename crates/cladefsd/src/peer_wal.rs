// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Distributed Peer WAL (`f = 1`, `storage` v12 / `bucket layout` v44, `docs/design/peer-wal.md`):
//! - gRPC server handlers (`PeerWalStream`, `PeerWalCheck`, `PeerWalFenceAndRead`, `PeerWalDrop`)
//!   backed by [`local_cell::peer_wal::PeerWalStore`].
//! - [`GrpcPeerWalClient`] and [`GrpcPeerWalStream`] implementing `local_cell::peer_wal` over the
//!   daemon's pooled mTLS HTTP/2 peer channels (`crate::peers`).
//! - Background orphan self-drainer (`spawn_orphan_drainer`) ensuring a crashed writer's replica
//!   on this backup peer is uploaded to object storage and cleaned up even if no replacement host
//!   takes the cell immediately (and immediately upon `SIGTERM` controlled shutdown).

use crate::Daemon;
use crate::peers::{self, proto};
use bucket_cell::layout::{CellId, WalPeer, is_valid_wal_uuid};
use cladefs_core::bucket::peers::{Region, admits_site};
use futures::future::BoxFuture;
use local_cell::peer_wal::{
    DrainReceiver, MAX_RECOVERY_BYTES, MAX_RECOVERY_RECORDS, PeerWalClient, PeerWalError,
    PeerWalStore, PeerWalStream, ReplicaRecord, drain_channel,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response, Status, Streaming};

/// Server-to-client stream type for `PeerWalStream`.
pub(crate) type PeerWalServerStream = ReceiverStream<Result<proto::PeerWalServerMsg, Status>>;
/// Server-to-client stream type for `PeerWalFenceAndRead`.
pub(crate) type PeerWalChunkStream = ReceiverStream<Result<proto::PeerWalRecordChunk, Status>>;

/// How long an abruptly disconnected replica waits before orphan self-drain checks `<C>head`
/// during normal operation: long enough that transient network blips or failover uploads never
/// fence a live writer (review #1540 #6489).
const ORPHAN_GRACE: Duration = Duration::from_secs(60);
/// Minimum disconnect grace enforced during `SIGTERM` controlled backup drain so a live writer
/// briefly reconnecting or finishing a handoff is not fenced immediately (review #1540 #6489).
const DRAIN_ORPHAN_GRACE: Duration = Duration::from_secs(2);
/// Poll interval for the background orphan self-drainer between wakeups.
const ORPHAN_POLL: Duration = Duration::from_secs(2);
/// Outbound channel capacity per active `PeerWalStream`.
const STREAM_CHANNEL_CAP: usize = 64;
/// Unary Peer WAL RPC deadline (`Check`, `Drop`).
const UNARY_DEADLINE: Duration = Duration::from_secs(5);
/// Handshake deadline for `PeerWalStream` open + `Opened` response so a stalled backup disk
/// cannot hang a writer's `fsync` or daemon drain (review #1540 #6491).
const OPEN_DEADLINE: Duration = Duration::from_secs(5);
/// Recovery `FenceAndRead` deadline (streaming up to several MiB of un-uploaded tail).
const RECOVERY_DEADLINE: Duration = Duration::from_secs(30);

fn check_admission(
    own: (Option<Region>, &str, &str),
    site: &str,
    bucket: &str,
    home: u32,
    root: u64,
) -> Result<(), Status> {
    peers::check_site(site).map_err(Status::invalid_argument)?;
    let home = u16::try_from(home)
        .map_err(|_| Status::invalid_argument(format!("home {home}: past a u16")))?;
    let theirs = (root != 0).then_some(Region { home, root });
    admits_site(own, (theirs, bucket, site)).map_err(Status::failed_precondition)
}

fn parse_cell(tenant: u64, cell: u64) -> Result<CellId, Status> {
    if cell == 0 {
        return Err(Status::invalid_argument("cell id must be non-zero"));
    }
    Ok(CellId { tenant, id: cell })
}

fn parse_incarnation(bytes: &[u8]) -> Result<[u8; 16], Status> {
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|_| Status::invalid_argument(format!("incarnation len {} != 16", bytes.len())))?;
    if !is_valid_wal_uuid(arr) {
        return Err(Status::invalid_argument("incarnation is not a valid RFC 9562 UUIDv7"));
    }
    Ok(arr)
}

fn peer_wal_err_to_status(err: PeerWalError) -> Status {
    match err {
        PeerWalError::Draining => Status::unavailable("peer_wal: draining"),
        PeerWalError::Fenced { writer_epoch, promised_epoch } => Status::failed_precondition(
            format!("peer_wal: fenced writer_epoch={writer_epoch} promised={promised_epoch}"),
        ),
        PeerWalError::EpochConflict { existing_epoch } => Status::failed_precondition(format!(
            "peer_wal: epoch_conflict existing={existing_epoch}"
        )),
        PeerWalError::WrongIncarnation => {
            Status::failed_precondition("peer_wal: wrong_incarnation")
        }
        PeerWalError::NotOpen { cell, writer_epoch } => Status::failed_precondition(format!(
            "peer_wal: not_open cell={cell} epoch={writer_epoch}"
        )),
        PeerWalError::ResourceExhausted => Status::resource_exhausted("peer_wal: disk full"),
        PeerWalError::Invalid(msg) => Status::invalid_argument(msg),
        PeerWalError::Io(msg) => Status::internal(msg),
        PeerWalError::Unavailable(msg) => Status::unavailable(msg),
    }
}

fn status_to_peer_wal_err(status: Status) -> PeerWalError {
    let msg = status.message();
    match status.code() {
        Code::Unavailable if msg.contains("draining") => PeerWalError::Draining,
        Code::ResourceExhausted => PeerWalError::ResourceExhausted,
        Code::InvalidArgument => PeerWalError::Invalid(msg.to_owned()),
        Code::FailedPrecondition if msg.contains("wrong_incarnation") => {
            PeerWalError::WrongIncarnation
        }
        Code::FailedPrecondition if msg.contains("fenced") => {
            PeerWalError::Fenced { writer_epoch: 0, promised_epoch: 0 }
        }
        Code::FailedPrecondition if msg.contains("epoch_conflict") => {
            PeerWalError::EpochConflict { existing_epoch: 0 }
        }
        _ => PeerWalError::Unavailable(format!("{}: {msg}", status.code())),
    }
}

fn proto_to_record(
    commit_seq: u64,
    segment: u64,
    log_header: Vec<u8>,
    framed_record: Vec<u8>,
    own_extents: Vec<proto::PeerWalOwnExtent>,
) -> Result<ReplicaRecord, Status> {
    let own_extents = own_extents.into_iter().map(|e| (e.sequence, e.framed_bytes)).collect();
    let rec = ReplicaRecord {
        commit_seq,
        segment,
        log_header,
        framed_record,
        own_extents,
        completes_commit: true,
    };
    rec.check_bounds().map_err(peer_wal_err_to_status)?;
    Ok(rec)
}

fn record_to_append(record: &ReplicaRecord) -> proto::PeerWalAppend {
    proto::PeerWalAppend {
        commit_seq: record.commit_seq,
        segment: record.segment,
        log_header: record.log_header.clone(),
        framed_record: record.framed_record.clone(),
        own_extents: record
            .own_extents
            .iter()
            .map(|(seq, bytes)| proto::PeerWalOwnExtent {
                sequence: *seq,
                framed_bytes: bytes.clone(),
            })
            .collect(),
    }
}

fn record_to_chunk(record: ReplicaRecord) -> proto::PeerWalRecordChunk {
    proto::PeerWalRecordChunk {
        commit_seq: record.commit_seq,
        segment: record.segment,
        log_header: record.log_header,
        framed_record: record.framed_record,
        own_extents: record
            .own_extents
            .into_iter()
            .map(|(sequence, framed_bytes)| proto::PeerWalOwnExtent { sequence, framed_bytes })
            .collect(),
    }
}

/// Serves a bidirectional `PeerWalStream` session on this backup peer.
pub(crate) async fn serve_stream(
    daemon: Arc<Daemon>,
    own_bucket: String,
    own_region: Option<Region>,
    own_site: String,
    request: Request<Streaming<proto::PeerWalClientMsg>>,
) -> Result<Response<PeerWalServerStream>, Status> {
    let store = daemon
        .peer_wal_store()
        .cloned()
        .ok_or_else(|| Status::unavailable("peer WAL store is not enabled on this host"))?;
    let mut inbound = request.into_inner();
    let first = inbound
        .next()
        .await
        .ok_or_else(|| Status::invalid_argument("peer WAL stream closed before Open"))??;
    let Some(proto::peer_wal_client_msg::Body::Open(open)) = first.body else {
        return Err(Status::invalid_argument("first PeerWalStream message must be Open"));
    };
    check_admission(
        (own_region, &own_bucket, &own_site),
        &open.site,
        &open.bucket,
        open.home,
        open.root,
    )?;
    let cell = parse_cell(open.tenant, open.cell)?;
    let writer_epoch = open.writer_epoch;
    let drain_rx = store
        .open_replica(cell, writer_epoch, open.base_commit)
        .await
        .map_err(peer_wal_err_to_status)?;
    let incarnation = store.incarnation();

    let (tx, rx) = mpsc::channel::<Result<proto::PeerWalServerMsg, Status>>(STREAM_CHANNEL_CAP);
    let opened = proto::PeerWalServerMsg {
        body: Some(proto::peer_wal_server_msg::Body::Opened(proto::PeerWalOpened {
            incarnation: incarnation.to_vec(),
            site: own_site,
        })),
    };
    if tx.send(Ok(opened)).await.is_err() {
        store.mark_stream_disconnected(cell, writer_epoch);
        return Ok(Response::new(ReceiverStream::new(rx)));
    }

    let task = async move {
        let mut dropped_cleanly = false;
        let mut drain_sent = false;
        loop {
            tokio::select! {
                biased;
                draining = drain_rx.wait_draining(), if !drain_sent => {
                    drain_sent = true;
                    if draining {
                        let msg = proto::PeerWalServerMsg {
                            body: Some(proto::peer_wal_server_msg::Body::DrainRequested(
                                proto::PeerWalDrainRequested {},
                            )),
                        };
                        if tx.send(Ok(msg)).await.is_err() {
                            break;
                        }
                    }
                }
                next = inbound.next() => {
                    let Some(item) = next else {
                        break;
                    };
                    let msg = match item {
                        Ok(msg) => msg,
                        Err(err) => {
                            // Stream is terminating; ignore send error if peer already disconnected.
                            let _ = tx.send(Err(err)).await;
                            break;
                        }
                    };
                    match msg.body {
                        Some(proto::peer_wal_client_msg::Body::Append(app)) => {
                            let commit_seq = app.commit_seq;
                            let rec = match proto_to_record(
                                app.commit_seq,
                                app.segment,
                                app.log_header,
                                app.framed_record,
                                app.own_extents,
                            ) {
                                Ok(rec) => rec,
                                Err(status) => {
                                    // Stream is terminating; ignore send error if peer disconnected.
                                    let _ = tx.send(Err(status)).await;
                                    break;
                                }
                            };
                            if let Err(err) =
                                store.append(cell, incarnation, writer_epoch, &rec).await
                            {
                                // Stream is terminating; ignore send error if peer disconnected.
                                let _ = tx.send(Err(peer_wal_err_to_status(err))).await;
                                break;
                            }
                            if bucket_cell::buggify!(0.15) {
                                bucket_cell::buggify::hold(Duration::from_millis(200)).await;
                            }
                            let ack = proto::PeerWalServerMsg {
                                body: Some(proto::peer_wal_server_msg::Body::Ack(
                                    proto::PeerWalAck { commit_seq },
                                )),
                            };
                            if tx.send(Ok(ack)).await.is_err() {
                                break;
                            }
                        }
                        Some(proto::peer_wal_client_msg::Body::Trim(trim)) => {
                            if let Err(err) = store
                                .trim(cell, incarnation, writer_epoch, trim.through_segment)
                                .await
                            {
                                // Stream is terminating; ignore send error if peer disconnected.
                                let _ = tx.send(Err(peer_wal_err_to_status(err))).await;
                                break;
                            }
                        }
                        Some(proto::peer_wal_client_msg::Body::Drop(_)) => {
                            dropped_cleanly = true;
                            // Best-effort cleanup; if already dropped or fenced, store is clean.
                            let _ = store.drop_replica(cell, incarnation, writer_epoch).await;
                            break;
                        }
                        Some(proto::peer_wal_client_msg::Body::Open(_)) | None => {
                            // Stream is terminating; ignore send error if peer disconnected.
                            let _ = tx
                                .send(Err(Status::invalid_argument("unexpected PeerWalClientMsg")))
                                .await;
                            break;
                        }
                    }
                }
            }
        }
        if !dropped_cleanly {
            store.mark_stream_disconnected(cell, writer_epoch);
        }
    };
    drop(tokio::spawn(task));
    Ok(Response::new(ReceiverStream::new(rx)))
}

/// Serves `PeerWalCheck` (`check_peer_before_take` preflight).
pub(crate) async fn serve_check(
    daemon: &Daemon,
    own_bucket: &str,
    own_region: Option<Region>,
    own_site: &str,
    request: Request<proto::PeerWalCheckRequest>,
) -> Result<Response<proto::PeerWalCheckResponse>, Status> {
    let req = request.into_inner();
    check_admission(
        (own_region, own_bucket, own_site),
        &req.site,
        &req.bucket,
        req.home,
        req.root,
    )?;
    let _cell = parse_cell(req.tenant, req.cell)?;
    let expected = parse_incarnation(&req.expected_incarnation)?;
    let store = daemon
        .peer_wal_store()
        .ok_or_else(|| Status::unavailable("peer WAL store is not enabled on this host"))?;
    let matches = store.check_incarnation(expected);
    Ok(Response::new(proto::PeerWalCheckResponse { matches }))
}

/// Serves `PeerWalFenceAndRead` (`fence_before_read` recovery).
pub(crate) async fn serve_fence_and_read(
    daemon: &Daemon,
    own_bucket: &str,
    own_region: Option<Region>,
    own_site: &str,
    request: Request<proto::PeerWalFenceAndReadRequest>,
) -> Result<Response<PeerWalChunkStream>, Status> {
    let req = request.into_inner();
    check_admission(
        (own_region, own_bucket, own_site),
        &req.site,
        &req.bucket,
        req.home,
        req.root,
    )?;
    let cell = parse_cell(req.tenant, req.cell)?;
    if req.new_epoch == 0 {
        return Err(Status::invalid_argument("new_epoch must be non-zero"));
    }
    let expected = parse_incarnation(&req.expected_incarnation)?;
    let store = daemon
        .peer_wal_store()
        .cloned()
        .ok_or_else(|| Status::unavailable("peer WAL store is not enabled on this host"))?;
    let records = store
        .fence_and_read(cell, req.new_epoch, expected)
        .await
        .map_err(peer_wal_err_to_status)?;
    let (tx, rx) = mpsc::channel::<Result<proto::PeerWalRecordChunk, Status>>(STREAM_CHANNEL_CAP);
    drop(tokio::spawn(async move {
        for rec in records {
            if tx.send(Ok(record_to_chunk(rec))).await.is_err() {
                break;
            }
        }
    }));
    Ok(Response::new(ReceiverStream::new(rx)))
}

/// Serves `PeerWalDrop` (explicit post-CAS cleanup).
pub(crate) async fn serve_drop(
    daemon: &Daemon,
    own_bucket: &str,
    own_region: Option<Region>,
    own_site: &str,
    request: Request<proto::PeerWalDropRequest>,
) -> Result<Response<proto::PeerWalDropResponse>, Status> {
    let req = request.into_inner();
    check_admission(
        (own_region, own_bucket, own_site),
        &req.site,
        &req.bucket,
        req.home,
        req.root,
    )?;
    let cell = parse_cell(req.tenant, req.cell)?;
    let expected = parse_incarnation(&req.expected_incarnation)?;
    let store = daemon
        .peer_wal_store()
        .ok_or_else(|| Status::unavailable("peer WAL store is not enabled on this host"))?;
    store.drop_replica(cell, expected, req.writer_epoch).await.map_err(peer_wal_err_to_status)?;
    Ok(Response::new(proto::PeerWalDropResponse {}))
}

/// Live gRPC stream handle implementing [`PeerWalStream`].
struct GrpcPeerWalStream {
    peer: WalPeer,
    tx: mpsc::Sender<proto::PeerWalClientMsg>,
    pending_acks: Arc<Mutex<VecDeque<(u64, oneshot::Sender<Result<(), PeerWalError>>)>>>,
    drain_rx: DrainReceiver,
}

impl PeerWalStream for GrpcPeerWalStream {
    fn peer(&self) -> &WalPeer {
        &self.peer
    }

    fn append(&self, record: Arc<ReplicaRecord>) -> BoxFuture<'static, Result<(), PeerWalError>> {
        let tx = self.tx.clone();
        let pending = Arc::clone(&self.pending_acks);
        let commit_seq = record.commit_seq;
        let msg = proto::PeerWalClientMsg {
            body: Some(proto::peer_wal_client_msg::Body::Append(record_to_append(&record))),
        };
        Box::pin(async move {
            let (ack_tx, ack_rx) = oneshot::channel();
            {
                let mut q = pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                q.push_back((commit_seq, ack_tx));
            }
            if tx.send(msg).await.is_err() {
                let mut q = pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                while let Some((_, waiter)) = q.pop_front() {
                    // Caller may already have dropped its future; ignore oneshot send error.
                    let _ =
                        waiter.send(Err(PeerWalError::Unavailable("peer stream closed".into())));
                }
                return Err(PeerWalError::Unavailable("peer stream closed".into()));
            }
            match tokio::time::timeout(Duration::from_secs(5), ack_rx).await {
                Ok(Ok(result)) => result,
                // Reader task dropped `ack_tx` because the stream closed.
                Ok(Err(_)) => Err(PeerWalError::Unavailable("peer stream closed".into())),
                Err(_) => Err(PeerWalError::Unavailable("peer append timed out".into())),
            }
        })
    }

    fn trim(&self, through_segment: u64) {
        let msg = proto::PeerWalClientMsg {
            body: Some(proto::peer_wal_client_msg::Body::Trim(proto::PeerWalTrim {
                through_segment,
            })),
        };
        // Best-effort trim notification: if the outbound queue is full or closed, next trim or
        // recovery handles it cleanly.
        let _ = self.tx.try_send(msg);
    }

    fn drain_requested(&self) -> BoxFuture<'static, bool> {
        let rx = self.drain_rx.clone();
        Box::pin(async move { rx.wait_draining().await })
    }

    fn close(&self, drop_replica: bool) -> BoxFuture<'static, ()> {
        let tx = self.tx.clone();
        Box::pin(async move {
            if drop_replica {
                let msg = proto::PeerWalClientMsg {
                    body: Some(proto::peer_wal_client_msg::Body::Drop(proto::PeerWalStreamDrop {})),
                };
                // Best-effort drop on stream close; peer drops on disconnect or next GC pass.
                let _ = tx.send(msg).await;
            }
        })
    }
}

/// gRPC-backed [`PeerWalClient`] owned by [`Daemon`].
pub(crate) struct GrpcPeerWalClient {
    daemon: Weak<Daemon>,
    bucket: String,
    region: Option<Region>,
    site: String,
    zone: Option<String>,
    pick_seq: std::sync::atomic::AtomicU64,
}

impl GrpcPeerWalClient {
    pub(crate) fn new(
        daemon: &Arc<Daemon>,
        bucket: String,
        region: Option<Region>,
        site: String,
        zone: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            daemon: Arc::downgrade(daemon),
            bucket,
            region,
            site,
            zone,
            pick_seq: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn region_fields(&self) -> (u32, u64) {
        self.region.map_or((0, 0), |r| (u32::from(r.home), r.root))
    }

    fn is_self_addr(daemon: &Daemon, addr: &str) -> bool {
        peers::address_on(daemon).is_some_and(|own| own == addr)
    }
}

impl PeerWalClient for GrpcPeerWalClient {
    fn pick_peer(&self, exclude: &[String]) -> Option<String> {
        let daemon = self.daemon.upgrade()?;
        let seq = self.pick_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let key = format!("peer-wal-{seq}");
        cladefs_core::bucket::peers_on(&daemon.host)?.pick_wal_peer(
            &key,
            self.zone.as_deref().unwrap_or(""),
            exclude,
        )
    }

    fn check_peer(
        &self,
        cell: CellId,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<bool, PeerWalError>> {
        let daemon = self.daemon.upgrade();
        let peer = peer.clone();
        let bucket = self.bucket.clone();
        let site = self.site.clone();
        let (home, root) = self.region_fields();
        Box::pin(async move {
            let Some(daemon) = daemon else {
                return Err(PeerWalError::Unavailable("daemon dropped".into()));
            };
            if Self::is_self_addr(&daemon, &peer.addr) {
                let store = daemon
                    .peer_wal_store()
                    .ok_or_else(|| PeerWalError::Unavailable("no local peer WAL store".into()))?;
                return Ok(store.check_incarnation(peer.incarnation));
            }
            let (mut client, _channel) =
                peers::client_on(&daemon, &peer.addr).map_err(PeerWalError::Unavailable)?;
            let mut req = Request::new(proto::PeerWalCheckRequest {
                site,
                bucket,
                home,
                root,
                tenant: cell.tenant,
                cell: cell.id,
                expected_incarnation: peer.incarnation.to_vec(),
            });
            req.set_timeout(UNARY_DEADLINE);
            let resp = client.peer_wal_check(req).await.map_err(status_to_peer_wal_err)?;
            Ok(resp.into_inner().matches)
        })
    }

    fn fence_and_read(
        &self,
        cell: CellId,
        new_epoch: u64,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<Vec<ReplicaRecord>, PeerWalError>> {
        let daemon = self.daemon.upgrade();
        let peer = peer.clone();
        let bucket = self.bucket.clone();
        let site = self.site.clone();
        let (home, root) = self.region_fields();
        Box::pin(async move {
            let Some(daemon) = daemon else {
                return Err(PeerWalError::Unavailable("daemon dropped".into()));
            };
            if Self::is_self_addr(&daemon, &peer.addr) {
                let store = daemon
                    .peer_wal_store()
                    .ok_or_else(|| PeerWalError::Unavailable("no local peer WAL store".into()))?;
                return store.fence_and_read(cell, new_epoch, peer.incarnation).await;
            }
            let (mut client, _channel) =
                peers::client_on(&daemon, &peer.addr).map_err(PeerWalError::Unavailable)?;
            let mut req = Request::new(proto::PeerWalFenceAndReadRequest {
                site,
                bucket,
                home,
                root,
                tenant: cell.tenant,
                cell: cell.id,
                new_epoch,
                expected_incarnation: peer.incarnation.to_vec(),
            });
            req.set_timeout(RECOVERY_DEADLINE);
            let mut stream = client
                .peer_wal_fence_and_read(req)
                .await
                .map_err(status_to_peer_wal_err)?
                .into_inner();
            let mut records = Vec::new();
            let mut total_bytes: u64 = 0;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(status_to_peer_wal_err)?;
                let rec = proto_to_record(
                    chunk.commit_seq,
                    chunk.segment,
                    chunk.log_header,
                    chunk.framed_record,
                    chunk.own_extents,
                )
                .map_err(status_to_peer_wal_err)?;
                // Bound total recovered records and bytes against a faulty/hostile peer
                // (review #1540 #6494).
                if records.len() >= MAX_RECOVERY_RECORDS {
                    return Err(PeerWalError::Invalid(format!(
                        "peer fence_and_read exceeded {MAX_RECOVERY_RECORDS} record limit"
                    )));
                }
                total_bytes = total_bytes.checked_add(rec.payload_bytes()).ok_or_else(|| {
                    PeerWalError::Invalid("peer recovery byte count overflow".into())
                })?;
                if total_bytes > MAX_RECOVERY_BYTES {
                    return Err(PeerWalError::Invalid(format!(
                        "peer fence_and_read exceeded {MAX_RECOVERY_BYTES} byte limit"
                    )));
                }
                records.push(rec);
            }
            Ok(records)
        })
    }

    fn open_stream(
        &self,
        cell: CellId,
        writer_epoch: u64,
        base_commit: u64,
        addr: &str,
    ) -> BoxFuture<'static, Result<Arc<dyn PeerWalStream>, PeerWalError>> {
        let daemon = self.daemon.upgrade();
        let addr = addr.to_owned();
        let bucket = self.bucket.clone();
        let site = self.site.clone();
        let (home, root) = self.region_fields();
        Box::pin(async move {
            let Some(daemon) = daemon else {
                return Err(PeerWalError::Unavailable("daemon dropped".into()));
            };
            let (mut client, _channel) =
                peers::client_on(&daemon, &addr).map_err(PeerWalError::Unavailable)?;
            let (tx, rx) = mpsc::channel::<proto::PeerWalClientMsg>(STREAM_CHANNEL_CAP);
            let open_msg = proto::PeerWalClientMsg {
                body: Some(proto::peer_wal_client_msg::Body::Open(proto::PeerWalOpen {
                    site,
                    bucket,
                    home,
                    root,
                    tenant: cell.tenant,
                    cell: cell.id,
                    writer_epoch,
                    base_commit,
                })),
            };
            tx.send(open_msg)
                .await
                .map_err(|_| PeerWalError::Unavailable("peer stream closed".into()))?;
            let (mut inbound, first) = tokio::time::timeout(OPEN_DEADLINE, async {
                let mut inbound = client
                    .peer_wal_stream(ReceiverStream::new(rx))
                    .await
                    .map_err(status_to_peer_wal_err)?
                    .into_inner();
                let first = inbound
                    .next()
                    .await
                    .ok_or_else(|| {
                        PeerWalError::Unavailable("peer closed stream before Opened".into())
                    })?
                    .map_err(status_to_peer_wal_err)?;
                Ok::<_, PeerWalError>((inbound, first))
            })
            .await
            .map_err(|_| PeerWalError::Unavailable("peer open timed out".into()))??;
            let Some(proto::peer_wal_server_msg::Body::Opened(opened)) = first.body else {
                return Err(PeerWalError::Invalid(
                    "expected PeerWalOpened as first server frame".into(),
                ));
            };
            let incarnation =
                parse_incarnation(&opened.incarnation).map_err(status_to_peer_wal_err)?;
            let wal_peer = WalPeer { epoch: writer_epoch, incarnation, addr };

            let pending_acks: Arc<
                Mutex<VecDeque<(u64, oneshot::Sender<Result<(), PeerWalError>>)>>,
            > = Arc::new(Mutex::new(VecDeque::new()));
            let (drain_tx, drain_rx) = drain_channel();

            let pending_bg = Arc::clone(&pending_acks);
            drop(tokio::spawn(async move {
                let mut err_reason: Option<PeerWalError> = None;
                while let Some(item) = inbound.next().await {
                    match item {
                        Ok(msg) => match msg.body {
                            Some(proto::peer_wal_server_msg::Body::Ack(ack)) => {
                                // Server ACKs each `Append` strictly in FIFO order; pop at most
                                // one waiter matching `ack.commit_seq` so multi-segment commits
                                // sharing one `commit_seq` each wait for their own ACK
                                // (review #1540 #6488).
                                let mut q = pending_bg
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                while let Some((seq, _)) = q.front() {
                                    let seq = *seq;
                                    if seq < ack.commit_seq {
                                        if let Some((_, waiter)) = q.pop_front() {
                                            // Caller may have cancelled; ignore oneshot send error.
                                            let _ = waiter.send(Ok(()));
                                        }
                                    } else if seq == ack.commit_seq {
                                        if let Some((_, waiter)) = q.pop_front() {
                                            // Caller may have cancelled; ignore oneshot send error.
                                            let _ = waiter.send(Ok(()));
                                        }
                                        break;
                                    } else {
                                        break;
                                    }
                                }
                            }
                            Some(proto::peer_wal_server_msg::Body::DrainRequested(_)) => {
                                drain_tx.trigger();
                            }
                            Some(proto::peer_wal_server_msg::Body::Opened(_)) | None => {}
                        },
                        Err(status) => {
                            err_reason = Some(status_to_peer_wal_err(status));
                            break;
                        }
                    }
                }
                let reason = err_reason
                    .unwrap_or_else(|| PeerWalError::Unavailable("peer stream ended".into()));
                let mut q = pending_bg.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                while let Some((_, waiter)) = q.pop_front() {
                    // Caller may have cancelled; ignore oneshot send error.
                    let _ = waiter.send(Err(reason.clone()));
                }
            }));

            Ok(Arc::new(GrpcPeerWalStream { peer: wal_peer, tx, pending_acks, drain_rx })
                as Arc<dyn PeerWalStream>)
        })
    }

    fn drop_replica(
        &self,
        cell: CellId,
        peer: &WalPeer,
    ) -> BoxFuture<'static, Result<(), PeerWalError>> {
        let daemon = self.daemon.upgrade();
        let peer = peer.clone();
        let bucket = self.bucket.clone();
        let site = self.site.clone();
        let (home, root) = self.region_fields();
        Box::pin(async move {
            let Some(daemon) = daemon else {
                return Err(PeerWalError::Unavailable("daemon dropped".into()));
            };
            if Self::is_self_addr(&daemon, &peer.addr) {
                let store = daemon
                    .peer_wal_store()
                    .ok_or_else(|| PeerWalError::Unavailable("no local peer WAL store".into()))?;
                return store.drop_replica(cell, peer.incarnation, peer.epoch).await;
            }
            let (mut client, _channel) =
                peers::client_on(&daemon, &peer.addr).map_err(PeerWalError::Unavailable)?;
            let mut req = Request::new(proto::PeerWalDropRequest {
                site,
                bucket,
                home,
                root,
                tenant: cell.tenant,
                cell: cell.id,
                writer_epoch: peer.epoch,
                expected_incarnation: peer.incarnation.to_vec(),
            });
            req.set_timeout(UNARY_DEADLINE);
            client.peer_wal_drop(req).await.map_err(status_to_peer_wal_err)?;
            Ok(())
        })
    }
}

/// Spawns the background orphan self-drainer task for `store`.
///
/// Whenever a writer crashes without dropping its backup replica on this host, the orphan drainer
/// checks `<C>head` after `ORPHAN_GRACE` (or immediately on `SIGTERM` controlled drain):
/// - If `<C>head.wal_peer` no longer names this `(incarnation, writer_epoch)` (or the cell is
///   deleted), it drops the stale local replica immediately.
/// - Otherwise, it takes the cell with `require_wal_peer = Some(self_peer)` (never fencing a live
///   replacement writer), stages and uploads the recovered tail to object storage, clears
///   `<C>head.wal_peer = None`, and drops the replica.
pub(crate) fn spawn_orphan_drainer(daemon: Arc<Daemon>, store: Arc<PeerWalStore>) {
    let daemon_bg = Arc::clone(&daemon);
    drop(daemon.spawn(async move {
        loop {
            if crate::drain::draining(&daemon_bg) && store.active_count() == 0 {
                return;
            }
            let draining = store.is_draining();
            let grace = if draining {
                DRAIN_ORPHAN_GRACE
            } else if bucket_cell::buggify!(0.25) {
                DRAIN_ORPHAN_GRACE
            } else {
                ORPHAN_GRACE
            };
            let orphans = store.orphaned_since(grace);
            for (cell, writer_epoch) in orphans {
                drain_one_orphan(&daemon_bg, &store, cell, writer_epoch).await;
            }
            if crate::drain::draining(&daemon_bg) && store.active_count() == 0 {
                return;
            }
            let drain_notify = store.listen_drain();
            let sleep = tokio::time::sleep(if store.is_draining() {
                Duration::from_millis(200)
            } else {
                ORPHAN_POLL
            });
            tokio::select! {
                biased;
                () = drain_notify => {}
                () = sleep => {}
            }
        }
    }));
}

async fn drain_one_orphan(
    daemon: &Arc<Daemon>,
    store: &Arc<PeerWalStore>,
    cell: CellId,
    writer_epoch: u64,
) {
    let Some(self_addr) = peers::address_on(daemon).map(str::to_owned) else {
        return;
    };
    let self_peer =
        WalPeer { epoch: writer_epoch, incarnation: store.incarnation(), addr: self_addr };
    let bucket = match crate::storage::daemon_bucket_on(daemon) {
        Ok(b) => b,
        Err(err) => {
            log::warn!("cladefsd: peer WAL orphan drainer resolving bucket for {cell}: {err}");
            return;
        }
    };
    let read = match bucket_cell::head::read(&*bucket, cell).await {
        Ok(read) => read,
        Err(err) => {
            log::warn!("cladefsd: peer WAL orphan drainer reading head for {cell}: {err}");
            return;
        }
    };
    let head = match read.head() {
        Ok(Some(head)) if !head.deleted() => head,
        Ok(_) => {
            // Cell deleted or absent: best-effort drop of orphaned local replica.
            let _ = store.drop_replica(cell, store.incarnation(), writer_epoch).await;
            return;
        }
        Err(err) => {
            log::warn!("cladefsd: peer WAL orphan drainer decoding head for {cell}: {err}");
            return;
        }
    };
    if head.wal_peer.as_ref() != Some(&self_peer) {
        // Already superseded, detached, or replaced: safe to drop our local replica.
        let _ = store.drop_replica(cell, store.incarnation(), writer_epoch).await;
        return;
    }
    if head.epoch != self_peer.epoch || head.transfer.is_some() {
        // A replacement writer or handover already took or is taking `<C>head` while preserving
        // `wal_peer` until it finishes recovering/uploading the tail. Never fence it, and keep our
        // local replica intact until `<C>head.wal_peer` is cleared.
        return;
    }
    // Re-check disconnect right before taking `<C>head` so a writer that reconnected while we read
    // the bucket is never fenced (review #1540 #6489).
    if bucket_cell::buggify!(0.25) {
        bucket_cell::buggify::hold(Duration::from_millis(500)).await;
    }
    if !store.is_disconnected(cell, writer_epoch) {
        return;
    }

    // Create a temporary scratch cell dir on a managed disk to stage, upload, and clear `wal_peer`.
    let Some(pool) = daemon.disk_pool() else {
        return;
    };
    let Some(disk) = pool.disks().first() else {
        return;
    };
    let root = disk.cells_dir.parent().unwrap_or(&disk.cells_dir);
    let scratch = root.join(local_cell::peer_wal::PEER_WAL_SUBDIR).join(format!(
        "orphan-drain-{}-{}-{}",
        base32_id::Padded(cell.tenant),
        base32_id::Padded(cell.id),
        writer_epoch,
    ));
    // Best-effort cleanup of any stale scratch dir from a prior orphan-drain attempt.
    let _ = host_fs::aio::remove_dir_all(&scratch).await;
    let kind = head.kind.unwrap_or(bucket_cell::cell::Kind::Disk);
    let open_res =
        crate::cells::open_orphan_peer_wal(daemon, &scratch, cell, kind, head.token, self_peer)
            .await;
    match open_res {
        Ok(open_cell) => {
            let uploaded = open_cell.wait_uploaded().await;
            if let Err(err) = uploaded {
                log::warn!("cladefsd: peer WAL orphan drainer upload failed for {cell}: {err:?}");
            } else if let Err(err) = open_cell.detach_wal_if_caught_up().await {
                log::warn!("cladefsd: peer WAL orphan drainer detach failed for {cell}: {err:?}");
            }
            open_cell.close().await;
        }
        Err(err) => {
            log::info!("cladefsd: peer WAL orphan drainer skipped {cell}: {err}");
        }
    }
    // Best-effort removal of ephemeral orphan-drain scratch dir; wiped again on next boot.
    let _ = host_fs::aio::remove_dir_all(&scratch).await;
}
