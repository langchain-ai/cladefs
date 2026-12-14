// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's calls between the hosts sharing the bucket (board 15894; `CasRead`,
//! `CasLocate`, `CasAnnounce`, `CasGetAction` and `CasPutAction` of `cladefs.peer.v1.Peer`), on
//! the daemon's pooled, mutually authenticated peer channels (`crate::peers`): made here, and
//! served here once `crate::peers` admitted their asker (its region, its address), and once it is
//! one of the hosts sharing the bucket now ([`admitted`]), whichever call it makes.
//!
//! What a peer says is untrusted, as every peer's is (AGENTS.md, Trust boundaries): each digest
//! checked to be a SHA-256's 32 bytes, each blob given checked against its digest by whoever uses
//! it, each location in the bucket checked to name a pack of this prefix and a range a pack may
//! hold, before any of it is noted.

use super::format::{self, ActionResult, Encoding, Output, Sha, Stored};
use super::{Cas, Digest, Located, MOST_BYTES, MOST_PEER_DIGESTS, Remote, add_holders, sha_of};
use crate::Daemon;
use futures::StreamExt as _;
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tonic::Status;

/// Server-side stream returned by `Peer.CasRead` (board 15908, hotbed question 710).
pub(crate) type CasReadStream =
    Pin<Box<dyn futures::Stream<Item = Result<proto::CasReadChunk, Status>> + Send + 'static>>;

/// Client-side stream returned by [`Mesh::read`].
pub(crate) type MeshReadStream =
    Pin<Box<dyn futures::Stream<Item = Result<proto::CasReadChunk, CallError>> + Send + 'static>>;

/// The peer service's messages.
pub(crate) use crate::peers::proto;

/// How long a small intra-DC metadata/action CAS RPC (`CasLocate`, `CasGetAction`,
/// `CasPutAction`) waits at most before failing fast.
const METADATA_DEADLINE: Duration = Duration::from_secs(2);

/// How long `CasAnnounce` (carries up to 8 MiB of small blobs inline on `PutBlob`) waits at most.
const ANNOUNCE_DEADLINE: Duration = Duration::from_secs(3);

/// How long `CasRead` (carries up to 48 MiB of blobs) waits at most.
const READ_DEADLINE: Duration = Duration::from_secs(10);

/// Why a CAS RPC to a peer failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallError {
    /// Network, timeout, or transient peer error: trip the circuit breaker with backoff.
    Transient(String),
    /// Peer belongs to another cloud region, bucket, or peer site: exclude as foreign until
    /// `SetPeers` changes the peer list.
    Foreign(String),
    /// Same-site peer has `[cas]` disabled: cool down CAS calls without marking it foreign for
    /// `GetPart`.
    Disabled(String),
    /// Peer was removed from active membership before this outgoing RPC was sent (board 15983).
    Removed,
}

/// Verifies `address` is still an active member of this host's peer ring at `peer_gen` right at
/// the outgoing RPC boundary so later chunks of a multi-RPC batch never contact a peer removed or
/// replaced mid-request before fresh admission and site verification (board 15983, review 554
/// #3573).
fn ensure_member(cas: &Cas, address: &str, peer_gen: u64) -> Result<(), CallError> {
    match cas.is_peer_at(address, peer_gen) {
        true => Ok(()),
        false => Err(CallError::Removed),
    }
}

/// The most bytes of small blobs one announcement carries.
const ANNOUNCE_BYTES: usize = 8 << 20;

/// The most bytes of small blobs one answer of `CasLocate` carries: past them, a blob's holders
/// and place are said without its bytes (review 501 finding 3158). With [`MOST_PEER_DIGESTS`]
/// locations of a key and a few holders each, an answer stays well within the 64 MiB a peer's
/// message may be.
const LOCATE_BYTES: usize = 8 << 20;

/// The most outputs and bytes of result an action's result carries ([`format::MAX_OUTPUTS`],
/// [`format::MAX_RESULT`]).
const MOST_OUTPUTS: usize = format::MAX_OUTPUTS as usize;

/// Where `remote` is, as a peer is told.
pub(crate) fn pack_location(remote: &Remote) -> proto::CasPackLocation {
    proto::CasPackLocation {
        key: remote.key.to_string(),
        offset: remote.stored.offset,
        stored_len: remote.stored.len,
        encoding: u32::from(remote.stored.encoding.code()),
        crc: remote.stored.crc,
    }
}

/// What a blob's owner is told of it, or answers: its digest, where in the bucket, its bytes.
pub(crate) fn location(
    digest: &Digest,
    remote: Option<&Remote>,
    data: Option<&[u8]>,
) -> proto::CasLocation {
    proto::CasLocation {
        digest: digest.sha.to_vec(),
        size: digest.size,
        peers: Vec::new(),
        pack: remote.map(pack_location),
        data: data.map(<[u8]>::to_vec).unwrap_or_default(),
        has_data: data.is_some(),
    }
}

/// Where in the bucket a peer says a blob of `size` bytes is: INVALID_ARGUMENT unless a pack of
/// `cas`'s prefix and a range one may hold, in an encoding known.
fn remote_of(cas: &Cas, size: u64, pack: &proto::CasPackLocation) -> Result<Remote, Status> {
    let refused = |why: String| Status::invalid_argument(format!("a pack location: {why}"));
    if !format::is_pack_key(&pack.key, &cas.settings.packs()) {
        return Err(refused(format!("{:?}: not a pack's key", pack.key)));
    }
    let encoding = Encoding::of(pack.encoding)
        .ok_or_else(|| refused(format!("encoding {}", pack.encoding)))?;
    let stored = Stored::checked(pack.offset, pack.stored_len, size, encoding, pack.crc)
        .map_err(|err| refused(err.to_string()))?;
    Ok(Remote { key: pack.key.as_str().into(), stored })
}

/// An output of an action's result, as a peer says it: checked.
fn output_of(cas: &Cas, output: &proto::CasOutput) -> Result<Output, Status> {
    let sha = sha_of(&output.digest)?;
    if output.size > format::MAX_BLOB {
        return Err(Status::invalid_argument(format!("an output of {} bytes", output.size)));
    }
    let at = output.pack.as_ref().map(|pack| remote_of(cas, output.size, pack)).transpose()?;
    Ok(Output { sha, size: output.size, at: at.map(|remote| (remote.key, remote.stored)) })
}

/// An output as a peer is told it.
fn output(output: &Output) -> proto::CasOutput {
    proto::CasOutput {
        digest: output.sha.to_vec(),
        size: output.size,
        pack: output
            .at
            .as_ref()
            .map(|(key, stored)| pack_location(&Remote { key: Arc::clone(key), stored: *stored })),
    }
}

/// The digests a peer's call names: INVALID_ARGUMENT past [`MOST_PEER_DIGESTS`] or for one not
/// a SHA-256's 32 bytes.
fn digests(asked: &[Vec<u8>]) -> Result<Vec<Sha>, Status> {
    if asked.len() > MOST_PEER_DIGESTS {
        return Err(Status::invalid_argument(format!(
            "{} digests, past {MOST_PEER_DIGESTS}",
            asked.len()
        )));
    }
    asked.iter().map(|digest| sha_of(digest)).collect()
}

/// The hosts sharing the CAS's bucket, as the CAS asks them: who they are now, and their calls.
/// The daemon's ([`DaemonMesh`]) makes the calls on its pooled peer channels; a test's answers them
/// by other CASes of its process, or as a hostile peer would.
#[async_trait::async_trait]
pub(crate) trait Mesh: Send + Sync {
    /// This host's peer address and the active same-site hosts sharing the bucket now, its own
    /// among them: none if it asks no peers.
    fn members(&self) -> Option<(String, Vec<String>)>;

    /// Same as [`Mesh::members`], paired with a monotonic ring generation so stale RPC failures
    /// cannot mark a replacement member foreign (review 517 finding 3318).
    fn members_with_gen(&self) -> Option<(String, Vec<String>, u64)> {
        self.members().map(|(me, addresses)| (me, addresses, 0))
    }

    /// This host's peer site label (`""` for the default unscoped site).
    fn site(&self) -> String {
        String::new()
    }

    /// Who this host is, as its calls say it.
    fn asker(&self) -> Result<proto::CasAsker, CallError>;

    /// Marks `address` foreign on the underlying peer ring only if the ring is still at
    /// `generation`, so stale async failures cannot poison a replacement member (review 517
    /// finding 3318).
    fn mark_foreign(&self, _generation: u64, _address: &str, _why: &str) {}

    /// Current transport incarnation ID for `address` at `peer_gen`, if an active peer. Each
    /// distinct TCP/mTLS connection has a unique monotonic incarnation so a reconnect invalidates
    /// cached site verification (board 15986).
    fn transport_incarnation(&self, _address: &str, _peer_gen: u64) -> Option<u64> {
        Some(0)
    }

    async fn read(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasReadRequest,
    ) -> Result<MeshReadStream, CallError>;

    async fn locate(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasLocateRequest,
    ) -> Result<(proto::CasLocateResponse, Option<u64>), CallError>;

    async fn announce(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasAnnounceRequest,
    ) -> Result<(), CallError>;

    async fn get_action(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasGetActionRequest,
    ) -> Result<proto::CasGetActionResponse, CallError>;

    async fn put_action(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasPutActionRequest,
    ) -> Result<(), CallError>;
}

/// The daemon's peers, as its CAS asks them: on its pooled, mutually authenticated channels
/// (`crate::peers`), each call answered within its operation deadline.
pub(crate) struct DaemonMesh(pub Weak<Daemon>);

impl DaemonMesh {
    /// Returns `(daemon, channel)` for `address` at `expected_gen`, verifying membership both
    /// before and after acquiring the pooled single-incarnation CAS channel so a concurrent
    /// `SetPeers` remove-and-readd cannot substitute a replacement channel before site
    /// verification (board 15983, review 556 #3583, board 15986).
    fn channel_at(
        &self,
        address: &str,
        expected_gen: u64,
    ) -> Result<(Arc<Daemon>, Arc<crate::peers::CasChannel>), CallError> {
        let daemon = self
            .0
            .upgrade()
            .ok_or_else(|| CallError::Transient("the daemon is gone".to_owned()))?;
        let peers = cladefs_core::bucket::peers_on(&daemon.host).ok_or(CallError::Removed)?;
        let active_at_gen = || {
            let (addresses, generation) = peers.active_snapshot();
            generation == expected_gen
                && address != peers.me()
                && addresses.iter().any(|known| known == address)
        };
        if !active_at_gen() {
            return Err(CallError::Removed);
        }
        let channel =
            crate::peers::cas_channel_on(&daemon, address).map_err(CallError::Transient)?;
        if !active_at_gen() {
            return Err(CallError::Removed);
        }
        Ok((daemon, channel))
    }

    async fn connect_client(
        daemon: &Daemon,
        address: &str,
        deadline: Duration,
        channel: &crate::peers::CasChannel,
    ) -> Result<crate::peers::Client, CallError> {
        match tokio::time::timeout(deadline, channel.client(daemon)).await {
            Ok(Ok(client)) => Ok(client),
            Ok(Err(err)) => {
                crate::peers::evict_cas_channel_on(daemon, address, channel.incarnation());
                Err(CallError::Transient(err))
            }
            // Report the expired deadline as a failed read or connection.
            Err(_) => {
                crate::peers::evict_cas_channel_on(daemon, address, channel.incarnation());
                Err(CallError::Transient(format!("no connection within {deadline:?}")))
            }
        }
    }

    fn require_verified_on(
        daemon: &Daemon,
        address: &str,
        peer_gen: u64,
        channel: &crate::peers::CasChannel,
    ) -> Result<(), CallError> {
        if !crate::peers::site_on(daemon).is_empty() && !channel.is_site_verified(peer_gen) {
            if channel.is_dead() {
                crate::peers::evict_cas_channel_on(daemon, address, channel.incarnation());
            }
            return Err(CallError::Transient(
                "peer site not verified on current transport incarnation".to_owned(),
            ));
        }
        Ok(())
    }

    fn finish_call<T>(
        daemon: &Daemon,
        address: &str,
        channel: &crate::peers::CasChannel,
        res: Result<T, CallError>,
    ) -> Result<T, CallError> {
        if let Err(err) = &res
            && (channel.is_dead() || matches!(err, CallError::Transient(_) | CallError::Foreign(_)))
        {
            crate::peers::evict_cas_channel_on(daemon, address, channel.incarnation());
        }
        res
    }
}

/// Classifies a gRPC `Status` from a peer CAS RPC for circuit breaking and foreign-peer exclusion.
fn classify_status(status: Status) -> CallError {
    if status.code() == tonic::Code::FailedPrecondition {
        let msg = status.message().to_owned();
        if msg.contains("keeps no blobs") {
            CallError::Disabled(msg)
        } else if msg.contains("shares its bucket with") {
            // Transient rolling-SetPeers membership skew on CasAnnounce: retry after backoff
            // rather than permanently marking the peer foreign.
            CallError::Transient(msg)
        } else {
            CallError::Foreign(msg)
        }
    } else {
        CallError::Transient(format!("{:?}: {}", status.code(), status.message()))
    }
}

/// `call`'s answer within `deadline`, classified for circuit breaking and foreign-peer exclusion.
async fn answered<T>(
    deadline: Duration,
    call: impl Future<Output = Result<tonic::Response<T>, Status>>,
) -> Result<T, CallError> {
    match tokio::time::timeout(deadline, call).await {
        Ok(Ok(response)) => Ok(response.into_inner()),
        Ok(Err(status)) => Err(classify_status(status)),
        Err(_) => Err(CallError::Transient(format!("no answer within {deadline:?}"))),
    }
}

#[async_trait::async_trait]
impl Mesh for DaemonMesh {
    fn members(&self) -> Option<(String, Vec<String>)> {
        let (me, addresses, _) = self.members_with_gen()?;
        Some((me, addresses))
    }

    fn members_with_gen(&self) -> Option<(String, Vec<String>, u64)> {
        let daemon = self.0.upgrade()?;
        let peers = cladefs_core::bucket::peers_on(&daemon.host)?;
        let (addresses, generation) = peers.active_snapshot();
        Some((peers.me().to_owned(), addresses, generation))
    }

    fn site(&self) -> String {
        self.0.upgrade().map(|daemon| crate::peers::site_on(&daemon).to_owned()).unwrap_or_default()
    }

    fn asker(&self) -> Result<proto::CasAsker, CallError> {
        let daemon = self
            .0
            .upgrade()
            .ok_or_else(|| CallError::Transient("the daemon is gone".to_owned()))?;
        let (bucket, region) = daemon
            .peer_region
            .get()
            .cloned()
            .ok_or_else(|| CallError::Transient("serving no peers".to_owned()))?;
        let peers = cladefs_core::bucket::peers_on(&daemon.host)
            .ok_or_else(|| CallError::Transient("asking no peers".to_owned()))?;
        Ok(proto::CasAsker {
            bucket,
            home: region.map_or(0, |region| u32::from(region.home)),
            root: region.map_or(0, |region| region.root),
            address: peers.me().to_owned(),
            site: crate::peers::site_on(&daemon).to_owned(),
        })
    }

    fn mark_foreign(&self, generation: u64, address: &str, why: &str) {
        if let Some(daemon) = self.0.upgrade()
            && let Some(peers) = cladefs_core::bucket::peers_on(&daemon.host)
        {
            peers.mark_foreign_if(generation, address, why);
        }
    }

    fn transport_incarnation(&self, address: &str, peer_gen: u64) -> Option<u64> {
        // An unavailable channel cannot provide a peer candidate.
        let (_, channel) = self.channel_at(address, peer_gen).ok()?;
        Some(channel.incarnation())
    }

    async fn read(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasReadRequest,
    ) -> Result<MeshReadStream, CallError> {
        let (daemon, channel) = self.channel_at(address, peer_gen)?;
        Self::require_verified_on(&daemon, address, peer_gen, &channel)?;
        let mut client = Self::connect_client(&daemon, address, READ_DEADLINE, &channel).await?;
        let res = answered(READ_DEADLINE, client.cas_read(request)).await;
        let streaming = Self::finish_call(&daemon, address, &channel, res)?;
        let addr = address.to_owned();
        let stream = futures::stream::try_unfold(
            (streaming, daemon, channel, addr),
            |(mut streaming, daemon, channel, addr)| async move {
                match tokio::time::timeout(READ_DEADLINE, streaming.message()).await {
                    Ok(Ok(Some(chunk))) => Ok(Some((chunk, (streaming, daemon, channel, addr)))),
                    Ok(Ok(None)) => Ok(None),
                    Ok(Err(status)) => {
                        let err = classify_status(status);
                        let res: Result<(), CallError> = Err(err);
                        let err = Self::finish_call(&daemon, &addr, &channel, res).unwrap_err();
                        Err(err)
                    }
                    // Report the expired deadline as a failed read or connection.
                    Err(_) => {
                        let res: Result<(), CallError> =
                            Err(CallError::Transient(format!("no chunk within {READ_DEADLINE:?}")));
                        let err = Self::finish_call(&daemon, &addr, &channel, res).unwrap_err();
                        Err(err)
                    }
                }
            },
        );
        Ok(Box::pin(stream))
    }

    async fn locate(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasLocateRequest,
    ) -> Result<(proto::CasLocateResponse, Option<u64>), CallError> {
        let (daemon, channel) = self.channel_at(address, peer_gen)?;
        let verify_epoch = channel.verify_epoch();
        let expected_site = crate::peers::site_on(&daemon).to_owned();
        let mut client =
            Self::connect_client(&daemon, address, METADATA_DEADLINE, &channel).await?;
        let res = answered(METADATA_DEADLINE, client.cas_locate(request)).await;
        let mut verified_inc = None;
        match &res {
            Ok(resp) if expected_site.is_empty() || resp.site == expected_site => {
                if let Some(peers) = cladefs_core::bucket::peers_on(&daemon.host)
                    && peers.active_snapshot().1 == peer_gen
                {
                    channel.mark_site_verified(peer_gen, verify_epoch);
                    if channel.is_site_verified(peer_gen) {
                        verified_inc = Some(channel.incarnation());
                    }
                }
            }
            Ok(_) => {
                crate::peers::evict_cas_channel_on(&daemon, address, channel.incarnation());
            }
            // finish_call below owns the error. No extra eviction here.
            Err(_) => {}
        }
        Self::finish_call(&daemon, address, &channel, res).map(|resp| (resp, verified_inc))
    }

    async fn announce(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasAnnounceRequest,
    ) -> Result<(), CallError> {
        let (daemon, channel) = self.channel_at(address, peer_gen)?;
        if request.locations.iter().any(|loc| loc.has_data) {
            Self::require_verified_on(&daemon, address, peer_gen, &channel)?;
        }
        let mut client =
            Self::connect_client(&daemon, address, ANNOUNCE_DEADLINE, &channel).await?;
        let res = answered(ANNOUNCE_DEADLINE, client.cas_announce(request)).await.map(drop);
        Self::finish_call(&daemon, address, &channel, res)
    }

    async fn get_action(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasGetActionRequest,
    ) -> Result<proto::CasGetActionResponse, CallError> {
        let (daemon, channel) = self.channel_at(address, peer_gen)?;
        Self::require_verified_on(&daemon, address, peer_gen, &channel)?;
        let mut client =
            Self::connect_client(&daemon, address, METADATA_DEADLINE, &channel).await?;
        let res = answered(METADATA_DEADLINE, client.cas_get_action(request)).await;
        Self::finish_call(&daemon, address, &channel, res)
    }

    async fn put_action(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasPutActionRequest,
    ) -> Result<(), CallError> {
        let (daemon, channel) = self.channel_at(address, peer_gen)?;
        Self::require_verified_on(&daemon, address, peer_gen, &channel)?;
        let mut client =
            Self::connect_client(&daemon, address, METADATA_DEADLINE, &channel).await?;
        let res = answered(METADATA_DEADLINE, client.cas_put_action(request)).await.map(drop);
        Self::finish_call(&daemon, address, &channel, res)
    }
}

/// The blobs of `shas` (small/batch reads, `<= MOST_BYTES` total) the peer at `address` holds,
/// streamed over `Peer.CasRead` and reassembled per blob: unchecked, its caller checks each.
pub(crate) async fn read(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    shas: &[Sha],
) -> Result<Vec<(Sha, Arc<[u8]>)>, CallError> {
    ensure_member(cas, address, peer_gen)?;
    let mut remaining: HashSet<Sha> = shas.iter().copied().collect();
    let request = proto::CasReadRequest {
        asker: Some(cas.mesh.asker()?),
        digests: shas.iter().map(|sha| sha.to_vec()).collect(),
        offset: 0,
        limit: 0,
    };
    let mut stream = cas.mesh.read(address, peer_gen, request).await?;
    let mut given = Vec::new();
    let mut total_bytes = 0u64;
    let mut current: Option<(Sha, u64, Vec<u8>)> = None;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let sha = sha_of(&chunk.digest)
            .map_err(|status| CallError::Transient(status.message().to_owned()))?;
        if !remaining.contains(&sha) {
            return Err(CallError::Transient(
                "peer sent unrequested or duplicate digest".to_owned(),
            ));
        }
        if !chunk.eof && chunk.data.is_empty() {
            return Err(CallError::Transient("peer sent empty non-final CasRead chunk".to_owned()));
        }
        if chunk.data.len() > format::STREAM_CHUNK {
            return Err(CallError::Transient(format!(
                "peer chunk {} bytes past {}",
                chunk.data.len(),
                format::STREAM_CHUNK
            )));
        }
        if chunk.total_size > MOST_BYTES {
            return Err(CallError::Transient(format!(
                "peer blob {} bytes past batch limit {MOST_BYTES}",
                chunk.total_size
            )));
        }
        let (cur_sha, cur_total, mut buf) = match current.take() {
            Some((s, t, b)) if s == sha && t == chunk.total_size => (s, t, b),
            Some(_) => {
                return Err(CallError::Transient("peer interleaved incomplete blob".to_owned()));
            }
            None => {
                if total_bytes.saturating_add(chunk.total_size) > MOST_BYTES {
                    return Err(CallError::Transient("peer exceeded batch byte limit".to_owned()));
                }
                total_bytes = total_bytes.saturating_add(chunk.total_size);
                (sha, chunk.total_size, Vec::with_capacity(chunk.total_size as usize))
            }
        };
        if chunk.offset != buf.len() as u64 {
            return Err(CallError::Transient(format!(
                "peer chunk offset {} != expected {}",
                chunk.offset,
                buf.len()
            )));
        }
        if buf.len().saturating_add(chunk.data.len()) > cur_total as usize {
            return Err(CallError::Transient("peer chunk past declared total_size".to_owned()));
        }
        buf.extend_from_slice(&chunk.data);
        if chunk.eof {
            if buf.len() as u64 != cur_total {
                return Err(CallError::Transient("peer eof before total_size".to_owned()));
            }
            remaining.remove(&cur_sha);
            given.push((cur_sha, Arc::from(buf)));
        } else {
            current = Some((cur_sha, cur_total, buf));
        }
    }
    if current.is_some() {
        return Err(CallError::Transient("peer stream ended mid-blob".to_owned()));
    }
    Ok(given)
}

/// Outcome of [`read_blob_stream`].
pub(crate) enum PeerStreamOutcome {
    /// Complete requested bytes were verified (when full-blob) and forwarded to `tx`.
    Streamed,
    /// Peer returned an empty stream (did not hold the blob) before any byte was sent to `tx`.
    Missing,
    /// Downstream caller disconnected before the peer stream completed: do not mark the peer
    /// healthy or failed (review 861 #5047).
    Cancelled,
    /// Peer failed or sent invalid/corrupt data after at least one chunk had already been
    /// forwarded to `tx`: a terminal error was sent on `tx` so the caller must stop without
    /// falling back, while the circuit breaker still records the peer failure.
    FailedAfterPartial(CallError),
}

/// Streams a single blob (or byte range `[req_offset .. req_offset + req_len]`) from peer
/// Streams `req_len` bytes starting at `req_offset` of `digest` from the peer holding it at
/// `address` directly into `tx` in `<= STREAM_CHUNK` pieces without buffering the blob whole in
/// memory (board 15908, hotbed question 710). Always requests the full blob (`offset: 0, limit: 0`)
/// so the peer streams chunks immediately (avoiding inter-frame timeouts while scanning slow disks;
/// review 865 #5088), independently verifies full-blob SHA-256 on the receiver even for ranged and
/// EOF reads (#5076), holds back the final requested chunk (or empty EOF chunk) until SHA-256
/// succeeds, and stops immediately if the local caller cancels (#5085).
pub(crate) async fn read_blob_stream(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    digest: &Digest,
    req_offset: u64,
    req_len: u64,
    tx: &tokio::sync::mpsc::Sender<Result<super::proto::GetBlobResponse, Status>>,
) -> Result<PeerStreamOutcome, CallError> {
    use sha2::Digest as _;
    ensure_member(cas, address, peer_gen)?;
    if tx.is_closed() {
        return Ok(PeerStreamOutcome::Cancelled);
    }
    let request = proto::CasReadRequest {
        asker: Some(cas.mesh.asker()?),
        digests: vec![digest.sha.to_vec()],
        offset: 0,
        limit: 0,
    };
    let mut stream = cas.mesh.read(address, peer_gen, request).await?;
    let mut hasher = sha2::Sha256::new();
    let mut expected_off = 0u64;
    let req_end = req_offset.saturating_add(req_len);
    let mut held_final: Option<(u64, Vec<u8>)> = None;
    let mut saw_any = false;
    let mut sent_any = false;
    let mut saw_eof = false;
    loop {
        let next_item = tokio::select! {
            biased;
            () = tx.closed() => return Ok(PeerStreamOutcome::Cancelled),
            item = stream.next() => item,
        };
        let Some(item) = next_item else {
            break;
        };
        let chunk = match item {
            Ok(chunk) => chunk,
            Err(err) => {
                if !sent_any {
                    return Err(err);
                }
                // A closed channel means the receiver has gone.
                let _ = tx
                    .send(Err(Status::unavailable(format!(
                        "peer {address} failed mid-stream: {err:?}"
                    ))))
                    .await;
                return Ok(PeerStreamOutcome::FailedAfterPartial(err));
            }
        };
        if saw_eof {
            let msg = "peer sent chunk after eof".to_owned();
            if !sent_any {
                return Err(CallError::Transient(msg));
            }
            // A closed channel means the receiver has gone.
            let _ = tx.send(Err(Status::unavailable(msg.clone()))).await;
            return Ok(PeerStreamOutcome::FailedAfterPartial(CallError::Transient(msg)));
        }
        let bad = |already_sent: bool, msg: String| async move {
            if !already_sent {
                Err(CallError::Transient(msg))
            } else {
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(Status::unavailable(msg.clone()))).await;
                Ok(PeerStreamOutcome::FailedAfterPartial(CallError::Transient(msg)))
            }
        };
        if !chunk.eof && chunk.data.is_empty() {
            return bad(sent_any, "peer sent empty non-final CasRead chunk".to_owned()).await;
        }
        let Ok(sha) = sha_of(&chunk.digest) else {
            return bad(sent_any, "peer sent invalid digest".to_owned()).await;
        };
        if sha != digest.sha || chunk.total_size != digest.size {
            return bad(sent_any, "peer sent mismatched digest or size".to_owned()).await;
        }
        if chunk.data.len() > format::STREAM_CHUNK {
            return bad(sent_any, "peer chunk exceeded STREAM_CHUNK".to_owned()).await;
        }
        if chunk.offset != expected_off {
            return bad(
                sent_any,
                format!("peer chunk offset {} != expected {expected_off}", chunk.offset),
            )
            .await;
        }
        let Some(next_off) = expected_off.checked_add(chunk.data.len() as u64) else {
            return bad(sent_any, "peer chunk offset overflow".to_owned()).await;
        };
        if next_off > digest.size {
            return bad(sent_any, "peer chunk past blob size".to_owned()).await;
        }
        saw_any = true;
        hasher.update(&chunk.data);
        let emit_start = expected_off.max(req_offset);
        let emit_end = next_off.min(req_end);
        if emit_start < emit_end {
            let sub_start = (emit_start - expected_off) as usize;
            let sub_end = (emit_end - expected_off) as usize;
            let data = if sub_start == 0 && sub_end == chunk.data.len() {
                chunk.data
            } else {
                chunk.data[sub_start..sub_end].to_vec()
            };
            if emit_end == req_end {
                held_final = Some((emit_start, data));
            } else {
                sent_any = true;
                if tx
                    .send(Ok(super::proto::GetBlobResponse { data, offset: emit_start }))
                    .await
                    .is_err()
                {
                    return Ok(PeerStreamOutcome::Cancelled);
                }
            }
        }
        expected_off = next_off;
        if chunk.eof {
            saw_eof = true;
            if expected_off != digest.size {
                return bad(sent_any, "peer ended stream short of blob size".to_owned()).await;
            }
            let actual: Sha = std::mem::take(&mut hasher).finalize().into();
            if actual != digest.sha {
                bucket_cell::buggify::probe("cas_corrupt_detected");
                cas.counts.corrupt.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let msg = "peer streamed bytes failing SHA-256".to_owned();
                if !sent_any {
                    return Err(CallError::Transient(msg));
                }
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(Status::data_loss(msg.clone()))).await;
                return Ok(PeerStreamOutcome::FailedAfterPartial(CallError::Transient(msg)));
            }
            if req_len == 0 {
                sent_any = true;
                if tx
                    .send(Ok(super::proto::GetBlobResponse {
                        data: Vec::new(),
                        offset: req_offset,
                    }))
                    .await
                    .is_err()
                {
                    return Ok(PeerStreamOutcome::Cancelled);
                }
            } else if let Some((off, data)) = held_final.take() {
                sent_any = true;
                if tx.send(Ok(super::proto::GetBlobResponse { data, offset: off })).await.is_err() {
                    return Ok(PeerStreamOutcome::Cancelled);
                }
            }
        }
    }
    if !saw_any {
        return Ok(PeerStreamOutcome::Missing);
    }
    if !saw_eof {
        let msg = "peer closed CasRead stream without eof".to_owned();
        if !sent_any {
            return Err(CallError::Transient(msg));
        }
        // A closed channel means the receiver has gone.
        let _ = tx.send(Err(Status::unavailable(msg.clone()))).await;
        return Ok(PeerStreamOutcome::FailedAfterPartial(CallError::Transient(msg)));
    }
    Ok(PeerStreamOutcome::Streamed)
}

/// What the host at `address` knows of where each of `shas` is: each it knows of, once, of those
/// asked alone (review 509 finding 3237), paired with the exact responding transport incarnation
/// whose site verification succeeded (review 562 #3614). Where in the bucket it says one is is its
/// say-so, a hint, until read; its holders are those of the hosts sharing the bucket now alone,
/// each once, a few at most.
pub(crate) async fn locate(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    shas: &[Sha],
) -> Result<(Vec<(Sha, Located)>, Option<u64>), CallError> {
    ensure_member(cas, address, peer_gen)?;
    let asker = cas.mesh.asker()?;
    let expected_site = asker.site.clone();
    let request = proto::CasLocateRequest {
        asker: Some(asker),
        digests: shas.iter().map(|sha| sha.to_vec()).collect(),
    };
    let (answer, verified_inc) = cas.mesh.locate(address, peer_gen, request).await?;
    // A site-scoped daemon requires the responder to echo the same site (catching older daemons
    // that ignore `CasAsker.site` as well as cross-site peers; review 517 finding 3317).
    if !expected_site.is_empty() && answer.site != expected_site {
        return Err(CallError::Foreign(
            "peer did not confirm matching peer site on CasLocate (older daemon or foreign site)"
                .to_owned(),
        ));
    }
    let known: Vec<Arc<str>> = cas
        .peers()
        .map(|(_, addresses)| addresses.into_iter().map(Arc::from).collect())
        .unwrap_or_default();
    let mut unanswered: HashSet<&Sha> = shas.iter().collect();
    let mut located = Vec::with_capacity(answer.locations.len().min(shas.len()));
    for location in answer.locations {
        let invalid =
            |status: Status| CallError::Transient(format!("its answer: {}", status.message()));
        let sha = sha_of(&location.digest).map_err(invalid)?;
        if !unanswered.remove(&sha) {
            continue;
        }
        let remote = location.pack.as_ref().map(|pack| remote_of(cas, location.size, pack));
        let remote = remote.transpose().map_err(invalid)?;
        // Peers this host doesn't share the bucket and site with are none it asks.
        let mut holders = Vec::new();
        for holder in location.peers {
            let Some(known) = known.iter().find(|known| ***known == *holder) else { continue };
            add_holders(&mut holders, std::slice::from_ref(known));
        }
        let data = location.has_data.then(|| Arc::<[u8]>::from(location.data));
        located.push((sha, Located { size: location.size, data, remote, holders }));
    }
    Ok((located, verified_inc))
}

/// Tells the owner at `address` what `locations` say: blobs this host holds.
pub(crate) async fn announce(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    locations: Vec<proto::CasLocation>,
) -> Result<(), CallError> {
    let asker = cas.mesh.asker()?;
    let mut left = locations.into_iter().peekable();
    while left.peek().is_some() {
        ensure_member(cas, address, peer_gen)?;
        let mut chunk = Vec::new();
        let mut bytes = 0usize;
        while let Some(next) = left.peek() {
            let more = next.data.len();
            if !chunk.is_empty()
                && (chunk.len() >= MOST_PEER_DIGESTS || bytes + more > ANNOUNCE_BYTES)
            {
                break;
            }
            bytes += more;
            chunk.extend(left.next());
        }
        let request = proto::CasAnnounceRequest { asker: Some(asker.clone()), locations: chunk };
        cas.mesh.announce(address, peer_gen, request).await?;
    }
    Ok(())
}

/// The result of `action` the owner at `address` holds, if any.
pub(crate) async fn get_action(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    action: &Sha,
) -> Result<Option<ActionResult>, CallError> {
    ensure_member(cas, address, peer_gen)?;
    let request =
        proto::CasGetActionRequest { asker: Some(cas.mesh.asker()?), action: action.to_vec() };
    let answer = cas.mesh.get_action(address, peer_gen, request).await?;
    if !answer.found {
        return Ok(None);
    }
    let invalid =
        |status: Status| CallError::Transient(format!("its answer: {}", status.message()));
    let outputs: Result<Vec<Output>, Status> =
        answer.outputs.iter().map(|output| output_of(cas, output)).collect();
    Ok(Some(ActionResult { result: answer.result, outputs: outputs.map_err(invalid)? }))
}

/// Gives the owner at `address` the result of `action`.
pub(crate) async fn put_action(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    action: &Sha,
    kept: &ActionResult,
) -> Result<(), CallError> {
    ensure_member(cas, address, peer_gen)?;
    let request = proto::CasPutActionRequest {
        asker: Some(cas.mesh.asker()?),
        action: action.to_vec(),
        result: kept.result.clone(),
        outputs: kept.outputs.iter().map(output).collect(),
    };
    cas.mesh.put_action(address, peer_gen, request).await
}

/// The address of `asker`, a peer's call's, if it is one of the hosts sharing the bucket now, and
/// not this one: FAILED_PRECONDITION otherwise, whatever call it makes (review 501 finding 3165,
/// review 509 finding 3230). A host removed from the peers is served nothing, though its
/// credentials still let it in.
fn admitted(cas: &Cas, asker: Option<&proto::CasAsker>) -> Result<Arc<str>, Status> {
    let address = asker.map_or("", |asker| asker.address.as_str());
    let member = cas.peers().is_some_and(|(me, addresses)| {
        address != me && addresses.iter().any(|known| known == address)
    });
    if !member {
        return Err(Status::failed_precondition(format!(
            "{address:?} is none of the hosts this one shares its bucket with"
        )));
    }
    Ok(address.into())
}

/// Serves a peer's streaming `CasRead`: validates admission/digests synchronously, snapshots
/// local placements (running ONE batched pack-table lookup if the bounded index has evictions so
/// recovering an evicted entry never evicts an indexed entry in the same batch; review 562 #3612,
/// review 563 #3626, review 564 #3630), and streams each held blob in `<= STREAM_CHUNK` (1 MiB)
/// slices without buffering large raw blobs whole in memory (board 15908, hotbed question 710).
pub(crate) async fn serve_read(
    cas: &Arc<Cas>,
    request: proto::CasReadRequest,
) -> Result<CasReadStream, Status> {
    use sha2::Digest as _;
    admitted(cas, request.asker.as_ref())?;
    let shas = digests(&request.digests)?;
    let ranged = request.offset != 0 || request.limit != 0;
    if ranged && shas.len() != 1 {
        return Err(Status::invalid_argument(
            "ranged CasRead (non-zero offset or limit) requires exactly one digest",
        ));
    }
    // Capture every initially indexed local placement BEFORE `cas.place` can evict entries from a
    // tiny bounded index (#3630).
    let (mut placements, has_evictions) = {
        let index = cas.index.lock().unwrap();
        let mut map = HashMap::new();
        for &sha in &shas {
            if let Some(local) = index.peek(&sha).and_then(|entry| entry.local) {
                map.insert(sha, local);
            }
        }
        (map, index.evictions() > 0)
    };
    if has_evictions {
        let missed: HashSet<Sha> = {
            let memory = cas.memory.lock().unwrap();
            shas.iter()
                .copied()
                .filter(|sha| !placements.contains_key(sha) && memory.peek(sha).is_none())
                .collect()
        };
        if !missed.is_empty() {
            let hits =
                host_fs::blocking_async(|| cas.store.lookup_local_batch(&missed, &cas.settings))
                    .await;
            for (&sha, &(pack, stored, own, ref remote_key)) in &hits {
                if cas.place(sha, stored.raw_len, pack, stored, own) {
                    placements.insert(sha, super::Local { pack, stored, own });
                }
                if let Some((key, remote_verified)) = remote_key {
                    cas.learn_remote_with(
                        sha,
                        Remote { key: Arc::clone(key), stored },
                        *remote_verified,
                    );
                }
            }
        }
    }
    let cas_task = Arc::clone(cas);
    let req_offset = request.offset;
    let req_limit = request.limit;
    let multi = shas.len() > 1;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<proto::CasReadChunk, Status>>(4);
    cas.spawn(async move {
        let cas = cas_task;
        let mut batch_bytes = 0u64;
        let mut streamed_any = false;
        'shas: for sha in shas {
            // Fast path: blob in memory.
            let mem_blob = cas.memory.lock().unwrap().get(&sha).cloned();
            if let Some(blob) = mem_blob {
                let total_size = blob.len() as u64;
                if ranged && req_offset > total_size {
                    // A closed channel means the receiver has gone.
                    let _ = tx
                        .send(Err(Status::out_of_range(format!(
                            "offset {req_offset} past blob size {total_size}"
                        ))))
                        .await;
                    return;
                }
                let start = if ranged { req_offset } else { 0 };
                let want = if ranged && req_limit != 0 {
                    req_limit.min(total_size - start)
                } else {
                    total_size - start
                };
                if multi {
                    if want > MOST_BYTES {
                        continue;
                    }
                    if batch_bytes > 0 && batch_bytes.saturating_add(want) > MOST_BYTES {
                        break;
                    }
                }
                batch_bytes = batch_bytes.saturating_add(want);
                streamed_any = true;
                if want == 0 {
                    if tx
                        .send(Ok(proto::CasReadChunk {
                            digest: sha.to_vec(),
                            total_size,
                            offset: start,
                            data: Vec::new(),
                            eof: true,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    continue;
                }
                let mut pos = 0u64;
                while pos < want {
                    let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                    let off = start + pos;
                    let eof = pos + take as u64 == want;
                    let slice = &blob[off as usize..off as usize + take];
                    if tx
                        .send(Ok(proto::CasReadChunk {
                            digest: sha.to_vec(),
                            total_size,
                            offset: off,
                            data: slice.to_vec(),
                            eof,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    pos += take as u64;
                }
                continue;
            }
            // Local disk path: stream raw blobs straight from their pack file in 1 MiB slices!
            let local = cas
                .index
                .lock()
                .unwrap()
                .get(&sha)
                .and_then(|entry| entry.local)
                .or_else(|| placements.get(&sha).copied());
            let Some(local) = local else { continue };
            let total_size = local.stored.raw_len;
            if ranged && req_offset > total_size {
                // A closed channel means the receiver has gone.
                let _ = tx
                    .send(Err(Status::out_of_range(format!(
                        "offset {req_offset} past blob size {total_size}"
                    ))))
                    .await;
                return;
            }
            let start = if ranged { req_offset } else { 0 };
            let want = if ranged && req_limit != 0 {
                req_limit.min(total_size - start)
            } else {
                total_size - start
            };
            if multi {
                if want > MOST_BYTES {
                    continue;
                }
                if batch_bytes > 0 && batch_bytes.saturating_add(want) > MOST_BYTES {
                    break;
                }
            }
            if local.stored.encoding == Encoding::Raw {
                if local.stored.len != local.stored.raw_len {
                    continue;
                }
                let Some(pack) = cas.store.pack(local.pack) else {
                    continue;
                };
                let req_end = start.saturating_add(want);
                let mut crc = extent_frame::Crc::new();
                let mut hasher = sha2::Sha256::new();
                let mut sent_for_blob = false;
                let mut pos = 0u64;
                let mut held_final: Option<(u64, Vec<u8>)> = None;
                while pos < total_size {
                    if tx.is_closed() {
                        return;
                    }
                    let take = (total_size - pos).min(format::STREAM_CHUNK as u64) as usize;
                    let Some(file_off) = local.stored.offset.checked_add(pos) else {
                        if sent_for_blob {
                            // A closed channel means the receiver has gone.
                            let _ =
                                tx.send(Err(Status::data_loss("local pack offset overflow"))).await;
                            return;
                        }
                        continue 'shas;
                    };
                    let pack_ref = Arc::clone(&pack);
                    let read =
                        host_fs::blocking_async(move || pack_ref.read_slice(file_off, take)).await;
                    let buf = match read {
                        Ok(buf) => buf,
                        Err(err) => {
                            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                                cas.forget_placed(&sha, local.pack, local.stored);
                            }
                            if sent_for_blob {
                                // A closed channel means the receiver has gone.
                                let _ = tx
                                    .send(Err(Status::unavailable(format!(
                                        "reading local pack mid-stream: {err}"
                                    ))))
                                    .await;
                                return;
                            }
                            continue 'shas;
                        }
                    };
                    crc.update(&buf);
                    hasher.update(&buf);
                    let slice_end = pos + take as u64;
                    let emit_start = pos.max(start);
                    let emit_end = slice_end.min(req_end);
                    if emit_start < emit_end {
                        let sub_start = (emit_start - pos) as usize;
                        let sub_end = (emit_end - pos) as usize;
                        let data = if sub_start == 0 && sub_end == buf.len() {
                            buf
                        } else {
                            buf[sub_start..sub_end].to_vec()
                        };
                        if emit_end == req_end {
                            held_final = Some((emit_start, data));
                        } else {
                            sent_for_blob = true;
                            streamed_any = true;
                            if tx
                                .send(Ok(proto::CasReadChunk {
                                    digest: sha.to_vec(),
                                    total_size,
                                    offset: emit_start,
                                    data,
                                    eof: false,
                                }))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    pos += take as u64;
                }
                let actual_crc = crc.finish();
                let actual_sha: Sha = hasher.finalize().into();
                if actual_crc != local.stored.crc || actual_sha != sha {
                    bucket_cell::buggify::probe("cas_corrupt_detected");
                    cas.counts.corrupt.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    cas.forget_placed(&sha, local.pack, local.stored);
                    if sent_for_blob {
                        // A closed channel means the receiver has gone.
                        let _ = tx
                            .send(Err(Status::data_loss(format!(
                                "{}: corrupt local pack mid-stream",
                                format::hex(&sha)
                            ))))
                            .await;
                        return;
                    }
                    continue;
                }
                if want == 0 {
                    streamed_any = true;
                    if tx
                        .send(Ok(proto::CasReadChunk {
                            digest: sha.to_vec(),
                            total_size,
                            offset: start,
                            data: Vec::new(),
                            eof: true,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                } else if let Some((chunk_off, buf)) = held_final {
                    streamed_any = true;
                    if tx
                        .send(Ok(proto::CasReadChunk {
                            digest: sha.to_vec(),
                            total_size,
                            offset: chunk_off,
                            data: buf,
                            eof: true,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                batch_bytes = batch_bytes.saturating_add(want);
                continue;
            }
            // Compressed local blob (always <= MAX_UNARY_BLOB): unpack and slice into 1 MiB chunks.
            let Some(blob) = cas.held_with(&sha, Some(local)).await else { continue };
            batch_bytes = batch_bytes.saturating_add(want);
            streamed_any = true;
            if want == 0 {
                if tx
                    .send(Ok(proto::CasReadChunk {
                        digest: sha.to_vec(),
                        total_size,
                        offset: start,
                        data: Vec::new(),
                        eof: true,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }
            let mut pos = 0u64;
            while pos < want {
                let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                let off = start + pos;
                let eof = pos + take as u64 == want;
                let slice = &blob[off as usize..off as usize + take];
                if tx
                    .send(Ok(proto::CasReadChunk {
                        digest: sha.to_vec(),
                        total_size,
                        offset: off,
                        data: slice.to_vec(),
                        eof,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                pos += take as u64;
            }
        }
        if streamed_any {
            bucket_cell::buggify::probe("cas_serve_peer_read");
        }
    });
    Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
}

/// Serves a peer's `CasLocate`: what this host knows of where each blob asked is, itself among
/// the holders if it holds it, its bytes if small and in memory.
pub(crate) fn serve_locate(
    cas: &Cas,
    request: proto::CasLocateRequest,
) -> Result<proto::CasLocateResponse, Status> {
    admitted(cas, request.asker.as_ref())?;
    let shas = digests(&request.digests)?;
    let me = cas.peers().map(|(me, _)| me);
    let mut local_fallback = std::collections::HashMap::new();
    if cas.index_has_evictions() {
        let missed: HashSet<Sha> = shas
            .iter()
            .copied()
            .filter(|sha| cas.located_here(sha).is_none() || !cas.holds(sha))
            .collect();
        if !missed.is_empty() {
            local_fallback = local_cell::upload::blocking(|| {
                cas.store.lookup_local_batch(&missed, &cas.settings)
            });
        }
    }
    let mut locations = Vec::new();
    let mut data_bytes = 0usize;
    for sha in shas {
        let local_hit = local_fallback.get(&sha);
        let known = match cas.located_here(&sha) {
            Some(mut known) => {
                if known.remote.is_none()
                    && let Some((_, stored, _, Some((key, _)))) = local_hit
                {
                    let remote = Remote { key: Arc::clone(key), stored: *stored };
                    if !cas.is_retired(&sha, &remote) {
                        known.remote = Some(remote);
                    }
                }
                known
            }
            None => match local_hit {
                Some((_, stored, _, remote_key)) => {
                    let remote = remote_key
                        .as_ref()
                        .map(|(key, _)| Remote { key: Arc::clone(key), stored: *stored })
                        .filter(|remote| !cas.is_retired(&sha, remote));
                    Located { size: stored.raw_len, data: None, remote, holders: Vec::new() }
                }
                None => continue,
            },
        };
        let mut peers: Vec<String> = known.holders.iter().map(ToString::to_string).collect();
        if (cas.holds(&sha) || local_hit.is_some())
            && let Some(me) = &me
            && !peers.iter().any(|p| p == me)
        {
            peers.insert(0, me.clone());
        }
        // Its bytes if small, in memory, and within what the answer carries of them.
        let data = (known.size < cas.settings.push_below_bytes)
            .then(|| cas.memory.lock().unwrap().peek(&sha).cloned())
            .flatten()
            .filter(|data| data_bytes.saturating_add(data.len()) <= LOCATE_BYTES);
        data_bytes = data_bytes.saturating_add(data.as_ref().map_or(0, |data| data.len()));
        locations.push(proto::CasLocation {
            digest: sha.to_vec(),
            size: known.size,
            peers,
            pack: known.remote.as_ref().map(pack_location),
            has_data: data.is_some(),
            data: data.map(|data| data.to_vec()).unwrap_or_default(),
        });
    }
    if !locations.is_empty() {
        bucket_cell::buggify::probe("cas_serve_peer_locate");
    }
    Ok(proto::CasLocateResponse { locations, site: cas.mesh.site() })
}

/// Serves a peer's `CasAnnounce`: each blob noted as held by the asker, where in the bucket it
/// says, and its bytes kept in memory if given and its own.
pub(crate) fn serve_announce(
    cas: &Cas,
    request: proto::CasAnnounceRequest,
) -> Result<proto::CasAnnounceResponse, Status> {
    // A holder this host would never ask is none it notes (review 501 finding 3165).
    let holder = admitted(cas, request.asker.as_ref())?;
    if request.locations.len() > MOST_PEER_DIGESTS {
        return Err(Status::invalid_argument(format!(
            "{} locations, past {MOST_PEER_DIGESTS}",
            request.locations.len()
        )));
    }
    // Every location checked before any is noted.
    let mut noted = Vec::with_capacity(request.locations.len());
    for location in request.locations {
        let sha = sha_of(&location.digest)?;
        if location.size > format::MAX_BLOB {
            return Err(Status::invalid_argument(format!("a blob of {} bytes", location.size)));
        }
        let remote = location.pack.as_ref().map(|pack| remote_of(cas, location.size, pack));
        let remote = remote.transpose()?;
        let data = match location.has_data {
            true => {
                let digest = Digest { sha, size: location.size };
                if !super::check_found(&digest, &location.data) {
                    return Err(Status::invalid_argument(format!(
                        "{}: the bytes given are not its",
                        format::hex(&sha)
                    )));
                }
                Some(Arc::<[u8]>::from(location.data))
            }
            false => None,
        };
        noted.push((sha, location.size, remote, data));
    }
    if !noted.is_empty() {
        bucket_cell::buggify::probe("cas_serve_peer_announce");
    }
    for (sha, size, remote, data) in noted {
        let mut taken = false;
        {
            let mut index = cas.index.lock().unwrap();
            let retired = cas.retired.lock().unwrap();
            let retired_packs = cas.retired_packs.lock().unwrap();
            let replaced_packs = cas.replaced_packs.lock().unwrap();
            let pending_reconcile = cas.pending_reconcile_packs.lock().unwrap();
            index.update(sha, |entry| {
                // A length other than the one this host knows is no word of the blob (review 509
                // finding 3225).
                if !entry.sized(size, &retired_packs) {
                    return;
                }
                taken = true;
                entry.held_by(Arc::clone(&holder));
                // The asker's say-so: read and checked before anything relies on it but a read.
                // Honor `replaced_packs` and `pending_reconcile_packs` under the index lock so
                // peer announcements cannot resurrect stale coordinates or promote unverified
                // recovered `.up` packs (board 16140, review 622 #3921).
                if let Some(remote) = remote
                    && retired.peek(&(sha, remote.clone())).is_none()
                    && retired_packs.peek(&remote.key).is_none()
                    && !replaced_packs.rejects(sha, &remote)
                    && !pending_reconcile.contains(&remote.key)
                {
                    entry.hint(remote, &retired_packs);
                }
            });
        }
        if let Some(data) = data.filter(|_| taken) {
            cas.remember(sha, &data);
        }
    }
    Ok(proto::CasAnnounceResponse {})
}

/// Serves a peer's `CasGetAction`: the result of the action this host holds, if any.
pub(crate) fn serve_get_action(
    cas: &Cas,
    request: proto::CasGetActionRequest,
) -> Result<proto::CasGetActionResponse, Status> {
    admitted(cas, request.asker.as_ref())?;
    let action = sha_of(&request.action)?;
    Ok(match cas.held_action(&action) {
        Some(kept) => proto::CasGetActionResponse {
            found: true,
            result: kept.result.clone(),
            outputs: kept.outputs.iter().map(output).collect(),
        },
        None => proto::CasGetActionResponse::default(),
    })
}

/// Serves a peer's `CasPutAction`: the result kept here, its owner.
pub(crate) fn serve_put_action(
    cas: &Cas,
    request: proto::CasPutActionRequest,
) -> Result<proto::CasPutActionResponse, Status> {
    admitted(cas, request.asker.as_ref())?;
    let action = sha_of(&request.action)?;
    if request.result.len() as u64 > format::MAX_RESULT {
        return Err(Status::invalid_argument(format!(
            "a result of {} bytes",
            request.result.len()
        )));
    }
    if request.outputs.len() > MOST_OUTPUTS {
        return Err(Status::invalid_argument(format!("{} outputs", request.outputs.len())));
    }
    let outputs: Result<Vec<Output>, Status> =
        request.outputs.iter().map(|output| output_of(cas, output)).collect();
    cas.keep_action(action, ActionResult { result: request.result, outputs: outputs? });
    Ok(proto::CasPutActionResponse {})
}
