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
use std::collections::HashSet;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tonic::Status;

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
    ) -> Result<proto::CasReadResponse, CallError>;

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

/// `call`'s answer within `deadline`, classified for circuit breaking and foreign-peer exclusion.
async fn answered<T>(
    deadline: Duration,
    call: impl Future<Output = Result<tonic::Response<T>, Status>>,
) -> Result<T, CallError> {
    match tokio::time::timeout(deadline, call).await {
        Ok(Ok(response)) => Ok(response.into_inner()),
        Ok(Err(status)) if status.code() == tonic::Code::FailedPrecondition => {
            let msg = status.message().to_owned();
            if msg.contains("keeps no blobs") {
                Err(CallError::Disabled(msg))
            } else if msg.contains("shares its bucket with") {
                // Transient rolling-SetPeers membership skew on CasAnnounce: retry after backoff
                // rather than permanently marking the peer foreign.
                Err(CallError::Transient(msg))
            } else {
                Err(CallError::Foreign(msg))
            }
        }
        Ok(Err(status)) => {
            Err(CallError::Transient(format!("{:?}: {}", status.code(), status.message())))
        }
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
        let (_, channel) = self.channel_at(address, peer_gen).ok()?;
        Some(channel.incarnation())
    }

    async fn read(
        &self,
        address: &str,
        peer_gen: u64,
        request: proto::CasReadRequest,
    ) -> Result<proto::CasReadResponse, CallError> {
        let (daemon, channel) = self.channel_at(address, peer_gen)?;
        Self::require_verified_on(&daemon, address, peer_gen, &channel)?;
        let mut client = Self::connect_client(&daemon, address, READ_DEADLINE, &channel).await?;
        let res = answered(READ_DEADLINE, client.cas_read(request)).await;
        Self::finish_call(&daemon, address, &channel, res)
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

/// The blobs of `shas` the peer at `address` holds: unchecked, its caller checks each.
pub(crate) async fn read(
    cas: &Cas,
    address: &str,
    peer_gen: u64,
    shas: &[Sha],
) -> Result<Vec<(Sha, Arc<[u8]>)>, CallError> {
    ensure_member(cas, address, peer_gen)?;
    let request = proto::CasReadRequest {
        asker: Some(cas.mesh.asker()?),
        digests: shas.iter().map(|sha| sha.to_vec()).collect(),
    };
    let answer = cas.mesh.read(address, peer_gen, request).await?;
    let mut given = Vec::with_capacity(answer.blobs.len());
    for blob in answer.blobs {
        let sha = sha_of(&blob.digest)
            .map_err(|status| CallError::Transient(status.message().to_owned()))?;
        given.push((sha, blob.data.into()));
    }
    Ok(given)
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

/// Serves a peer's `CasRead`: the blobs asked this host holds, checked, [`MOST_BYTES`] of them at
/// most. Snapshots initial local index placements for the whole batch and runs ONE batched
/// off-worker local pack scan for misses when the bounded digest index has evictions so placing
/// recovered hits cannot evict an initial hit in the same batch (review 562 #3612, review 563
/// #3626, review 564 #3630).
pub(crate) async fn serve_read(
    cas: &Arc<Cas>,
    request: proto::CasReadRequest,
) -> Result<proto::CasReadResponse, Status> {
    admitted(cas, request.asker.as_ref())?;
    let shas = digests(&request.digests)?;
    // Capture every initially indexed local placement BEFORE `cas.place` can evict entries from a
    // tiny bounded index (#3630).
    let (mut placements, has_evictions) = {
        let index = cas.index.lock().unwrap();
        let mut map = std::collections::HashMap::new();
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
            let hits = local_cell::upload::blocking(|| {
                cas.store.lookup_local_batch(&missed, &cas.settings)
            });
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
    let mut blobs = Vec::new();
    let mut bytes = 0u64;
    for sha in shas {
        let fallback = placements.get(&sha).copied();
        let Some(blob) = cas.held_with(&sha, fallback).await else { continue };
        let more = blob.len() as u64;
        if bytes.saturating_add(more) > MOST_BYTES {
            break;
        }
        bytes = bytes.saturating_add(more);
        blobs.push(proto::CasBlob { digest: sha.to_vec(), data: blob.to_vec() });
    }
    if !blobs.is_empty() {
        bucket_cell::buggify::probe("cas_serve_peer_read");
    }
    Ok(proto::CasReadResponse { blobs })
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
