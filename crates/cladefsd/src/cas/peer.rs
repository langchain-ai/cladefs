// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's calls between the hosts sharing the bucket (board 15894; `CasRead`,
//! `CasLocate`, `CasAnnounce`, `CasGetAction` and `CasPutAction` of `cladefs.peer.v1.Peer`), on
//! the daemon's pooled, mutually authenticated peer channels (`crate::peers`): made here, and
//! served here once `crate::peers` admitted their asker (its region, its address).
//!
//! What a peer says is untrusted, as every peer's is (AGENTS.md, Trust boundaries): each digest
//! checked to be a SHA-256's 32 bytes, each blob given checked against its digest by whoever uses
//! it, each location in the bucket checked to name a pack of this prefix and a range a pack may
//! hold, before any of it is noted.

use super::format::{self, ActionResult, Encoding, Output, Sha, Stored};
use super::{Cas, Digest, Located, MOST_BYTES, MOST_PEER_DIGESTS, Remote, sha_of};
use crate::Daemon;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tonic::Status;

/// The peer service's messages.
pub(crate) use crate::peers::proto;

/// How long a call of a peer's takes at most: a read of 48 MiB of blobs among them.
const DEADLINE: Duration = Duration::from_secs(30);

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
    /// This host's peer address and the hosts sharing the bucket now, its own among them: none if
    /// it asks no peers.
    fn members(&self) -> Option<(String, Vec<String>)>;

    /// Who this host is, as its calls say it.
    fn asker(&self) -> Result<proto::CasAsker, String>;

    async fn read(
        &self,
        address: &str,
        request: proto::CasReadRequest,
    ) -> Result<proto::CasReadResponse, String>;

    async fn locate(
        &self,
        address: &str,
        request: proto::CasLocateRequest,
    ) -> Result<proto::CasLocateResponse, String>;

    async fn announce(
        &self,
        address: &str,
        request: proto::CasAnnounceRequest,
    ) -> Result<(), String>;

    async fn get_action(
        &self,
        address: &str,
        request: proto::CasGetActionRequest,
    ) -> Result<proto::CasGetActionResponse, String>;

    async fn put_action(
        &self,
        address: &str,
        request: proto::CasPutActionRequest,
    ) -> Result<(), String>;
}

/// The daemon's peers, as its CAS asks them: on its pooled, mutually authenticated channels
/// (`crate::peers`), each call answered within [`DEADLINE`].
pub(crate) struct DaemonMesh(pub Weak<Daemon>);

impl DaemonMesh {
    /// A client of the peer at `address`, and its channel, held as long as the call.
    fn client(
        &self,
        address: &str,
    ) -> Result<(crate::peers::Client, crate::peers::PeerChannel), String> {
        let daemon = self.0.upgrade().ok_or("the daemon is gone")?;
        crate::peers::client_on(&daemon, address)
    }
}

/// `call`'s answer within [`DEADLINE`], as a peer's failure says it.
async fn answered<T>(
    call: impl Future<Output = Result<tonic::Response<T>, Status>>,
) -> Result<T, String> {
    match tokio::time::timeout(DEADLINE, call).await {
        Ok(Ok(response)) => Ok(response.into_inner()),
        Ok(Err(status)) => Err(format!("{:?}: {}", status.code(), status.message())),
        Err(_) => Err(format!("no answer within {DEADLINE:?}")),
    }
}

#[async_trait::async_trait]
impl Mesh for DaemonMesh {
    fn members(&self) -> Option<(String, Vec<String>)> {
        let daemon = self.0.upgrade()?;
        let peers = cladefs_core::bucket::peers_on(&daemon.host)?;
        Some((peers.me().to_owned(), peers.addresses()))
    }

    fn asker(&self) -> Result<proto::CasAsker, String> {
        let daemon = self.0.upgrade().ok_or("the daemon is gone")?;
        let (bucket, region) = daemon.peer_region.get().cloned().ok_or("serving no peers")?;
        let peers = cladefs_core::bucket::peers_on(&daemon.host).ok_or("asking no peers")?;
        Ok(proto::CasAsker {
            bucket,
            home: region.map_or(0, |region| u32::from(region.home)),
            root: region.map_or(0, |region| region.root),
            address: peers.me().to_owned(),
        })
    }

    async fn read(
        &self,
        address: &str,
        request: proto::CasReadRequest,
    ) -> Result<proto::CasReadResponse, String> {
        let (mut client, _channel) = self.client(address)?;
        answered(client.cas_read(request)).await
    }

    async fn locate(
        &self,
        address: &str,
        request: proto::CasLocateRequest,
    ) -> Result<proto::CasLocateResponse, String> {
        let (mut client, _channel) = self.client(address)?;
        answered(client.cas_locate(request)).await
    }

    async fn announce(
        &self,
        address: &str,
        request: proto::CasAnnounceRequest,
    ) -> Result<(), String> {
        let (mut client, _channel) = self.client(address)?;
        answered(client.cas_announce(request)).await.map(drop)
    }

    async fn get_action(
        &self,
        address: &str,
        request: proto::CasGetActionRequest,
    ) -> Result<proto::CasGetActionResponse, String> {
        let (mut client, _channel) = self.client(address)?;
        answered(client.cas_get_action(request)).await
    }

    async fn put_action(
        &self,
        address: &str,
        request: proto::CasPutActionRequest,
    ) -> Result<(), String> {
        let (mut client, _channel) = self.client(address)?;
        answered(client.cas_put_action(request)).await.map(drop)
    }
}

/// The blobs of `shas` the peer at `address` holds: unchecked, its caller checks each.
pub(crate) async fn read(
    cas: &Cas,
    address: &str,
    shas: &[Sha],
) -> Result<Vec<(Sha, Arc<[u8]>)>, String> {
    let request = proto::CasReadRequest {
        asker: Some(cas.mesh.asker()?),
        digests: shas.iter().map(|sha| sha.to_vec()).collect(),
    };
    let answer = cas.mesh.read(address, request).await?;
    let mut given = Vec::with_capacity(answer.blobs.len());
    for blob in answer.blobs {
        let sha = sha_of(&blob.digest).map_err(|status| status.message().to_owned())?;
        given.push((sha, blob.data.into()));
    }
    Ok(given)
}

/// What the host at `address` knows of where each of `shas` is: each it knows of. Where in the
/// bucket it says one is is its say-so, a hint, until read; its holders are those of the hosts
/// sharing the bucket now alone.
pub(crate) async fn locate(
    cas: &Cas,
    address: &str,
    shas: &[Sha],
) -> Result<Vec<(Sha, Located)>, String> {
    let request = proto::CasLocateRequest {
        asker: Some(cas.mesh.asker()?),
        digests: shas.iter().map(|sha| sha.to_vec()).collect(),
    };
    let answer = cas.mesh.locate(address, request).await?;
    let known: Vec<String> = cas.peers().map(|(_, addresses)| addresses).unwrap_or_default();
    let mut located = Vec::with_capacity(answer.locations.len());
    for location in answer.locations {
        let invalid = |status: Status| format!("its answer: {}", status.message());
        let sha = sha_of(&location.digest).map_err(invalid)?;
        let remote = location.pack.as_ref().map(|pack| remote_of(cas, location.size, pack));
        let remote = remote.transpose().map_err(invalid)?;
        // Peers this host doesn't share the bucket with are none it asks.
        let holders = location
            .peers
            .into_iter()
            .filter(|holder| known.contains(holder))
            .map(Arc::<str>::from)
            .collect();
        let data = location.has_data.then(|| Arc::<[u8]>::from(location.data));
        located.push((sha, Located { size: location.size, data, remote, holders }));
    }
    Ok(located)
}

/// Tells the owner at `address` what `locations` say: blobs this host holds.
pub(crate) async fn announce(
    cas: &Cas,
    address: &str,
    locations: Vec<proto::CasLocation>,
) -> Result<(), String> {
    let asker = cas.mesh.asker()?;
    let mut left = locations.into_iter().peekable();
    while left.peek().is_some() {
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
        cas.mesh.announce(address, request).await?;
    }
    Ok(())
}

/// The result of `action` the owner at `address` holds, if any.
pub(crate) async fn get_action(
    cas: &Cas,
    address: &str,
    action: &Sha,
) -> Result<Option<ActionResult>, String> {
    let request =
        proto::CasGetActionRequest { asker: Some(cas.mesh.asker()?), action: action.to_vec() };
    let answer = cas.mesh.get_action(address, request).await?;
    if !answer.found {
        return Ok(None);
    }
    let invalid = |status: Status| format!("its answer: {}", status.message());
    let outputs: Result<Vec<Output>, Status> =
        answer.outputs.iter().map(|output| output_of(cas, output)).collect();
    Ok(Some(ActionResult { result: answer.result, outputs: outputs.map_err(invalid)? }))
}

/// Gives the owner at `address` the result of `action`.
pub(crate) async fn put_action(
    cas: &Cas,
    address: &str,
    action: &Sha,
    kept: &ActionResult,
) -> Result<(), String> {
    let request = proto::CasPutActionRequest {
        asker: Some(cas.mesh.asker()?),
        action: action.to_vec(),
        result: kept.result.clone(),
        outputs: kept.outputs.iter().map(output).collect(),
    };
    cas.mesh.put_action(address, request).await
}

/// Serves a peer's `CasRead`: the blobs asked this host holds, checked, [`MOST_BYTES`] of them at
/// most.
pub(crate) async fn serve_read(
    cas: &Arc<Cas>,
    request: proto::CasReadRequest,
) -> Result<proto::CasReadResponse, Status> {
    let shas = digests(&request.digests)?;
    let mut blobs = Vec::new();
    let mut bytes = 0u64;
    for sha in shas {
        let Some(blob) = cas.held(&sha).await else { continue };
        let more = blob.len() as u64;
        if bytes.saturating_add(more) > MOST_BYTES {
            break;
        }
        bytes = bytes.saturating_add(more);
        blobs.push(proto::CasBlob { digest: sha.to_vec(), data: blob.to_vec() });
    }
    Ok(proto::CasReadResponse { blobs })
}

/// Serves a peer's `CasLocate`: what this host knows of where each blob asked is, itself among
/// the holders if it holds it, its bytes if small and in memory.
pub(crate) fn serve_locate(
    cas: &Cas,
    request: proto::CasLocateRequest,
) -> Result<proto::CasLocateResponse, Status> {
    let shas = digests(&request.digests)?;
    let me = cas.peers().map(|(me, _)| me);
    let mut locations = Vec::new();
    let mut data_bytes = 0usize;
    for sha in shas {
        let Some(known) = cas.located_here(&sha) else { continue };
        let mut peers: Vec<String> = known.holders.iter().map(ToString::to_string).collect();
        if cas.holds(&sha)
            && let Some(me) = &me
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
    Ok(proto::CasLocateResponse { locations })
}

/// Serves a peer's `CasAnnounce`: each blob noted as held by the asker, where in the bucket it
/// says, and its bytes kept in memory if given and its own.
pub(crate) fn serve_announce(
    cas: &Cas,
    request: proto::CasAnnounceRequest,
) -> Result<proto::CasAnnounceResponse, Status> {
    let holder: Arc<str> = request.asker.map(|asker| asker.address).unwrap_or_default().into();
    // A holder this host would never ask is none it notes (review 501 finding 3165): one of the
    // hosts sharing the bucket now, and not this one.
    let member = cas.peers().is_some_and(|(me, addresses)| {
        *holder != *me && addresses.iter().any(|address| **address == *holder)
    });
    if !member {
        return Err(Status::failed_precondition(format!(
            "{holder:?} is none of the hosts this one shares its bucket with"
        )));
    }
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
    for (sha, size, remote, data) in noted {
        cas.index.lock().unwrap().update(sha, |entry| {
            entry.size = size;
            entry.held_by(Arc::clone(&holder));
            // The asker's say-so: read and checked before anything relies on it but a read.
            if let Some(remote) = remote {
                entry.hint(remote);
            }
        });
        if let Some(data) = data {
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
