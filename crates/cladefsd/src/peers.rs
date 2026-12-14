// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's part in the hosts sharing its bucket (TASK-406.2, `crate::bucket::peers`):
//! it serves them parts of the bucket's objects over gRPC, at `CLADEFSD_PEER_ADDRESS`
//! (`proto/cladefs/peer/v1/peer.proto`), and its cells' fetchers ask them for the parts they own,
//! `CLADEFSD_PEERS` naming them at its start and the control API's `SetPeers` at any time.
//! What it serves comes from the host's memory and part cache, which it needs, or from the bucket
//! once, however many hosts ask at once ([`crate::bucket::serving_peers`]).
//!
//! cladefs: peers are untrusted until they authenticate (board 8437, AGENTS.md's Trust boundaries):
//! the service and its clients authenticate each other by mutual TLS ([`Credentials`]), every call
//! GetPart's too, before any is served, unless `[peers].insecure_disable_mtls` has them speak in
//! the clear, unauthenticated ([`Security::Plaintext`]); a host holds at most so many connections of a peer and of
//! all ([`Connections`]), so many streams on each, and each call's messages to what it needs
//! ([`Limited`]). A refusal says nothing of this host's bucket.

use crate::Daemon;
use crate::grpc::Served;
use cladefs_core::bucket::peers::{Asked, Link, Peers, Refusal, Region, admits_site};
use futures::FutureExt as _;
use futures::future::BoxFuture;
use proto::peer_client::PeerClient;
use proto::peer_server::PeerServer;
use proto::{GetPartRequest, GetPartResponse};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status};

/// What hosts sharing a bucket serve each other, generated from its .proto.
pub mod proto {
    pub use cladefs_proto::peer_v1::*;
}

/// How long a host waits to connect to a peer: on the hosts' own network, a peer slower than this
/// is as good as down.
const CONNECT: Duration = Duration::from_secs(1);

/// How long a host waits for a part a peer serves: one the peer fetches from the bucket itself,
/// behind others in its budget, takes the bucket's latency and more.
const DEADLINE: Duration = Duration::from_secs(5);

/// How often a peer HTTP/2 connection pings its peer; unanswered past [`CONNECT`] ends it.
const KEEPALIVE: Duration = Duration::from_secs(5);

/// cladefs: the largest message the peer service sends, and takes of a hand-over, which names every
/// file of its cell (doc-25).
pub(crate) const MESSAGE_MOST: usize = 64 << 20;

/// cladefs: the largest message of each call the peer service takes (board 8437), refused by its
/// decoder past it, before it is held whole ([`Limited`]): the calls naming a few numbers, a key or
/// a path (`PATH_MAX`), 64 KiB; a migration's piece of a file (`migration::PIECE`), the holes of a
/// file's last piece beside it, as many as 12 MiB name; a hand-over, [`MESSAGE_MOST`].
#[cfg(not(madsim))]
const SMALL_MOST: usize = 64 << 10;
#[cfg(not(madsim))]
const FILE_MOST: usize = crate::migration::PIECE + (12 << 20);
#[cfg(not(madsim))]
const HAND_OVER_MOST: usize = MESSAGE_MOST;
/// cladefs: the CAS's calls (board 15894): 4096 digests, or the small blobs an announcement
/// carries (8 MiB), or an action's result (8 MiB) and its outputs, with room for the rest.
#[cfg(not(madsim))]
const CAS_MOST: usize = 24 << 20;

/// cladefs: the most streams a peer's connection carries at once (board 8437).
#[cfg(not(madsim))]
const STREAMS_MOST: u32 = 8192;

/// cladefs: HTTP/2 flow-control windows for peer links (board 15486). Hyper's 64 KiB default
/// stalls 1 MiB `GetPart` responses for multiple RTTs and lets concurrent read-ahead streams
/// starve demand reads on the pooled HTTP/2 connection. Set explicitly (without
/// `http2_adaptive_window`, which overrides initial windows back to 64 KiB during cold start) so
/// the first cold-boot burst runs at full bandwidth from byte 1.
#[cfg(not(madsim))]
const PEER_H2_STREAM_WINDOW: u32 = 4 << 20;
#[cfg(not(madsim))]
const PEER_H2_CONN_WINDOW: u32 = 16 << 20;

/// cladefs: the most connections the peer service holds of one peer's address, and of all (board
/// 8437).
#[cfg(not(madsim))]
const PEER_CONNECTIONS_MOST: usize = 16;
#[cfg(not(madsim))]
const CONNECTIONS_MOST: usize = 1024;

/// cladefs: the name every peer's certificate is for (board 8437): the hosts' CA signs only their
/// daemons', so that a certificate it signed is a host's, whatever its address.
#[cfg(not(madsim))]
const PEER_NAME: &str = "cladefs-peer";

/// cladefs: the format family versions (current write version and oldest readable version) this
/// daemon advertises when talking to peers (doc-28, board 10054): its cell directories'
/// (`local_cell::FORMAT`), its cell records' (`crate::cell_dir::FORMAT`), its extent frames'
/// (`extent_frame::FORMAT`), and its bucket's layout's (`bucket_cell::layout::FORMAT`).
#[cfg(test)]
pub(crate) fn current_formats() -> proto::Formats {
    formats_for_ratchet(formats::Ratchet::default_current())
}

/// cladefs: the format versions advertised for `host`, honoring its loaded bucket storage ratchet
/// so a storage-1 sender advertises `bucket_layout = 35` to v35 peers (board 15048, review 241
/// finding 1242).
pub(crate) fn formats_for_host(host: &cladefs_core::Host) -> proto::Formats {
    formats_for_ratchet(host.bucket_host().ratchet())
}

fn formats_for_ratchet(ratchet: &formats::Ratchet) -> proto::Formats {
    let storage = ratchet.storage();
    let mut versions = proto::Formats {
        cell_directory: local_cell::FORMAT.current,
        cell_records: cladefs_core::cell_dir::FORMAT.current,
        extent_frame: extent_frame::FORMAT.current,
        bucket_layout: bucket_cell::layout::format_for_storage(storage),
        cell_directory_oldest: local_cell::FORMAT.oldest,
        cell_records_oldest: cladefs_core::cell_dir::FORMAT.oldest,
        extent_frame_oldest: extent_frame::FORMAT.oldest,
        bucket_layout_oldest: bucket_cell::layout::FORMAT.oldest,
    };
    // A test's daemon of another build's cell directories: `peers::formats=return(15)`.
    if let Some(cell) = cell_directory_override() {
        versions.cell_directory = cell;
        versions.cell_directory_oldest = cell;
    }
    versions
}

/// cladefs: a test failpoint (`peers::formats=return(N)`) overriding this host's cell directory
/// version for both sending and receiving, simulating a peer of another build.
fn cell_directory_override() -> Option<u32> {
    fail::fail_point!("peers::formats", |value: Option<String>| {
        // Unparseable failpoint text falls back to 0, which is outside every format's range.
        Some(value.and_then(|v| v.parse::<u32>().ok()).unwrap_or(0))
    });
    None
}

/// cladefs: the format family ranges a peer receiver reads (doc-28, board 10054).
#[derive(Clone, Copy, Debug)]
struct SupportedFormats {
    cell_directory: formats::Format,
    cell_records: formats::Format,
    extent_frame: formats::Format,
    bucket_layout: formats::Format,
}

impl SupportedFormats {
    fn current() -> Self {
        let cell_directory = match cell_directory_override() {
            // Struct literal rather than `Format::new`: `scripts/format-freeze.py` requires
            // literal arguments to `Format::new`, and this is a test-only failpoint override.
            Some(version) => {
                formats::Format { name: local_cell::FORMAT.name, oldest: version, current: version }
            }
            None => local_cell::FORMAT,
        };
        Self {
            cell_directory,
            cell_records: cladefs_core::cell_dir::FORMAT,
            extent_frame: extent_frame::FORMAT,
            bucket_layout: bucket_cell::layout::FORMAT,
        }
    }

    /// Checks a live migration's prepare versions: `cell_directory`, `cell_records`,
    /// `extent_frame`, and `bucket_layout`.
    fn check_migration(
        &self,
        migration: u64,
        theirs: Option<proto::Formats>,
    ) -> Result<(), Status> {
        let Some(theirs) = theirs else {
            return Err(Status::failed_precondition(format!(
                "migration {migration:x}: the source named no format versions (older build): \
                 refused"
            )));
        };
        let reject = |why: String| {
            Status::failed_precondition(format!(
                "migration {migration:x}: the source's formats are not read here: {why}"
            ))
        };
        self.cell_directory.check(theirs.cell_directory).map_err(|e| reject(e.to_string()))?;
        self.cell_records.check(theirs.cell_records).map_err(|e| reject(e.to_string()))?;
        self.extent_frame.check(theirs.extent_frame).map_err(|e| reject(e.to_string()))?;
        self.bucket_layout.check(theirs.bucket_layout).map_err(|e| reject(e.to_string()))?;
        Ok(())
    }
}

/// cladefs: whether `theirs`, a live migration prepare's format versions, are within what this
/// host reads (`FAILED_PRECONDITION` if absent or outside range; doc-28, board 10054).
pub(crate) fn check_migration_formats(
    migration: u64,
    theirs: Option<proto::Formats>,
) -> Result<(), Status> {
    SupportedFormats::current().check_migration(migration, theirs)
}

/// Tracks how this daemon's peer list is governed: either via legacy bucket-wide `events`
/// `(bucket_number, generation)` updates, or topology-scoped (`Scoped`, once `[peers].site` is
/// set or a structured/scoped `SetPeers` RPC is applied, so legacy unscoped `events` updates never
/// overwrite site-scoped peers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerGeneration {
    Events(Option<(u32, u64)>),
    Scoped,
}

impl Default for PeerGeneration {
    fn default() -> Self {
        Self::Events(None)
    }
}

/// This daemon's configured peer site (`[peers].site`), empty for the default unscoped site.
pub(crate) fn site_on(daemon: &Daemon) -> &str {
    daemon.peer_site.get().map_or("", String::as_str)
}

/// Validates a peer site label (`""` for unscoped, else `1..=64` ASCII `[A-Za-z0-9._-]+`).
pub(crate) fn check_site(site: &str) -> Result<(), String> {
    cladefs_config::validate_site_label(site)
}
/// What a daemon's peers asked it, since its start: the daemon's own, as its metrics say them
/// (`Daemon::peers_served`), a simulated host's apart from another's (board 14521: counted for
/// the process, the simulation's hosts of one cloud region had no way to say they served none of
/// another's).
#[derive(Default)]
pub(super) struct PartsServed {
    /// Parts it served them.
    parts: AtomicU64,
    /// Parts it had not as they asked.
    missing: AtomicU64,
    /// cladefs: the stored bytes of the parts it served them.
    bytes: AtomicU64,
    /// Parts served from in-memory `PartMemory` without touching disk or bucket (board 15591).
    from_memory: AtomicU64,
    /// Parts served from local disk `PartCache` without hitting the bucket (board 15591).
    from_part_cache: AtomicU64,
    /// Parts served by passing through to the bucket (cold peer miss, board 15591).
    from_bucket: AtomicU64,
}

/// Peer setup prepared by [`prepare_on`] and ready for [`Prepared::serve`] to spawn its accept
/// loop and abandoned-migration reaper once the rest of daemon boot finishes (board 5390, review
/// 469 #2966). Dropping a [`Prepared`] before [`Prepared::serve`] closes the bound listener before
/// releasing its `accepting_work` guard.
pub(super) struct Prepared(Option<PreparedReady>);

struct PreparedReady {
    daemon: Arc<Daemon>,
    server: Server,
    /// Tuple `(listening, accepting)` drops the listener BEFORE releasing `accepting` on drop.
    bound: (Listening, crate::drain::Doing),
    runtime: tokio::runtime::Handle,
}

impl Prepared {
    /// Spawns the peer gRPC accept loop and abandoned-migration reaper for a prepared peer server.
    pub(super) fn serve(self) -> Result<(), String> {
        let Some(PreparedReady { daemon, server, bound, runtime }) = self.0 else {
            return Ok(());
        };
        let failed = |what: &str| format!("serving peers: {what}");
        // cladefs: on `daemon`'s consolidated runtime, or under madsim a task (`super::run`,
        // doc-24 step 12). An accept that fails for good, the listener's, stops the daemon, saying
        // so (board 8573).
        let serving = crate::run::service(&daemon, "cladefsd peers", move || async move {
            let (listening, accepting) = bound;
            if let Err(err) = serve(listening, server, Some(accepting)).await {
                log::error!("cladefsd: serving peers: {err}");
                // Under madsim every host is one process: its node dies, as the process exits
                // outside the simulation, which starts it again as a host's supervisor does
                // (board 14567); an exit would end the whole simulation, every host with it
                // (board 16385).
                #[cfg(madsim)]
                panic!("{}: serving peers: {err}", crate::EXITS);
                #[cfg(not(madsim))]
                std::process::exit(1);
            }
        });
        serving.map_err(|err| failed(&err.to_string()))?;
        // cladefs: the migrations to it their sources abandoned, given up (board 5734, board
        // 11369): always spawned whenever peers are served, for both ephemeral and bucket-backed
        // migrations. Supervised: its panic aborts the daemon, which would keep them for ever
        // (board 9414).
        let idle = crate::migration::idle_on(&daemon);
        let reaping = crate::migration::target::reap(Arc::clone(&daemon), idle);
        drop(runtime.spawn(crate::run::supervising(REAPING, reaping)));
        Ok(())
    }
}

/// Validates peer configuration, resolves the bucket region, and installs peer routing on `daemon`
/// (`ask_peers_on`, `serving_peers_on`) without starting the peer accept loop yet. Call before
/// opening control or HTTP listeners so `SetPeers` and `OpenCell` never race peer initialization,
/// and then call [`Prepared::serve`] once the rest of boot succeeds (board 5390, review 469 #2966).
pub(super) async fn prepare_on(
    daemon: &Arc<Daemon>,
    address: &str,
    listening: Listening,
    peers: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Prepared, String> {
    // Register listener ownership synchronously in `accepting_work` before any `.await` so
    // `drain_daemon` cannot observe zero listeners and finish while startup holds the bound port
    // (review 460 #2921, review 463 #2953). Tuple `(listening, accepting)` drops the listener
    // BEFORE releasing `accepting` on every error, cancellation, or early-drain exit.
    let Some((accepting, listening)) = daemon.accepting_work.begin_with(daemon, listening) else {
        return Ok(Prepared(None));
    };
    let bound = (listening, accepting);
    let peers: Vec<String> = peers.into_iter().map(|peer| peer.as_ref().to_owned()).collect();
    for peer in std::iter::once(address).chain(peers.iter().map(String::as_str)) {
        check_address(peer)?;
    }
    let url = cladefs_core::bucket::Host::from_host(&daemon.host)?.bucket;
    let failed = |what: &str| format!("serving peers: {what}");
    // cladefs: the peers' credentials, which every connection's both sides authenticate with: none
    // given, or none that parse, the daemon refuses to start (board 8437), unless
    // `[peers].insecure_disable_mtls` has it serve in the clear.
    security_on(daemon).map_err(|err| failed(&err))?;
    let bucket =
        crate::storage::daemon_bucket_on(daemon).map_err(|err| failed(&format!("{err:?}")))?;
    let cache = crate::storage::part_cache(daemon).map_err(|err| failed(&format!("{err:?}")))?;
    let cache = cache.ok_or_else(|| {
        "peers.address is set, but [disk].part_cache is disabled, which keeps what the daemon \
         serves its peers"
            .to_owned()
    })?;
    // cladefs: its region, which peers of another never serve, nor it them (TASK-633.4).
    // Interrupt startup if drain begins while awaiting the bucket lookup so the bound listener is
    // closed and released promptly (review 463 #2953).
    let region = tokio::select! {
        biased;
        () = crate::drain::started(daemon) => {
            drop(bound);
            return Ok(Prepared(None));
        }
        region = cladefs_core::bucket::peers::region(&*bucket) => region,
    };
    let region = region.map_err(|err| failed(&err.to_string()))?;
    // What the CAS's calls of peers say of this host (board 15894): set once, at its boot.
    let _ = daemon.peer_region.set((url.clone(), region));
    let site = site_on(daemon).to_owned();
    if !site.is_empty() {
        *daemon.peers_generation.lock().unwrap() = PeerGeneration::Scoped;
    }
    let linked = url.clone();
    let linked_site = site.clone();
    let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host)
        .map_err(|err| failed(&err.to_string()))?;
    let linking_daemon = Arc::clone(daemon);
    let asking = Peers::new(address, move |peer| {
        link(&linking_daemon, peer, (&linked, region, &linked_site))
    });
    asking.set(peers);
    cladefs_core::bucket::ask_peers_on(&daemon.host, bucket.clone(), asking)?;
    let serving = cladefs_core::bucket::serving_peers_on(&daemon.host, bucket, cache);
    let serving = serving.map_err(|err| failed(&err.to_string()))?;
    let server = Server { daemon: Arc::clone(daemon), bucket: url, region, site, serving };
    #[cfg(not(madsim))]
    bound.0.set_nonblocking(true).map_err(|err| failed(&err.to_string()))?;
    Ok(Prepared(Some(PreparedReady { daemon: Arc::clone(daemon), server, bound, runtime })))
}

/// Has `daemon` serve the hosts sharing its bucket, at `address` (`CLADEFSD_PEER_ADDRESS`),
/// on `listening`, bound there (or, under madsim, its address on the simulated network), and its
/// cells' fetchers ask them, `peers` at first (`CLADEFSD_PEERS`), for the parts they own: before
/// any cell opens. It needs the host's part cache, which keeps what it serves. Under madsim only
/// its tests call it; the simulation's hosts start through [`prepare_on`].
#[cfg_attr(all(madsim, not(test)), allow(dead_code))]
pub(super) async fn start_on(
    daemon: &Arc<Daemon>,
    address: &str,
    listening: Listening,
    peers: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<(), String> {
    prepare_on(daemon, address, listening, peers).await?.serve()
}

/// Has the process's default daemon serve the hosts sharing its bucket ([`start_on`]).
#[cfg(not(madsim))]
pub async fn start(
    address: &str,
    listening: Listening,
    peers: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<(), String> {
    start_on(Daemon::process(), address, listening, peers).await
}

/// cladefs: what the daemon serves its peers on: a TCP listener, bound; under madsim, its address
/// on the simulated network (doc-24's boundary).
#[cfg(not(madsim))]
pub type Listening = std::net::TcpListener;
/// cladefs: what the daemon serves its peers on, under madsim: its address on the simulated
/// network.
#[cfg(madsim)]
pub type Listening = std::net::SocketAddr;

/// Validates that `daemon` serves peers and every entry in `addresses` is `HOST:PORT`
/// (`SetPeers`, board 11711).
pub(super) fn check_on(daemon: &Daemon, addresses: &[String]) -> Result<(), cladefs_core::Errno> {
    let _peers =
        cladefs_core::bucket::peers_on(&daemon.host).ok_or(cladefs_core::Errno::ENOTSUP)?;
    for address in addresses {
        check_address(address).map_err(|err| {
            log::warn!("cladefsd: SetPeers: {err}");
            cladefs_core::Errno::EINVAL
        })?;
    }
    Ok(())
}

/// Validates a `SetPeers` RPC against `daemon`'s peer site and returns `(same_site_addresses,
/// publish_to_bucket_events)`.
///
/// Outcome of applying a bucket-global `events` peer generation on a daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ApplyGeneration {
    /// The generation was newer and installed on the local peer ring.
    Applied,
    /// A newer or equal generation was already installed locally.
    Stale,
    /// Ignored because this daemon is governed by scoped peer updates ([`PeerGeneration::Scoped`]).
    Scoped,
}

/// Validates and filters a `SetScopedPeers` request into the local daemon's same-site peer
/// addresses (`EINVAL` on any invalid address or site label, `ENOTSUP` if peering is disabled).
pub(super) fn resolve_scoped_peers(
    daemon: &Daemon,
    peers: Vec<crate::control::proto::PeerEndpoint>,
) -> Result<Vec<String>, cladefs_core::Errno> {
    let _peers =
        cladefs_core::bucket::peers_on(&daemon.host).ok_or(cladefs_core::Errno::ENOTSUP)?;
    let my_site = site_on(daemon);
    let mut filtered = Vec::new();
    for endpoint in peers {
        if let Err(err) = check_address(&endpoint.address) {
            log::warn!("cladefsd: SetScopedPeers: {err}");
            return Err(cladefs_core::Errno::EINVAL);
        }
        if let Err(err) = check_site(&endpoint.site) {
            log::warn!("cladefsd: SetScopedPeers: {err}");
            return Err(cladefs_core::Errno::EINVAL);
        }
        if endpoint.site == my_site {
            filtered.push(endpoint.address);
        }
    }
    Ok(filtered)
}

/// Whether `daemon`'s peer membership is currently governed by scoped local updates rather than
/// bucket-global `events` (review 517 finding 3315).
pub(super) fn is_scoped_governed(daemon: &Daemon) -> bool {
    *daemon.peers_generation.lock().unwrap() == PeerGeneration::Scoped
}

/// Resolves a `SetPeers` request into `(local_addresses, publish_to_bucket_events)`:
///
/// - When `peers` is non-empty or `scoped` is true (deprecated in favor of `SetScopedPeers`),
///   `addresses` must be empty (`EINVAL`), every endpoint's address and site is validated, only
///   endpoints whose `site` matches `site_on(daemon)` are kept, and `publish_to_bucket_events` is
///   `false`.
/// - Legacy flat `addresses` calls validate every `HOST:PORT`, publish to `events` only on
///   unscoped daemons (`site_on(daemon).is_empty()`), and apply locally on site-scoped daemons.
pub(super) fn resolve_set_peers(
    daemon: &Daemon,
    addresses: Vec<String>,
    peers: Vec<crate::control::proto::PeerEndpoint>,
    scoped: bool,
) -> Result<(Vec<String>, bool), cladefs_core::Errno> {
    let _peers =
        cladefs_core::bucket::peers_on(&daemon.host).ok_or(cladefs_core::Errno::ENOTSUP)?;
    let my_site = site_on(daemon);
    if !peers.is_empty() || scoped {
        if !addresses.is_empty() {
            log::warn!("cladefsd: SetPeers: both addresses and peers/scoped were set");
            return Err(cladefs_core::Errno::EINVAL);
        }
        let filtered = resolve_scoped_peers(daemon, peers)?;
        return Ok((filtered, false));
    }
    check_on(daemon, &addresses)?;
    Ok((addresses, my_site.is_empty()))
}

/// Installs `addresses` directly on `daemon` (marking peer governance [`PeerGeneration::Scoped`]
/// so subsequent legacy unscoped `events` polls cannot overwrite this daemon's site-scoped ring).
pub(super) fn set_local_on(
    daemon: &Daemon,
    addresses: Vec<String>,
) -> Result<(), cladefs_core::Errno> {
    check_on(daemon, &addresses)?;
    let peers = cladefs_core::bucket::peers_on(&daemon.host).ok_or(cladefs_core::Errno::ENOTSUP)?;
    let mut current = daemon.peers_generation.lock().unwrap();
    log::info!("cladefsd: peers (site {:?}): {}", site_on(daemon), addresses.join(","));
    let peer_gen = peers.set(addresses.clone());
    bucket_cell::buggify::probe("peer_set_peers");
    if let Some(channels) = daemon.peer_channels.get() {
        channels.prune(&addresses);
    }
    if let Some(cas) = crate::cas::on(daemon) {
        cas.prune_peers(&addresses, peer_gen);
    }
    *current = PeerGeneration::Scoped;
    Ok(())
}

/// Has the hosts sharing the bucket on `daemon` be those at `addresses` if `(bucket, generation)`
/// is newer than the generation already installed locally (`SetPeers`, `events` poller; hotbed
/// review 140 finding 520, board 15442). Serialized under `daemon.peers_generation` so a racing
/// `SetPeers` RPC cannot overwrite a newer generation already applied by the poller, and scoped to
/// bucket identity so provisional bucket `0` generations cannot mask updates once formatted to a
/// non-zero bucket (and a late provisional bucket `0` update cannot clobber a formatted bucket).
/// Ignored once `daemon` is in [`PeerGeneration::Scoped`] mode (site-scoped or `scoped = true`).
/// Returns `true` if applied.
pub(super) fn set_generation_on(
    daemon: &Daemon,
    bucket: u32,
    generation: u64,
    addresses: Vec<String>,
) -> Result<ApplyGeneration, cladefs_core::Errno> {
    check_on(daemon, &addresses)?;
    let peers = cladefs_core::bucket::peers_on(&daemon.host).ok_or(cladefs_core::Errno::ENOTSUP)?;
    let mut current = daemon.peers_generation.lock().unwrap();
    let cur = match *current {
        PeerGeneration::Scoped => return Ok(ApplyGeneration::Scoped),
        PeerGeneration::Events(cur) => cur,
    };
    if let Some((cur_bucket, cur_gen)) = cur {
        if cur_bucket != 0 && bucket == 0 {
            return Ok(ApplyGeneration::Stale);
        }
        if cur_bucket == bucket && generation > 0 && generation <= cur_gen {
            return Ok(ApplyGeneration::Stale);
        }
    }
    log::info!("cladefsd: peers: {}", addresses.join(","));
    let peer_gen = peers.set(addresses.clone());
    bucket_cell::buggify::probe("peer_set_peers");
    if let Some(channels) = daemon.peer_channels.get() {
        channels.prune(&addresses);
    }
    if let Some(cas) = crate::cas::on(daemon) {
        cas.prune_peers(&addresses, peer_gen);
    }
    let next_gen = match cur {
        Some((cur_bucket, cur_gen)) if cur_bucket == bucket => cur_gen.max(generation),
        _ => generation,
    };
    *current = PeerGeneration::Events(Some((bucket, next_gen)));
    Ok(ApplyGeneration::Applied)
}

/// Whether `address` is a host's `HOST:PORT`, as a peer is reached at.
fn check_address(address: &str) -> Result<(), String> {
    let uri: tonic::codegen::http::Uri =
        format!("http://{address}").parse().map_err(|err| format!("peer {address:?}: {err}"))?;
    match (uri.host(), uri.port_u16(), uri.path()) {
        (Some(host), Some(_), "/")
            if !host.is_empty() && uri.authority().is_some_and(|at| at.as_str() == address) =>
        {
            Ok(())
        }
        _ => Err(format!("peer {address:?}: not HOST:PORT")),
    }
}

/// What a daemon's peers asked it, since its start.
pub(super) struct ServedCounts {
    /// Parts it served them.
    pub parts: u64,
    /// cladefs: the stored bytes of those parts.
    pub bytes: u64,
    /// Parts it had not as they asked.
    pub missing: u64,
    /// Parts served from memory, local part cache, or bucket pass-through (board 15591).
    pub from_memory: u64,
    pub from_part_cache: u64,
    pub from_bucket: u64,
}

/// What `daemon`'s cells' fetchers asked its peers, and what its peers asked it, if it serves
/// peers.
pub(super) fn counts_on(
    daemon: &Daemon,
) -> Option<(cladefs_core::bucket::peers::Counts, ServedCounts)> {
    let counts = cladefs_core::bucket::peers_on(&daemon.host)?.counts();
    let served = ServedCounts {
        parts: daemon.peers_served.parts.load(Ordering::Relaxed),
        bytes: daemon.peers_served.bytes.load(Ordering::Relaxed),
        missing: daemon.peers_served.missing.load(Ordering::Relaxed),
        from_memory: daemon.peers_served.from_memory.load(Ordering::Relaxed),
        from_part_cache: daemon.peers_served.from_part_cache.load(Ordering::Relaxed),
        from_bucket: daemon.peers_served.from_bucket.load(Ordering::Relaxed),
    };
    Some((counts, served))
}

/// `daemon`'s line in its stats file (`CLADEFSD_STATS`): its [`counts_on`].
pub(super) fn line_on(daemon: &Daemon) -> Option<String> {
    let (counts, served) = counts_on(daemon)?;
    let cladefs_core::bucket::peers::Counts { asked, given, given_bytes, missing, failed } = counts;
    let ServedCounts { parts: served, bytes: served_bytes, missing: served_missing, .. } = served;
    Some(format!(
        "peers: asked={asked} given={given} given-bytes={given_bytes} missing={missing} \
         failed={failed} served={served} served-bytes={served_bytes} \
         served-missing={served_missing}"
    ))
}

/// Serves `server` to the peers that connect to `listening`, until accepting fails for good
/// (`super::run::accepting`): each connection with no delay, TCP's keepalives on, and pinged as a
/// member's client pings it (board 8575); so many of each peer's address and of all
/// ([`admitting`]).
async fn serve(
    listening: Listening,
    server: Server,
    accepting: Option<crate::drain::Doing>,
) -> std::io::Result<()> {
    #[cfg(not(madsim))]
    {
        let listener = match tokio::net::TcpListener::from_std(listening) {
            Ok(listener) => listener,
            Err(err) => {
                drop(accepting);
                return Err(err);
            }
        };
        let incoming = tonic::transport::server::TcpIncoming::from(listener)
            .with_nodelay(Some(true))
            .with_keepalive(Some(KEEPALIVE))
            .with_keepalive_interval(Some(KEEPALIVE));
        serve_on_with(admitting(incoming, Arc::default()), server, accepting).await
    }
    #[cfg(madsim)]
    {
        let daemon = Arc::clone(&server.daemon);
        let accepting = match accepting {
            Some(guard) => {
                if crate::drain::draining(&daemon) {
                    drop(guard);
                    return Ok(());
                }
                guard
            }
            None => match daemon.accepting_work.begin(&daemon) {
                Some(guard) => guard,
                None => return Ok(()),
            },
        };
        let router = match router(server) {
            Ok(router) => router,
            Err(err) => {
                drop(accepting);
                return Err(err);
            }
        };
        let _transport = daemon.peer_transport.track();
        let res = {
            let serving = router.serve(listening);
            tokio::select! {
                served = serving => served.map_err(std::io::Error::other),
                () = crate::drain::started(&daemon) => Ok(()),
            }
        };
        drop(accepting);
        res
    }
}

/// cladefs: the peer service of `server`, its connections pinged every [`KEEPALIVE`] and closed if
/// unanswered within [`CONNECT`], as a member's client pings its member (board 8575): a writer's
/// host lost without a word leaves no stream of appends, its task and its connection, for good.
/// Each connection authenticated both ways by mutual TLS ([`Credentials`], board 8437) before any
/// call of it is served (unless [`Security::Plaintext`]), its streams [`STREAMS_MOST`] at most, each call's messages to what it
/// needs ([`Limited`]), and its calls tracked for graceful drain (`control::Drained`, board 5380,
/// review 460 #2922).
#[cfg(not(madsim))]
fn router(server: Server) -> std::io::Result<tonic::transport::server::Router> {
    let daemon = Arc::clone(&server.daemon);
    let security = security_on(&daemon).map_err(std::io::Error::other)?;
    let mut builder = tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(KEEPALIVE))
        .http2_keepalive_timeout(Some(CONNECT))
        .initial_connection_window_size(Some(PEER_H2_CONN_WINDOW))
        .initial_stream_window_size(Some(PEER_H2_STREAM_WINDOW))
        .tcp_nodelay(true)
        .max_concurrent_streams(Some(STREAMS_MOST));
    if let Security::Mtls(credentials) = security {
        builder = builder.tls_config(credentials.server).map_err(std::io::Error::other)?;
    }
    // cladefs: its calls counted, traced, and drained on SIGTERM (boards 5380, 8565, 8569).
    Ok(builder.add_service(Served::new(Limited::new(&daemon, server))))
}

/// cladefs: the peer service of `server` under madsim, whose network has no TLS, nor limits of
/// tonic's transport (doc-24's boundary): the credentials read as a host's are.
#[cfg(madsim)]
fn router(server: Server) -> std::io::Result<tonic::transport::server::Router> {
    let daemon = Arc::clone(&server.daemon);
    security_on(&daemon).map_err(std::io::Error::other)?;
    let service = PeerServer::new(server)
        .max_decoding_message_size(MESSAGE_MOST)
        .max_encoding_message_size(MESSAGE_MOST);
    // Keep `GetPart` cancellable inline; target migrations track `peers_work` in `to_the_end`
    // (review 460 #2922).
    Ok(tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(KEEPALIVE))
        .http2_keepalive_timeout(Some(CONNECT))
        .add_service(Served::new(crate::control::Drained::peers_cancellable(&daemon, service))))
}

/// cladefs: the peer service, each call's messages decoded to what it needs at most (board 8437):
/// the service's one limit was 64 MiB, a fence's or a part's asking of that size decoded whole
/// before it was refused. Each call goes to the service of its limit, by its path, with `GetPart`
/// kept cancellable inline while migration mutations detach via `Drained::peers` (review 460
/// #2922).
#[cfg(not(madsim))]
#[derive(Clone)]
struct Limited {
    get_part: crate::control::Drained<PeerServer<Server>>,
    small: crate::control::Drained<PeerServer<Server>>,
    file: crate::control::Drained<PeerServer<Server>>,
    hand_over: crate::control::Drained<PeerServer<Server>>,
    cas: crate::control::Drained<PeerServer<Server>>,
}

#[cfg(not(madsim))]
impl Limited {
    fn new(daemon: &Arc<Daemon>, server: Server) -> Self {
        let server = Arc::new(server);
        let limited = |most: usize| {
            PeerServer::from_arc(server.clone())
                .max_decoding_message_size(most)
                .max_encoding_message_size(MESSAGE_MOST)
        };
        // Keep `GetPart` and `MigrateFile` cancellable inline: `GetPart` is read-only (review 460
        // #2922), and `MigrateFile` awaits the per-cell migration turn before `to_the_end`
        // detaches and tracks the actual write in `peers_work` (review 463 #2952).
        Self {
            get_part: crate::control::Drained::peers_cancellable(daemon, limited(SMALL_MOST)),
            small: crate::control::Drained::peers(daemon, limited(SMALL_MOST)),
            file: crate::control::Drained::peers_cancellable(daemon, limited(FILE_MOST)),
            hand_over: crate::control::Drained::peers(daemon, limited(HAND_OVER_MOST)),
            // The CAS's calls change only what the daemon holds in memory: cancellable inline.
            cas: crate::control::Drained::peers_cancellable(daemon, limited(CAS_MOST)),
        }
    }
}

#[cfg(not(madsim))]
impl tonic::server::NamedService for Limited {
    const NAME: &'static str = <PeerServer<Server> as tonic::server::NamedService>::NAME;
}

#[cfg(not(madsim))]
impl<B> tower::Service<tonic::codegen::http::Request<B>> for Limited
where
    PeerServer<Server>: tower::Service<tonic::codegen::http::Request<B>>,
    <PeerServer<Server> as tower::Service<tonic::codegen::http::Request<B>>>::Future:
        Send + 'static,
    Result<
        <PeerServer<Server> as tower::Service<tonic::codegen::http::Request<B>>>::Response,
        <PeerServer<Server> as tower::Service<tonic::codegen::http::Request<B>>>::Error,
    >: crate::control::Refusal + Send + 'static,
{
    type Response =
        <PeerServer<Server> as tower::Service<tonic::codegen::http::Request<B>>>::Response;
    type Error = <PeerServer<Server> as tower::Service<tonic::codegen::http::Request<B>>>::Error;
    type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

    /// Ready, as each service is, always.
    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: tonic::codegen::http::Request<B>) -> Self::Future {
        let service = match request.uri().path() {
            "/cladefs.peer.v1.Peer/GetPart" => &mut self.get_part,
            "/cladefs.peer.v1.Peer/MigrateFile" => &mut self.file,
            "/cladefs.peer.v1.Peer/MigrateHandOver" => &mut self.hand_over,
            path if path.starts_with("/cladefs.peer.v1.Peer/Cas") => &mut self.cas,
            _ => &mut self.small,
        };
        service.call(request)
    }
}

/// cladefs: how the daemon's peer service and its clients authenticate each other (board 8437,
/// hotbed question 486): by mutual TLS, each side's certificate signed by the hosts' CA, for
/// [`PEER_NAME`], from the directory `CLADEFSD_PEER_TLS` names: `ca.crt`, the CA's certificate,
/// `peer.crt` and `peer.key`, the host's certificate and key, in PEM. Required of a daemon serving
/// peers, unless `[peers].insecure_disable_mtls` ([`Security::Plaintext`]): none, or none that
/// parse, refuses its start, as no call of a peer's is served or made in the clear. GetPart's too:
/// its parts are the bucket's, but each a fetch from the bucket a peer asks this host to make for
/// it.
#[derive(Clone)]
pub(crate) struct Credentials {
    #[cfg(not(madsim))]
    server: tonic::transport::ServerTlsConfig,
    #[cfg(not(madsim))]
    client: tonic::transport::ClientTlsConfig,
}

impl Credentials {
    /// The credentials in `dir`, as [`Credentials`] says.
    pub(crate) fn from_dir(dir: &std::path::Path) -> Result<Self, String> {
        let read = |name: &str| {
            let path = dir.join(name);
            // The host's configuration, read once, outside the simulation as its environment is.
            std::fs::read(&path).map_err(|err| format!("{}: {err}", path.display()))
        };
        Self::of(&read("ca.crt")?, &read("peer.crt")?, &read("peer.key")?)
    }

    /// The credentials of the CA's certificate `ca`, the host's certificate `cert` and its key
    /// `key`, in PEM: parsed now, so that ones that don't parse refuse the start, not each call.
    #[cfg(not(madsim))]
    fn of(ca: &[u8], cert: &[u8], key: &[u8]) -> Result<Self, String> {
        use tonic::transport::{Certificate, ClientTlsConfig, Identity, ServerTlsConfig};
        let identity = Identity::from_pem(cert, key);
        let ca = Certificate::from_pem(ca);
        let server = ServerTlsConfig::new()
            .identity(identity.clone())
            .client_ca_root(ca.clone())
            .timeout(DEADLINE);
        let client =
            ClientTlsConfig::new().ca_certificate(ca).identity(identity).domain_name(PEER_NAME);
        tonic::transport::Server::builder()
            .tls_config(server.clone())
            .map_err(|err| format!("the peer service's credentials: {err:?}"))?;
        Endpoint::from_static("https://peer")
            .tls_config(client.clone())
            .map_err(|err| format!("the peer clients' credentials: {err:?}"))?;
        Ok(Self { server, client })
    }

    /// The credentials under madsim, whose network has no TLS (doc-24's boundary): read as a
    /// host's are, used not.
    #[cfg(madsim)]
    fn of(_: &[u8], _: &[u8], _: &[u8]) -> Result<Self, String> {
        Ok(Self {})
    }
}

/// cladefs: how `daemon`'s peer connections are secured, both the service's and its clients'.
#[derive(Clone)]
pub(crate) enum Security {
    /// Mutual TLS with the hosts' CA ([`Credentials`], board 8437): the default.
    Mtls(Credentials),
    /// In the clear, unauthenticated: `[peers].insecure_disable_mtls`, for a network every host of
    /// which is trusted. Whoever reaches the peer address may make any peer call, live
    /// migrations' included, and read what goes between peers; every host sharing the bucket
    /// must set it alike, as an mTLS host and a plaintext one can't speak.
    Plaintext,
}

/// cladefs: how `daemon`'s peer connections are secured ([`Security`]), decided the first time it
/// is asked for: in the clear if `[peers].insecure_disable_mtls`, else by the credentials in the
/// directory `[peers].tls_dir` names; why not, if it names none, or what it holds is no
/// credentials.
pub(crate) fn security_on(daemon: &Daemon) -> Result<Security, String> {
    let mut read = daemon.peer_security.lock().unwrap();
    if let Some(security) = &*read {
        return Ok(security.clone());
    }
    if daemon.peer_insecure_disable_mtls.get().copied().unwrap_or(false) {
        log::warn!(
            "cladefsd: peers.insecure_disable_mtls: peer calls are served and made in the clear, \
             unauthenticated"
        );
        *read = Some(Security::Plaintext);
        return Ok(Security::Plaintext);
    }
    #[cfg(test)]
    let test_fallback: Option<std::path::PathBuf> = if daemon.peer_tls_dir.get().is_none() {
        std::env::var_os("CLADEFSD_PEER_TLS")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                Some(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../cladefs/tests/peer-tls"),
                )
            })
    } else {
        None
    };
    let dir = daemon
        .peer_tls_dir
        .get()
        .and_then(Option::as_ref)
        .filter(|dir| !dir.as_os_str().is_empty());
    #[cfg(test)]
    let dir = dir.or(test_fallback.as_ref());
    let dir = dir.ok_or_else(|| {
        "peers.tls_dir names no directory of the hosts' peer credentials (ca.crt, peer.crt, \
         peer.key): peers authenticate each other by mutual TLS, never in the clear (board 8437), \
         unless peers.insecure_disable_mtls = true"
            .to_owned()
    })?;
    let credentials = Credentials::from_dir(dir)
        .map_err(|err| format!("the peer credentials in {}: {err}", dir.display()))?;
    let security = Security::Mtls(credentials);
    *read = Some(security.clone());
    Ok(security)
}

/// cladefs: an endpoint of the peer at `address`, secured as `daemon`'s [`Security`] says: by
/// mutual TLS, authenticating it and authenticated by it, or in the clear. Under madsim, whose
/// network has no TLS, in the clear either way.
fn endpoint_on(daemon: &Daemon, address: &str) -> Result<Endpoint, String> {
    let security = security_on(daemon)?;
    #[cfg(not(madsim))]
    {
        let at = |err: tonic::transport::Error| format!("peer {address:?}: {err}");
        match security {
            Security::Mtls(credentials) => Endpoint::from_shared(format!("https://{address}"))
                .map_err(at)?
                .tls_config(credentials.client)
                .map_err(at),
            Security::Plaintext => Endpoint::from_shared(format!("http://{address}")).map_err(at),
        }
    }
    #[cfg(madsim)]
    {
        // Under madsim `Credentials` is a non-Drop unit struct; `security_on` above still
        // enforces `CLADEFSD_PEER_TLS`.
        let _ = security;
        Endpoint::from_shared(format!("http://{address}"))
            .map_err(|err| format!("peer {address:?}: {err}"))
    }
}

/// cladefs: the connections the peer service holds, by their peers' addresses (board 8437).
#[cfg(not(madsim))]
#[derive(Default)]
struct Connections {
    open: Mutex<HashMap<std::net::IpAddr, usize>>,
    refused: AtomicU64,
}

/// cladefs: a connection the peer service holds, counted until it goes.
#[cfg(not(madsim))]
struct Admitted<IO> {
    io: IO,
    peer: std::net::IpAddr,
    connections: Arc<Connections>,
}

#[cfg(not(madsim))]
impl Connections {
    /// Admits a connection of `peer`, if it holds fewer than [`PEER_CONNECTIONS_MOST`] of its
    /// and [`CONNECTIONS_MOST`] in all.
    fn admit<IO>(self: &Arc<Self>, io: IO, peer: std::net::IpAddr) -> Option<Admitted<IO>> {
        let mut open = self.open.lock().unwrap();
        let all: usize = open.values().sum();
        let of = open.entry(peer).or_default();
        if *of >= PEER_CONNECTIONS_MOST || all >= CONNECTIONS_MOST {
            if *of == 0 {
                open.remove(&peer);
            }
            drop(open);
            // Said as refusals begin, and each time they double, a peer's by the million.
            let refused = self.refused.fetch_add(1, Ordering::Relaxed) + 1;
            if refused.is_power_of_two() {
                log::warn!(
                    "cladefsd: a connection of {peer} refused: {PEER_CONNECTIONS_MOST} of a peer's, \
                     {CONNECTIONS_MOST} of all, held ({refused} refused)"
                );
            }
            return None;
        }
        *of += 1;
        Some(Admitted { io, peer, connections: self.clone() })
    }
}

#[cfg(not(madsim))]
impl<IO> Drop for Admitted<IO> {
    fn drop(&mut self) {
        let mut open = self.connections.open.lock().unwrap();
        if let Some(of) = open.get_mut(&self.peer) {
            *of -= 1;
            if *of == 0 {
                open.remove(&self.peer);
            }
        }
    }
}

#[cfg(not(madsim))]
impl<IO: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Admitted<IO> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

#[cfg(not(madsim))]
impl<IO: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Admitted<IO> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(not(madsim))]
impl<IO: tonic::transport::server::Connected> tonic::transport::server::Connected for Admitted<IO> {
    type ConnectInfo = IO::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.io.connect_info()
    }
}

/// cladefs: the connections `incoming` accepts that [`Connections::admit`] admits, each counted
/// in `connections` until it goes; the others closed at once (board 8437).
#[cfg(not(madsim))]
fn admitting(
    incoming: impl futures::Stream<Item = std::io::Result<tokio::net::TcpStream>> + Unpin,
    connections: Arc<Connections>,
) -> impl futures::Stream<Item = std::io::Result<Admitted<tokio::net::TcpStream>>> + Unpin {
    use futures::StreamExt as _;
    incoming.filter_map(move |accepted| {
        let admitted = match accepted {
            // One whose peer's address can't be read is gone already.
            Ok(stream) => match stream.peer_addr() {
                Ok(peer) => connections.admit(stream, peer.ip()).map(Ok),
                Err(err) => {
                    log::info!("cladefsd: a peer's connection gone as it was accepted: {err}");
                    None
                }
            },
            Err(err) => Some(Err(err)),
        };
        std::future::ready(admitted)
    })
}

/// cladefs: serves `server` to the connections `incoming` accepts (`super::run::accepting`): until
/// `daemon` drains (board 5380) or accepting fails for good, whose error it returns.
#[cfg(all(test, not(madsim)))]
async fn serve_on<IO>(
    incoming: impl futures::Stream<Item = std::io::Result<IO>> + Unpin + Send + 'static,
    server: Server,
) -> std::io::Result<()>
where
    IO: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + tonic::transport::server::Connected
        + Unpin
        + Send
        + 'static,
{
    serve_on_with(incoming, server, None).await
}

/// Tracks the last monotonic timestamp at which any peer transport connection made forward read
/// or write progress so graceful drain never cuts off an active HTTP/2 response flush mid-body
/// while still bounding stalled/partitioned peers (board 15860, board 15981).
#[cfg(not(madsim))]
struct TransportActivity {
    epoch: std::time::Instant,
    last_ms: AtomicU64,
}

#[cfg(not(madsim))]
impl TransportActivity {
    fn new() -> Self {
        Self { epoch: std::time::Instant::now(), last_ms: AtomicU64::new(0) }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last_ms.fetch_max(self.now_ms(), Ordering::Release);
    }

    fn idle_for(&self) -> Duration {
        let now = self.now_ms();
        let last = self.last_ms.load(Ordering::Acquire);
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// Broadcast cancellation signal that wakes and force-closes every detached peer connection task
/// (including those lingering in `poll_shutdown` or stalled in TLS/HTTP2 handshakes) when the
/// peer transport drain grace expires (review 558 #3590).
#[cfg(not(madsim))]
struct ForceClose {
    closed: std::sync::atomic::AtomicBool,
    event: event_listener::Event,
}

#[cfg(not(madsim))]
impl ForceClose {
    fn new() -> Self {
        Self {
            closed: std::sync::atomic::AtomicBool::new(false),
            event: event_listener::Event::new(),
        }
    }

    fn trigger(&self) {
        self.closed.store(true, Ordering::Release);
        self.event.notify(usize::MAX);
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn poll_closed(
        &self,
        slot: &mut Option<event_listener::EventListener>,
        cx: &mut std::task::Context<'_>,
    ) -> bool {
        if self.is_closed() {
            *slot = None;
            return true;
        }
        loop {
            let listener = slot.get_or_insert_with(|| self.event.listen());
            if self.is_closed() {
                *slot = None;
                return true;
            }
            match std::future::Future::poll(std::pin::Pin::new(listener), cx) {
                std::task::Poll::Pending => return false,
                std::task::Poll::Ready(()) => {
                    *slot = None;
                    if self.is_closed() {
                        return true;
                    }
                }
            }
        }
    }
}

#[cfg(not(madsim))]
struct ActivityTrackedIo<IO> {
    /// Underlying socket/stream; declared BEFORE `_transport` so Rust drops (closes) the OS
    /// descriptor before releasing `daemon.peer_transport` (review 559 #3598).
    inner: Option<IO>,
    activity: Arc<TransportActivity>,
    daemon: Arc<Daemon>,
    force_close: Arc<ForceClose>,
    close_listener: Option<event_listener::EventListener>,
    shutdown_sent: bool,
    /// Keeps `daemon.peer_transport` non-zero through descriptor drop even if `serve_on_with`
    /// returns on `transport_grace` or is cancelled, so `drain_daemon` never reports drain
    /// complete while any detached connection task still owns its descriptor (review 559 #3598).
    _transport: crate::drain::Doing,
}

#[cfg(not(madsim))]
impl<IO> ActivityTrackedIo<IO> {
    fn aborted() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "peer transport drain deadline reached",
        )
    }

    fn close_if_triggered(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        if self.force_close.poll_closed(&mut self.close_listener, cx) {
            if self.inner.take().is_some() {
                bucket_cell::buggify::probe("peer_force_close");
            }
            true
        } else {
            false
        }
    }
}

#[cfg(not(madsim))]
impl<IO: tonic::transport::server::Connected> tonic::transport::server::Connected
    for ActivityTrackedIo<IO>
{
    type ConnectInfo = IO::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.inner.as_ref().expect("connect_info called before force_close").connect_info()
    }
}

#[cfg(not(madsim))]
impl<IO: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ActivityTrackedIo<IO> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.force_close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(inner).poll_read(cx, buf);
        match polled {
            std::task::Poll::Ready(Ok(())) if buf.filled().len() > before => {
                self.activity.touch();
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Pending => {
                if self.close_if_triggered(cx) {
                    std::task::Poll::Ready(Err(Self::aborted()))
                } else {
                    std::task::Poll::Pending
                }
            }
            other => other,
        }
    }
}

#[cfg(not(madsim))]
impl<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for ActivityTrackedIo<IO>
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.force_close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        let polled = std::pin::Pin::new(inner).poll_write(cx, buf);
        match polled {
            std::task::Poll::Ready(Ok(n)) if n > 0 => {
                self.activity.touch();
                std::task::Poll::Ready(Ok(n))
            }
            std::task::Poll::Pending => {
                if self.close_if_triggered(cx) {
                    std::task::Poll::Ready(Err(Self::aborted()))
                } else {
                    std::task::Poll::Pending
                }
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.force_close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        match std::pin::Pin::new(inner).poll_flush(cx) {
            std::task::Poll::Pending => {
                if self.close_if_triggered(cx) {
                    std::task::Poll::Ready(Err(Self::aborted()))
                } else {
                    std::task::Poll::Pending
                }
            }
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.force_close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Ok(()));
        }
        if !self.shutdown_sent {
            let Some(inner) = self.inner.as_mut() else {
                return std::task::Poll::Ready(Ok(()));
            };
            match std::pin::Pin::new(inner).poll_shutdown(cx) {
                std::task::Poll::Ready(Ok(())) => self.shutdown_sent = true,
                std::task::Poll::Pending => {
                    if self.close_if_triggered(cx) {
                        return std::task::Poll::Ready(Ok(()));
                    }
                    return std::task::Poll::Pending;
                }
                other => return other,
            }
        }
        // During graceful drain, linger after `SHUT_WR` (TCP FIN) draining incoming peer bytes
        // (such as HTTP/2 WINDOW_UPDATE or TLS close_notify) until EOF so closing the socket
        // while the peer is still reading the final response body cannot emit a Linux TCP RST
        // that discards unread response bytes (board 15981). `ForceClose` enforces termination
        // when `transport_grace` expires (review 558 #3590).
        if crate::drain::draining(&self.daemon) {
            let mut scratch = [0u8; 512];
            for _ in 0..16 {
                if self.force_close.is_closed() {
                    self.inner = None;
                    return std::task::Poll::Ready(Ok(()));
                }
                let Some(inner) = self.inner.as_mut() else {
                    return std::task::Poll::Ready(Ok(()));
                };
                let mut buf = tokio::io::ReadBuf::new(&mut scratch);
                match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(inner), cx, &mut buf) {
                    std::task::Poll::Pending => {
                        if self.close_if_triggered(cx) {
                            return std::task::Poll::Ready(Ok(()));
                        }
                        return std::task::Poll::Pending;
                    }
                    std::task::Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                        bucket_cell::buggify::probe("peer_drain_linger_eof");
                        return std::task::Poll::Ready(Ok(()));
                    }
                    std::task::Poll::Ready(Ok(())) => {
                        self.activity.touch();
                    }
                    // Peer closed or reset during drain linger after SHUT_WR; finish closing cleanly.
                    std::task::Poll::Ready(Err(_)) => {
                        return std::task::Poll::Ready(Ok(()));
                    }
                }
            }
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(Ok(()))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.as_ref().is_some_and(tokio::io::AsyncWrite::is_write_vectored)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.force_close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        let polled = std::pin::Pin::new(inner).poll_write_vectored(cx, bufs);
        match polled {
            std::task::Poll::Ready(Ok(n)) if n > 0 => {
                self.activity.touch();
                std::task::Poll::Ready(Ok(n))
            }
            std::task::Poll::Pending => {
                if self.close_if_triggered(cx) {
                    std::task::Poll::Ready(Err(Self::aborted()))
                } else {
                    std::task::Poll::Pending
                }
            }
            other => other,
        }
    }
}

/// Serves `server` over `incoming` with listener ownership detached into a dedicated accept task
/// so that:
/// 1. As soon as `daemon` drains, the accept task drops `incoming` (closing the listening socket)
///    BEFORE releasing `accepting_work`, even while tonic is still draining active HTTP/2 RPCs
///    (board 5380, review 460 #2920).
/// 2. Fatal listener errors (`failed`) wake `serve_on_with` immediately via `fatal_rx` without
///    waiting for in-flight RPCs on existing connections (review 460 #2923).
#[cfg(not(madsim))]
async fn serve_on_with<IO>(
    incoming: impl futures::Stream<Item = std::io::Result<IO>> + Unpin + Send + 'static,
    server: Server,
    accepting: Option<crate::drain::Doing>,
) -> std::io::Result<()>
where
    IO: tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + tonic::transport::server::Connected
        + Unpin
        + Send
        + 'static,
{
    use futures::StreamExt as _;

    struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }

    let daemon = Arc::clone(&server.daemon);
    let (accepting, incoming) = match accepting {
        Some(guard) => {
            if crate::drain::draining(&daemon) {
                drop(incoming);
                drop(guard);
                return Ok(());
            }
            (guard, incoming)
        }
        None => match daemon.accepting_work.begin_with(&daemon, incoming) {
            Some(pair) => pair,
            None => return Ok(()),
        },
    };
    let router = match router(server) {
        Ok(router) => router,
        Err(err) => {
            drop(incoming);
            drop(accepting);
            return Err(err);
        }
    };
    // Track peer transport completion separately from listener ownership so `drain_daemon`
    // unbinds the listener immediately (`accepting_work == 0`, review 460 #2920) while still
    // waiting for tonic to flush in-flight HTTP/2 responses before reporting drain complete
    // (review 463 #2954). Acquired BEFORE `accept_task` can drop `accepting`.
    struct ForceCloseOnDrop(Arc<ForceClose>);
    impl Drop for ForceCloseOnDrop {
        fn drop(&mut self) {
            self.0.trigger();
        }
    }

    let _transport = daemon.peer_transport.track();
    let activity = Arc::new(TransportActivity::new());
    let force_close = Arc::new(ForceClose::new());
    let _force_close_guard = ForceCloseOnDrop(Arc::clone(&force_close));
    let failed = Arc::new(std::sync::OnceLock::new());
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<ActivityTrackedIo<IO>>>(64);
    let (fatal_tx, fatal_rx) = tokio::sync::oneshot::channel::<std::io::Error>();
    let accept_daemon = Arc::clone(&daemon);
    let accept_failed = Arc::clone(&failed);
    let accept_activity = Arc::clone(&activity);
    let accept_force_close = Arc::clone(&force_close);
    let mut accept_task = AbortOnDrop(Some(tokio::spawn(async move {
        let mut accepted =
            Box::pin(crate::run::accepting("a peer's", incoming, accept_failed.clone()));
        let mut draining = Box::pin(crate::drain::started(&accept_daemon));
        let ended_by_drain = loop {
            tokio::select! {
                biased;
                () = &mut draining => break true,
                () = tx.closed() => break false,
                item = accepted.next() => match item {
                    Some(conn) => {
                        let conn = conn.map(|io| ActivityTrackedIo {
                            inner: Some(io),
                            activity: Arc::clone(&accept_activity),
                            daemon: Arc::clone(&accept_daemon),
                            force_close: Arc::clone(&accept_force_close),
                            close_listener: None,
                            shutdown_sent: false,
                            _transport: accept_daemon.peer_transport.track(),
                        });
                        tokio::select! {
                            biased;
                            () = &mut draining => break true,
                            sent = tx.send(conn) => {
                                if sent.is_err() {
                                    break false;
                                }
                            }
                        }
                    }
                    None => break false,
                },
            }
        };
        // Drop listener and channel sender BEFORE releasing `accepting_work` so the port is
        // guaranteed unbound when `drain_daemon` observes `accepting_work == 0` (review 460 #2920).
        drop(accepted);
        drop(tx);
        drop(accepting);
        if !ended_by_drain && !crate::drain::draining(&accept_daemon) {
            let err = accept_failed
                .get()
                .and_then(std::io::Error::raw_os_error)
                .map(std::io::Error::from_raw_os_error)
                .or_else(|| {
                    accept_failed.get().map(|e| std::io::Error::new(e.kind(), e.to_string()))
                })
                .unwrap_or_else(|| std::io::Error::other("the peer listener ended"));
            // Receiver is dropped if `serve_on_with`'s `select!` already took another teardown
            // branch; any listener error remains stored in `accept_failed`.
            let _ = fatal_tx.send(err);
        }
    })));

    // Bound HTTP/2 transport teardown once all in-flight peer RPC handlers finish so a partitioned
    // or crashed peer (including one whose flow-control window stalls response flushing or that
    // keeps its sending half open after `SHUT_WR`) cannot wedge `daemon.peer_transport.done()` for
    // the entire 60s drain bound (board 15860, review 558 #3589/#3590), while actively transferring
    // HTTP/2 responses refresh `activity` and are never reset mid-body under heavy load (review 463
    // #2954, board 15981).
    const PEER_TRANSPORT_DRAIN_GRACE: Duration = Duration::from_secs(1);
    const PEER_TRANSPORT_DRAIN_MAX: Duration = Duration::from_secs(10);
    let transport_grace = async {
        crate::drain::started(&daemon).await;
        daemon.accepting_work.done().await;
        daemon.peers_work.done().await;
        let deadline = std::time::Instant::now() + PEER_TRANSPORT_DRAIN_MAX;
        activity.touch();
        loop {
            let idle = activity.idle_for();
            if idle >= PEER_TRANSPORT_DRAIN_GRACE {
                break;
            }
            let remain = (PEER_TRANSPORT_DRAIN_GRACE - idle)
                .min(deadline.saturating_duration_since(std::time::Instant::now()));
            if remain.is_zero() {
                break;
            }
            tokio::time::sleep(remain).await;
        }
    };

    let served = tokio::select! {
        biased;
        Ok(err) = fatal_rx => {
            if let Some(handle) = accept_task.0.take() {
                // Join the finished accept task; its fatal error was already delivered via `fatal_rx`.
                let _ = handle.await;
            }
            force_close.trigger();
            let original = Arc::into_inner(failed).and_then(std::sync::OnceLock::into_inner);
            return Err(original.unwrap_or(err));
        }
        served = router.serve_with_incoming_shutdown(
            tokio_stream::wrappers::ReceiverStream::new(rx),
            crate::drain::started(&daemon),
        ) => Some(served),
        () = transport_grace => {
            log::info!(
                "cladefsd: peer transport still open {PEER_TRANSPORT_DRAIN_GRACE:?} after all \
                 in-flight peer RPCs drained; closing remaining peer connections"
            );
            None
        }
    };
    if let Some(handle) = accept_task.0.take() {
        // Wait for the accept task to finish dropping the listener before teardown.
        let _ = handle.await;
    }
    // Wake every lingering detached connection task so it closes its OS descriptor and drops its
    // `ActivityTrackedIo` (which holds a `daemon.peer_transport` guard until after descriptor
    // drop, so `drain_daemon` waits for every descriptor within its outer drain bound; review 558
    // #3590, review 559 #3598).
    force_close.trigger();
    let Some(served) = served else {
        return Ok(());
    };
    if crate::drain::draining(&daemon) && served.is_ok() && failed.get().is_none() {
        return Ok(());
    }
    crate::run::accepted_until("the peer listener", served, failed)
}

/// cladefs: what the reaping of the migrations to it their sources abandoned is called, as a panic
/// in it names it (board 9414).
const REAPING: &str = "cladefsd reap";

/// What serves the daemon's peers, of its region and site alone: the parts `serving` reads, of
/// any bucket, and live migration RPCs.
struct Server {
    daemon: Arc<Daemon>,
    bucket: String,
    region: Option<Region>,
    site: String,
    serving: cladefs_core::bucket::Serving,
}

impl Server {
    /// The daemon's CAS, to serve a call of `asker`'s (board 15894): its region and site checked
    /// as GetPart's asker's are (FAILED_PRECONDITION of another), its address checked `HOST:PORT`
    /// (INVALID_ARGUMENT); FAILED_PRECONDITION if this host keeps no blobs.
    fn cas(&self, asker: Option<&proto::CasAsker>) -> Result<Arc<crate::cas::Cas>, Status> {
        let asker = asker.ok_or_else(|| Status::invalid_argument("no asker"))?;
        check_site(&asker.site).map_err(Status::invalid_argument)?;
        let home = u16::try_from(asker.home)
            .map_err(|_| Status::invalid_argument(format!("home {}: past a u16", asker.home)))?;
        let theirs = (asker.root != 0).then_some(Region { home, root: asker.root });
        if let Err(refused) = admits_site(
            (self.region, &self.bucket, &self.site),
            (theirs, &asker.bucket, &asker.site),
        ) {
            return Err(Status::failed_precondition(refused));
        }
        check_address(&asker.address).map_err(Status::invalid_argument)?;
        crate::cas::on(&self.daemon).cloned().ok_or_else(|| {
            Status::failed_precondition("this host keeps no blobs: its [cas] is not enabled")
        })
    }
}

#[tonic::async_trait]
impl proto::peer_server::Peer for Server {
    type CasReadStream = crate::cas::peer::CasReadStream;

    async fn cas_read(
        &self,
        request: Request<proto::CasReadRequest>,
    ) -> Result<Response<Self::CasReadStream>, Status> {
        let request = request.into_inner();
        let cas = self.cas(request.asker.as_ref())?;
        Ok(Response::new(crate::cas::peer::serve_read(&cas, request).await?))
    }

    async fn cas_locate(
        &self,
        request: Request<proto::CasLocateRequest>,
    ) -> Result<Response<proto::CasLocateResponse>, Status> {
        let request = request.into_inner();
        let cas = self.cas(request.asker.as_ref())?;
        Ok(Response::new(crate::cas::peer::serve_locate(&cas, request)?))
    }

    async fn cas_announce(
        &self,
        request: Request<proto::CasAnnounceRequest>,
    ) -> Result<Response<proto::CasAnnounceResponse>, Status> {
        let request = request.into_inner();
        let cas = self.cas(request.asker.as_ref())?;
        Ok(Response::new(crate::cas::peer::serve_announce(&cas, request)?))
    }

    async fn cas_get_action(
        &self,
        request: Request<proto::CasGetActionRequest>,
    ) -> Result<Response<proto::CasGetActionResponse>, Status> {
        let request = request.into_inner();
        let cas = self.cas(request.asker.as_ref())?;
        Ok(Response::new(crate::cas::peer::serve_get_action(&cas, request)?))
    }

    async fn cas_put_action(
        &self,
        request: Request<proto::CasPutActionRequest>,
    ) -> Result<Response<proto::CasPutActionResponse>, Status> {
        let request = request.into_inner();
        let cas = self.cas(request.asker.as_ref())?;
        Ok(Response::new(crate::cas::peer::serve_put_action(&cas, request)?))
    }

    async fn migrate_prepare(
        &self,
        request: Request<proto::MigratePrepareRequest>,
    ) -> Result<Response<proto::MigratePrepareResponse>, Status> {
        let (incarnation, token) =
            crate::migration::target::prepare(&self.daemon, request.into_inner()).await?;
        Ok(Response::new(proto::MigratePrepareResponse {
            incarnation,
            token,
            site: self.site.clone(),
            streaming_migrate_file: true,
        }))
    }

    async fn migrate_file(
        &self,
        request: Request<tonic::Streaming<proto::MigrateFileRequest>>,
    ) -> Result<Response<proto::MigrateFileResponse>, Status> {
        crate::migration::target::file_stream(&self.daemon, request.into_inner()).await?;
        Ok(Response::new(proto::MigrateFileResponse {}))
    }

    async fn migrate_hand_over(
        &self,
        request: Request<proto::MigrateHandOverRequest>,
    ) -> Result<Response<proto::MigrateHandOverResponse>, Status> {
        let accepted =
            crate::migration::target::hand_over(&self.daemon, request.into_inner()).await?;
        Ok(Response::new(proto::MigrateHandOverResponse { accepted }))
    }

    async fn migrate_abort(
        &self,
        request: Request<proto::MigrateAbortRequest>,
    ) -> Result<Response<proto::MigrateAbortResponse>, Status> {
        crate::migration::target::abort(&self.daemon, request.into_inner()).await?;
        Ok(Response::new(proto::MigrateAbortResponse {}))
    }

    async fn migrate_renew(
        &self,
        request: Request<proto::MigrateRenewRequest>,
    ) -> Result<Response<proto::MigrateRenewResponse>, Status> {
        crate::migration::target::renew(&self.daemon, request.into_inner().migration)?;
        Ok(Response::new(proto::MigrateRenewResponse {}))
    }

    async fn migrate_release(
        &self,
        request: Request<proto::MigrateReleaseRequest>,
    ) -> Result<Response<proto::MigrateReleaseResponse>, Status> {
        crate::migration::target::release(&self.daemon, request.into_inner().migration).await?;
        Ok(Response::new(proto::MigrateReleaseResponse {}))
    }

    async fn get_part(
        &self,
        request: Request<GetPartRequest>,
    ) -> Result<Response<GetPartResponse>, Status> {
        let GetPartRequest { bucket, key, part, home, root, ahead, site } = request.into_inner();
        check_site(&site).map_err(Status::invalid_argument)?;
        // A home is a u16 (`Region`): one past it means nothing, refused as it comes in (board
        // 14354), never taken for no region's, which the bucket's URL alone would admit.
        let home = u16::try_from(home)
            .map_err(|_| Status::invalid_argument(format!("home {home}: past a u16")))?;
        let theirs = (root != 0).then_some(Region { home, root });
        if let Err(refused) =
            admits_site((self.region, &self.bucket, &self.site), (theirs, &bucket, &site))
        {
            return Err(Status::failed_precondition(refused));
        }
        if !bucket_cell::peer::served(&key) {
            return Err(Status::invalid_argument(format!("{key}: no parts served")));
        }
        let asked = Asked { key, part, ahead };
        // Under madsim, madsim-tonic 0.6.0+0.14 does not cancel unary server futures on client
        // disconnect, so abort read-only `GetPart` fetches on drain to prevent an abandoned fetch
        // from stalling `drain_daemon` (review 463 #2955).
        #[cfg(madsim)]
        let sourced = tokio::select! {
            biased;
            () = crate::drain::started(&self.daemon) => {
                return Err(Status::unavailable(
                    "the extent daemon drains, as it is about to exit",
                ));
            }
            sourced = self.serving.part_sourced(asked) => sourced,
        };
        #[cfg(not(madsim))]
        let sourced = self.serving.part_sourced(asked).await;
        match sourced {
            Ok((Some(bytes), source)) => {
                let served = &self.daemon.peers_served;
                served.parts.fetch_add(1, Ordering::Relaxed);
                served.bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                match source {
                    Some(bucket_cell::trace::Source::Memory) => {
                        served.from_memory.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(bucket_cell::trace::Source::PartCache) => {
                        served.from_part_cache.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(bucket_cell::trace::Source::Bucket) => {
                        served.from_bucket.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                Ok(Response::new(GetPartResponse { bytes: bytes.to_vec() }))
            }
            Ok((None, _)) => {
                self.daemon.peers_served.missing.fetch_add(1, Ordering::Relaxed);
                Err(Status::not_found(format!("part {part}: none")))
            }
            Err(err) => {
                log::warn!("cladefsd: serving a peer part {part}: {err}");
                Err(Status::unavailable(err.to_string()))
            }
        }
    }
}

/// The link to the peer at `address`, a daemon serving the hosts of its region and site, asked as
/// the host whose bucket is at `bucket`, of `region` and `site`, sharing `daemon`'s pooled HTTP/2
/// channel (board 11713). Called while `Peers` holds its lock, so it must not re-enter
/// `Peers::addresses`.
fn link(
    daemon: &Daemon,
    address: &str,
    (bucket, region, site): (&str, Option<Region>, &str),
) -> Arc<dyn Link> {
    // Its address checked, and the credentials as the daemon started.
    let channel = channel_on_with_prune(daemon, address, false)
        .expect("a peer's address checked, the credentials read");
    Arc::new(Grpc { channel, bucket: bucket.to_owned(), region, site: site.to_owned() })
}

/// Shared handle to a pooled peer HTTP/2 channel.
pub(super) type PeerChannel = Arc<Channel>;

/// Single-incarnation pooled HTTP/2 channel for CAS peer RPCs (board 15986): under
/// `#[cfg(not(madsim))]`, its connector dials at most ONE TCP connection (coalescing concurrent
/// first-use callers through a `tokio::sync::OnceCell`) and refuses any subsequent reconnect with
/// `ConnectionAborted`, binding site verification strictly to the live transport incarnation
/// carrying payloads.
pub(super) struct CasChannel {
    #[cfg(not(madsim))]
    address: String,
    #[cfg(not(madsim))]
    runtime: tokio::runtime::Handle,
    #[cfg(not(madsim))]
    connect: tokio::sync::OnceCell<Channel>,
    #[cfg(not(madsim))]
    dialed: Arc<AtomicBool>,
    #[cfg(madsim)]
    channel: Channel,
    incarnation: u64,
    dead: Arc<AtomicBool>,
    /// Incremented by [`Self::clear_site_verification`] so an in-flight `CasLocate` started
    /// before a topology prune cannot stamp stale verification onto the channel.
    verify_epoch: AtomicU64,
    /// `peer_gen + 1` once `CasLocate` confirmed a matching peer site on this exact transport
    /// incarnation, or `0` when unverified / cleared by a topology change.
    verified_site_gen: AtomicU64,
}

impl CasChannel {
    /// Returns a gRPC client bound to this single transport incarnation. Under
    /// `#[cfg(not(madsim))]`, establishes the single TCP + mTLS + HTTP/2 connection once via
    /// `connect_with_connector` on `bucket_runtime`, coalescing concurrent callers so they share
    /// that connection and refusing any later reconnect attempt.
    pub(super) async fn client(&self, daemon: &Daemon) -> Result<Client, String> {
        if self.is_dead() {
            return Err("peer transport incarnation ended".to_owned());
        }
        #[cfg(madsim)]
        {
            let _ = daemon;
            Ok(client(&self.channel))
        }
        #[cfg(not(madsim))]
        {
            let channel = self
                .connect
                .get_or_try_init(|| async {
                    if self.is_dead() {
                        return Err("peer transport incarnation ended".to_owned());
                    }
                    let endpoint = endpoint_on(daemon, &self.address)?
                        .connect_timeout(CONNECT)
                        .http2_keep_alive_interval(KEEPALIVE)
                        .keep_alive_timeout(CONNECT)
                        .keep_alive_while_idle(true)
                        .tcp_nodelay(true)
                        .initial_connection_window_size(Some(PEER_H2_CONN_WINDOW))
                        .initial_stream_window_size(Some(PEER_H2_STREAM_WINDOW));
                    let dialed = Arc::clone(&self.dialed);
                    let dead_flag = Arc::clone(&self.dead);
                    let addr = self.address.clone();
                    let connector = tower::service_fn(move |_: tonic::transport::Uri| {
                        let dialed = Arc::clone(&dialed);
                        let dead_flag = Arc::clone(&dead_flag);
                        let addr = addr.clone();
                        async move {
                            if dialed.swap(true, Ordering::AcqRel) {
                                dead_flag.store(true, Ordering::Release);
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionAborted,
                                    "peer transport incarnation ended",
                                ));
                            }
                            match tokio::net::TcpStream::connect(&addr).await {
                                Ok(stream) => {
                                    if let Err(err) = stream.set_nodelay(true) {
                                        dead_flag.store(true, Ordering::Release);
                                        return Err(err);
                                    }
                                    Ok(hyper_util::rt::TokioIo::new(stream))
                                }
                                Err(err) => {
                                    dead_flag.store(true, Ordering::Release);
                                    Err(err)
                                }
                            }
                        }
                    });
                    // Run the handshake on `bucket_runtime` so the HTTP/2 driver lives there and
                    // outlives any caller task.
                    let joined = self
                        .runtime
                        .spawn(async move { endpoint.connect_with_connector(connector).await })
                        .await;
                    match joined {
                        Ok(Ok(channel)) => Ok(channel),
                        Ok(Err(err)) => {
                            self.mark_dead();
                            Err(err.to_string())
                        }
                        Err(err) => {
                            self.mark_dead();
                            Err(err.to_string())
                        }
                    }
                })
                .await?;
            if self.is_dead() {
                return Err("peer transport incarnation ended".to_owned());
            }
            Ok(client(channel))
        }
    }

    pub(super) fn incarnation(&self) -> u64 {
        self.incarnation
    }

    pub(super) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    pub(super) fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
    }

    pub(super) fn verify_epoch(&self) -> u64 {
        self.verify_epoch.load(Ordering::Acquire)
    }

    pub(super) fn is_site_verified(&self, peer_gen: u64) -> bool {
        !self.is_dead()
            && self.verified_site_gen.load(Ordering::Acquire) == peer_gen.saturating_add(1)
    }

    pub(super) fn mark_site_verified(&self, peer_gen: u64, expected_epoch: u64) {
        if !self.is_dead() && self.verify_epoch.load(Ordering::Acquire) == expected_epoch {
            self.verified_site_gen.store(peer_gen.saturating_add(1), Ordering::Release);
            // Re-check epoch in case `clear_site_verification` ran concurrently with the store.
            if self.verify_epoch.load(Ordering::Acquire) != expected_epoch {
                self.verified_site_gen.store(0, Ordering::Release);
            }
        }
    }

    pub(super) fn clear_site_verification(&self) {
        self.verify_epoch.fetch_add(1, Ordering::AcqRel);
        self.verified_site_gen.store(0, Ordering::Release);
    }
}

/// cladefs: returns the pooled single-incarnation CAS channel to `address` from
/// `daemon.peer_channels`, replacing any dead incarnation with a fresh unverified one (board
/// 15986).
pub(super) fn cas_channel_on(daemon: &Daemon, address: &str) -> Result<Arc<CasChannel>, String> {
    let channels = match daemon.peer_channels.get() {
        Some(channels) => channels,
        None => {
            let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host)
                .map_err(|err| err.to_string())?;
            daemon.peer_channels.get_or_init(|| Channels::new(runtime))
        }
    };
    channels.cas_of(daemon, address)
}

/// Evicts the cached CAS channel for `address` if it still matches `incarnation` (marking it dead
/// so no further payloads can be sent over it; board 15986).
pub(super) fn evict_cas_channel_on(daemon: &Daemon, address: &str, incarnation: u64) {
    if let Some(channels) = daemon.peer_channels.get() {
        channels.evict_cas(address, incarnation);
    }
}

/// cladefs: a pooled client and channel handle for the peer at `address` on `daemon` (board 11713,
/// board 11659): callers keeping the handle keep the shared HTTP/2 connection pinned in `daemon`'s
/// pool while active.
pub(super) fn client_on(daemon: &Daemon, address: &str) -> Result<(Client, PeerChannel), String> {
    let channel = channel_on(daemon, address)?;
    Ok((client(&channel), channel))
}

/// cladefs: returns the pooled HTTP/2 channel to `address` from `daemon.peer_channels`, creating
/// the pool lazily on `daemon`'s bucket runtime.
pub(super) fn channel_on(daemon: &Daemon, address: &str) -> Result<PeerChannel, String> {
    channel_on_with_prune(daemon, address, true)
}

fn channel_on_with_prune(
    daemon: &Daemon,
    address: &str,
    prune: bool,
) -> Result<PeerChannel, String> {
    let channels = match daemon.peer_channels.get() {
        Some(channels) => channels,
        None => {
            let runtime = cladefs_core::bucket::bucket_runtime_on(&daemon.host)
                .map_err(|err| err.to_string())?;
            daemon.peer_channels.get_or_init(|| Channels::new(runtime))
        }
    };
    channels.of(daemon, address, prune)
}

/// cladefs: a channel to the peer at `address` (board 11713), on `runtime`, the bucket
/// runtime, connected when first used: with no endpoint-level deadline on a request, as a writer's
/// stream of appends lasts as long as its configuration (unary calls apply per-call
/// `tokio::time::timeout`), pinging it so a down peer ends its stream within [`KEEPALIVE`] and
/// [`CONNECT`].
fn channel(
    daemon: &Daemon,
    runtime: &tokio::runtime::Handle,
    address: &str,
) -> Result<Channel, String> {
    check_address(address)?;
    let _entered = runtime.enter();
    let endpoint = endpoint_on(daemon, address)?
        .connect_timeout(CONNECT)
        .http2_keep_alive_interval(KEEPALIVE)
        .keep_alive_timeout(CONNECT)
        .keep_alive_while_idle(true)
        .tcp_nodelay(true);
    #[cfg(not(madsim))]
    let endpoint = endpoint
        .initial_connection_window_size(Some(PEER_H2_CONN_WINDOW))
        .initial_stream_window_size(Some(PEER_H2_STREAM_WINDOW));
    Ok(endpoint.connect_lazy())
}

/// Builds a single-incarnation CAS peer channel (board 15986): under `#[cfg(not(madsim))]`,
/// validates address + credentials up front and defers the one-shot `connect_with_connector` dial
/// to [`CasChannel::client`] so concurrent first callers coalesce onto a single TCP + mTLS
/// connection and subsequent reconnects are refused.
fn cas_channel(
    daemon: &Daemon,
    runtime: &tokio::runtime::Handle,
    address: &str,
    incarnation: u64,
) -> Result<CasChannel, String> {
    check_address(address)?;
    // Validate URI + TLS credentials eagerly just like `channel()`.
    let endpoint = endpoint_on(daemon, address)?;
    let dead = Arc::new(AtomicBool::new(false));
    #[cfg(not(madsim))]
    {
        let _ = endpoint;
        Ok(CasChannel {
            address: address.to_owned(),
            runtime: runtime.clone(),
            connect: tokio::sync::OnceCell::new(),
            dialed: Arc::new(AtomicBool::new(false)),
            incarnation,
            dead,
            verify_epoch: AtomicU64::new(0),
            verified_site_gen: AtomicU64::new(0),
        })
    }
    #[cfg(madsim)]
    {
        let _entered = runtime.enter();
        let channel = endpoint
            .connect_timeout(CONNECT)
            .http2_keep_alive_interval(KEEPALIVE)
            .keep_alive_timeout(CONNECT)
            .keep_alive_while_idle(true)
            .tcp_nodelay(true)
            .connect_lazy();
        Ok(CasChannel {
            channel,
            incarnation,
            dead,
            verify_epoch: AtomicU64::new(0),
            verified_site_gen: AtomicU64::new(0),
        })
    }
}

/// cladefs: a client of a peer on `channel`, its messages [`MESSAGE_MOST`] at most.
fn client(channel: &Channel) -> Client {
    let client = made(channel.clone());
    client.max_decoding_message_size(MESSAGE_MOST).max_encoding_message_size(MESSAGE_MOST)
}

/// cladefs: a client of a peer, its calls counted and traced, each sending its trace's context to
/// the peer (`super::grpc::Made`, board 8565, board 8569); under madsim, whose tonic's clients take
/// its channel alone, a plain one.
#[cfg(not(madsim))]
pub(crate) type Client = PeerClient<crate::grpc::Made<Channel>>;
#[cfg(madsim)]
pub(crate) type Client = PeerClient<Channel>;

/// cladefs: a [`Client`] on `channel`.
fn made(channel: Channel) -> Client {
    #[cfg(not(madsim))]
    return PeerClient::new(crate::grpc::Made::new(channel, crate::grpc::PEER));
    #[cfg(madsim)]
    PeerClient::new(channel)
}

/// cladefs: the daemon's pooled peer HTTP/2 channels, one per peer address (board 8575, board
/// 11713, board 11659): GetPart and migrations all multiplex over this single HTTP/2 connection
/// incarnations), and live migration all multiplex over the same HTTP/2 connection and keepalive
/// pings per peer. A channel is dropped once its address is neither in the current peer set nor
/// held by any active link, migration, or RPC.
pub(super) struct Channels {
    runtime: tokio::runtime::Handle,
    open: Mutex<HashMap<String, Arc<Channel>>>,
    cas_open: Mutex<HashMap<String, Arc<CasChannel>>>,
    next_cas_incarnation: AtomicU64,
}

impl Channels {
    fn new(runtime: tokio::runtime::Handle) -> Self {
        Self {
            runtime,
            open: Mutex::default(),
            cas_open: Mutex::default(),
            next_cas_incarnation: AtomicU64::new(1),
        }
    }

    /// Drops unheld channels whose addresses are no longer in `peers`, and invalidates cached site
    /// verification on retained single-incarnation CAS channels (board 15986).
    fn prune(&self, peers: &[String]) {
        {
            let mut open = self.open.lock().unwrap();
            open.retain(|at, channel| Arc::strong_count(channel) > 1 || peers.contains(at));
        }
        let mut cas_open = self.cas_open.lock().unwrap();
        cas_open.retain(|at, channel| {
            !channel.is_dead() && (Arc::strong_count(channel) > 1 || peers.contains(at))
        });
        for channel in cas_open.values() {
            channel.clear_site_verification();
        }
    }

    /// Returns the active single-incarnation CAS channel for `address`, replacing any dead one
    /// with a fresh unverified incarnation (board 15986).
    fn cas_of(&self, daemon: &Daemon, address: &str) -> Result<Arc<CasChannel>, String> {
        let peers = cladefs_core::bucket::peers_on(&daemon.host)
            .map(|peers| peers.addresses())
            .unwrap_or_default();
        let mut cas_open = self.cas_open.lock().unwrap();
        cas_open.retain(|at, channel| {
            !channel.is_dead()
                && (at == address || Arc::strong_count(channel) > 1 || peers.contains(at))
        });
        if let Some(channel) = cas_open.get(address)
            && !channel.is_dead()
        {
            return Ok(Arc::clone(channel));
        }
        let incarnation = self.next_cas_incarnation.fetch_add(1, Ordering::Relaxed);
        let channel = Arc::new(cas_channel(daemon, &self.runtime, address, incarnation)?);
        cas_open.insert(address.to_owned(), Arc::clone(&channel));
        Ok(channel)
    }

    /// Marks `incarnation` dead and removes it from the CAS pool if still current (board 15986).
    fn evict_cas(&self, address: &str, incarnation: u64) {
        let mut cas_open = self.cas_open.lock().unwrap();
        if let Some(channel) = cas_open.get(address)
            && channel.incarnation() == incarnation
        {
            channel.mark_dead();
            cas_open.remove(address);
        }
    }

    /// The pooled channel to the peer at `address`, made if there is none.
    fn of(&self, daemon: &Daemon, address: &str, prune: bool) -> Result<Arc<Channel>, String> {
        // When invoked outside `Peers`'s lock (`prune == true`), evict stale unheld channels;
        // `link()` runs under `Peers`'s lock and must not re-enter `peers_on`.
        let peers = if prune {
            Some(
                cladefs_core::bucket::peers_on(&daemon.host)
                    .map(|peers| peers.addresses())
                    .unwrap_or_default(),
            )
        } else {
            None
        };
        let mut open = self.open.lock().unwrap();
        if let Some(peers) = &peers {
            open.retain(|at, channel| {
                at == address || Arc::strong_count(channel) > 1 || peers.contains(at)
            });
        }
        if let Some(channel) = open.get(address) {
            return Ok(channel.clone());
        }
        let channel = Arc::new(channel(daemon, &self.runtime, address)?);
        open.insert(address.to_owned(), channel.clone());
        Ok(channel)
    }
}

/// What `status`, a peer's answer, says.
fn said(status: &Status) -> String {
    format!("{:?}: {}", status.code(), status.message())
}

/// A peer reached over gRPC, sharing the daemon's pooled HTTP/2 channel (board 11713).
struct Grpc {
    channel: PeerChannel,
    bucket: String,
    region: Option<Region>,
    site: String,
}

impl Link for Grpc {
    fn get(&self, asked: Asked) -> BoxFuture<'static, Result<Option<Vec<u8>>, Refusal>> {
        let Asked { key, part, ahead } = asked;
        let (home, root) =
            self.region.map_or((0, 0), |region| (u32::from(region.home), region.root));
        let request = GetPartRequest {
            bucket: self.bucket.clone(),
            key,
            part,
            home,
            root,
            ahead,
            site: self.site.clone(),
        };
        let mut client = client(&self.channel);
        async move {
            match tokio::time::timeout(DEADLINE, client.get_part(request)).await {
                Ok(Ok(response)) => Ok(Some(response.into_inner().bytes)),
                Ok(Err(status)) if status.code() == Code::NotFound => Ok(None),
                // Of another region, or another bucket: asked nothing again (TASK-633.4).
                Ok(Err(status)) if status.code() == Code::FailedPrecondition => {
                    Err(Refusal::Foreign(status.message().to_owned()))
                }
                Ok(Err(status)) => Err(Refusal::Failed(said(&status))),
                Err(_) => Err(Refusal::Failed(format!("no answer within {DEADLINE:?}"))),
            }
        }
        .boxed()
    }
}
