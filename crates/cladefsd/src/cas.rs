// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's content-addressed blob store and action cache (`cladefs.cas.v1`, board
//! 15894; `proto/cladefs/cas/v1/cas.proto` says what its calls do): a build farm's blobs kept on
//! the host's disk as they come, found by the hosts sharing the bucket through each blob's owner
//! among them, and packed into the bucket in the background, hundreds of blobs an object.
//!
//! Its parts:
//!
//! - [`format`]: packs, their tables, index manifests and action results' wrappers, as written on
//!   the host's disk and in the bucket, and their checked decoders.
//! - [`store`]: the packs on the host's disk: the one open, appended to by one writer task that
//!   syncs each batch of blobs once (group commit), and closed every couple of seconds or 16 MiB;
//!   those closed, until uploaded; those uploaded and those of blobs fetched, kept as a cache
//!   within `[cas].disk_bytes`.
//! - [`upload`]: the uploader task: each closed pack put into the bucket, then its blobs' places
//!   told their owners and listed in the next index manifest; and the action results waiting for
//!   their outputs to be in the bucket, written there once they are.
//! - [`remote`]: what is read of the bucket: a blob's range of its pack, packs' tables, index
//!   manifests (as the daemon starts, and new ones as hosts write them), action results.
//! - [`peer`]: the peers' calls, made and served.
//! - [`service`]: the control socket's `cladefs.cas.v1.Cas`.
//!
//! What this host knows of each blob is its [`Entry`] in the index, by SHA-256: where on its disk,
//! where in the bucket, and, as the blob's owner, which peers hold it. Bounded, as everything here
//! is: the index by `[cas].index_entries`, the blobs in memory by `[cas].memory_bytes` (and the
//! daemon's governor, [`Cas::trim_memory`]), the packs on disk by `[cas].disk_bytes` (and the disk
//! governor's pressure, which gives back every pack in the bucket already).
//!
//! The CAS is apart from every cell: its objects are under its own prefix of the home bucket
//! (`[cas].prefix`), which no cell's key is under, and the collector never lists; it holds no
//! tenant's key, as what it holds is a build's, named by its digest; its formats are its own,
//! a cache's ([`format`]).

mod format;
pub(crate) mod peer;
mod remote;
mod service;
mod store;
mod upload;

pub use proto::cas_server::CasServer;
pub(crate) use service::Service;

use crate::Daemon;
use bucket_cell::object_bucket::ObjectBucket;
use format::{ActionResult, MAX_BLOB, Output, SHA_LEN, Sha, Stored};
use futures::StreamExt as _;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tonic::Status;

/// The CAS's messages and service, generated from its .proto.
#[allow(missing_docs)]
pub mod proto {
    pub use cladefs_proto::cas_v1::*;
}

/// Initial circuit-open backoff when a same-site peer fails a CAS RPC; doubles on consecutive
/// failures up to [`CIRCUIT_MAX`].
const CIRCUIT_BASE: Duration = Duration::from_secs(5);

/// Maximum circuit-open backoff for a failing same-site peer (`cladefs_core::bucket::peers::DOWN`).
const CIRCUIT_MAX: Duration = cladefs_core::bucket::peers::DOWN;

/// Cooldown for a same-site peer whose `[cas]` is disabled.
const CIRCUIT_DISABLED: Duration = Duration::from_secs(60);

/// Per-peer circuit breaker state (Closed -> Open -> Half-Open single probe -> Closed/Open).
#[derive(Clone, Debug, Default)]
struct CircuitState {
    failures: u32,
    open_until: Option<Instant>,
    probing: bool,
    foreign: bool,
}

/// Cancellation-safe RAII guard for a CAS peer call admitted by [`PeerCircuits`].
struct CircuitGuard {
    circuits: Arc<Mutex<HashMap<String, CircuitState>>>,
    address: String,
    probing: bool,
    settled: bool,
}

impl CircuitGuard {
    fn succeeded(mut self) {
        self.settled = true;
        self.circuits.lock().unwrap().remove(&self.address);
    }

    fn failed(mut self, cas: &Cas, err: peer::CallError) {
        self.settled = true;
        let now = Instant::now();
        let mut circuits = self.circuits.lock().unwrap();
        let state = circuits.entry(self.address.clone()).or_default();
        state.probing = false;
        match err {
            peer::CallError::Foreign(why) => {
                let newly_foreign = !state.foreign;
                state.foreign = true;
                state.open_until = None;
                drop(circuits);
                if newly_foreign {
                    log::warn!("cladefsd: CAS: peer {}: {why}: excluded as foreign", self.address);
                }
                cas.mark_peer_foreign(&self.address, &why);
            }
            peer::CallError::Disabled(why) => {
                let was_open = state.open_until.is_some();
                state.failures = state.failures.saturating_add(1);
                state.open_until = Some(now + CIRCUIT_DISABLED);
                drop(circuits);
                if !was_open {
                    log::warn!(
                        "cladefsd: CAS: peer {}: {why}: asked nothing for {CIRCUIT_DISABLED:?}",
                        self.address
                    );
                }
            }
            peer::CallError::Transient(why) => {
                let was_open = state.open_until.is_some();
                state.failures = state.failures.saturating_add(1);
                let shift = state.failures.saturating_sub(1).min(4);
                let backoff = CIRCUIT_BASE.saturating_mul(1u32 << shift).min(CIRCUIT_MAX);
                state.open_until = Some(now + backoff);
                drop(circuits);
                if !was_open {
                    log::warn!(
                        "cladefsd: CAS: peer {}: {why}: circuit open for {backoff:?}",
                        self.address
                    );
                }
            }
        }
    }
}

impl Drop for CircuitGuard {
    fn drop(&mut self) {
        if !self.settled && self.probing {
            if let Some(state) = self.circuits.lock().unwrap().get_mut(&self.address) {
                state.probing = false;
            }
        }
    }
}

/// Per-peer circuit breakers for CAS RPCs, admitting a single half-open probe after backoff
/// expiry while fast-failing concurrent callers in 0 ms.
#[derive(Default)]
struct PeerCircuits {
    states: Arc<Mutex<HashMap<String, CircuitState>>>,
}

impl PeerCircuits {
    fn acquire_at(&self, address: &str, now: Instant) -> Option<CircuitGuard> {
        let mut states = self.states.lock().unwrap();
        let probing = match states.get_mut(address) {
            None => false,
            Some(state) if state.foreign => return None,
            Some(state) => match state.open_until {
                Some(until) if now < until => return None,
                Some(_) if state.probing => return None,
                Some(_) => {
                    state.probing = true;
                    true
                }
                None => false,
            },
        };
        Some(CircuitGuard {
            circuits: Arc::clone(&self.states),
            address: address.to_owned(),
            probing,
            settled: false,
        })
    }

    fn prune(&self, active: &[String]) {
        self.states.lock().unwrap().retain(|address, _| active.contains(address));
    }
}

/// The most digests one call of the control API names (FindMissingBlobs).
pub(crate) const MOST_DIGESTS: usize = 16384;

/// The most digests a peer's call names.
pub(crate) const MOST_PEER_DIGESTS: usize = 4096;

/// The most blobs' bytes one answer or request carries: a peer's CasRead, a batch's read or put.
pub(crate) const MOST_BYTES: u64 = MAX_BLOB;

/// The memory the results of actions held take at most.
const ACTIONS_BYTES: u64 = 64 << 20;

/// How long a call waits at most for what the bucket holds of the CAS to be read, as the daemon
/// starts, before it says a blob is found nowhere.
const INDEXED_PATIENCE: Duration = Duration::from_secs(60);

/// What `[cas]` says, resolved.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub prefix: String,
    pub disk: Option<String>,
    pub disk_bytes: u64,
    pub memory_bytes: u64,
    pub pack_bytes: u64,
    pub flush: Duration,
    pub large_blob_bytes: u64,
    pub push_below_bytes: u64,
    pub index_entries: u64,
    pub manifest_every: Duration,
    pub level: i32,
}

impl Settings {
    /// `config`'s `[cas]`, its defaults for what it leaves unset; compressed at the host's zstd
    /// level (`[bucket].zstd_level`).
    pub(crate) fn of(config: &cladefs_config::Config) -> Self {
        let cas = &config.cas;
        let bytes = |value: Option<cladefs_config::ByteSize>, default: u64| {
            value.map_or(default, cladefs_config::ByteSize::bytes)
        };
        Self {
            prefix: cas.prefix().to_owned(),
            disk: cas.disk.clone(),
            disk_bytes: bytes(cas.disk_bytes, 16 << 30),
            memory_bytes: bytes(cas.memory_bytes, 256 << 20),
            pack_bytes: bytes(cas.pack_bytes, 16 << 20),
            flush: Duration::from_millis(cas.flush_ms.unwrap_or(2000)),
            large_blob_bytes: bytes(cas.large_blob_bytes, 2 << 20),
            push_below_bytes: bytes(cas.push_below_bytes, 64 << 10),
            index_entries: cas.index_entries.unwrap_or(1 << 20),
            manifest_every: Duration::from_secs(cas.manifest_secs.unwrap_or(30)),
            level: config.bucket.zstd_level.unwrap_or(extent_frame::DEFAULT_ZSTD_LEVEL),
        }
    }

    /// The prefix of its packs' keys.
    pub(crate) fn packs(&self) -> String {
        format!("{}packs/", self.prefix)
    }

    /// The prefix of its index manifests' keys.
    pub(crate) fn manifests(&self) -> String {
        format!("{}index/", self.prefix)
    }

    /// The key of the result of the action whose SHA-256 is `action`.
    pub(crate) fn action_key(&self, action: &Sha) -> String {
        format!("{}ac/{}", self.prefix, format::hex(action))
    }
}

/// A blob's name, as the API says it: its SHA-256 and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Digest {
    pub sha: Sha,
    pub size: u64,
}

impl Digest {
    /// The digest `digest` names: INVALID_ARGUMENT if none, or not of a SHA-256's 32 bytes;
    /// OUT_OF_RANGE for a blob larger than any kept.
    pub(crate) fn of(digest: Option<&proto::Digest>) -> Result<Self, Status> {
        let digest = digest.ok_or_else(|| Status::invalid_argument("no digest"))?;
        let sha = sha_of(&digest.sha256)?;
        if digest.size > MAX_BLOB {
            return Err(Status::out_of_range(format!(
                "{}: {} bytes, past the largest blob a call carries, {MAX_BLOB}",
                format::hex(&sha),
                digest.size
            )));
        }
        Ok(Self { sha, size: digest.size })
    }

    pub(crate) fn proto(self) -> proto::Digest {
        proto::Digest { sha256: self.sha.to_vec(), size: self.size }
    }
}

/// The SHA-256 `bytes` are: INVALID_ARGUMENT unless 32 bytes.
pub(crate) fn sha_of(bytes: &[u8]) -> Result<Sha, Status> {
    <Sha>::try_from(bytes).map_err(|_| {
        Status::invalid_argument(format!("a SHA-256 of {} bytes, not {SHA_LEN}", bytes.len()))
    })
}

/// Where a blob is in the bucket: its pack's key and its stored bytes' place there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Remote {
    pub key: Arc<str>,
    pub stored: Stored,
}

/// What this host knows of where a blob is.
#[derive(Clone, Debug, Default)]
pub(crate) struct Entry {
    /// Its length.
    pub size: u64,
    /// Where on this host's disk, if it is.
    pub local: Option<(store::PackId, Stored)>,
    /// Where in the bucket, if it is, as far as this host knows.
    pub remote: Option<Remote>,
    /// The peers that said they hold it, most recent first: as its owner, told by them.
    pub holders: Vec<Arc<str>>,
}

/// The most peers an owner keeps as holding a blob.
const MOST_HOLDERS: usize = 4;

impl Entry {
    /// Whether it is anywhere, as far as this host knows.
    fn anywhere(&self) -> bool {
        self.local.is_some() || self.remote.is_some() || !self.holders.is_empty()
    }

    /// Notes that `holder` holds it.
    fn held_by(&mut self, holder: Arc<str>) {
        self.holders.retain(|known| *known != holder);
        self.holders.insert(0, holder);
        self.holders.truncate(MOST_HOLDERS);
    }
}

/// An LRU map bounded by the weight of what it holds, its oldest dropped past it.
pub(crate) struct Bounded<K, V> {
    map: bucket_cell::lru::LruMap<K, V>,
    weight: u64,
    most: u64,
    weigh: fn(&V) -> u64,
}

impl<K: Ord + Clone, V> Bounded<K, V> {
    fn new(most: u64, weigh: fn(&V) -> u64) -> Self {
        Self { map: bucket_cell::lru::LruMap::new(), weight: 0, most, weigh }
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn peek(&self, key: &K) -> Option<&V> {
        self.map.peek(key)
    }

    /// Changes what `key` holds by `change`, from what it held or its default, weighed again: the
    /// most recently used.
    fn update(&mut self, key: K, change: impl FnOnce(&mut V))
    where
        V: Default,
    {
        let mut value = self.remove(&key).unwrap_or_default();
        change(&mut value);
        self.insert(key, value);
    }

    fn insert(&mut self, key: K, value: V) {
        self.weight = self.weight.saturating_add((self.weigh)(&value));
        if let Some(old) = self.map.insert(key, value) {
            self.weight = self.weight.saturating_sub((self.weigh)(&old));
        }
        self.evict_to(self.most);
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let value = self.map.remove(key)?;
        self.weight = self.weight.saturating_sub((self.weigh)(&value));
        Some(value)
    }

    /// Drops its oldest until it weighs `most` at most.
    fn evict_to(&mut self, most: u64) {
        while self.weight > most {
            let Some((_, value)) = self.map.pop_oldest() else { break };
            self.weight = self.weight.saturating_sub((self.weigh)(&value));
        }
    }
}

/// What the CAS did since the daemon started, as its stats line says.
#[derive(Default)]
pub(crate) struct Counts {
    pub puts: AtomicU64,
    pub put_bytes: AtomicU64,
    pub kept_already: AtomicU64,
    pub from_memory: AtomicU64,
    pub from_disk: AtomicU64,
    pub from_peers: AtomicU64,
    pub from_bucket: AtomicU64,
    pub missing: AtomicU64,
    pub corrupt: AtomicU64,
    pub packs_uploaded: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub announces_failed: AtomicU64,
    pub peer_fast_fails: AtomicU64,
    pub index_refreshes: AtomicU64,
    pub packs_discovered: AtomicU64,
    pub actions_published: AtomicU64,
    pub actions_given_up: AtomicU64,
    pub manifests_written: AtomicU64,
}

/// The daemon's CAS. See the module docs.
pub(crate) struct Cas {
    daemon: Weak<Daemon>,
    pub(crate) settings: Settings,
    bucket: Arc<ObjectBucket>,
    store: store::Store,
    writer: store::Writer,
    uploads: upload::Uploads,
    index: Mutex<Bounded<Sha, Entry>>,
    memory: Mutex<Bounded<Sha, Arc<[u8]>>>,
    actions: Mutex<Bounded<Sha, Arc<ActionResult>>>,
    /// Per-peer circuit breakers (Closed / Open with backoff / Half-Open single probe / Foreign).
    circuits: PeerCircuits,
    /// Coalesced on-demand R2 index/pack refresher for cross-DC sharing.
    refresher: remote::Refresher,
    /// Whether what the bucket holds of the CAS was read, as the daemon started
    /// ([`remote::keep_up`]).
    indexed: tokio::sync::watch::Sender<bool>,
    pub(crate) counts: Counts,
}

/// `daemon`'s CAS, if it keeps one.
pub(crate) fn on(daemon: &Daemon) -> Option<&Arc<Cas>> {
    daemon.cas.get()
}

/// Starts `daemon`'s CAS as `config` says, if `[cas]` enables it: its packs on the managed disk
/// it names (or the first) recovered (a pack a crash left open closed, every pack not yet in the
/// bucket queued for it), its writer and uploader started, and what the bucket holds of it read
/// in the background. After peers are prepared ([`crate::peers::prepare_on`]), before the control
/// API serves.
pub(crate) fn start_on(
    daemon: &Arc<Daemon>,
    config: &cladefs_config::Config,
) -> Result<(), String> {
    if !config.cas.enabled {
        return Ok(());
    }
    let settings = Settings::of(config);
    let failed = |what: String| format!("starting the CAS: {what}");
    let pool = daemon.disk_pool().ok_or_else(|| failed("no managed disks".to_owned()))?;
    let root = pool.cas_root(settings.disk.as_deref()).map_err(failed)?;
    let bucket = crate::storage::daemon_bucket_on(daemon)
        .map_err(|errno| failed(format!("its bucket: {errno}")))?
        .own();
    let dir = root.join("cas");
    let (store, recovered) = local_cell::upload::blocking(|| {
        let disk = bucket_cell::host_disk::HostDisk::of_on(daemon.host.bucket_host(), &root)?;
        store::Store::open(&dir, disk, &settings)
    })
    .map_err(|err| failed(format!("its packs in {}: {err}", dir.display())))?;
    let (writer, writing) = store::Writer::new();
    let (uploads, uploading) = upload::Uploads::new();
    let index_entries = settings.index_entries;
    let memory_bytes = settings.memory_bytes;
    let cas = Arc::new(Cas {
        daemon: Arc::downgrade(daemon),
        settings,
        bucket,
        store,
        writer,
        uploads,
        index: Mutex::new(Bounded::new(index_entries, |_| 1)),
        memory: Mutex::new(Bounded::new(memory_bytes, |blob: &Arc<[u8]>| {
            (blob.len() as u64).saturating_add(64)
        })),
        actions: Mutex::new(Bounded::new(ACTIONS_BYTES, |action: &Arc<ActionResult>| {
            let outputs = (action.outputs.len() as u64).saturating_mul(128);
            (action.result.len() as u64).saturating_add(outputs)
        })),
        circuits: PeerCircuits::default(),
        refresher: remote::Refresher::new(),
        indexed: tokio::sync::watch::channel(false).0,
        counts: Counts::default(),
    });
    let recovered_packs = recovered.len();
    for pack in recovered {
        cas.learn_pack(&pack);
        if pack.waits_for_upload() {
            cas.uploads.sealed(pack);
        }
    }
    log::info!(
        "cladefsd: CAS under {} of the bucket, its packs in {} ({recovered_packs} kept)",
        cas.settings.prefix,
        dir.display()
    );
    if daemon.cas.set(Arc::clone(&cas)).is_err() {
        return Err(failed("started already".to_owned()));
    }
    // The disk holds it weakly, alive as long as the CAS is: one allocation.
    let urged: Arc<dyn bucket_cell::host_disk::Urge> = Arc::clone(&cas) as _;
    cas.store.disk().on_pressure(Arc::downgrade(&urged));
    let writing_cas = Arc::clone(&cas);
    crate::run::service(daemon, "cladefsd cas writer", move || store::write(writing_cas, writing))
        .map_err(|err| failed(err.to_string()))?;
    let uploading_cas = Arc::clone(&cas);
    crate::run::service(daemon, "cladefsd cas uploader", move || {
        upload::run(uploading_cas, uploading)
    })
    .map_err(|err| failed(err.to_string()))?;
    let reading_cas = Arc::clone(&cas);
    crate::run::service(daemon, "cladefsd cas index", move || remote::keep_up(reading_cas))
        .map_err(|err| failed(err.to_string()))?;
    Ok(())
}

/// The disk governor's urging under pressure: every pack in the bucket already, and every cache
/// pack, given back.
impl bucket_cell::host_disk::Urge for Cas {
    fn urge(&self) {
        let evicted = self.store.evict_to(0);
        self.forget_local(&evicted);
    }
}

impl Cas {
    /// The daemon, while it lives.
    fn daemon(&self) -> Option<Arc<Daemon>> {
        self.daemon.upgrade()
    }

    /// This host's peer address and the active same-site hosts sharing the bucket, its own first;
    /// none if it asks no peers.
    fn peers(&self) -> Option<(String, Vec<String>)> {
        let daemon = self.daemon()?;
        let peers = cladefs_core::bucket::peers_on(&daemon.host)?;
        Some((peers.me().to_owned(), peers.active_addresses()))
    }

    /// Prunes circuit breaker state for peers removed by `SetPeers`.
    pub(crate) fn prune_peers(&self, active: &[String]) {
        self.circuits.prune(active);
    }

    /// Marks `address` foreign on `Peers` so neither `GetPart` nor CAS calls ask it again.
    fn mark_peer_foreign(&self, address: &str, why: &str) {
        if let Some(daemon) = self.daemon()
            && let Some(peers) = cladefs_core::bucket::peers_on(&daemon.host)
        {
            peers.mark_foreign(address, why);
        }
    }

    /// Admits a CAS call to `address` through its circuit breaker, or returns `None` (counting a
    /// fast-fail) while the peer's circuit is open, foreign, or already being probed.
    fn admit_peer(&self, address: &str) -> Option<CircuitGuard> {
        let guard = self.circuits.acquire_at(address, Instant::now());
        if guard.is_none() {
            self.counts.peer_fast_fails.fetch_add(1, Ordering::Relaxed);
        }
        guard
    }

    /// The owner of the blob (or action) whose SHA-256 is `sha` among `addresses`: by rendezvous
    /// hashing, as parts' owners are (`cladefs_core::bucket::peers::owner_of`), of the SHA-256's
    /// first 8 bytes as the part, under a key of the CAS's own.
    fn owner_of<'a>(addresses: &'a [String], sha: &Sha) -> Option<&'a str> {
        let mut first = [0u8; 8];
        first.copy_from_slice(&sha[..8]);
        cladefs_core::bucket::peers::owner_of(
            addresses.iter().map(String::as_str),
            "cladefs.cas",
            u64::from_le_bytes(first),
        )
    }

    /// The owner of `sha`, if another host than this one: none if this host is, or asks no peers.
    fn other_owner(&self, sha: &Sha) -> Option<String> {
        let (me, addresses) = self.peers()?;
        let owner = Self::owner_of(&addresses, sha)?;
        (owner != me).then(|| owner.to_owned())
    }

    /// Notes what `pack`'s table says: each blob on this host's disk there, and, uploaded, in the
    /// bucket at its key.
    fn learn_pack(&self, pack: &store::Pack) {
        let remote = pack.uploaded_key(&self.settings);
        let mut index = self.index.lock().unwrap();
        for (sha, stored) in pack.entries() {
            index.update(sha, |entry| {
                entry.size = stored.raw_len;
                entry.local = Some((pack.id, stored));
                if let Some(key) = &remote {
                    entry.remote = Some(Remote { key: Arc::clone(key), stored });
                }
            });
        }
    }

    /// Notes that the blob `sha` is in the bucket at `remote`.
    pub(crate) fn learn_remote(&self, sha: Sha, remote: Remote) {
        self.index.lock().unwrap().update(sha, |entry| {
            entry.size = remote.stored.raw_len;
            entry.remote = Some(remote);
        });
    }

    /// Forgets the blobs of `evicted`, packs given back, as on this host's disk.
    fn forget_local(&self, evicted: &[(store::PackId, Vec<Sha>)]) {
        let mut index = self.index.lock().unwrap();
        for (pack, shas) in evicted {
            for sha in shas {
                let Some(entry) = index.map.peek_mut(sha) else { continue };
                if entry.local.is_some_and(|(at, _)| at == *pack) {
                    entry.local = None;
                }
            }
        }
    }

    /// Keeps `blob` in memory, if small: a blob as large as a pack of its own isn't.
    fn remember(&self, sha: Sha, blob: &Arc<[u8]>) {
        if (blob.len() as u64) < self.settings.large_blob_bytes {
            self.memory.lock().unwrap().insert(sha, Arc::clone(blob));
        }
    }

    /// Gives back memory past `room`, as the daemon's governor asks (`memory::trim_derived_caches`):
    /// its blobs' first, then its actions' results'.
    pub(crate) fn trim_memory(&self, room: u64) {
        let mut memory = self.memory.lock().unwrap();
        memory.evict_to(room.min(self.settings.memory_bytes));
        let left = room.saturating_sub(memory.weight);
        drop(memory);
        self.actions.lock().unwrap().evict_to(left.min(ACTIONS_BYTES));
    }

    /// The memory it holds: its blobs' and its actions' results'.
    pub(crate) fn memory_bytes(&self) -> u64 {
        let blobs = self.memory.lock().unwrap().weight;
        blobs.saturating_add(self.actions.lock().unwrap().weight)
    }

    /// Returns once what the bucket holds of the CAS was read as the daemon started, or
    /// [`INDEXED_PATIENCE`] after it started waiting: so that a host just started says no blob
    /// the bucket holds is found nowhere.
    async fn indexed(&self) {
        let mut indexed = self.indexed.subscribe();
        // The sender lives as long as the CAS.
        let _ = tokio::time::timeout(INDEXED_PATIENCE, indexed.wait_for(|indexed| *indexed)).await;
    }

    /// The bucket's time now, in milliseconds since the epoch, as far as it said; this host's
    /// before it said.
    fn bucket_now(&self) -> u64 {
        use bucket_cell::bucket::Bucket as _;
        match self.bucket.now() {
            0 => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX)),
            now => now,
        }
    }

    /// Whether this host holds the blob `sha`, in memory or on its disk.
    fn holds(&self, sha: &Sha) -> bool {
        self.memory.lock().unwrap().peek(sha).is_some()
            || self.index.lock().unwrap().peek(sha).is_some_and(|entry| entry.local.is_some())
    }

    /// The blob `sha` from this host alone, whatever its length.
    async fn held(&self, sha: &Sha) -> Option<Arc<[u8]>> {
        let size = match self.memory.lock().unwrap().peek(sha) {
            Some(blob) => blob.len() as u64,
            None => self.index.lock().unwrap().peek(sha).filter(|e| e.local.is_some())?.size,
        };
        self.here(&Digest { sha: *sha, size }).await
    }

    /// The blob `digest` from this host alone: its memory, then its disk, checked.
    async fn here(&self, digest: &Digest) -> Option<Arc<[u8]>> {
        if let Some(blob) = self.memory.lock().unwrap().get(&digest.sha) {
            if blob.len() as u64 == digest.size {
                self.counts.from_memory.fetch_add(1, Ordering::Relaxed);
                return Some(Arc::clone(blob));
            }
            return None;
        }
        let local = self.index.lock().unwrap().get(&digest.sha).and_then(|entry| entry.local);
        let (pack, stored) = local?;
        if stored.raw_len != digest.size {
            return None;
        }
        match self.store.read(pack, &digest.sha, &stored) {
            Ok(Some(blob)) => {
                let blob: Arc<[u8]> = blob.into();
                self.counts.from_disk.fetch_add(1, Ordering::Relaxed);
                self.remember(digest.sha, &blob);
                Some(blob)
            }
            // Given back since.
            Ok(None) => None,
            Err(err) => {
                self.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                log::error!(
                    "cladefsd: CAS: {} on this host's disk: {err}",
                    format::hex(&digest.sha)
                );
                self.forget_local(&[(pack, vec![digest.sha])]);
                None
            }
        }
    }

    /// Keeps blobs given: each checked against its digest, kept on this host's disk durably,
    /// noted, and its owner told, before it answers; for each, whether it was kept.
    pub(crate) async fn put(
        self: &Arc<Self>,
        blobs: Vec<(Digest, Vec<u8>)>,
    ) -> Vec<Result<(), Status>> {
        let total: u64 = blobs.iter().map(|(_, data)| data.len() as u64).sum();
        let check = || blobs.iter().map(check_blob).collect::<Vec<_>>();
        let mut answers = match total >= 1 << 20 {
            true => local_cell::upload::blocking(check),
            false => check(),
        };
        let mut small = Vec::new();
        let mut large = Vec::new();
        for (at, (digest, data)) in blobs.into_iter().enumerate() {
            if answers[at].is_err() {
                continue;
            }
            let kept = self.index.lock().unwrap().peek(&digest.sha).is_some_and(|entry| {
                entry.size == digest.size && (entry.local.is_some() || entry.remote.is_some())
            });
            if kept {
                self.counts.kept_already.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match data.len() as u64 >= self.settings.large_blob_bytes {
                true => large.push((at, digest, data)),
                false => small.push((at, digest, data)),
            }
        }
        let level = self.settings.level;
        let mut kept: Vec<(Digest, Arc<[u8]>)> = Vec::new();
        if !small.is_empty() {
            let bytes: u64 = small.iter().map(|(_, _, data)| data.len() as u64).sum();
            let records = || {
                let record = |(_, digest, data): &(usize, Digest, Vec<u8>)| {
                    format::Record::of(digest.sha, data, level)
                };
                small.iter().map(record).collect::<Vec<_>>()
            };
            let written = match self.store.admit(bytes) {
                Err(refused) => Err(refused),
                Ok(()) => {
                    let records = local_cell::upload::blocking(records);
                    self.writer.append(records).await.map_err(|err| {
                        self.store.release(bytes);
                        log::error!("cladefsd: CAS: keeping blobs on the host's disk: {err}");
                        Status::unavailable(format!("keeping blobs on the host's disk: {err}"))
                    })
                }
            };
            match written {
                Ok(placed) => {
                    let mut index = self.index.lock().unwrap();
                    for ((_, digest, data), (pack, stored)) in small.into_iter().zip(placed) {
                        index.update(digest.sha, |entry| {
                            entry.size = digest.size;
                            entry.local = Some((pack, stored));
                        });
                        kept.push((digest, data.into()));
                    }
                }
                Err(refused) => {
                    for (at, ..) in &small {
                        answers[*at] = Err(refused.clone());
                    }
                }
            }
        }
        for (at, digest, data) in large {
            let bytes = data.len() as u64;
            if let Err(refused) = self.store.admit(bytes) {
                answers[at] = Err(refused);
                continue;
            }
            let written = local_cell::upload::blocking(|| {
                let record = format::Record::of(digest.sha, &data, level);
                self.store.standalone(&record, bytes, &self.settings)
            });
            match written {
                Ok(pack) => {
                    self.learn_pack(&pack);
                    self.uploads.sealed(pack);
                    kept.push((digest, data.into()));
                }
                Err(err) => {
                    self.store.release(bytes);
                    log::error!("cladefsd: CAS: keeping {}: {err}", format::hex(&digest.sha));
                    answers[at] = Err(Status::unavailable(format!(
                        "keeping the blob on the host's disk: {err}"
                    )));
                }
            }
        }
        for (digest, blob) in &kept {
            self.counts.puts.fetch_add(1, Ordering::Relaxed);
            self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
            self.remember(digest.sha, blob);
        }
        let push_below = self.settings.push_below_bytes;
        let told = kept.iter().map(|(digest, blob)| {
            let small = digest.size < push_below;
            (digest.sha, peer::location(digest, None, small.then_some(&**blob)))
        });
        self.announce(told.collect()).await;
        answers
    }

    /// Tells each blob's owner, if another host, what `located` says of it: that this host holds
    /// it, where in the bucket it is once it is, and its bytes if small; waiting for their
    /// answers, a peer's deadline at most. A failure is counted and logged, not the caller's: the
    /// blob is found through this host, or the bucket, all the same.
    async fn announce(&self, located: Vec<(Sha, peer::proto::CasLocation)>) {
        let Some((me, addresses)) = self.peers() else { return };
        let mut by_owner: HashMap<&str, Vec<peer::proto::CasLocation>> = HashMap::new();
        for (sha, location) in located {
            match Self::owner_of(&addresses, &sha) {
                Some(owner) if owner != me => by_owner.entry(owner).or_default().push(location),
                _ => {}
            }
        }
        let told = by_owner.into_iter().map(|(owner, locations)| async move {
            let Some(guard) = self.admit_peer(owner) else {
                self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            match peer::announce(self, owner, locations).await {
                Ok(()) => guard.succeeded(),
                Err(err) => {
                    self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                    guard.failed(self, err);
                }
            }
        });
        futures::future::join_all(told).await;
    }

    /// The blobs `wanted`, each from wherever it is (the .proto's order: this host, the hinted
    /// peer, its owner and the peers it names, the bucket), checked; NOT_FOUND for each found
    /// nowhere.
    pub(crate) async fn get(
        self: &Arc<Self>,
        wanted: &[Digest],
        hint: &str,
    ) -> Vec<Result<Arc<[u8]>, Status>> {
        let mut found: Vec<Option<Arc<[u8]>>> = Vec::with_capacity(wanted.len());
        for digest in wanted {
            found.push(self.here(digest).await);
        }
        let peers = self.peers();
        let me = peers.as_ref().map(|(me, _)| me.as_str()).unwrap_or_default();
        // The hinted peer, if one of the hosts sharing the bucket, and not this one.
        let hinted = peers.as_ref().is_some_and(|(_, addresses)| {
            !hint.is_empty() && hint != me && addresses.iter().any(|address| address == hint)
        });
        if hinted && found.iter().any(Option::is_none) {
            self.read_from(hint, wanted, &mut found).await;
        }
        // What each blob's owner knows of it, or this host's index.
        let mut remotes: HashMap<usize, Remote> = HashMap::new();
        let mut holders: HashMap<Arc<str>, Vec<usize>> = HashMap::new();
        let missing: Vec<usize> = (0..wanted.len()).filter(|at| found[*at].is_none()).collect();
        let located = self.locate(missing.iter().map(|at| wanted[*at].sha).collect()).await;
        for (at, location) in missing.iter().zip(located) {
            let digest = &wanted[*at];
            let Some(location) = location else { continue };
            if let Some(blob) = location.data.filter(|blob| check_found(digest, blob)) {
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                self.cache(digest, &blob);
                found[*at] = Some(blob);
                continue;
            }
            if let Some(remote) = location.remote {
                remotes.insert(*at, remote);
            }
            for holder in location.holders.into_iter().filter(|holder| **holder != *me) {
                holders.entry(holder).or_default().push(*at);
            }
        }
        // The same-site peers holding them, queried concurrently so one slow peer doesn't
        // serialize reads from healthy holders.
        if !holders.is_empty() {
            let holder_reads = holders.into_iter().map(|(holder, ats)| {
                let ats: Vec<usize> = ats.into_iter().filter(|at| found[*at].is_none()).collect();
                let asked: Vec<Digest> = ats.iter().map(|at| wanted[*at]).collect();
                let cas = Arc::clone(self);
                async move {
                    if ats.is_empty() {
                        return Vec::new();
                    }
                    let mut got = vec![None; asked.len()];
                    cas.read_from(&holder, &asked, &mut got).await;
                    ats.into_iter().zip(got).collect::<Vec<_>>()
                }
            });
            for batch in futures::future::join_all(holder_reads).await {
                for (at, blob) in batch {
                    if found[at].is_none() && blob.is_some() {
                        found[at] = blob;
                    }
                }
            }
        }
        // The bucket, once this host knows what it holds. If any blob still has no known bucket
        // pack location (e.g. flushed by a host in another DC since our last manifest poll), run a
        // coalesced on-demand R2 refresh: unseen `_cas/index/` manifests first, and if still
        // missing, unseen `_cas/packs/` suffix tables.
        let has_unlocated = |remotes: &HashMap<usize, Remote>, found: &[Option<Arc<[u8]>>]| {
            let index = self.index.lock().unwrap();
            (0..wanted.len()).any(|at| {
                found[at].is_none()
                    && !remotes.contains_key(&at)
                    && index.peek(&wanted[at].sha).is_none_or(|entry| entry.remote.is_none())
            })
        };
        if found.iter().any(Option::is_none) {
            self.indexed().await;
            if has_unlocated(&remotes, &found) {
                let outcome = self.refresher.refresh_manifests(false).await;
                if outcome == remote::RefreshOutcome::JoinedPreArrival
                    && has_unlocated(&remotes, &found)
                {
                    let _ = self.refresher.refresh_manifests(true).await;
                }
            }
            if has_unlocated(&remotes, &found) {
                let outcome = self.refresher.refresh_packs(false).await;
                if outcome == remote::RefreshOutcome::JoinedPreArrival
                    && has_unlocated(&remotes, &found)
                {
                    let _ = self.refresher.refresh_packs(true).await;
                }
            }
        }
        let reads: Vec<(usize, Remote)> = (0..wanted.len())
            .filter(|at| found[*at].is_none())
            .filter_map(|at| {
                let remote = remotes.remove(&at).or_else(|| {
                    let index = self.index.lock().unwrap();
                    index.peek(&wanted[at].sha).and_then(|entry| entry.remote.clone())
                })?;
                Some((at, remote))
            })
            .collect();
        // Made first, then polled 32 at once: a stream mapping a closure that borrows is no
        // future a `Send` service's can hold (rust-lang/rust#102211).
        let mut reading = Vec::with_capacity(reads.len());
        for (at, remote) in reads {
            let digest = wanted[at];
            reading.push(async move {
                let blob = remote::read(self, &digest, &remote).await;
                if let Some(blob) = &blob {
                    self.cache(&digest, blob);
                }
                (at, blob)
            });
        }
        let read: Vec<(usize, Option<Arc<[u8]>>)> =
            futures::stream::iter(reading).buffer_unordered(32).collect().await;
        for (at, blob) in read {
            found[at] = blob;
        }
        found
            .into_iter()
            .zip(wanted)
            .map(|(blob, digest)| {
                blob.ok_or_else(|| {
                    self.counts.missing.fetch_add(1, Ordering::Relaxed);
                    let sha = format::hex(&digest.sha);
                    Status::not_found(format!("{sha}: no host has it, nor the bucket"))
                })
            })
            .collect()
    }

    /// Reads those of `wanted` not `found` yet from the peer at `address`, each checked, then kept
    /// in memory and on this host's disk as a cache.
    async fn read_from(
        self: &Arc<Self>,
        address: &str,
        wanted: &[Digest],
        found: &mut [Option<Arc<[u8]>>],
    ) {
        let Some(guard) = self.admit_peer(address) else {
            return;
        };
        let asking: Vec<usize> = (0..wanted.len()).filter(|at| found[*at].is_none()).collect();
        for chunk in asking.chunks(MOST_PEER_DIGESTS) {
            let shas: Vec<Sha> = chunk.iter().map(|at| wanted[*at].sha).collect();
            let given = match peer::read(self, address, &shas).await {
                Ok(given) => given,
                Err(err) => {
                    guard.failed(self, err);
                    return;
                }
            };
            for (sha, blob) in given {
                for at in chunk {
                    let digest = &wanted[*at];
                    if digest.sha == sha && found[*at].is_none() && check_found(digest, &blob) {
                        self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                        self.cache(digest, &blob);
                        found[*at] = Some(Arc::clone(&blob));
                    }
                }
            }
        }
        guard.succeeded();
    }

    /// Keeps a blob read from elsewhere: in memory, and on this host's disk as a cache.
    fn cache(self: &Arc<Self>, digest: &Digest, blob: &Arc<[u8]>) {
        self.remember(digest.sha, blob);
        let local = self.index.lock().unwrap().peek(&digest.sha).is_some_and(|e| e.local.is_some());
        let Some(daemon) = self.daemon().filter(|_| !local) else { return };
        let cas = Arc::clone(self);
        let (digest, blob) = (*digest, Arc::clone(blob));
        drop(daemon.spawn(async move {
            let level = cas.settings.level;
            let record =
                local_cell::upload::blocking(|| format::Record::of(digest.sha, &blob, level));
            match cas.writer.cache(record).await {
                Ok((pack, stored)) => {
                    cas.index.lock().unwrap().update(digest.sha, |entry| {
                        entry.size = digest.size;
                        entry.local.get_or_insert((pack, stored));
                    });
                }
                Err(err) => log::warn!("cladefsd: CAS: caching a blob on the host's disk: {err}"),
            }
        }));
    }

    /// What is known of where each of `shas` is: this host's index's, and, unless that says where
    /// in the bucket it is, its owner's, if another host. In their order.
    async fn locate(&self, shas: Vec<Sha>) -> Vec<Option<Located>> {
        let mut located: Vec<Option<Located>> =
            shas.iter().map(|sha| self.located_here(sha)).collect();
        let mut by_owner: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, sha) in shas.iter().enumerate() {
            if located[at].as_ref().is_some_and(|here| here.remote.is_some()) {
                continue;
            }
            if let Some(owner) = self.other_owner(sha) {
                by_owner.entry(owner).or_default().push(at);
            }
        }
        let shas = &shas;
        let asked = by_owner.into_iter().map(|(owner, ats)| async move {
            let Some(guard) = self.admit_peer(&owner) else {
                return (ats, Vec::new());
            };
            let mut answers = Vec::new();
            for chunk in ats.chunks(MOST_PEER_DIGESTS) {
                let asked: Vec<Sha> = chunk.iter().map(|at| shas[*at]).collect();
                match peer::locate(self, &owner, &asked).await {
                    Ok(found) => answers.extend(found),
                    Err(err) => {
                        guard.failed(self, err);
                        return (ats, answers);
                    }
                }
            }
            guard.succeeded();
            (ats, answers)
        });
        for (ats, answers) in futures::future::join_all(asked).await {
            for (sha, location) in answers {
                let Some(at) = ats.iter().find(|at| shas[**at] == sha) else { continue };
                if let Some(remote) = &location.remote {
                    self.learn_remote(sha, remote.clone());
                }
                let known = located[*at]
                    .get_or_insert_with(|| Located { size: location.size, ..Located::default() });
                known.data = known.data.take().or(location.data);
                known.remote = known.remote.take().or(location.remote);
                known.holders.extend(location.holders);
            }
        }
        located
    }

    /// What this host's index says of where `sha` is, if anywhere.
    fn located_here(&self, sha: &Sha) -> Option<Located> {
        let index = self.index.lock().unwrap();
        let entry = index.peek(sha).filter(|entry| entry.anywhere())?;
        Some(Located {
            size: entry.size,
            data: None,
            remote: entry.remote.clone(),
            holders: entry.holders.clone(),
        })
    }

    /// Those of `wanted` no host has, nor the bucket, as far as this host and their owners know.
    pub(crate) async fn find_missing(&self, wanted: &[Digest]) -> Vec<Digest> {
        let known = |index: &mut Bounded<Sha, Entry>, digest: &Digest| {
            index
                .get(&digest.sha)
                .is_some_and(|entry| entry.anywhere() && entry.size == digest.size)
        };
        if !wanted.iter().all(|digest| known(&mut self.index.lock().unwrap(), digest)) {
            self.indexed().await;
        }
        let unknown: Vec<usize> = {
            let mut index = self.index.lock().unwrap();
            (0..wanted.len()).filter(|at| !known(&mut index, &wanted[*at])).collect()
        };
        let located = self.locate(unknown.iter().map(|at| wanted[*at].sha).collect()).await;
        let mut missing: Vec<Digest> = unknown
            .into_iter()
            .zip(located)
            .filter(|(at, location)| {
                !location.as_ref().is_some_and(|location| {
                    location.size == wanted[*at].size
                        && (location.remote.is_some()
                            || !location.holders.is_empty()
                            || location.data.is_some())
                })
            })
            .map(|(at, _)| wanted[at])
            .collect();
        if !missing.is_empty() {
            let outcome = self.refresher.refresh_manifests(false).await;
            {
                let mut index = self.index.lock().unwrap();
                missing.retain(|digest| !known(&mut index, digest));
            }
            if !missing.is_empty() && outcome == remote::RefreshOutcome::JoinedPreArrival {
                let _ = self.refresher.refresh_manifests(true).await;
                let mut index = self.index.lock().unwrap();
                missing.retain(|digest| !known(&mut index, digest));
            }
        }
        missing
    }

    /// The outputs `outputs` an action's result names, each with where in the bucket it is if
    /// known: FAILED_PRECONDITION if one is found nowhere.
    async fn resolve(&self, outputs: &[Digest]) -> Result<Vec<Output>, Status> {
        let missing = self.find_missing(outputs).await;
        if let Some(first) = missing.first() {
            return Err(Status::failed_precondition(format!(
                "{} of its outputs found nowhere, {} among them: put them first",
                missing.len(),
                format::hex(&first.sha)
            )));
        }
        Ok(self.outputs(outputs))
    }

    /// `outputs`, each with where in the bucket it is, as far as this host knows.
    fn outputs(&self, outputs: &[Digest]) -> Vec<Output> {
        let index = self.index.lock().unwrap();
        let at = |digest: &Digest| {
            let entry = index.peek(&digest.sha)?;
            entry.remote.clone().map(|remote| (remote.key, remote.stored))
        };
        outputs
            .iter()
            .map(|digest| Output { sha: digest.sha, size: digest.size, at: at(digest) })
            .collect()
    }

    /// Keeps the result of the action `action`: here, at its owner, and, once its outputs are, in
    /// the bucket. FAILED_PRECONDITION if an output is found nowhere.
    pub(crate) async fn put_action(
        self: &Arc<Self>,
        action: Sha,
        result: Vec<u8>,
        outputs: &[Digest],
    ) -> Result<(), Status> {
        let outputs = self.resolve(outputs).await?;
        let kept = Arc::new(ActionResult { result, outputs });
        self.actions.lock().unwrap().insert(action, Arc::clone(&kept));
        if let Some(owner) = self.other_owner(&action)
            && let Some(guard) = self.admit_peer(&owner)
        {
            match peer::put_action(self, &owner, &action, &kept).await {
                Ok(()) => guard.succeeded(),
                Err(err) => guard.failed(self, err),
            }
        }
        self.uploads.publish(action, kept);
        Ok(())
    }

    /// Keeps the result of `action` a peer gave this host, its owner.
    pub(crate) fn keep_action(&self, action: Sha, kept: ActionResult) {
        self.learn_outputs(&kept.outputs);
        self.actions.lock().unwrap().insert(action, Arc::new(kept));
    }

    /// Notes where in the bucket each of `outputs` is, if it says.
    fn learn_outputs(&self, outputs: &[Output]) {
        for output in outputs {
            if let Some((key, stored)) = &output.at {
                self.learn_remote(output.sha, Remote { key: Arc::clone(key), stored: *stored });
            }
        }
    }

    /// The result of `action` this host holds, if any.
    pub(crate) fn held_action(&self, action: &Sha) -> Option<Arc<ActionResult>> {
        self.actions.lock().unwrap().get(action).cloned()
    }

    /// The result of `action`: this host's, its owner's, or the bucket's; none if none of them has
    /// one, or one of its outputs is found nowhere (a result whose outputs are lost is no result).
    pub(crate) async fn get_action(
        self: &Arc<Self>,
        action: Sha,
    ) -> Result<Option<Arc<ActionResult>>, Status> {
        let mut found = self.held_action(&action);
        if found.is_none()
            && let Some(owner) = self.other_owner(&action)
            && let Some(guard) = self.admit_peer(&owner)
        {
            match peer::get_action(self, &owner, &action).await {
                Ok(kept) => {
                    guard.succeeded();
                    found = kept.map(Arc::new);
                }
                Err(err) => guard.failed(self, err),
            }
        }
        if found.is_none() {
            found = remote::get_action(self, &action).await?.map(Arc::new);
        }
        let Some(found) = found else { return Ok(None) };
        self.learn_outputs(&found.outputs);
        let outputs: Vec<Digest> = found
            .outputs
            .iter()
            .map(|output| Digest { sha: output.sha, size: output.size })
            .collect();
        if !self.find_missing(&outputs).await.is_empty() {
            return Ok(None);
        }
        self.actions.lock().unwrap().insert(action, Arc::clone(&found));
        Ok(Some(found))
    }

    /// Returns once every blob given before it, and every action result kept before it, is in the
    /// bucket (or, a result whose outputs never reach it, given up).
    pub(crate) async fn flush(self: &Arc<Self>) {
        self.writer.seal().await;
        self.uploads.flushed().await;
    }

    /// The daemon drains: everything flushed, within what is left of the drain's bound.
    pub(crate) async fn drain(self: &Arc<Self>) {
        self.flush().await;
        log::info!("cladefsd: CAS drained: every blob given is in the bucket");
    }

    /// Its line in the daemon's stats file.
    pub(crate) fn line(&self) -> String {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counts = &self.counts;
        format!(
            "cas: puts={} put-bytes={} kept-already={} from-memory={} from-disk={} from-peers={} \
             from-bucket={} missing={} corrupt={} packs-uploaded={} bytes-uploaded={} \
             announces-failed={} peer-fast-fails={} index-refreshes={} packs-discovered={} \
             actions-published={} actions-given-up={} manifests={} \
             disk-bytes={} disk-dirty={} memory-bytes={}",
            count(&counts.puts),
            count(&counts.put_bytes),
            count(&counts.kept_already),
            count(&counts.from_memory),
            count(&counts.from_disk),
            count(&counts.from_peers),
            count(&counts.from_bucket),
            count(&counts.missing),
            count(&counts.corrupt),
            count(&counts.packs_uploaded),
            count(&counts.bytes_uploaded),
            count(&counts.announces_failed),
            count(&counts.peer_fast_fails),
            count(&counts.index_refreshes),
            count(&counts.packs_discovered),
            count(&counts.actions_published),
            count(&counts.actions_given_up),
            count(&counts.manifests_written),
            self.store.bytes(),
            self.store.dirty(),
            self.memory_bytes(),
        )
    }
}

/// What is known of where a blob is: its owner's answer, or this host's index.
#[derive(Clone, Debug, Default)]
pub(crate) struct Located {
    pub size: u64,
    pub data: Option<Arc<[u8]>>,
    pub remote: Option<Remote>,
    pub holders: Vec<Arc<str>>,
}

/// Whether `blob` is `digest`'s: its length and its SHA-256.
fn check_found(digest: &Digest, blob: &[u8]) -> bool {
    blob.len() as u64 == digest.size && format::sha256(blob) == digest.sha
}

/// Whether a blob given is its digest's: INVALID_ARGUMENT if not.
fn check_blob((digest, data): &(Digest, Vec<u8>)) -> Result<(), Status> {
    if data.len() as u64 != digest.size {
        return Err(Status::invalid_argument(format!(
            "{}: {} bytes given, its digest says {}",
            format::hex(&digest.sha),
            data.len(),
            digest.size
        )));
    }
    let sha = format::sha256(data);
    if sha != digest.sha {
        return Err(Status::invalid_argument(format!(
            "{}: its bytes' SHA-256 is {}",
            format::hex(&digest.sha),
            format::hex(&sha)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies `PeerCircuits` transitions: Closed -> Open (exponential backoff) -> Half-Open
    /// (single concurrent probe, others fast-fail; dropped/cancelled probe releases slot) ->
    /// Closed on success, and `prune` clears removed peers.
    #[test]
    fn peer_circuit_breaker_backoff_half_open_and_cancel_safety() {
        let circuits = PeerCircuits::default();
        let peer = "10.0.0.2:9185";
        let t0 = Instant::now();

        // Closed state admits concurrent calls.
        let g1 = circuits.acquire_at(peer, t0).expect("closed admits first");
        let g2 = circuits.acquire_at(peer, t0).expect("closed admits concurrent");
        drop(g2);

        // Simulate transient failure directly on state (no Daemon needed) and verify Open fast-fail.
        drop(g1);
        {
            let mut states = circuits.states.lock().unwrap();
            let st = states.entry(peer.to_owned()).or_default();
            st.failures = 1;
            st.open_until = Some(t0 + CIRCUIT_BASE);
        }
        assert!(
            circuits.acquire_at(peer, t0 + Duration::from_secs(1)).is_none(),
            "open circuit must fast-fail"
        );

        // Half-open after backoff expiry: admits ONE probe, rejects concurrent callers.
        let half_open = t0 + CIRCUIT_BASE;
        let probe = circuits.acquire_at(peer, half_open).expect("half-open admits single probe");
        assert!(
            circuits.acquire_at(peer, half_open).is_none(),
            "half-open must fast-fail concurrent callers while probe is in flight"
        );

        // Dropping the probe without settling (cancellation) must release the probe slot.
        drop(probe);
        let probe2 = circuits
            .acquire_at(peer, half_open)
            .expect("cancelled probe must release half-open slot");
        probe2.succeeded();

        // Back to Closed: admits concurrent calls again.
        assert!(circuits.acquire_at(peer, half_open).is_some());
        assert!(circuits.acquire_at(peer, half_open).is_some());

        // Foreign peers are rejected until pruned by SetPeers.
        {
            let mut states = circuits.states.lock().unwrap();
            states.entry(peer.to_owned()).or_default().foreign = true;
        }
        assert!(circuits.acquire_at(peer, half_open + Duration::from_secs(3600)).is_none());
        circuits.prune(&[]);
        assert!(circuits.acquire_at(peer, half_open).is_some());
    }
}
