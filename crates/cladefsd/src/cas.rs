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
#[cfg(test)]
mod tests;
mod upload;

pub use proto::cas_server::CasServer;
pub(crate) use service::Service;

/// Computes the SHA-256 digest of `bytes`, as CAS blob and action digests use.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    format::sha256(bytes)
}

use crate::Daemon;
use bucket_cell::host_disk::HostDisk;
use bucket_cell::object_bucket::ObjectBucket;
use format::{ActionResult, MAX_BLOB, Output, SHA_LEN, Sha, Stored};
use futures::StreamExt as _;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// Per-peer circuit breaker state (Closed -> Open -> Half-Open single probe -> Closed/Open),
/// versioned by a per-entry `member_id` (unique across remove/re-add) and monotonic `epoch` so
/// stale RPC completions cannot reset a newer Open/Half-Open circuit or poison a replacement peer,
/// while topology refreshes for unchanged members never strand an in-flight probe (review 517
/// #3318, review 526 #3382, #3384, #3391).
#[derive(Clone, Debug, Default)]
struct CircuitState {
    member_id: u64,
    epoch: u64,
    /// Monotonic counter incremented on every `prune` so an earlier-admitted guard can never
    /// restore site verification cleared by `prune`, without bumping `epoch` or stranding an
    /// active half-open probe (board 15986).
    verify_epoch: u64,
    /// `(peer_gen, transport_incarnation)` at which this peer echoed a matching site on
    /// `CasLocate` (review 517 #3317, review 556 #3584, board 15986). Bound to both ring
    /// generation and live transport incarnation so reconnects or `SetPeers` updates always force
    /// fresh site verification before transmitting payloads.
    verified_site_incarnation: Option<(u64, u64)>,
    failures: u32,
    open_until: Option<Instant>,
    probing: bool,
    foreign: bool,
}

#[derive(Default)]
struct CircuitsInner {
    /// Highest `Peers` ring generation installed via `prune`; admissions sampled from an older
    /// generation are rejected before creating ghost circuit state (review 526 #3391).
    installed_peer_gen: u64,
    next_member_id: u64,
    next_state_epoch: u64,
    states: HashMap<String, CircuitState>,
}

/// Cancellation-safe RAII guard for a CAS peer call admitted by [`PeerCircuits`].
struct CircuitGuard {
    circuits: Arc<Mutex<CircuitsInner>>,
    address: String,
    member_id: u64,
    peer_gen: u64,
    state_epoch: u64,
    verify_epoch: u64,
    verified_site_incarnation: Option<u64>,
    probing: bool,
    settled: bool,
}

impl CircuitGuard {
    fn peer_gen(&self) -> u64 {
        self.peer_gen
    }

    fn is_site_verified(&self, current_incarnation: Option<u64>) -> bool {
        current_incarnation.is_some() && self.verified_site_incarnation == current_incarnation
    }

    fn mark_site_verified(&mut self, incarnation: Option<u64>) {
        self.verified_site_incarnation = incarnation;
        let Some(inc) = incarnation else {
            return;
        };
        let mut inner = self.circuits.lock().unwrap();
        if self.peer_gen < inner.installed_peer_gen {
            return;
        }
        if let Some(state) = inner.states.get_mut(&self.address)
            && state.member_id == self.member_id
            && state.epoch == self.state_epoch
            && state.verify_epoch == self.verify_epoch
        {
            state.verified_site_incarnation = Some((self.peer_gen, inc));
        }
    }

    fn succeeded(mut self) {
        self.settled = true;
        let mut inner = self.circuits.lock().unwrap();
        let allow_site =
            self.verified_site_incarnation.filter(|_| self.peer_gen >= inner.installed_peer_gen);
        let Some(state) = inner.states.get(&self.address) else {
            return;
        };
        if state.member_id != self.member_id || state.epoch != self.state_epoch {
            // A newer transition (Open, Half-Open probe, Foreign, or peer removal) superseded it.
            return;
        }
        let next_epoch = if self.probing {
            inner.next_state_epoch = inner.next_state_epoch.saturating_add(1);
            inner.next_state_epoch
        } else {
            state.epoch
        };
        let state = inner.states.get_mut(&self.address).unwrap();
        state.epoch = next_epoch;
        state.failures = 0;
        state.open_until = None;
        state.probing = false;
        if let Some(inc) = allow_site
            && state.verify_epoch == self.verify_epoch
        {
            state.verified_site_incarnation = Some((self.peer_gen, inc));
        }
    }

    fn failed(mut self, cas: &Cas, err: peer::CallError) {
        self.settled = true;
        if matches!(err, peer::CallError::Removed) {
            bucket_cell::buggify::probe("cas_peer_removed_mid_call");
            // Peer was removed from the active ring mid-batch; release any probe slot without
            // tripping or penalizing its circuit state (board 15983).
            if self.probing {
                let mut inner = self.circuits.lock().unwrap();
                if let Some(state) = inner.states.get_mut(&self.address)
                    && state.member_id == self.member_id
                    && state.epoch == self.state_epoch
                {
                    state.probing = false;
                }
            }
            return;
        }
        let now = Instant::now();
        let mut inner = self.circuits.lock().unwrap();
        let matches = inner
            .states
            .get(&self.address)
            .is_some_and(|st| st.member_id == self.member_id && st.epoch == self.state_epoch);
        if !matches {
            // Superseded by a newer transition or prune: ignore stale failure.
            return;
        }
        inner.next_state_epoch = inner.next_state_epoch.saturating_add(1);
        let new_epoch = inner.next_state_epoch;
        let state = inner.states.get_mut(&self.address).unwrap();
        state.epoch = new_epoch;
        state.probing = false;
        // Clear cached site verification on any failure so a restarted/replaced daemon at the same
        // address is re-verified before receiving payloads (review 526 finding 3384, board 15986).
        state.verified_site_incarnation = None;
        match err {
            peer::CallError::Removed => unreachable!("handled above"),
            peer::CallError::Foreign(why) => {
                let newly_foreign = !state.foreign;
                state.foreign = true;
                state.open_until = None;
                drop(inner);
                if newly_foreign {
                    log::warn!("cladefsd: CAS: peer {}: {why}: excluded as foreign", self.address);
                }
                cas.mark_peer_foreign(self.peer_gen, &self.address, &why);
            }
            peer::CallError::Disabled(why) => {
                let was_open = state.open_until.is_some();
                state.failures = state.failures.saturating_add(1);
                state.open_until = Some(now + CIRCUIT_DISABLED);
                drop(inner);
                if !was_open {
                    bucket_cell::buggify::probe("cas_peer_circuit_open");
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
                drop(inner);
                if !was_open {
                    bucket_cell::buggify::probe("cas_peer_circuit_open");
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
            let mut inner = self.circuits.lock().unwrap();
            if let Some(state) = inner.states.get_mut(&self.address)
                && state.member_id == self.member_id
                && state.epoch == self.state_epoch
            {
                state.probing = false;
            }
        }
    }
}

/// Per-peer circuit breakers for CAS RPCs, admitting a single half-open probe after backoff
/// expiry while fast-failing concurrent callers in 0 ms.
#[derive(Default)]
struct PeerCircuits {
    inner: Arc<Mutex<CircuitsInner>>,
}

impl PeerCircuits {
    fn acquire_at(
        &self,
        address: &str,
        peer_gen: u64,
        incarnation: Option<u64>,
        now: Instant,
    ) -> Option<CircuitGuard> {
        let mut inner = self.inner.lock().unwrap();
        if peer_gen < inner.installed_peer_gen {
            return None;
        }
        if !inner.states.contains_key(address) {
            inner.next_member_id = inner.next_member_id.saturating_add(1);
            let member_id = inner.next_member_id;
            inner
                .states
                .insert(address.to_owned(), CircuitState { member_id, ..CircuitState::default() });
        }
        let state = inner.states.get_mut(address).unwrap();
        if state.foreign {
            return None;
        }
        let verified_site_incarnation =
            incarnation.filter(|inc| state.verified_site_incarnation == Some((peer_gen, *inc)));
        let verify_epoch = state.verify_epoch;
        let (probing, member_id, state_epoch) = match state.open_until {
            Some(until) if now < until => return None,
            Some(_) if state.probing => return None,
            Some(_) => {
                state.probing = true;
                (true, state.member_id, state.epoch)
            }
            None => (false, state.member_id, state.epoch),
        };
        Some(CircuitGuard {
            circuits: Arc::clone(&self.inner),
            address: address.to_owned(),
            member_id,
            peer_gen,
            state_epoch,
            verify_epoch,
            verified_site_incarnation,
            probing,
            settled: false,
        })
    }

    fn prune(&self, active: &[String], peer_gen: u64) {
        let mut inner = self.inner.lock().unwrap();
        if peer_gen > inner.installed_peer_gen {
            inner.installed_peer_gen = peer_gen;
        }
        inner.states.retain(|address, _| active.contains(address));
        // Retained members keep their `member_id` and `epoch` so an active half-open probe is
        // never stranded (review 526 #3382), while clearing `verified_site_incarnation` and
        // bumping `verify_epoch` prevents any earlier-admitted guard from restoring stale site
        // verification (review 526 #3384, review 556 #3584, board 15986).
        for state in inner.states.values_mut() {
            state.verify_epoch = state.verify_epoch.saturating_add(1);
            state.verified_site_incarnation = None;
        }
    }
}

/// The most digests one call of the control API names (FindMissingBlobs, BatchGetBlobs), and blobs
/// one BatchPutBlobs carries.
pub(crate) const MOST_DIGESTS: usize = 16384;

/// The most digests a peer's call names.
pub(crate) const MOST_PEER_DIGESTS: usize = 4096;

/// The most blobs' bytes one unary batch answer or request carries: a multi-digest peer CasRead,
/// a BatchPutBlobs or BatchGetBlobs call. Streaming `PutBlob`/`GetBlob`/single-digest `CasRead`
/// carry up to [`MAX_BLOB`] (4 GiB) in `STREAM_CHUNK` (1 MiB) frames (board 15908).
pub(crate) const MOST_BYTES: u64 = format::MAX_UNARY_BLOB;

/// Outcome of attempting to stream a blob from one peer into a caller's `GetBlob` stream.
enum PeerStreamAttempt {
    Streamed,
    Cancelled,
    FailedAfterPartial,
    NotFound,
}

/// The memory the results of actions held take at most.
const ACTIONS_BYTES: u64 = 64 << 20;

/// What an action's result held weighs beside its bytes and outputs': its place in the map, so that
/// empty ones are bounded too (review 501 finding 3161).
const ACTION_WEIGHT: u64 = 256;

/// Weighted memory footprint of an [`ActionResult`] shared by the trimmable action LRU and
/// [`upload::Uploads`]'s pending-action byte cap (board 15952).
pub(crate) fn action_weight(action: &ActionResult) -> u64 {
    let outputs = (action.outputs.len() as u64).saturating_mul(128);
    (action.result.len() as u64).saturating_add(outputs).saturating_add(ACTION_WEIGHT)
}

/// Maximum number of concurrent detached `Cas::cache` tasks (board 15952).
const CACHE_FILL_SLOTS: usize = 512;

/// Maximum concurrent blocking zstd compression jobs for detached `Cas::cache` fills (board 15952).
const CACHE_COMPRESS_AT_ONCE: usize = 8;

/// Converts a byte count into 1 KiB semaphore permits (minimum 1) without overflowing `u32`.
fn bytes_to_kib(bytes: u64) -> u32 {
    u32::try_from(bytes.saturating_add(1023) / 1024).unwrap_or(u32::MAX).max(1)
}

/// How long a call waits at most for what the bucket holds of the CAS to be read, as the daemon
/// starts, before it says a blob is found nowhere.
const INDEXED_PATIENCE: Duration = Duration::from_secs(60);

/// How many blobs a peer says are in the bucket are read at once, to check it.
const HINTS_AT_ONCE: usize = 8;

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
    /// How long an action result waits for its outputs to be in the bucket before it is given up:
    /// not `[cas]`'s to say, 10 minutes, but a test's.
    pub action_patience: Duration,
}

impl Settings {
    /// `config`'s `[cas]`, its defaults for what it leaves unset; compressed at the host's zstd
    /// level (`[bucket].zstd_level`).
    pub(crate) fn of(config: &cladefs_config::Config) -> Self {
        let cas = &config.cas;
        let bytes = |value: Option<cladefs_config::ByteSize>, default: u64| {
            value.map_or(default, cladefs_config::ByteSize::bytes)
        };
        #[cfg(feature = "failpoints")]
        let env_u64 = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
        #[cfg(not(feature = "failpoints"))]
        let env_u64 = |_name: &str| -> Option<u64> { None };
        Self {
            prefix: cas.prefix().to_owned(),
            disk: cas.disk.clone(),
            disk_bytes: env_u64("CLADEFS_CAS_DISK_BYTES_OVERRIDE")
                .unwrap_or_else(|| bytes(cas.disk_bytes, 16 << 30)),
            memory_bytes: bytes(cas.memory_bytes, 256 << 20),
            pack_bytes: env_u64("CLADEFS_CAS_PACK_BYTES_OVERRIDE")
                .unwrap_or_else(|| bytes(cas.pack_bytes, 16 << 20)),
            flush: Duration::from_millis(cas.flush_ms.unwrap_or(2000)),
            large_blob_bytes: bytes(cas.large_blob_bytes, 2 << 20),
            push_below_bytes: bytes(cas.push_below_bytes, 64 << 10),
            index_entries: env_u64("CLADEFS_CAS_INDEX_ENTRIES_OVERRIDE")
                .unwrap_or_else(|| cas.index_entries.unwrap_or(1 << 20)),
            manifest_every: Duration::from_secs(cas.manifest_secs.unwrap_or(30)),
            level: config.bucket.zstd_level.unwrap_or(extent_frame::DEFAULT_ZSTD_LEVEL),
            action_patience: env_u64("CLADEFS_CAS_ACTION_PATIENCE_MS_OVERRIDE")
                .map_or(Duration::from_secs(600), Duration::from_millis),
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    /// The digest of `output`, an action's.
    pub(crate) fn of_output(output: &Output) -> Self {
        Self { sha: output.sha, size: output.size }
    }

    /// Whether it is the empty blob's: every host has it, its bytes none, and no place holds it,
    /// in no pack to read, nor any peer's to say where (review 509 finding 3222).
    pub(crate) fn intrinsic(&self) -> bool {
        self.size == 0 && self.sha == format::sha256(&[])
    }
}

/// The SHA-256 `bytes` are: INVALID_ARGUMENT unless 32 bytes.
pub(crate) fn sha_of(bytes: &[u8]) -> Result<Sha, Status> {
    <Sha>::try_from(bytes).map_err(|_| {
        Status::invalid_argument(format!("a SHA-256 of {} bytes, not {SHA_LEN}", bytes.len()))
    })
}

/// Where a blob is in the bucket: its pack's key and its stored bytes' place there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Remote {
    pub key: Arc<str>,
    pub stored: Stored,
}

/// Where a blob is on this host's disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Local {
    pub pack: store::PackId,
    pub stored: Stored,
    /// Whether in a pack of blobs given this host, which is uploaded: not a cache's, which is
    /// never, and given back as it may be (review 501 finding 3148).
    pub own: bool,
}

/// What this host knows of where a blob is.
#[derive(Clone, Debug, Default)]
pub(crate) struct Entry {
    /// Its length.
    pub size: u64,
    /// Where on this host's disk, if it is.
    pub local: Option<Local>,
    /// Where in the bucket, as the bucket says: this host's upload, a manifest or pack's table or
    /// action's wrapper read from it, or the blob read there and checked. What an action's result
    /// written to the bucket names (review 501 finding 3152).
    pub remote: Option<Remote>,
    /// Whether `remote` was confirmed against a live bucket pack/upload/read rather than learned
    /// solely from an unverified manifest (board 16446).
    pub remote_verified: bool,
    /// Where in the bucket a peer says it is: read there, checked, before it counts for more.
    pub hinted: Option<Remote>,
    /// The peers that said they hold it, most recent first: as its owner, told by them.
    pub holders: Vec<Arc<str>>,
    /// The last place in the bucket a read found it isn't at, or isn't it: noted again by no word
    /// of a peer's, nor of a manifest's or an action's wrapper, but a read's alone (review 509
    /// Why a `(Sha, Remote)` coordinate was retired: `PayloadCorrupt` records a failed payload
    /// read/verification (never cleared by suffix-only metadata), whereas `Replaced` records
    /// absence from an earlier `Exact` replacement table (superseded if a later live verified pack
    /// restores that coordinate; review 652 #4079, review 661 #4157).
    pub retired: Option<(Remote, RetireReason)>,
}

/// Reason a specific `(Sha, Remote)` coordinate is retired in [`Cas::retired`] and
/// [`Entry::retired`] (review 661 #4157).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetireReason {
    /// A payload read or verification failed (corrupt bytes or 404 on this coordinate): must not
    /// be cleared by a suffix-only match.
    PayloadCorrupt,
    /// Absent from an earlier `Exact` replacement table for the same pack key: blocks stale
    /// manifests even if `replaced_packs` evicts the pack key, while allowing a subsequent live
    /// verified table for that pack key to supersede it.
    Replaced,
}

/// The most peers an owner keeps as holding a blob.
const MOST_HOLDERS: usize = 4;

/// Adds `more` to `holders`, each once, [`MOST_HOLDERS`] in all at most (review 509 finding 3237).
fn add_holders(holders: &mut Vec<Arc<str>>, more: &[Arc<str>]) {
    for holder in more {
        if holders.len() >= MOST_HOLDERS {
            return;
        }
        if !holders.contains(holder) {
            holders.push(Arc::clone(holder));
        }
    }
}

/// Whole-pack retirement metadata preserved in `Cas::retired_packs` (review 563 #3623, review 724
/// #4463).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RetiredPack {
    /// Whether this retirement resulted from observing a corrupt pack object in the bucket rather
    /// than `404 NotFound`, allowing a later valid suffix read (even after `Known::packs` eviction
    /// or on backends without ETags) to recognize an in-place repair.
    pub(crate) corrupt_object: bool,
    /// Object version hash (`meta_version_hash`) of the corrupt object when known.
    pub(crate) meta_hash: Option<u64>,
}

impl RetiredPack {
    pub(crate) const NOT_FOUND: Self = Self { corrupt_object: false, meta_hash: None };

    pub(crate) const fn corrupt(meta_hash: Option<u64>) -> Self {
        Self { corrupt_object: true, meta_hash }
    }
}

type RetiredPacks = Bounded<Arc<str>, RetiredPack>;

impl Entry {
    /// Authoritative remote coordinate if its pack has not been retired as missing (`404`)
    /// (review 564 #3628).
    fn live_remote<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.remote.as_ref().filter(|remote| retired_packs.peek(&remote.key).is_none())
    }

    /// Live-verified authoritative remote coordinate (confirmed against a live bucket pack object
    /// or uploaded in this process, never manifest-only; board 16446, review 787 #4690).
    fn live_verified_remote<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.remote_verified.then(|| self.live_remote(retired_packs)).flatten()
    }

    /// Sets `self.remote` while preserving live-verified provenance if `remote` matches an already
    /// live-verified coordinate (board 16446).
    fn set_remote(&mut self, remote: Remote, verified: bool) {
        let keep_verified = self.remote_verified && self.remote.as_ref() == Some(&remote);
        self.remote = Some(remote);
        self.remote_verified = verified || keep_verified;
    }

    /// Clears `self.remote` and resets its live-verified provenance (board 16446).
    fn clear_remote(&mut self) {
        self.remote = None;
        self.remote_verified = false;
    }

    /// Takes `self.remote` if `pred` matches, resetting `remote_verified` when taken.
    fn take_remote_if(&mut self, pred: impl FnOnce(&mut Remote) -> bool) -> Option<Remote> {
        let taken = self.remote.take_if(pred);
        if taken.is_some() {
            self.remote_verified = false;
        }
        taken
    }

    /// Peer-hinted remote coordinate if its pack has not been retired as missing (`404`)
    /// (review 564 #3628).
    fn live_hinted<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.hinted.as_ref().filter(|remote| retired_packs.peek(&remote.key).is_none())
    }

    /// Whether it is anywhere, as far as this host knows, excluding packs proved missing in the
    /// bucket (review 564 #3628).
    fn live_anywhere(&self, retired_packs: &RetiredPacks) -> bool {
        self.local.is_some()
            || self.live_remote(retired_packs).is_some()
            || self.live_hinted(retired_packs).is_some()
            || !self.holders.is_empty()
    }

    /// Where in the bucket it is, as far as this host knows (authoritative or hinted), excluding
    /// packs proved missing in the bucket (review 564 #3628).
    fn live_in_bucket<'a>(&'a self, retired_packs: &RetiredPacks) -> Option<&'a Remote> {
        self.live_remote(retired_packs).or_else(|| self.live_hinted(retired_packs))
    }

    /// Notes that `holder` holds it.
    fn held_by(&mut self, holder: Arc<str>) {
        self.holders.retain(|known| *known != holder);
        self.holders.insert(0, holder);
        self.holders.truncate(MOST_HOLDERS);
    }

    fn is_retired_coord(&self, remote: &Remote) -> bool {
        self.retired.as_ref().is_some_and(|(r, _)| r == remote)
    }

    fn is_retired_corrupt(&self, remote: &Remote) -> bool {
        self.retired
            .as_ref()
            .is_some_and(|(r, reason)| r == remote && *reason == RetireReason::PayloadCorrupt)
    }

    fn retire_coord(&mut self, remote: Remote, reason: RetireReason) {
        if reason == RetireReason::Replaced && self.is_retired_corrupt(&remote) {
            return;
        }
        self.retired = Some((remote, reason));
    }

    fn clear_replaced_retirement(&mut self, remote: &Remote) {
        if self
            .retired
            .as_ref()
            .is_some_and(|(r, reason)| r == remote && *reason == RetireReason::Replaced)
        {
            self.retired = None;
        }
    }

    /// Notes that a peer says it is in the bucket at `remote`, unless the bucket said where (in a
    /// non-retired pack), or a read found it isn't there.
    fn hint(&mut self, remote: Remote, retired_packs: &RetiredPacks) {
        if self.live_remote(retired_packs).is_none() && !self.is_retired_coord(&remote) {
            self.hinted = Some(remote);
        }
    }

    /// Whether a word that it is `size` bytes long fits what this host knows of it: once its place
    /// on this host's disk or in the bucket (in a non-retired pack) says how long it is, no other
    /// length is taken (review 509 finding 3225). Otherwise taken, and what was said of another
    /// length forgotten.
    fn sized(&mut self, size: u64, retired_packs: &RetiredPacks) -> bool {
        if self.local.is_some() || self.live_remote(retired_packs).is_some() {
            return self.size == size;
        }
        if self.size != size {
            self.size = size;
            self.hinted = None;
            self.holders.clear();
        }
        true
    }
}

/// An LRU map bounded by the weight of what it holds, its oldest dropped past it.
pub(crate) struct Bounded<K, V> {
    map: bucket_cell::lru::LruMap<K, V>,
    weight: u64,
    most: u64,
    weigh: fn(&V) -> u64,
    evictions: u64,
}

impl<K: Ord + Clone, V> Bounded<K, V> {
    fn new(most: u64, weigh: fn(&V) -> u64) -> Self {
        Self { map: bucket_cell::lru::LruMap::new(), weight: 0, most, weigh, evictions: 0 }
    }

    fn evictions(&self) -> u64 {
        self.evictions
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn peek(&self, key: &K) -> Option<&V> {
        self.map.peek(key)
    }

    fn peek_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.peek_mut(key)
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn keys(&self) -> impl Iterator<Item = &K> {
        self.map.keys()
    }

    fn retain_keys(&mut self, mut keep: impl FnMut(&K) -> bool) {
        let drop_keys: Vec<K> = self.map.keys().filter(|k| !keep(k)).cloned().collect();
        for key in drop_keys {
            self.remove(&key);
        }
    }

    fn insert(&mut self, key: K, value: V) {
        self.insert_with_evicted(key, value, |_, _| {});
    }

    fn insert_with_evicted(&mut self, key: K, value: V, mut on_evict: impl FnMut(&K, V)) {
        self.weight = self.weight.saturating_add((self.weigh)(&value));
        if let Some(old) = self.map.insert(key, value) {
            self.weight = self.weight.saturating_sub((self.weigh)(&old));
        }
        while self.weight > self.most {
            let Some((ev_key, ev_val)) = self.map.pop_oldest() else { break };
            self.weight = self.weight.saturating_sub((self.weigh)(&ev_val));
            self.evictions = self.evictions.saturating_add(1);
            on_evict(&ev_key, ev_val);
        }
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
            self.evictions = self.evictions.saturating_add(1);
        }
    }
}

/// Per-pack reverse entry in [`DigestIndex`]: live `Sha`s referencing this pack key plus the
/// exact table fingerprint recorded while those references survive, so `known.packs` LRU eviction
/// cannot hide a conflicting or superset manifest (board 16219, review 702 #4359).
#[derive(Default)]
struct PackIndex {
    shas: HashSet<Sha>,
    fingerprint: Option<[u8; 32]>,
}

/// Bounded digest index paired with a reverse map from bucket pack key to the `Sha`s currently
/// referencing that pack (via `remote` or `hinted`), kept in sync across updates, in-place edits,
/// and LRU evictions with amortized shrinking so backing capacity stays proportional to live
/// membership (board 16219, review 702 #4359/#4361).
struct DigestIndex {
    map: Bounded<Sha, Entry>,
    pack_shas: HashMap<Arc<str>, PackIndex>,
}

impl DigestIndex {
    fn new(most: u64) -> Self {
        Self { map: Bounded::new(most, |_| 1), pack_shas: HashMap::new() }
    }

    fn evictions(&self) -> u64 {
        self.map.evictions()
    }

    fn get(&mut self, key: &Sha) -> Option<&Entry> {
        self.map.get(key)
    }

    fn peek(&self, key: &Sha) -> Option<&Entry> {
        self.map.peek(key)
    }

    fn pack_entry(&self, pack_key: &str) -> Option<&PackIndex> {
        self.pack_shas.get(pack_key)
    }

    fn set_pack_fingerprint(&mut self, pack_key: &str, fp: [u8; 32]) {
        if let Some(pack) = self.pack_shas.get_mut(pack_key) {
            pack.fingerprint = Some(fp);
        }
    }

    fn pack_fingerprint(&self, pack_key: &str) -> Option<[u8; 32]> {
        self.pack_shas.get(pack_key).and_then(|pack| pack.fingerprint)
    }

    fn pack_table_conflicts_locked(
        &self,
        pack_key: &str,
        fp: [u8; 32],
        table: &format::Table,
    ) -> bool {
        let Some(pack) = self.pack_entry(pack_key) else {
            return false;
        };
        if pack.shas.is_empty() {
            return false;
        }
        if let Some(prev_fp) = pack.fingerprint {
            return prev_fp != fp;
        }
        // Pack entries were learned only from individual hints/reads without a full table: collect
        // only the retained `(Sha, Stored)` coordinates in `pack.shas` (bounded by `DigestIndex`'s
        // own capacity, never `table.entries.len()`) and scan `table.entries` once so a small index
        // never copies a million-entry table under CAS locks (review 702 #4360, review 713).
        let mut needed: HashSet<(Sha, Stored)> = HashSet::with_capacity(pack.shas.len());
        for sha in &pack.shas {
            let Some(entry) = self.peek(sha) else { continue };
            if let Some(remote) = &entry.remote
                && remote.key.as_ref() == pack_key
            {
                needed.insert((*sha, remote.stored));
            }
            if let Some(hinted) = &entry.hinted
                && hinted.key.as_ref() == pack_key
            {
                needed.insert((*sha, hinted.stored));
            }
        }
        if needed.is_empty() {
            return false;
        }
        for entry in &table.entries {
            needed.remove(entry);
            if needed.is_empty() {
                return false;
            }
        }
        true
    }

    fn shas_for_pack(&self, pack_key: &str) -> Vec<Sha> {
        self.pack_shas
            .get(pack_key)
            .map(|pack| pack.shas.iter().copied().collect())
            .unwrap_or_default()
    }

    fn link_key(pack_shas: &mut HashMap<Arc<str>, PackIndex>, sha: Sha, key: &Arc<str>) {
        pack_shas.entry(Arc::clone(key)).or_default().shas.insert(sha);
    }

    fn unlink_key(pack_shas: &mut HashMap<Arc<str>, PackIndex>, sha: &Sha, key: &str) {
        let removed_pack = if let Some(pack) = pack_shas.get_mut(key) {
            pack.shas.remove(sha);
            if pack.shas.is_empty() {
                pack_shas.remove(key);
                true
            } else {
                // Amortized shrink so sparse surviving sets cannot retain historical peak
                // allocations past the digest budget (review 702 #4361).
                if pack.shas.capacity() > 64
                    && pack.shas.len().saturating_mul(4) < pack.shas.capacity()
                {
                    pack.shas.shrink_to(pack.shas.len().saturating_mul(2));
                }
                false
            }
        } else {
            false
        };
        if removed_pack
            && pack_shas.capacity() > 64
            && pack_shas.len().saturating_mul(4) < pack_shas.capacity()
        {
            pack_shas.shrink_to(pack_shas.len().saturating_mul(2));
        }
    }

    fn entry_keys(entry: &Entry) -> [Option<Arc<str>>; 2] {
        [
            entry.remote.as_ref().map(|r| Arc::clone(&r.key)),
            entry.hinted.as_ref().map(|h| Arc::clone(&h.key)),
        ]
    }

    /// Reconciles `pack_shas` reverse links for `sha` by set difference: links newly added keys
    /// first and only unlinks keys no longer referenced by `entry`, preserving any retained
    /// pack's `PackIndex` and pinned `fingerprint` even for a single-record pack (review 705
    /// #4375).
    fn sync_entry_links(
        pack_shas: &mut HashMap<Arc<str>, PackIndex>,
        sha: Sha,
        old_keys: &[Option<Arc<str>>; 2],
        entry: &Entry,
    ) {
        let new_keys = [
            entry.remote.as_ref().map(|r| r.key.as_ref()),
            entry.hinted.as_ref().map(|h| h.key.as_ref()),
        ];
        for key in [&entry.remote, &entry.hinted].into_iter().flatten() {
            let was_present = old_keys.iter().flatten().any(|old| old.as_ref() == key.key.as_ref());
            if !was_present {
                Self::link_key(pack_shas, sha, &key.key);
            }
        }
        for old in old_keys.iter().flatten() {
            let still_present = new_keys.iter().flatten().any(|new| *new == old.as_ref());
            if !still_present {
                Self::unlink_key(pack_shas, &sha, old.as_ref());
            }
        }
    }

    fn unlink_entry(pack_shas: &mut HashMap<Arc<str>, PackIndex>, sha: &Sha, entry: &Entry) {
        if let Some(remote) = &entry.remote {
            Self::unlink_key(pack_shas, sha, &remote.key);
        }
        if let Some(hinted) = &entry.hinted {
            Self::unlink_key(pack_shas, sha, &hinted.key);
        }
    }

    fn update(&mut self, sha: Sha, change: impl FnOnce(&mut Entry)) {
        let mut entry = self.map.remove(&sha).unwrap_or_default();
        let old_keys = Self::entry_keys(&entry);
        change(&mut entry);
        Self::sync_entry_links(&mut self.pack_shas, sha, &old_keys, &entry);
        let pack_shas = &mut self.pack_shas;
        self.map.insert_with_evicted(sha, entry, |ev_sha, ev_entry| {
            Self::unlink_entry(pack_shas, ev_sha, &ev_entry);
        });
    }

    fn edit(&mut self, sha: &Sha, change: impl FnOnce(&mut Entry)) {
        let Some(entry) = self.map.peek_mut(sha) else { return };
        let old_keys = Self::entry_keys(entry);
        change(entry);
        Self::sync_entry_links(&mut self.pack_shas, *sha, &old_keys, entry);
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
    /// Blobs read from elsewhere, kept on this host's disk as a cache.
    pub cached: AtomicU64,
}

/// The CAS's eviction of packs off its disk, one at a time ([`Cas::evict_soon`]).
struct Evicting {
    /// The least of what was asked to be left since it last looked: `u64::MAX` for nothing.
    asked: AtomicU64,
    running: AtomicBool,
}

/// What this host told, or failed to tell, the owners of the blobs found through it alone
/// ([`Cas::reannounce`], review 501 finding 3164).
#[derive(Default)]
struct Announcing {
    /// The hosts sharing the bucket as it last looked.
    members: Mutex<Option<Vec<String>>>,
    /// What failed to be told, by blob, to tell again.
    failed: Mutex<BTreeMap<Sha, peer::proto::CasLocation>>,
    running: AtomicBool,
}

/// Maximum number of retired `(Sha, Remote)` bucket coordinates retained across digest-index
/// evictions so old manifests cannot resurrect coordinates proved corrupt or missing (review 562
/// #3607).
const RETIRED_LIMIT: u64 = 65_536;

/// Replacement invalidation record for a single bucket pack key whose object was replaced by a
/// different valid pack (board 16140, review 620 #3911, review 622 #3922).
enum ReplacedPack {
    /// Replacement table fit within the global exact-entry budget (`RETIRED_LIMIT`): only
    /// `(sha, stored)` coordinates present in this set are valid for the pack key.
    Exact(Arc<HashSet<(Sha, Stored)>>),
    /// Replacement table exceeded the exact-entry budget: conservatively reject all coordinates
    /// citing this pack key so stale coordinates from old manifests/wrappers can never be
    /// resurrected while keeping memory strictly bounded (1 slot, 0 heap entries).
    RejectAll,
}

impl ReplacedPack {
    fn exact_len(&self) -> usize {
        match self {
            Self::Exact(allowed) => allowed.len(),
            Self::RejectAll => 0,
        }
    }

    fn rejects(&self, sha: Sha, stored: Stored) -> bool {
        match self {
            Self::Exact(allowed) => !allowed.contains(&(sha, stored)),
            Self::RejectAll => true,
        }
    }

    /// Rejection check for a coordinate just read directly from the live bucket pack suffix:
    /// honors `Exact` allowlists while allowing live suffix reads of large `RejectAll` packs so
    /// valid blobs whose only copy lives in a >65,536-entry replacement pack remain readable
    /// (review 623 #3929).
    fn rejects_direct(&self, sha: Sha, stored: Stored) -> bool {
        match self {
            Self::Exact(allowed) => !allowed.contains(&(sha, stored)),
            Self::RejectAll => false,
        }
    }

    fn is_reject_all(&self) -> bool {
        matches!(self, Self::RejectAll)
    }
}

/// Bounded map of replaced pack keys (`RETIRED_LIMIT` pack keys at cost 1 each, plus a separate
/// `RETIRED_LIMIT` cap on total `Exact` coordinate entries) so a single legal large pack
/// (>65,536 entries) never evicts its own replacement record (review 622 #3922).
pub(crate) struct ReplacedPacks {
    map: Bounded<Arc<str>, ReplacedPack>,
    exact_entries: usize,
    reject_all_count: usize,
}

impl ReplacedPacks {
    fn new() -> Self {
        Self { map: Bounded::new(RETIRED_LIMIT, |_| 1), exact_entries: 0, reject_all_count: 0 }
    }

    /// Records `replacement` for `key`. Returns `true` if the full `Exact` set was installed, or
    /// `false` if the entry fell back to conservative `RejectAll`.
    fn insert(&mut self, key: Arc<str>, replacement: &format::Table) -> bool {
        if let Some(prev) = self.map.remove(&key) {
            self.exact_entries = self.exact_entries.saturating_sub(prev.exact_len());
            if prev.is_reject_all() {
                self.reject_all_count = self.reject_all_count.saturating_sub(1);
            }
        }
        let max_exact = RETIRED_LIMIT as usize;
        let len = replacement.entries.len();
        let (entry, is_exact) =
            if len <= max_exact && self.exact_entries.saturating_add(len) <= max_exact {
                let allowed: HashSet<(Sha, Stored)> = replacement.entries.iter().copied().collect();
                self.exact_entries = self.exact_entries.saturating_add(allowed.len());
                (ReplacedPack::Exact(Arc::new(allowed)), true)
            } else {
                self.reject_all_count = self.reject_all_count.saturating_add(1);
                (ReplacedPack::RejectAll, false)
            };
        let evictions_before = self.map.evictions();
        self.map.insert(key, entry);
        if self.map.evictions() > evictions_before {
            self.exact_entries = self.map.map.iter_lru().map(|(_, v)| v.exact_len()).sum();
            self.reject_all_count =
                self.map.map.iter_lru().filter(|(_, v)| v.is_reject_all()).count();
        }
        is_exact
    }

    fn remove(&mut self, key: &Arc<str>) {
        if let Some(prev) = self.map.remove(key) {
            self.exact_entries = self.exact_entries.saturating_sub(prev.exact_len());
            if prev.is_reject_all() {
                self.reject_all_count = self.reject_all_count.saturating_sub(1);
            }
        }
    }

    pub(crate) fn rejects(&self, sha: Sha, remote: &Remote) -> bool {
        self.map.peek(&remote.key).is_some_and(|rp| rp.rejects(sha, remote.stored))
    }

    pub(crate) fn rejects_direct(&self, sha: Sha, remote: &Remote) -> bool {
        self.map.peek(&remote.key).is_some_and(|rp| rp.rejects_direct(sha, remote.stored))
    }

    pub(crate) fn is_reject_all(&self, pack_key: &str) -> bool {
        self.map.peek(&Arc::<str>::from(pack_key)).is_some_and(ReplacedPack::is_reject_all)
    }

    /// Whether `pack_key` currently holds an `Exact` allowlist whose coordinate set differs from
    /// `table` (including when `table` is a strict subset of `allowed`, review 661 #4156).
    fn differs_from_exact(&self, pack_key: &str, table: &format::Table) -> bool {
        let Some(ReplacedPack::Exact(allowed)) = self.map.peek(&Arc::<str>::from(pack_key)) else {
            return false;
        };
        if table.entries.len() < allowed.len()
            || table.entries.iter().any(|entry| !allowed.contains(entry))
        {
            return true;
        }
        let unique: HashSet<(Sha, Stored)> = table.entries.iter().copied().collect();
        unique.len() != allowed.len()
    }

    fn has_reject_all(&self) -> bool {
        self.reject_all_count > 0
    }

    fn evictions(&self) -> u64 {
        self.map.evictions()
    }
}

/// Maximum bounded re-scan rounds in `Cas::get` when an evicted coordinate returned by
/// `lookup_evicted` turns out to be stale/missing while an older manifest/pack still holds an
/// intact copy (review 562 #3608).
const MAX_EVICTED_RETRIES: usize = 4;

struct ConflictQuarantine {
    next_gen: u64,
    keys: HashMap<Arc<str>, u64>,
    /// Bounded per-pack last-mutated generation (whole-pack quarantine, replacement,
    /// reconciliation, whole-pack retirement, and fresh upload confirmation) so unrelated pack
    /// mutations never spuriously reject each other (review 678 #4262), with `evicted_pack_gen`
    /// as a monotonic conservative floor whenever more than `RETIRED_LIMIT` distinct packs mutate.
    pack_gens: Bounded<Arc<str>, u64>,
    evicted_pack_gen: u64,
    /// Bounded per-coordinate last-mutated generation (per-coordinate corruption retirement and
    /// positive revalidation clearing a prior retirement) kept separate from `pack_gens` so one
    /// bad coordinate never masks a concurrent bad sibling or whole-pack 404 in the same pack
    /// (review 680 #4289, #4290).
    coord_gens: Bounded<(Sha, Remote), u64>,
    evicted_coord_gen: u64,
}

impl Default for ConflictQuarantine {
    fn default() -> Self {
        Self {
            next_gen: 0,
            keys: HashMap::new(),
            pack_gens: Bounded::new(RETIRED_LIMIT, |_| 1),
            evicted_pack_gen: 0,
            coord_gens: Bounded::new(RETIRED_LIMIT, |_| 1),
            evicted_coord_gen: 0,
        }
    }
}

impl ConflictQuarantine {
    fn pack_gen(&self, pack_key: &str) -> u64 {
        self.pack_gens.peek(&Arc::<str>::from(pack_key)).copied().unwrap_or(self.evicted_pack_gen)
    }

    fn coord_gen(&self, sha: Sha, remote: &Remote) -> u64 {
        self.coord_gens.peek(&(sha, remote.clone())).copied().unwrap_or(self.evicted_coord_gen)
    }

    fn bump_pack(&mut self, pack_key: &Arc<str>) -> u64 {
        self.next_gen = self.next_gen.saturating_add(1);
        let epoch = self.next_gen;
        let evicted = &mut self.evicted_pack_gen;
        self.pack_gens.insert_with_evicted(Arc::clone(pack_key), epoch, |_, old_gen| {
            *evicted = (*evicted).max(old_gen);
        });
        epoch
    }

    fn bump_coord(&mut self, sha: Sha, remote: &Remote) -> u64 {
        self.next_gen = self.next_gen.saturating_add(1);
        let epoch = self.next_gen;
        let evicted = &mut self.evicted_coord_gen;
        self.coord_gens.insert_with_evicted((sha, remote.clone()), epoch, |_, old_gen| {
            *evicted = (*evicted).max(old_gen);
        });
        epoch
    }
}

/// Global mutation generation captured before `put_pack` so a concurrent 404, corruption
/// retirement, quarantine, or replacement during upload or inline manifest publication is detected
/// before confirming outputs or allowing local eviction, without unrelated uploads evicting older
/// entries causing false retries (review 685 #4304, review 688 #4313, board 16309).
#[derive(Clone, Copy, Debug)]
pub(crate) struct UploadFence {
    started_gen: u64,
}

/// Outcome of [`Cas::learn_table`] atomically validating a manifest or pack table against live
/// index/quarantine/replacement state (review 705 #4376).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LearnOutcome {
    /// Table entries learned (or pack already retired / awaiting `.up` reconciliation).
    Applied,
    /// Pack is conflict-quarantined, already replaced differently, or conflicts with the pinned
    /// fingerprint/coordinates in `DigestIndex`; caller must reconcile against the live bucket pack.
    Conflict,
}

/// Result of attempting to atomically publish or manifest an uploaded pack under [`UploadFence`]
/// or a `confirmed_gen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmUpload {
    /// No conflicting retirement/replacement intervened; carries the pack generation at which the
    /// upload was confirmed so batched manifest publication can fence local eviction against later
    /// 404s (review 688 #4311).
    Confirmed(u64),
    /// A concurrent 404, coordinate retirement, quarantine, or reconciliation intervened; caller
    /// must re-validate/re-upload without confirming outputs or allowing local eviction.
    Retry,
    /// The pack key is invalidated by `replaced_packs`; caller must repack under a fresh key.
    Repack,
}

/// Metadata-commit outcome of [`Cas::confirm_remote_if_current`] (review 680 #4288).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConfirmOutcome {
    /// Coordinate was confirmed into `index` and waiting uploads (false for `RejectAll`, retired,
    /// quarantined, or generation-fenced packs).
    pub(crate) confirmed: bool,
    /// Coordinate is valid at the current generation under direct live-suffix rules (true when
    /// `confirmed` is true, OR when the pack is `RejectAll` and neither quarantined, superseded,
    /// whole-pack retired, pending reconcile, nor coordinate-retired).
    pub(crate) verified_direct: bool,
}

/// Tracks digests whose cached remote coordinate was retired, quarantined, or stripped by
/// replacement and have not yet completed an error-free alternate-pack recovery, paired with a
/// monotonic generation so concurrent quarantines cannot be erased by earlier scans (boards 16481,
/// 16607).
struct PendingAlternateLookup {
    next_gen: u64,
    digests: Bounded<Digest, u64>,
}

impl PendingAlternateLookup {
    fn new(limit: u64) -> Self {
        Self { next_gen: 0, digests: Bounded::new(limit, |_| 1) }
    }
}

/// The daemon's CAS. See the module docs.
pub(crate) struct Cas {
    /// Itself, for the work it spawns.
    me: Weak<Cas>,
    mesh: Arc<dyn peer::Mesh>,
    /// The runtime its tasks run on.
    runtime: crate::run::Runtime,
    pub(crate) settings: Settings,
    bucket: Arc<ObjectBucket>,
    store: store::Store,
    writer: store::Writer,
    uploads: upload::Uploads,
    index: Mutex<DigestIndex>,
    /// Retired `(Sha, Remote)` coordinates preserved independently of `index` capacity so
    /// `index_entries` evictions never resurrect coordinates proved missing or corrupt (strict
    /// `index` -> `retired` -> `retired_packs` -> `uploads.progress` lock order; review 562
    /// #3607).
    retired: Mutex<Bounded<(Sha, Remote), RetireReason>>,
    /// Pack keys proved absent (`404 NotFound`) in the bucket, so a missing pack with >65,536
    /// entries consumes 1 retirement slot instead of overflowing `retired` (strict `index` ->
    /// `retired` -> `retired_packs` -> `replaced_packs` -> `pending_reconcile_packs` ->
    /// `uploads.progress` lock order; review 563 #3623, board 16140 / review 620 #3910/#3911).
    retired_packs: Mutex<RetiredPacks>,
    /// Monotonic counter bumped whenever any pack is retired as missing (`404 NotFound`) so
    /// discovery invalidates cached `pack_day_digests` even if identical bytes (same size and
    /// ETag) are later restored at the same key (review 769 #4620).
    not_found_retire_gen: AtomicU64,
    /// Digests (`(Sha, size)`) whose cached remote coordinate was retired, quarantined, or
    /// stripped by replacement and have not yet completed an error-free alternate-pack
    /// `lookup_evicted` scan (board 16481, review 787 #4689, review 790 #4715/#4716, board 16607).
    /// Strict leaf lock: acquired last under `index -> ... -> conflict_quarantined_packs ->
    /// uploads.progress -> pending_alternate_lookup` or standalone, never held across `.await`.
    pending_alternate_lookup: Mutex<PendingAlternateLookup>,
    /// Pack keys whose bucket object was replaced by a different valid pack: maps `pack_key` to
    /// either the replacement table's allowed `(sha, stored)` coordinates (`Exact`) or a compact
    /// `RejectAll` marker when the table exceeds the exact-entry budget so a single large legal
    /// pack (>65,536 entries) never evicts its replacement record while memory stays bounded
    /// (board 16140, review 620 #3911, review 622 #3922).
    replaced_packs: Mutex<ReplacedPacks>,
    /// Recovered `.up` pack keys still awaiting startup manifest reconciliation or manifest
    /// publication: kept out of authoritative remote deduplication across discovery, hints, and
    /// `FindMissingBlobs`/`PutBlob` until their manifest is durably published or the key is
    /// retired/replaced (board 16140, review 620 #3910).
    pending_reconcile_packs: Mutex<HashSet<Arc<str>>>,
    /// Pack keys quarantined because two manifests disagreed on their table fingerprint while live
    /// bucket verification failed transiently: tracked independently of the bounded `known.packs`
    /// LRU with a monotonic generation counter so fingerprint eviction or a delayed upload
    /// verification can never strand or prematurely clear a newer quarantine (board 16174,
    /// review 630 #3992, review 645 #4047/#4048). Lock order: acquired strictly after
    /// `pending_reconcile_packs` and before `uploads.progress`.
    conflict_quarantined_packs: Mutex<ConflictQuarantine>,
    memory: Mutex<Bounded<Sha, Arc<[u8]>>>,
    actions: Mutex<Bounded<Sha, Arc<ActionResult>>>,
    /// Per-peer circuit breakers (Closed / Open with backoff / Half-Open single probe / Foreign).
    circuits: PeerCircuits,
    /// Coalesced on-demand R2 index/pack refresher for cross-DC sharing.
    refresher: remote::Refresher,
    /// Whether what the bucket holds of the CAS was read, as the daemon started
    /// ([`remote::keep_up`]).
    indexed: tokio::sync::watch::Sender<bool>,
    /// Recovered `.up` packs awaiting verification against durable bucket manifests during startup
    /// `bootstrap` so legacy pre-manifest-gating `.up` files lacking a manifest are published
    /// without causing manifest churn on normal restarts (board 16051).
    unverified_up: Mutex<HashMap<Arc<str>, Arc<store::Pack>>>,
    /// Becomes `true` once every recovered `.up` pack has been reconciled against `_cas/index/`
    /// manifests (immediately `true` when no `.up` files were recovered; board 16051).
    up_reconciled: tokio::sync::watch::Sender<bool>,
    /// Serializes blocking pack unlinks across `evict_asked` and synchronous `evict_for_write`
    /// calls on `runtime.off_workers` so concurrent puts observe completed unlinks and never
    /// double-spend physical disk headroom (board 16099). Lock order: acquired ONLY on
    /// `off_workers`, strictly outside `index`, `store.packs`, and `pack.named`.
    unlink_lock: Mutex<()>,
    evicting: Evicting,
    announcing: Announcing,
    /// The blobs read from elsewhere being kept on this host's disk as a cache: each once at a
    /// time, however many ask (review 527 finding 3396).
    caching: Mutex<HashSet<Sha>>,
    /// Bounds total resident bytes across all detached `Cas::cache` tasks and queued
    /// `Command::Cache` writes (in 1 KiB permits; board 15952).
    cache_fill_kib: Arc<tokio::sync::Semaphore>,
    cache_fill_limit_kib: u32,
    /// Bounds total concurrent detached `Cas::cache` tasks (board 15952).
    cache_fill_slots: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent zstd compression jobs inside detached `Cas::cache` tasks (board 15952).
    cache_compress: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    test_now_ms: AtomicU64,
    /// Deterministic test pause inside `remote::read` right after `confirm_remote_if_current`
    /// returns and before `ReadOutcome` is handed back to `read_bucket_batch`, so tests can
    /// interleave a concurrent `quarantine_pack` before any caller handling runs (review 826
    /// #4883, review 834 #4918).
    #[cfg(test)]
    pub(super) after_bucket_read_pause:
        Mutex<Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>>,
    pub(crate) counts: Counts,
}

/// The tasks of a CAS just opened, which run as long as it does: its writer's
/// ([`store::write`]), its uploader's ([`upload::run`]), and its index's ([`remote::keep_up`]).
pub(crate) struct Tasks {
    writing: store::Writing,
    uploading: upload::Uploading,
}

/// `daemon`'s CAS, if it keeps one.
pub(crate) fn on(daemon: &Daemon) -> Option<&Arc<Cas>> {
    daemon.cas.get()
}

/// Builds the canonical bucket provenance string hashed into `.origin` and, when the bucket is
/// formatted with a verified `(number, id)` identity, the pre-board-16098 legacy provenance
/// string so upgrades from older builds preserve dirty packs and `.up` files while atomically
/// upgrading `.origin` (board 15950, board 16098, review 595 #3761).
pub(crate) async fn resolve_bucket_origins(
    bucket: &ObjectBucket,
    url: &str,
    endpoint: &str,
    legacy_endpoint: &str,
) -> Result<(String, Option<String>), bucket_cell::Error> {
    let identity = bucket_cell::identity::get(bucket).await?;
    Ok(match identity {
        Some(id) => {
            // Version-tag the new canonical cloud provenance encoding (`v2\n...`) so pre-upgrade
            // unformatted `.origin` hashes can never collide with new effective destinations
            // across path-style <-> virtual-host changes (review 605 #3827), while formatted
            // buckets still recognize their verified pre-v2 marker and upgrade `.origin` in place.
            let current = format!(
                "v2\nidentity:{}:{:016x}\nurl:{url}\nendpoint:{endpoint}",
                id.number, id.id
            );
            let legacy = Some(format!(
                "identity:{}:{:016x}\nurl:{url}\nendpoint:{legacy_endpoint}",
                id.number, id.id
            ));
            (current, legacy)
        }
        None => {
            // Preserve the exact pre-board-16098 unformatted encoding for non-cloud backends
            // (`file://`, `memory://`) whose origin endpoint is empty and unchanged so upgrades
            // never reject dirty packs or drop legacy `.up` files (review 612 #3862). Version-tag
            // unformatted cloud backends (`v2\n...`) so legacy custom endpoints never collide with
            // v2 virtual-host destinations (review 605 #3827).
            let current = if endpoint.is_empty() && legacy_endpoint.is_empty() {
                format!("unformatted\nurl:{url}\nendpoint:{endpoint}")
            } else {
                format!("v2\nunformatted\nurl:{url}\nendpoint:{endpoint}")
            };
            (current, None)
        }
    })
}

/// Builds the durable bucket provenance string hashed into `.origin` (board 15950).
#[cfg(test)]
pub(crate) async fn resolve_bucket_origin(
    bucket: &ObjectBucket,
    url: &str,
    endpoint: &str,
) -> Result<String, bucket_cell::Error> {
    resolve_bucket_origins(bucket, url, endpoint, endpoint).await.map(|(cur, _)| cur)
}

/// Starts `daemon`'s CAS as `config` says, if `[cas]` enables it: its packs on the managed disk
/// it names (or the first) recovered (a pack a crash left open closed, every pack not yet in the
/// bucket queued for it), its writer and uploader started, and what the bucket holds of it read
/// in the background. After peers are prepared ([`crate::peers::prepare_on`]), before the control
/// API serves.
pub(crate) async fn start_on(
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
    let mesh = Arc::new(peer::DaemonMesh(Arc::downgrade(daemon)));
    let runtime = crate::run::Runtime::of(daemon);
    let bucket_url = cladefs_core::host_cell::host_bucket_url_on(&daemon.host).unwrap_or_default();
    let (origin_bucket, legacy_origin) = resolve_bucket_origins(
        &bucket,
        &bucket_url,
        bucket.origin_endpoint(),
        bucket.legacy_origin_endpoint(),
    )
    .await
    .map_err(|err| failed(format!("reading bucket identity: {err}")))?;
    let (cas, tasks) = host_fs::blocking_async(|| {
        let disk = HostDisk::of_on(daemon.host.bucket_host(), &root)?;
        Cas::open(
            mesh,
            settings,
            bucket,
            &origin_bucket,
            legacy_origin.as_deref(),
            &dir,
            disk,
            runtime,
        )
    })
    .await
    .map_err(|err| failed(format!("its packs in {}: {err}", dir.display())))?;
    if daemon.cas.set(Arc::clone(&cas)).is_err() {
        return Err(failed("started already".to_owned()));
    }
    let Tasks { writing, uploading } = tasks;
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
        bucket_cell::buggify::probe("cas_urge_evict");
        self.evict_soon(0);
    }
}

impl Cas {
    /// The CAS of `settings`, its packs in `dir` on `disk` (blocking: they are read, those a crash
    /// left open closed, those not yet in the bucket handed to be), its bucket `bucket`, its peers
    /// `mesh`'s, its tasks to run on `runtime` (and the [`Tasks`] its caller runs).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        mesh: Arc<dyn peer::Mesh>,
        settings: Settings,
        bucket: Arc<ObjectBucket>,
        origin_bucket: &str,
        legacy_origin_bucket: Option<&str>,
        dir: &Path,
        disk: Arc<HostDisk>,
        runtime: crate::run::Runtime,
    ) -> std::io::Result<(Arc<Self>, Tasks)> {
        // Floor covers one full max-size unary batch's (`MAX_UNARY_BLOB`) raw + queued record
        // allocations (review 570 #3663).
        let writer_limit =
            (settings.memory_bytes / 2).clamp(format::MAX_UNARY_BLOB * 2 + (4 << 20), 256 << 20);
        let cache_fill_limit = (settings.memory_bytes / 4).clamp(4 << 20, 32 << 20);
        Self::open_with_limits(
            mesh,
            settings,
            bucket,
            origin_bucket,
            legacy_origin_bucket,
            dir,
            disk,
            runtime,
            writer_limit,
            ACTIONS_BYTES,
            cache_fill_limit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with_limits(
        mesh: Arc<dyn peer::Mesh>,
        settings: Settings,
        bucket: Arc<ObjectBucket>,
        origin_bucket: &str,
        legacy_origin_bucket: Option<&str>,
        dir: &Path,
        disk: Arc<HostDisk>,
        runtime: crate::run::Runtime,
        writer_queue_bytes: u64,
        max_pending_action_bytes: u64,
        cache_fill_bytes: u64,
    ) -> std::io::Result<(Arc<Self>, Tasks)> {
        let (store, recovered) = store::Store::open(
            dir,
            disk,
            settings.disk_bytes,
            origin_bucket,
            legacy_origin_bucket,
            &settings.prefix,
        )?;
        let (writer, writing) = store::Writer::with_limit(writer_queue_bytes);
        let index_entries = settings.index_entries;
        let memory_bytes = settings.memory_bytes;
        let cache_fill_limit_kib = bytes_to_kib(cache_fill_bytes);
        let mut unverified_up: HashMap<Arc<str>, Arc<store::Pack>> = HashMap::new();
        for pack in &recovered {
            if pack.is_uploaded_own() {
                let key: Arc<str> = Arc::from(pack.key(&settings));
                unverified_up.insert(key, Arc::clone(pack));
            }
        }
        let pending_reconcile_packs: HashSet<Arc<str>> = unverified_up.keys().cloned().collect();
        let reconciled_initially = unverified_up.is_empty();
        let (uploads, uploading) =
            upload::Uploads::new(max_pending_action_bytes, reconciled_initially);
        let cas = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            mesh,
            runtime,
            settings,
            bucket,
            store,
            writer,
            uploads,
            index: Mutex::new(DigestIndex::new(index_entries)),
            retired: Mutex::new(Bounded::new(RETIRED_LIMIT, |_| 1)),
            retired_packs: Mutex::new(Bounded::new(RETIRED_LIMIT, |_| 1)),
            not_found_retire_gen: AtomicU64::new(0),
            pending_alternate_lookup: Mutex::new(PendingAlternateLookup::new(RETIRED_LIMIT)),
            replaced_packs: Mutex::new(ReplacedPacks::new()),
            pending_reconcile_packs: Mutex::new(pending_reconcile_packs),
            conflict_quarantined_packs: Mutex::new(ConflictQuarantine::default()),
            memory: Mutex::new(Bounded::new(memory_bytes, |blob: &Arc<[u8]>| {
                (blob.len() as u64).saturating_add(64)
            })),
            actions: Mutex::new(Bounded::new(ACTIONS_BYTES, |action: &Arc<ActionResult>| {
                action_weight(action)
            })),
            circuits: PeerCircuits::default(),
            refresher: remote::Refresher::new(),
            indexed: tokio::sync::watch::channel(false).0,
            unverified_up: Mutex::new(unverified_up),
            up_reconciled: tokio::sync::watch::channel(reconciled_initially).0,
            unlink_lock: Mutex::new(()),
            evicting: Evicting { asked: AtomicU64::new(u64::MAX), running: AtomicBool::new(false) },
            announcing: Announcing::default(),
            caching: Mutex::default(),
            cache_fill_kib: Arc::new(tokio::sync::Semaphore::new(cache_fill_limit_kib as usize)),
            cache_fill_limit_kib,
            cache_fill_slots: Arc::new(tokio::sync::Semaphore::new(CACHE_FILL_SLOTS)),
            cache_compress: Arc::new(tokio::sync::Semaphore::new(CACHE_COMPRESS_AT_ONCE)),
            #[cfg(test)]
            test_now_ms: AtomicU64::new(0),
            #[cfg(test)]
            after_bucket_read_pause: Mutex::new(None),
            counts: Counts::default(),
        });
        let recovered_packs = recovered.len();
        for pack in recovered {
            // Do not index unverified recovered `.up` packs into `entry.local` before startup
            // manifest reconciliation proves their remote copy matches: otherwise
            // `FindMissingBlobs` can suppress a client upload while reconciliation later discards
            // the stale local `.up` (board 16140, review 622 #3924).
            if !pack.is_uploaded_own() {
                cas.learn_pack(&pack);
            }
            if pack.waits_for_upload() {
                cas.uploads.sealed_recovered(pack);
            }
        }
        log::info!(
            "cladefsd: CAS under {} of the bucket, its packs in {} ({recovered_packs} kept)",
            cas.settings.prefix,
            dir.display()
        );
        // The disk holds it weakly, alive as long as the CAS is: one allocation.
        let urged: Arc<dyn bucket_cell::host_disk::Urge> = Arc::clone(&cas) as _;
        cas.store.disk().on_pressure(Arc::downgrade(&urged));
        Ok((cas, Tasks { writing, uploading }))
    }

    /// Runs `future` on the CAS's runtime, as long as it takes.
    fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        self.runtime.spawn(future);
    }

    /// This host's peer address and the active same-site hosts sharing the bucket now, its own
    /// first; none if it asks no peers.
    fn peers(&self) -> Option<(String, Vec<String>)> {
        self.mesh.members()
    }

    /// Whether `address` is still an active member of this host's peer ring at ring generation
    /// `expected_gen` (board 15983, review 554 #3573). Any `SetPeers` topology change (including
    /// removing and re-adding the same address) bumps the ring generation and ends in-flight
    /// batches before later chunks are sent so a replacement daemon cannot receive payloads before
    /// fresh admission and site verification.
    pub(crate) fn is_peer_at(&self, address: &str, expected_gen: u64) -> bool {
        self.mesh.members_with_gen().is_some_and(|(me, addresses, peer_gen)| {
            peer_gen == expected_gen
                && address != me
                && addresses.iter().any(|known| known == address)
        })
    }

    #[cfg(test)]
    pub(crate) fn peer_gen(&self) -> u64 {
        self.mesh.members_with_gen().map_or(0, |(_, _, peer_gen)| peer_gen)
    }

    /// Prunes circuit breaker state for peers removed by `SetPeers` / `SetScopedPeers` at ring
    /// generation `peer_gen`.
    pub(crate) fn prune_peers(&self, active: &[String], peer_gen: u64) {
        bucket_cell::buggify::probe("cas_peer_prune");
        self.circuits.prune(active, peer_gen);
    }

    /// Marks `address` foreign on the peer ring only if still at `generation`.
    fn mark_peer_foreign(&self, generation: u64, address: &str, why: &str) {
        self.mesh.mark_foreign(generation, address, why);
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

    /// Admits a CAS call to `address` if it is an active member of this host's peer ring (and not
    /// this host; review 501 finding 3165) and its circuit breaker is closed or ready for a single
    /// half-open probe. Returns `None` (counting a fast-fail) when an active member's circuit is
    /// open, foreign, or already being probed.
    fn admit_peer(&self, address: &str) -> Option<CircuitGuard> {
        let (me, addresses, peer_gen) = self.mesh.members_with_gen()?;
        let member = address != me && addresses.iter().any(|known| known == address);
        if !member {
            return None;
        }
        let incarnation = self.mesh.transport_incarnation(address, peer_gen);
        let guard = self.circuits.acquire_at(address, peer_gen, incarnation, Instant::now());
        if guard.is_none() {
            bucket_cell::buggify::probe("cas_peer_fast_fail");
            self.counts.peer_fast_fails.fetch_add(1, Ordering::Relaxed);
        }
        guard
    }

    /// On a site-scoped daemon (`[peers].site` non-empty), confirms via a zero-payload
    /// `CasLocate(&[])` that `address` echoes the same site on the CURRENT live transport
    /// incarnation before transferring inline blob bytes or action results (review 517 finding
    /// 3317, board 15986).
    async fn ensure_peer_site(
        &self,
        address: &str,
        guard: &mut CircuitGuard,
    ) -> Result<(), peer::CallError> {
        if self.mesh.site().is_empty() {
            return Ok(());
        }
        let before_inc = self.mesh.transport_incarnation(address, guard.peer_gen());
        if guard.is_site_verified(before_inc) {
            return Ok(());
        }
        let (_, verified_inc) = peer::locate(self, address, guard.peer_gen(), &[]).await?;
        let Some(verified_inc) = verified_inc else {
            return Err(peer::CallError::Transient(
                "peer transport incarnation rotated during site check".to_owned(),
            ));
        };
        guard.mark_site_verified(Some(verified_inc));
        Ok(())
    }

    /// Whether the bounded in-memory digest index has evicted at least one entry (boards 15954,
    /// 15979). When false, incremental `Refresher` scans cover the entire bucket index.
    fn index_has_evictions(&self) -> bool {
        self.index.lock().unwrap().evictions() > 0
    }
    /// Notes what `pack`'s table says: each blob on this host's disk there, and, uploaded, in the
    /// bucket at its key. Nothing if the pack was given back meanwhile.
    pub(crate) fn learn_pack(&self, pack: &store::Pack) {
        // Only install remote coordinates and Bloom bits once a pack's bucket presence is
        // confirmed by a durable manifest (recovered `.up` packs remain unverified until
        // startup reconciliation completes; review 595 #3766).
        let remote = pack.is_manifested().then(|| pack.uploaded_key(&self.settings)).flatten();
        let own = pack.kind() == store::Kind::Own;
        let mut index = self.index.lock().unwrap();
        if !self.store.holds(pack.id) {
            return;
        }
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let remote = remote
            .filter(|key| retired_packs.peek(key).is_none() && !pending_reconcile.contains(key));
        let entries = pack.entries();
        let mut any_remote = false;
        for &(sha, stored) in &entries {
            // Respect per-coordinate payload-corruption retirements (`retired` / `entry.retired`)
            // while still learning `entry.local` (review 656 #4142).
            let entry_remote =
                remote.as_ref().map(|key| Remote { key: Arc::clone(key), stored }).filter(|r| {
                    retired.peek(&(sha, r.clone())).is_none() && !replaced_packs.rejects(sha, r)
                });
            let mut installed_remote = false;
            index.update(sha, |entry| {
                entry.size = stored.raw_len;
                entry.local = Some(Local { pack: pack.id, stored, own });
                if let Some(r) = entry_remote
                    && !entry.is_retired_coord(&r)
                {
                    if entry.hinted.as_ref() == Some(&r) {
                        entry.hinted = None;
                    }
                    entry.set_remote(r, false);
                    installed_remote = true;
                }
            });
            if installed_remote {
                any_remote = true;
                self.refresher.note_bucket_digest(Digest { sha, size: stored.raw_len });
            }
        }
        if any_remote && let Some(key) = remote.as_ref() {
            index.set_pack_fingerprint(key, remote::table_fingerprint_entries(&entries));
        }
    }

    /// Places `sha`, `size` bytes, on this host's disk at `stored` of pack `pack` (its own blobs'
    /// if `own`), as the writer answered: unless the pack was given back or the specific
    /// `(pack, sha, stored)` coordinate was concurrently marked corrupt by [`Self::forget_placed`],
    /// under `index -> store.packs -> pack.corrupt` lock order (review 501 finding 3176, review 563
    /// #3618, review 564 #3631). Returns `true` if the placement was still live and recorded. A
    /// cache's place never takes a blob given's.
    fn place(&self, sha: Sha, size: u64, pack: store::PackId, stored: Stored, own: bool) -> bool {
        let mut index = self.index.lock().unwrap();
        if !self.store.holds_live_entry(pack, &sha, stored) {
            return false;
        }
        index.update(sha, |entry| {
            entry.size = size;
            if own || entry.local.is_none_or(|local| !local.own) {
                entry.local = Some(Local { pack, stored, own });
            }
        });
        true
    }

    /// Whether `(sha, remote)` or its pack key has been retired by a failed/corrupt/404 bucket
    /// read, excluded by a verified pack replacement, or held out of authoritative remote
    /// deduplication while awaiting startup `.up` manifest reconciliation (review 562 #3607,
    /// review 563 #3623, board 16140 / review 620 #3910/#3911, review 622 #3922).
    pub(crate) fn is_retired(&self, sha: &Sha, remote: &Remote) -> bool {
        self.retired.lock().unwrap().peek(&(*sha, remote.clone())).is_some()
            || self.retired_packs.lock().unwrap().peek(&remote.key).is_some()
            || self.replaced_packs.lock().unwrap().rejects(*sha, remote)
            || self.pending_reconcile_packs.lock().unwrap().contains(&remote.key)
    }

    /// Like [`Self::is_retired`], but for coordinates just read directly from the live bucket pack
    /// suffix in `lookup_evicted` Phase 2 so valid blobs in a >65,536-entry `RejectAll`
    /// replacement pack remain readable (review 623 #3929).
    pub(crate) fn is_retired_pack_direct(&self, sha: &Sha, remote: &Remote) -> bool {
        self.retired.lock().unwrap().peek(&(*sha, remote.clone())).is_some()
            || self.retired_packs.lock().unwrap().peek(&remote.key).is_some()
            || self.replaced_packs.lock().unwrap().rejects_direct(*sha, remote)
            || self.pending_reconcile_packs.lock().unwrap().contains(&remote.key)
    }

    /// Whether `pack_key` is currently tracked as a large `RejectAll` replacement pack whose live
    /// suffix must be read directly instead of trusting manifests (review 623 #3929).
    pub(crate) fn is_replaced_reject_all(&self, pack_key: &str) -> bool {
        self.replaced_packs.lock().unwrap().is_reject_all(pack_key)
    }

    fn has_reject_all_replaced_packs(&self) -> bool {
        self.replaced_packs.lock().unwrap().has_reject_all()
    }

    /// Whether `pack_key` is a recovered `.up` pack still awaiting reconciliation or manifest
    /// publication (board 16140, review 620 #3910).
    pub(crate) fn is_pending_reconcile(&self, pack_key: &str) -> bool {
        self.pending_reconcile_packs.lock().unwrap().contains(pack_key)
    }

    /// Current monotonic pack-state generation: capture BEFORE starting a live bucket read so
    /// [`Self::replace_pack_entries_if_current`], [`Self::retire_pack_if_current`], and
    /// [`Self::confirm_reconciled_pack_if_current`] can detect and reject results superseded by a
    /// newer quarantine, replacement, or pack retirement — even after that quarantine has already
    /// resolved (review 645 #4048, board 16235 / review 648 #4054, board 16236 / review 648
    /// #4055).
    pub(crate) fn quarantine_gen(&self) -> u64 {
        self.conflict_quarantined_packs.lock().unwrap().next_gen
    }

    /// Whether `pack_key` is currently quarantined due to a manifest fingerprint conflict whose live
    /// bucket verification has not yet succeeded (board 16174, review 630 #3992).
    pub(crate) fn is_conflict_quarantined(&self, pack_key: &str) -> bool {
        self.conflict_quarantined_packs.lock().unwrap().keys.contains_key(pack_key)
    }

    /// Snapshot of all pack keys currently in `conflict_quarantined_packs` so discovery retries
    /// reconcile them independently of day digests or deleted manifests (review 641 #4033).
    pub(crate) fn conflict_quarantined_snapshot(&self) -> Vec<Arc<str>> {
        self.conflict_quarantined_packs.lock().unwrap().keys.keys().cloned().collect()
    }

    /// Atomically validates `pack_key`'s live fingerprint/quarantine/replacement state under the
    /// standard lock order and learns every accepted `(sha, stored)` entry of `table` in bounded
    /// batches (`LEARN_BATCH`), pinning `fp` on `DigestIndex` without buffering a full second copy
    /// of large tables under global locks (board 16219, review 702 #4359, review 705 #4376/#4380).
    pub(crate) fn learn_table(
        &self,
        pack_key: &Arc<str>,
        table: format::Table,
        fp: [u8; 32],
        live_verified: bool,
    ) -> LearnOutcome {
        const LEARN_BATCH: usize = 512;
        if table.entries.is_empty() {
            let index = self.index.lock().unwrap();
            let _retired = self.retired.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let replaced_packs = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(pack_key.as_ref()) {
                return LearnOutcome::Conflict;
            }
            if retired_packs.peek(pack_key).is_some() || pending_reconcile.contains(pack_key) {
                return LearnOutcome::Applied;
            }
            if replaced_packs.differs_from_exact(pack_key.as_ref(), &table)
                || replaced_packs.is_reject_all(pack_key.as_ref())
                || index.pack_table_conflicts_locked(pack_key.as_ref(), fp, &table)
                || self.uploads.has_waiting_mismatch(pack_key.as_ref(), &table.entries)
            {
                return LearnOutcome::Conflict;
            }
            return LearnOutcome::Applied;
        }
        let mut batch: Vec<(Digest, Remote)> =
            Vec::with_capacity(table.entries.len().min(LEARN_BATCH));
        let mut start_pack_gen: Option<u64> = None;
        for chunk in table.entries.chunks(LEARN_BATCH) {
            {
                let mut index = self.index.lock().unwrap();
                let retired = self.retired.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                let replaced_packs = self.replaced_packs.lock().unwrap();
                let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
                let quarantined = self.conflict_quarantined_packs.lock().unwrap();
                if quarantined.keys.contains_key(pack_key.as_ref()) {
                    return LearnOutcome::Conflict;
                }
                if retired_packs.peek(pack_key).is_some() || pending_reconcile.contains(pack_key) {
                    return LearnOutcome::Applied;
                }
                match start_pack_gen {
                    None => {
                        if replaced_packs.differs_from_exact(pack_key.as_ref(), &table)
                            || replaced_packs.is_reject_all(pack_key.as_ref())
                            || index.pack_table_conflicts_locked(pack_key.as_ref(), fp, &table)
                            || self.uploads.has_waiting_mismatch(pack_key.as_ref(), &table.entries)
                        {
                            return LearnOutcome::Conflict;
                        }
                        start_pack_gen = Some(quarantined.pack_gen(pack_key.as_ref()));
                    }
                    Some(seen_gen) => {
                        if quarantined.pack_gen(pack_key.as_ref()) != seen_gen
                            || index.pack_fingerprint(pack_key.as_ref()).is_some_and(|p| p != fp)
                        {
                            return LearnOutcome::Conflict;
                        }
                    }
                }
                for &(sha, stored) in chunk {
                    let remote = Remote { key: Arc::clone(pack_key), stored };
                    if retired.peek(&(sha, remote.clone())).is_some()
                        || replaced_packs.rejects(sha, &remote)
                    {
                        continue;
                    }
                    let mut accepted = false;
                    index.update(sha, |entry| {
                        if entry.is_retired_coord(&remote)
                            || !entry.sized(remote.stored.raw_len, &retired_packs)
                        {
                            return;
                        }
                        if entry.hinted.as_ref() == Some(&remote) {
                            entry.hinted = None;
                        }
                        entry.set_remote(remote.clone(), live_verified);
                        accepted = true;
                    });
                    if accepted {
                        batch.push((Digest { sha, size: stored.raw_len }, remote));
                    }
                }
                index.set_pack_fingerprint(pack_key, fp);
            }
            for (digest, remote) in batch.drain(..) {
                self.refresher.note_bucket_digest(digest);
                if live_verified {
                    // Only capture live-verified pack coordinates into `evicted_progress` so
                    // unverified manifests can never bypass Phase 1 live verification (board
                    // 16446).
                    self.refresher.capture_discovered(digest, &remote);
                }
            }
        }
        LearnOutcome::Applied
    }

    /// Whether `self.index` currently holds a conflicting fingerprint or coordinate for `pack_key`
    /// relative to `(fp, table)` — catching a first manifest/pack conflict (including delayed
    /// stale superset manifests) even after `known.packs` has evicted `pack_key`'s fingerprint
    /// (board 16219, review 702 #4359/#4360, review 705 #4381).
    pub(crate) fn pack_table_conflicts(
        &self,
        pack_key: &str,
        fp: [u8; 32],
        table: &format::Table,
    ) -> bool {
        self.index.lock().unwrap().pack_table_conflicts_locked(pack_key, fp, table)
            || self.uploads.has_waiting_mismatch(pack_key, &table.entries)
    }

    /// Atomically clears `pack_key` from `pending_reconcile_packs` and confirms all verified
    /// `table.entries` into `index` and waiting uploads under strict `index -> retired ->
    /// retired_packs -> replaced_packs -> pending_reconcile_packs -> conflict_quarantined_packs ->
    /// progress` lock order (board 16236, review 648 #4055).
    ///
    /// - Returns `false` without mutating state if an active conflict quarantine is held on
    ///   `pack_key` or if any quarantine, replacement, or pack retirement advanced
    ///   `conflict_quarantined_packs.next_gen` past `seen_gen`.
    /// - If `pack_key` was previously whole-pack retired in `retired_packs` OR disagrees with an
    ///   obsolete `Exact` allowlist in `replaced_packs`, reconciles `table` as a live replacement
    ///   in the same generation-fenced commit — stripping stale siblings before lifting the
    ///   whole-pack retirement mask and updating the obsolete allowlist so `Flush` never stalls
    ///   (review 656 #4143, #4144).
    /// - If `replaced_packs` holds a compact `RejectAll` marker for `pack_key` (and `pack_key` was
    ///   not whole-pack retired), clears `pending_reconcile_packs` and updates the Bloom filter
    ///   while keeping `RejectAll`'s restrictions on indexing and waiting outputs (review 652
    ///   #4077).
    /// - Never clears per-coordinate payload-corruption retirements (`retired` / `entry.retired`),
    ///   because a suffix match verifies table metadata only and not blob payloads (review 652
    ///   #4079).
    pub(crate) fn confirm_reconciled_pack_if_current(
        &self,
        pack_key: &Arc<str>,
        table: &format::Table,
        seen_gen: u64,
    ) -> bool {
        let mut discovered: Vec<(Digest, Remote)> = Vec::new();
        let reject_all = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(pack_key.as_ref())
                || quarantined.pack_gen(pack_key.as_ref()) > seen_gen
            {
                return false;
            }
            let was_retired_pack = retired_packs.peek(pack_key).is_some();
            let replaced_reject_all = replaced.is_reject_all(pack_key.as_ref());
            let replaced_disagrees =
                !replaced_reject_all && replaced.differs_from_exact(pack_key.as_ref(), table);
            let actual_fp = remote::table_fingerprint(table);
            let table_conflicts = !replaced_reject_all
                && (index.pack_table_conflicts_locked(pack_key.as_ref(), actual_fp, table)
                    || self.uploads.has_waiting_mismatch(pack_key.as_ref(), &table.entries));
            if was_retired_pack || replaced_disagrees || table_conflicts {
                let mut stripped = Vec::new();
                let exact = self
                    .apply_replacement_locked(
                        pack_key,
                        table,
                        true,
                        &mut index,
                        &mut retired,
                        &mut retired_packs,
                        &mut replaced,
                        &mut pending,
                        &mut quarantined,
                        &mut discovered,
                        &mut stripped,
                    )
                    .0;
                self.mark_pending_alternate_lookup(stripped);
                drop((quarantined, pending, replaced, retired_packs, retired, index));
                !exact
            } else if replaced_reject_all {
                pending.remove(pack_key.as_ref());
                Self::clear_replaced_retirements_locked(
                    pack_key,
                    &table.entries,
                    &mut index,
                    &mut retired,
                );
                // Advance this pack's fence epoch so delayed 404/corrupt GETs from before this
                // live reconciliation cannot retire the restored pack (review 678 #4261).
                quarantined.bump_pack(pack_key);
                true
            } else {
                pending.remove(pack_key.as_ref());
                // Advance this pack's fence epoch under the locks so delayed 404/corrupt GETs
                // cannot undo this verified confirmation (review 678 #4261).
                quarantined.bump_pack(pack_key);
                discovered.reserve(table.entries.len());
                for &(sha, stored) in &table.entries {
                    let remote = Remote { key: Arc::clone(pack_key), stored };
                    if retired.peek(&(sha, remote.clone())) == Some(&RetireReason::PayloadCorrupt) {
                        continue;
                    }
                    let mut accepted = false;
                    index.update(sha, |entry| {
                        if entry.is_retired_corrupt(&remote)
                            || !entry.sized(stored.raw_len, &retired_packs)
                        {
                            return;
                        }
                        entry.clear_replaced_retirement(&remote);
                        if entry.hinted.as_ref() == Some(&remote) {
                            entry.hinted = None;
                        }
                        entry.set_remote(remote.clone(), true);
                        accepted = true;
                    });
                    if accepted {
                        retired.remove(&(sha, remote.clone()));
                        self.uploads.confirm_output(&sha, &remote);
                        discovered.push((Digest { sha, size: stored.raw_len }, remote));
                    }
                }
                index.set_pack_fingerprint(pack_key, remote::table_fingerprint(table));
                false
            }
        };
        if reject_all {
            for &(sha, stored) in &table.entries {
                self.refresher.note_bucket_digest(Digest { sha, size: stored.raw_len });
            }
        } else {
            for (digest, remote) in discovered {
                self.refresher.note_bucket_digest(digest);
                self.refresher.capture_discovered(digest, &remote);
            }
        }
        true
    }

    /// Test helper releasing `pack_key` from `pending_reconcile_packs` when no conflict quarantine
    /// is active on `pack_key`.
    #[cfg(test)]
    pub(crate) fn clear_pending_reconcile(&self, pack_key: &str) {
        let mut pending = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        if !quarantined.keys.contains_key(pack_key) {
            pending.remove(pack_key);
        }
    }

    /// Whether `pack_key` was retired as a missing (`404 NotFound`) or corrupt bucket pack
    /// (review 563 #3623).
    pub(crate) fn is_pack_retired(&self, pack_key: &str) -> bool {
        self.retired_packs.lock().unwrap().peek(&Arc::<str>::from(pack_key)).is_some()
    }

    /// Whether `pack_key` is currently retired specifically as missing (`404 NotFound`, non-corrupt)
    /// (board 16551, review 787 #4686).
    fn is_pack_not_found_retired(&self, pack_key: &str) -> bool {
        self.retired_packs
            .lock()
            .unwrap()
            .peek(&Arc::<str>::from(pack_key))
            .is_some_and(|info| !info.corrupt_object)
    }

    fn pending_alternate_lookup_gen(&self) -> u64 {
        self.pending_alternate_lookup.lock().unwrap().next_gen
    }

    fn mark_pending_alternate_lookup(&self, digests: impl IntoIterator<Item = Digest>) {
        let mut iter = digests.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let mut pending = self.pending_alternate_lookup.lock().unwrap();
        pending.next_gen = pending.next_gen.saturating_add(1);
        let mark_gen = pending.next_gen;
        for digest in iter {
            pending.digests.insert(digest, mark_gen);
        }
    }

    fn clear_pending_alternate_lookup(&self, digest: &Digest) {
        self.pending_alternate_lookup.lock().unwrap().digests.remove(digest);
    }

    fn clear_pending_alternate_lookup_if_before(&self, digest: &Digest, before_gen: u64) {
        let mut pending = self.pending_alternate_lookup.lock().unwrap();
        if pending.digests.peek(digest).is_some_and(|&mark_gen| mark_gen <= before_gen) {
            pending.digests.remove(digest);
        }
    }

    fn pending_alternate_lookup_overflowed(&self) -> bool {
        self.pending_alternate_lookup.lock().unwrap().digests.evictions() > 0
    }

    fn needs_alternate_lookup(&self, digest: &Digest) -> bool {
        self.pending_alternate_lookup.lock().unwrap().digests.peek(digest).is_some()
            || self.refresher.has_evicted_progress_for(digest)
    }

    /// Collects pack keys referenced by unverified manifest-only `entry.remote` coordinates for
    /// `digests` (excluding retired, pending-reconcile, and conflict-quarantined packs) (board
    /// 16446, review 787 #4690, review 790 #4717).
    pub(crate) fn unverified_manifest_pack_keys_for(&self, digests: &[Digest]) -> Vec<Arc<str>> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for digest in digests {
            if let Some(entry) = index.peek(&digest.sha)
                && !entry.remote_verified
                && entry.size == digest.size
                && let Some(remote) = entry.live_remote(&retired_packs)
                && !pending_reconcile.contains(&remote.key)
                && !quarantined.keys.contains_key(remote.key.as_ref())
                && seen.insert(Arc::clone(&remote.key))
            {
                out.push(Arc::clone(&remote.key));
            }
        }
        out
    }

    /// Collects pack keys referenced by unverified manifest-only `entry.remote` coordinates for
    /// `digests` and verifies each against its live bucket object within `REFRESH_WAIT` (board
    /// 16446, review 787 #4690, review 790 #4717).
    pub(crate) async fn verify_unverified_manifest_packs(
        &self,
        digests: &[Digest],
    ) -> Result<(), String> {
        let keys = self.unverified_manifest_pack_keys_for(digests);
        if keys.is_empty() {
            return Ok(());
        }
        let (_, err) = remote::verify_manifest_packs_within(self, keys, remote::REFRESH_WAIT).await;
        match err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Monotonic counter incremented whenever a pack is retired as missing (`404 NotFound`), so
    /// `read_unlisted_packs` invalidates cached `pack_day_digests` and re-checks restored packs
    /// even when they reappear with the same size and ETag (review 769 #4620).
    pub(crate) fn not_found_retire_gen(&self) -> u64 {
        self.not_found_retire_gen.load(Ordering::Acquire)
    }

    /// Snapshot of pack keys retired due to `404 NotFound` (non-corrupt) that are not currently
    /// pending startup reconciliation or conflict-quarantined, so `poll_recent_packs` can directly
    /// probe restored historical packs outside the today/yesterday listing window without
    /// re-listing old day directories (review 776 #4634).
    pub(crate) fn not_found_retired_pack_keys(&self) -> Vec<Arc<str>> {
        let retired_packs = self.retired_packs.lock().unwrap();
        if retired_packs.is_empty() {
            return Vec::new();
        }
        let pending = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        retired_packs
            .keys()
            .filter(|key| {
                retired_packs.peek(key).is_some_and(|info| !info.corrupt_object)
                    && !pending.contains(*key)
                    && !quarantined.keys.contains_key(key.as_ref())
            })
            .cloned()
            .collect()
    }

    /// Whether `pack_key` is retired and a valid live read with `meta_hash` proves it was either
    /// recreated after a `404 NotFound` retirement or repaired in place after a corrupt-object
    /// retirement (even after `Known::packs` eviction or on weak backends lacking ETags; review
    /// 724 #4463, review 765).
    pub(crate) fn is_repaired_retired_pack(&self, pack_key: &str, meta_hash: Option<u64>) -> bool {
        self.retired_packs.lock().unwrap().peek(&Arc::<str>::from(pack_key)).is_some_and(
            |retired| {
                !retired.corrupt_object
                    || retired.meta_hash.is_none()
                    || meta_hash != retired.meta_hash
            },
        )
    }

    /// Records a whole pack key proved absent (`404 NotFound`) in the bucket so a missing pack
    /// with tens of thousands of entries consumes one retirement slot instead of overflowing
    /// `retired`, and strips sibling outputs referencing `pack_key` from pending/waiting actions
    /// under strict `index -> retired_packs -> replaced_packs -> pending_reconcile_packs ->
    /// progress` lock order (review 563 #3623, review 564 #3628).
    pub(crate) fn retire_pack(&self, pack_key: &Arc<str>) {
        let _ = self.retire_pack_if_current(pack_key, u64::MAX);
    }

    /// Generation-checked variant of [`Self::retire_pack`]: refuses to apply a retirement
    /// superseded by a newer quarantine, replacement, or retirement after `seen_gen` — even if
    /// that quarantine has already resolved — and advances `conflict_quarantined_packs.next_gen`
    /// on commit so any concurrent confirmation or stale read is rejected (review 645 #4048,
    /// board 16235 / review 648 #4054, board 16236 / review 648 #4055).
    pub(crate) fn retire_pack_if_current(&self, pack_key: &Arc<str>, seen_gen: u64) -> bool {
        self.retire_pack_if_current_with(pack_key, seen_gen, RetiredPack::NOT_FOUND)
    }

    /// Like [`Self::retire_pack_if_current`], recording that `pack_key` was retired because of a
    /// corrupt bucket object (with optional `meta_hash`) so a subsequent repair can unmask it even
    /// after `Known::packs` eviction or on weak backends (review 724 #4463).
    pub(crate) fn retire_corrupt_pack_if_current(
        &self,
        pack_key: &Arc<str>,
        seen_gen: u64,
        meta_hash: Option<u64>,
    ) -> bool {
        self.retire_pack_if_current_with(pack_key, seen_gen, RetiredPack::corrupt(meta_hash))
    }

    fn retire_pack_if_current_with(
        &self,
        pack_key: &Arc<str>,
        seen_gen: u64,
        info: RetiredPack,
    ) -> bool {
        bucket_cell::buggify::probe("cas_retire_pack");
        {
            let index = self.index.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced_packs = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.pack_gen(pack_key.as_ref()) > seen_gen
                || quarantined.keys.get(pack_key.as_ref()).is_some_and(|&q_gen| q_gen > seen_gen)
            {
                return false;
            }
            let affected: Vec<Digest> = index
                .shas_for_pack(pack_key)
                .into_iter()
                .filter_map(|sha| {
                    index
                        .peek(&sha)
                        .and_then(|entry| entry.remote.as_ref())
                        .filter(|r| r.key == *pack_key)
                        .map(|r| Digest { sha, size: r.stored.raw_len })
                })
                .collect();
            retired_packs.insert(Arc::clone(pack_key), info);
            replaced_packs.remove(pack_key);
            pending.remove(pack_key.as_ref());
            quarantined.keys.remove(pack_key.as_ref());
            quarantined.bump_pack(pack_key);
            self.uploads.retire_pack(pack_key);
            if !info.corrupt_object {
                self.not_found_retire_gen.fetch_add(1, Ordering::Release);
            }
            self.mark_pending_alternate_lookup(affected);
        }
        self.refresher.uncertify_pack(pack_key);
        true
    }

    /// Quarantines `pack_key` immediately when a manifest table-fingerprint conflict is observed
    /// (BEFORE awaiting live bucket verification): atomically inserts `pack_key` into both
    /// `pending_reconcile_packs` and `conflict_quarantined_packs` with a fresh monotonic
    /// generation under strict `index -> retired_packs -> replaced_packs ->
    /// pending_reconcile_packs -> conflict_quarantined_packs -> progress` lock order, strips
    /// cached `entry.remote` and `entry.hinted` coordinates pointing at `pack_key` (without
    /// permanently inserting them into `retired`), and strips queued/waiting action outputs
    /// referencing `pack_key` (board 16174, review 626 #3957, review 645 #4047/#4048).
    pub(crate) fn quarantine_pack(&self, pack_key: &Arc<str>) -> u64 {
        let mut index = self.index.lock().unwrap();
        let _retired_packs = self.retired_packs.lock().unwrap();
        let _replaced_packs = self.replaced_packs.lock().unwrap();
        let q_gen = {
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            let q_gen = quarantined.bump_pack(pack_key);
            pending.insert(Arc::clone(pack_key));
            quarantined.keys.insert(Arc::clone(pack_key), q_gen);
            q_gen
        };
        let affected = index.shas_for_pack(pack_key);
        let mut stripped: Vec<Digest> = Vec::new();
        for sha in affected {
            index.edit(&sha, |entry| {
                if let Some(old) = entry.take_remote_if(|r| r.key == *pack_key) {
                    stripped.push(Digest { sha, size: old.stored.raw_len });
                }
                entry.hinted.take_if(|r| r.key == *pack_key);
            });
        }
        self.uploads.retire_pack(pack_key);
        // Preserve duplicate-pack recovery eligibility atomically under `index` before
        // releasing the lock so a concurrent GET confirmation cannot erase this marker
        // (review 790 #4715, board 16607).
        self.mark_pending_alternate_lookup(stripped);
        q_gen
    }

    /// Invalidates cached remote or hinted coordinates pointing at `pack_key` whose `(sha, stored)`
    /// does not appear in `replacement`, records the replacement's allowed coordinate set (or a
    /// compact `RejectAll` marker when `replacement` exceeds the exact-entry budget) in
    /// `replaced_packs` so cleared hints or evicted digests from stale manifests/action wrappers
    /// can never be re-learned, and keeps `pack_key` unblacklisted so `replacement` stays
    /// discoverable (board 16140, review 615 #3863, review 620 #3911, review 622 #3922, board
    /// 16175 / review 626 #3958). Does NOT clear a whole-pack retirement in `retired_packs`; only
    /// generation-checked live bucket pack reads ([`Self::replace_pack_entries_if_current`]) have
    /// authority to un-retire a pack (review 652 #4080).
    #[cfg(test)]
    pub(crate) fn replace_pack_entries(&self, pack_key: &Arc<str>, replacement: &format::Table) {
        let _ = self.replace_pack_entries_inner(pack_key, replacement, u64::MAX, false);
    }

    /// Manifest-driven variant of [`Self::replace_pack_entries`]: atomically checks that
    /// `pack_key` is neither actively conflict-quarantined nor already whole-pack retired before
    /// clearing `pending_reconcile_packs` and installing `replacement` (review 652 #4080).
    fn replace_pack_entries_from_manifest(&self, pack_key: &Arc<str>, replacement: &format::Table) {
        let _ = self.replace_pack_entries_inner(pack_key, replacement, u64::MAX, false);
    }

    /// Generation-checked variant of [`Self::replace_pack_entries`] for live bucket pack suffix
    /// reads: if any quarantine, replacement, or pack retirement advanced
    /// `conflict_quarantined_packs.next_gen` past `seen_gen` (even after a newer quarantine
    /// already resolved), leaves current state intact without installing `replacement` and returns
    /// `false` (review 645 #4048, board 16235 / review 648 #4054).
    pub(crate) fn replace_pack_entries_if_current(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        seen_gen: u64,
    ) -> bool {
        self.replace_pack_entries_inner(pack_key, replacement, seen_gen, true).is_some()
    }

    /// Like [`Self::replace_pack_entries_if_current`], returning the exact new quarantine
    /// generation installed by this replacement so live-suffix callers can preserve provenance
    /// (review 719 #4435).
    pub(crate) fn replace_pack_entries_if_current_gen(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        seen_gen: u64,
    ) -> Option<u64> {
        self.replace_pack_entries_inner(pack_key, replacement, seen_gen, true)
    }

    fn replace_pack_entries_inner(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        seen_gen: u64,
        live_pack_verified: bool,
    ) -> Option<u64> {
        let mut discovered: Vec<(Digest, Remote)> = Vec::new();
        let mut stripped: Vec<Digest> = Vec::new();
        let (installed_exact, installed_gen) = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if live_pack_verified {
                if quarantined.pack_gen(pack_key.as_ref()) > seen_gen
                    || quarantined
                        .keys
                        .get(pack_key.as_ref())
                        .is_some_and(|&q_gen| q_gen > seen_gen)
                {
                    return None;
                }
            } else {
                // An unverified manifest must never clear an active conflict quarantine or undo a
                // whole-pack retirement recorded by a 404 (review 652 #4080).
                if quarantined.keys.contains_key(pack_key.as_ref()) {
                    return None;
                }
                if retired_packs.peek(pack_key).is_some() {
                    pending.remove(pack_key.as_ref());
                    return None;
                }
            }
            let res = self.apply_replacement_locked(
                pack_key,
                replacement,
                live_pack_verified,
                &mut index,
                &mut retired,
                &mut retired_packs,
                &mut replaced,
                &mut pending,
                &mut quarantined,
                &mut discovered,
                &mut stripped,
            );
            self.mark_pending_alternate_lookup(stripped);
            res
        };
        if installed_exact {
            for (digest, remote) in discovered {
                self.refresher.note_bucket_digest(digest);
                if live_pack_verified {
                    self.refresher.capture_discovered(digest, &remote);
                }
            }
        } else {
            // Keep the Bloom filter aware of valid blobs in a large `RejectAll` replacement pack
            // so `GetBlob` can still recover them from the live pack suffix via `lookup_evicted`
            // without trusting stale manifests/wrappers (review 623 #3929).
            for &(sha, stored) in &replacement.entries {
                self.refresher.note_bucket_digest(Digest { sha, size: stored.raw_len });
            }
        }
        Some(installed_gen)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_replacement_locked(
        &self,
        pack_key: &Arc<str>,
        replacement: &format::Table,
        live_pack_verified: bool,
        index: &mut DigestIndex,
        retired: &mut Bounded<(Sha, Remote), RetireReason>,
        retired_packs: &mut RetiredPacks,
        replaced: &mut ReplacedPacks,
        pending: &mut HashSet<Arc<str>>,
        quarantined: &mut ConflictQuarantine,
        discovered: &mut Vec<(Digest, Remote)>,
        stripped: &mut Vec<Digest>,
    ) -> (bool, u64) {
        let installed_exact = replaced.insert(Arc::clone(pack_key), replacement);
        if live_pack_verified {
            retired_packs.remove(pack_key);
            quarantined.keys.remove(pack_key.as_ref());
        }
        pending.remove(pack_key.as_ref());
        let installed_gen = quarantined.bump_pack(pack_key);
        let stale_shas = index.shas_for_pack(pack_key);
        for sha in stale_shas {
            let mut stripped_digest: Option<Digest> = None;
            index.edit(&sha, |entry| {
                if let Some(old) =
                    entry.take_remote_if(|r| r.key == *pack_key && replaced.rejects(sha, r))
                {
                    stripped_digest = Some(Digest { sha, size: old.stored.raw_len });
                    // Record membership invalidation as `RetireReason::Replaced` (never downgrading a
                    // `PayloadCorrupt` record) when `installed_exact` proved `(sha, old)` absent from
                    // `replacement`: stale manifests stay blocked even if `replaced_packs` evicts
                    // `pack_key`, while a later live verified pack restoring `(sha, old)` can
                    // supersede it (board 16175 / review 626 #3958, review 661 #4157).
                    if installed_exact {
                        if !entry.is_retired_corrupt(&old)
                            && retired.peek(&(sha, old.clone()))
                                != Some(&RetireReason::PayloadCorrupt)
                        {
                            retired.insert((sha, old.clone()), RetireReason::Replaced);
                        }
                        entry.retire_coord(old, RetireReason::Replaced);
                    }
                }
                if let Some(old_hint) =
                    entry.hinted.take_if(|r| r.key == *pack_key && replaced.rejects(sha, r))
                {
                    if installed_exact
                        && !entry.is_retired_corrupt(&old_hint)
                        && retired.peek(&(sha, old_hint.clone()))
                            != Some(&RetireReason::PayloadCorrupt)
                    {
                        retired.insert((sha, old_hint), RetireReason::Replaced);
                    }
                }
            });
            if let Some(digest) = stripped_digest {
                stripped.push(digest);
            }
        }
        self.uploads.retire_pack(pack_key);
        if installed_exact {
            discovered.reserve(replacement.entries.len());
            for &(sha, stored) in &replacement.entries {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                match retired.peek(&(sha, remote.clone())).copied() {
                    Some(RetireReason::PayloadCorrupt) => continue,
                    Some(RetireReason::Replaced) if !live_pack_verified => continue,
                    Some(RetireReason::Replaced) | None => {}
                }
                let mut accepted = false;
                index.update(sha, |entry| {
                    if !entry.sized(remote.stored.raw_len, retired_packs) {
                        return;
                    }
                    if live_pack_verified {
                        if entry.is_retired_corrupt(&remote) {
                            return;
                        }
                        entry.clear_replaced_retirement(&remote);
                    } else if entry.is_retired_coord(&remote) {
                        return;
                    }
                    if entry.hinted.as_ref() == Some(&remote) {
                        entry.hinted = None;
                    }
                    entry.set_remote(remote.clone(), live_pack_verified);
                    accepted = true;
                });
                if accepted {
                    if live_pack_verified {
                        retired.remove(&(sha, remote.clone()));
                        // Only attach coordinates to waiting actions when backed by live bucket
                        // verification, never from unverified manifest replacements (review 790
                        // #4712).
                        self.uploads.confirm_output(&sha, &remote);
                    }
                    discovered.push((Digest { sha, size: stored.raw_len }, remote.clone()));
                }
            }
            index.set_pack_fingerprint(pack_key, remote::table_fingerprint(replacement));
        } else if live_pack_verified {
            // A generation-checked verified `RejectAll` table cannot populate `index` (keeping
            // unverified metadata blocked), but must clear earlier `RetireReason::Replaced`
            // entries for coordinates restored in the live pack so `lookup_evicted` Phase 2
            // (`is_retired_pack_direct`) can recover them while preserving `PayloadCorrupt`
            // (board 16272, review 669 #4204).
            Self::clear_replaced_retirements_locked(pack_key, &replacement.entries, index, retired);
        }
        (installed_exact, installed_gen)
    }

    /// Clears `RetireReason::Replaced` markers in `retired` and `index` for coordinates verified
    /// present in a live `RejectAll` pack table, while never clearing `RetireReason::PayloadCorrupt`
    /// or indexing coordinates into `entry.remote` (board 16272, review 669 #4204).
    fn clear_replaced_retirements_locked(
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        index: &mut DigestIndex,
        retired: &mut Bounded<(Sha, Remote), RetireReason>,
    ) {
        for &(sha, stored) in entries {
            let remote = Remote { key: Arc::clone(pack_key), stored };
            if retired.peek(&(sha, remote.clone())) == Some(&RetireReason::PayloadCorrupt) {
                continue;
            }
            let mut skipped_corrupt = false;
            index.edit(&sha, |entry| {
                if entry.is_retired_corrupt(&remote) {
                    skipped_corrupt = true;
                    return;
                }
                entry.clear_replaced_retirement(&remote);
            });
            if skipped_corrupt {
                continue;
            }
            if retired.peek(&(sha, remote.clone())) == Some(&RetireReason::Replaced) {
                retired.remove(&(sha, remote));
            }
        }
    }

    pub(crate) fn forget_local_pack(&self, pack: &Arc<store::Pack>) {
        self.forget_local(std::slice::from_ref(pack));
    }

    /// Whether any bounded retirement/replacement cache has evicted an older invalidation,
    /// requiring conservative bucket revalidation of manifest coordinates recovered after index
    /// eviction (review 563 #3623, board 16140 / review 620 #3911).
    fn retirement_overflowed(&self) -> bool {
        self.retired.lock().unwrap().evictions() > 0
            || self.retired_packs.lock().unwrap().evictions() > 0
            || self.replaced_packs.lock().unwrap().evictions() > 0
    }

    /// Notes that the blob `sha` is in the bucket at `remote`, as the bucket says: a manifest, a
    /// pack's table, an action's wrapper. Not a place a read found it isn't at since (review 509
    /// finding 3224, review 562 #3607), nor one of a length other than what this host knows
    /// (finding 3225), nor a stale coordinate of a replaced pack or a pending recovered `.up` pack
    /// (board 16140, review 620 #3910/#3911).
    pub(crate) fn learn_remote(&self, sha: Sha, remote: Remote) {
        self.learn_remote_with(sha, remote, true);
    }

    /// Like [`Self::learn_remote`], preserving whether `remote` was live-verified against the
    /// bucket (`live_verified == true`) or came only from a manifest/unverified recovered `.up`
    /// pack (`live_verified == false`; board 16446, review 787 #4691).
    pub(crate) fn learn_remote_with(&self, sha: Sha, remote: Remote, live_verified: bool) {
        let digest = Digest { sha, size: remote.stored.raw_len };
        let mut accepted = false;
        {
            let mut index = self.index.lock().unwrap();
            let retired = self.retired.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let replaced_packs = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            if retired.peek(&(sha, remote.clone())).is_some()
                || retired_packs.peek(&remote.key).is_some()
                || replaced_packs.rejects(sha, &remote)
                || pending_reconcile.contains(&remote.key)
            {
                return;
            }
            index.update(sha, |entry| {
                if entry.is_retired_coord(&remote)
                    || !entry.sized(remote.stored.raw_len, &retired_packs)
                {
                    return;
                }
                if entry.hinted.as_ref() == Some(&remote) {
                    entry.hinted = None;
                }
                entry.set_remote(remote.clone(), live_verified);
                accepted = true;
            });
        }
        if accepted {
            self.refresher.note_bucket_digest(digest);
            if live_verified {
                // Only capture accepted, live-verified coordinates into `evicted_progress` so
                // rejected stale refresh metadata or manifest-only recovered `.up` packs can never
                // bypass Phase 1 live verification (review 567 #3646, board 16446, review 787
                // #4691).
                self.refresher.capture_discovered(digest, &remote);
            }
        }
    }

    /// Captures the global mutation generation BEFORE `put_pack` begins so a concurrent post-PUT
    /// 404, corruption retirement, quarantine, or replacement cannot be silently erased by delayed
    /// upload confirmation, while unrelated uploads evicting older map entries (`<= started_gen`)
    /// never trigger spurious retries (review 685 #4304, review 688 #4313, board 16309).
    pub(crate) fn pack_upload_fence(&self) -> UploadFence {
        UploadFence { started_gen: self.quarantine_gen() }
    }

    /// Read-only pre-check of [`UploadFence`] used inside `upload()` after `put_pack` (and any
    /// inline manifest write) to detect intervening retirements or replacements immediately before
    /// returning to the uploader loop (board 16309).
    pub(crate) fn check_upload_fence(
        &self,
        pack_key: &str,
        entries: &[(Sha, format::Stored)],
        fence: UploadFence,
    ) -> ConfirmUpload {
        let key: Arc<str> = Arc::from(pack_key);
        let replaced = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        Self::upload_fence_status(&replaced, &pending_reconcile, &quarantined, &key, entries, fence)
    }

    fn upload_fence_status(
        replaced: &ReplacedPacks,
        pending_reconcile: &HashSet<Arc<str>>,
        quarantined: &ConflictQuarantine,
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        fence: UploadFence,
    ) -> ConfirmUpload {
        if replaced.is_reject_all(pack_key)
            || entries.iter().any(|&(sha, stored)| {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                replaced.rejects(sha, &remote)
            })
        {
            return ConfirmUpload::Repack;
        }
        if pending_reconcile.contains(pack_key.as_ref())
            || quarantined.keys.contains_key(pack_key.as_ref())
            || quarantined.pack_gen(pack_key) > fence.started_gen
        {
            return ConfirmUpload::Retry;
        }
        for &(sha, stored) in entries {
            let remote = Remote { key: Arc::clone(pack_key), stored };
            if quarantined.coord_gen(sha, &remote) > fence.started_gen {
                return ConfirmUpload::Retry;
            }
        }
        ConfirmUpload::Confirmed(fence.started_gen)
    }

    /// Atomically publishes every entry of a pack this host just uploaded to the bucket under one
    /// lock acquisition and a single pack-epoch bump (`quarantined.bump_pack`), fenced against
    /// `fence` captured before `put_pack`, and performs the in-memory `store.mark_manifested` (for
    /// inline-manifested packs) or `store.in_bucket` transition BEFORE releasing the metadata locks
    /// so no post-confirm 404 can race between confirmation and marking the pack evictable (review
    /// 680 #4290, review 683 #4302, review 685 #4304, review 688 #4311/#4313, board 16309).
    pub(crate) fn try_confirm_uploaded_pack(
        &self,
        pack_key: &Arc<str>,
        pack: Option<&Arc<store::Pack>>,
        entries: &[(Sha, format::Stored)],
        fence: UploadFence,
        manifested: bool,
    ) -> ConfirmUpload {
        let confirmed_gen = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let replaced = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            let status = Self::upload_fence_status(
                &replaced,
                &pending_reconcile,
                &quarantined,
                pack_key,
                entries,
                fence,
            );
            if !matches!(status, ConfirmUpload::Confirmed(_)) {
                return status;
            }
            retired_packs.remove(pack_key);
            let confirmed_gen = quarantined.bump_pack(pack_key);
            for &(sha, stored) in entries {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                retired.remove(&(sha, remote.clone()));
                index.update(sha, |entry| {
                    if entry.is_retired_coord(&remote) {
                        entry.retired = None;
                    }
                    entry.size = stored.raw_len;
                    if entry.hinted.as_ref() == Some(&remote) {
                        entry.hinted = None;
                    }
                    entry.set_remote(remote.clone(), true);
                });
                self.uploads.confirm_output(&sha, &remote);
            }
            index.set_pack_fingerprint(pack_key, remote::table_fingerprint_entries(entries));
            if let Some(pack) = pack {
                pack.mark_remote_verified();
                if manifested {
                    self.store.mark_manifested(pack);
                } else {
                    self.store.in_bucket(pack);
                }
            }
            confirmed_gen
        };
        for &(sha, stored) in entries {
            let digest = Digest { sha, size: stored.raw_len };
            let remote = Remote { key: Arc::clone(pack_key), stored };
            self.refresher.note_bucket_digest(digest);
            self.refresher.capture_discovered(digest, &remote);
        }
        ConfirmUpload::Confirmed(confirmed_gen)
    }

    /// Checks whether a previously confirmed `LocalUpload` pack is still unretired and unreplaced
    /// at `confirmed_gen` before listing it in a batched manifest (review 688 #4311).
    pub(crate) fn check_local_upload_current(
        &self,
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        confirmed_gen: u64,
    ) -> ConfirmUpload {
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        Self::local_upload_manifest_status(
            &retired_packs,
            &replaced,
            &pending_reconcile,
            &quarantined,
            pack_key,
            entries,
            confirmed_gen,
        )
    }

    /// Atomically marks a batched-manifested `LocalUpload` pack evictable in memory under the CAS
    /// metadata locks ONLY if no 404, corruption retirement, quarantine, or replacement occurred
    /// since `confirmed_gen` (review 688 #4311). If a conflict occurred, leaves the local `.pack`
    /// file non-evictable so the caller re-uploads or repacks it.
    pub(crate) fn try_manifest_uploaded_pack(
        &self,
        pack_key: &Arc<str>,
        pack: &Arc<store::Pack>,
        entries: &[(Sha, format::Stored)],
        confirmed_gen: u64,
    ) -> ConfirmUpload {
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let quarantined = self.conflict_quarantined_packs.lock().unwrap();
        let status = Self::local_upload_manifest_status(
            &retired_packs,
            &replaced,
            &pending_reconcile,
            &quarantined,
            pack_key,
            entries,
            confirmed_gen,
        );
        if matches!(status, ConfirmUpload::Confirmed(_)) {
            self.store.mark_manifested(pack);
        }
        status
    }

    fn local_upload_manifest_status(
        retired_packs: &RetiredPacks,
        replaced: &ReplacedPacks,
        pending_reconcile: &HashSet<Arc<str>>,
        quarantined: &ConflictQuarantine,
        pack_key: &Arc<str>,
        entries: &[(Sha, format::Stored)],
        confirmed_gen: u64,
    ) -> ConfirmUpload {
        if replaced.is_reject_all(pack_key)
            || entries.iter().any(|&(sha, stored)| {
                let remote = Remote { key: Arc::clone(pack_key), stored };
                replaced.rejects(sha, &remote)
            })
        {
            return ConfirmUpload::Repack;
        }
        if retired_packs.peek(pack_key).is_some()
            || pending_reconcile.contains(pack_key.as_ref())
            || quarantined.keys.contains_key(pack_key.as_ref())
            || quarantined.pack_gen(pack_key) > confirmed_gen
        {
            return ConfirmUpload::Retry;
        }
        for &(sha, stored) in entries {
            let remote = Remote { key: Arc::clone(pack_key), stored };
            if quarantined.coord_gen(sha, &remote) > confirmed_gen {
                return ConfirmUpload::Retry;
            }
        }
        ConfirmUpload::Confirmed(confirmed_gen)
    }

    /// Notes that the blob `sha` is in the bucket at `remote`, as a read of it there, checked, or
    /// this host's upload of it, says, and directly attaches it to any queued/pending action
    /// output waiting on `sha` so small `index_entries` cannot lose post-admission uploads
    /// (review 563 #3620). Never promotes a key still in `pending_reconcile_packs` or overrides a
    /// `replaced_packs` invalidation so delayed range reads from a pre-replacement generation
    /// cannot restore stale coordinates or erase the replacement allowlist (board 16140, review
    /// 622 #3921).
    #[cfg(test)]
    pub(crate) fn confirm_remote(&self, sha: Sha, remote: Remote) {
        let digest = Digest { sha, size: remote.stored.raw_len };
        {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let replaced = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if replaced.rejects(sha, &remote) || pending_reconcile.contains(&remote.key) {
                return;
            }
            retired.remove(&(sha, remote.clone()));
            retired_packs.remove(&remote.key);
            index.update(sha, |entry| {
                if entry.is_retired_coord(&remote) {
                    entry.retired = None;
                }
                entry.size = remote.stored.raw_len;
                if entry.hinted.as_ref() == Some(&remote) {
                    entry.hinted = None;
                }
                entry.set_remote(remote.clone(), true);
            });
            // Advance this pack's fence epoch so a delayed 404 from before this upload completed
            // cannot retire the newly uploaded pack (review 680 #4290).
            quarantined.bump_pack(&remote.key);
            self.uploads.confirm_output(&sha, &remote);
        }
        self.refresher.note_bucket_digest(digest);
        self.refresher.capture_discovered(digest, &remote);
    }

    /// Attaches a manifest/pack-recovered bucket coordinate to any queued action waiting on `sha`
    /// unless `(sha, remote)` is retired, under strict `index -> retired -> retired_packs ->
    /// replaced_packs -> pending_reconcile_packs -> progress` lock order (review 563 #3620).
    pub(crate) fn attach_waiting_output(&self, sha: Sha, remote: Remote) {
        let _index = self.index.lock().unwrap();
        if self.is_retired(&sha, &remote) {
            return;
        }
        self.uploads.confirm_output(&sha, &remote);
    }

    /// Notes that a peer says the blob `sha` is in the bucket at `remote`.
    fn learn_hint(&self, sha: Sha, remote: Remote) {
        let mut index = self.index.lock().unwrap();
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        if retired.peek(&(sha, remote.clone())).is_some()
            || retired_packs.peek(&remote.key).is_some()
            || replaced_packs.rejects(sha, &remote)
            || pending_reconcile.contains(&remote.key)
        {
            return;
        }
        index.update(sha, |entry| {
            if entry.sized(remote.stored.raw_len, &retired_packs) {
                entry.hint(remote, &retired_packs);
            }
        });
    }

    /// Generation-checked variant of [`Self::confirm_remote`] for ordinary bucket range GETs
    /// (board 16259, review 652 #4081): refuses to mutate metadata if `remote.key` is currently
    /// conflict-quarantined, if any quarantine/replacement/retirement advanced
    /// `conflict_quarantined_packs.next_gen` past `seen_gen`, or if `remote.key` is already
    /// whole-pack retired in `retired_packs` (a single-blob GET must never unmask stale sibling
    /// entries). Returns whether metadata was updated; callers may still return already-verified
    /// payload bytes to the requesting reader.
    pub(crate) fn confirm_remote_if_current(
        &self,
        sha: Sha,
        remote: Remote,
        seen_gen: u64,
    ) -> ConfirmOutcome {
        let digest = Digest { sha, size: remote.stored.raw_len };
        let outcome = {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let replaced = self.replaced_packs.lock().unwrap();
            let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(remote.key.as_ref())
                || quarantined.pack_gen(remote.key.as_ref()) > seen_gen
                || quarantined.coord_gen(sha, &remote) > seen_gen
                || retired_packs.peek(&remote.key).is_some()
                || pending_reconcile.contains(&remote.key)
            {
                ConfirmOutcome { confirmed: false, verified_direct: false }
            } else if replaced.rejects(sha, &remote) {
                // `RejectAll` packs cannot be indexed or promoted from unverified hints, but a
                // live-suffix-discovered coordinate whose payload just passed SHA-256 at the
                // current generation (and is not coordinate-retired) stays valid for direct
                // verification (review 680 #4288).
                let verified_direct = !replaced.rejects_direct(sha, &remote)
                    && retired.peek(&(sha, remote.clone())).is_none()
                    && !index.peek(&sha).is_some_and(|entry| entry.is_retired_coord(&remote));
                ConfirmOutcome { confirmed: false, verified_direct }
            } else {
                let mut cleared_retirement = retired.remove(&(sha, remote.clone())).is_some();
                index.update(sha, |entry| {
                    if entry.is_retired_coord(&remote) {
                        entry.retired = None;
                        cleared_retirement = true;
                    }
                    entry.size = remote.stored.raw_len;
                    if entry.hinted.as_ref() == Some(&remote) {
                        entry.hinted = None;
                    }
                    entry.set_remote(remote.clone(), true);
                });
                if cleared_retirement {
                    // Advance this coordinate's fence epoch on a positive state transition
                    // clearing a prior retirement so a delayed earlier corrupt/416 read cannot
                    // undo this newer revalidation, without bumping on repeated reads of an
                    // unchanged live coordinate (review 680 #4290).
                    quarantined.bump_coord(sha, &remote);
                }
                self.uploads.confirm_output(&sha, &remote);
                // Clear `pending_alternate_lookup` atomically under the same `index`/quarantine
                // lock block as the positive index update so a concurrent `quarantine_pack`
                // cannot have its newer marker erased after lock release (board 16607).
                self.clear_pending_alternate_lookup(&digest);
                ConfirmOutcome { confirmed: true, verified_direct: true }
            }
        };
        if outcome.confirmed {
            self.refresher.note_bucket_digest(digest);
            self.refresher.capture_discovered(digest, &remote);
        }
        outcome
    }

    /// Generation-checked whole-pack + coordinate retirement for ordinary bucket range GET 404s
    /// (board 16259, review 652 #4081): refuses to retire a newer replacement or actively
    /// quarantined pack if `conflict_quarantined_packs.next_gen` advanced past `seen_gen`, and
    /// advances `next_gen` on commit so older in-flight GETs cannot undo the retirement.
    pub(crate) fn retire_pack_and_coord_if_current(
        &self,
        pack_key: &Arc<str>,
        sha: &Sha,
        remote: &Remote,
        seen_gen: u64,
    ) -> bool {
        bucket_cell::buggify::probe("cas_retire_pack");
        {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut retired_packs = self.retired_packs.lock().unwrap();
            let mut replaced_packs = self.replaced_packs.lock().unwrap();
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(pack_key.as_ref())
                || quarantined.pack_gen(pack_key.as_ref()) > seen_gen
            {
                return false;
            }
            let mut affected: Vec<Digest> = index
                .shas_for_pack(pack_key)
                .into_iter()
                .filter_map(|s| {
                    index
                        .peek(&s)
                        .and_then(|entry| entry.remote.as_ref())
                        .filter(|r| r.key == *pack_key)
                        .map(|r| Digest { sha: s, size: r.stored.raw_len })
                })
                .collect();
            affected.push(Digest { sha: *sha, size: remote.stored.raw_len });
            // A pack `404 NotFound` proves the pack object was absent, NOT that its payload was
            // corrupt: record `RetireReason::Replaced` (never downgrading an existing
            // `PayloadCorrupt`) so a later verified live pack restoration at `pack_key` can
            // unretire and re-index this coordinate while unverified manifests/hints stay blocked
            // (review 769 #4620).
            index.edit(sha, |entry| {
                if entry.remote.as_ref() == Some(remote) {
                    entry.clear_remote();
                }
                if entry.hinted.as_ref() == Some(remote) {
                    entry.hinted = None;
                }
                entry.retire_coord(remote.clone(), RetireReason::Replaced);
            });
            if retired.peek(&(*sha, remote.clone())) != Some(&RetireReason::PayloadCorrupt) {
                retired.insert((*sha, remote.clone()), RetireReason::Replaced);
            }
            retired_packs.insert(Arc::clone(pack_key), RetiredPack::NOT_FOUND);
            replaced_packs.remove(pack_key);
            pending.remove(pack_key.as_ref());
            quarantined.bump_pack(pack_key);
            self.uploads.retire_pack(pack_key);
            self.uploads.retire(sha, remote);
            self.not_found_retire_gen.fetch_add(1, Ordering::Release);
            self.mark_pending_alternate_lookup(affected);
        }
        self.refresher.uncertify_pack(pack_key);
        true
    }

    /// Generation-checked per-coordinate payload retirement for ordinary bucket range GET 416 /
    /// corruption failures (board 16259, review 652 #4081): refuses to mark a coordinate corrupt
    /// if `remote.key` is quarantined or either the pack or this specific coordinate was
    /// superseded after `seen_gen`, and advances ONLY this coordinate's epoch so sibling
    /// coordinates or a concurrent whole-pack 404 in the same pack are never masked (review 680
    /// #4289).
    pub(crate) fn retire_if_current(&self, sha: &Sha, remote: &Remote, seen_gen: u64) -> bool {
        {
            let mut index = self.index.lock().unwrap();
            let mut retired = self.retired.lock().unwrap();
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if quarantined.keys.contains_key(remote.key.as_ref())
                || quarantined.pack_gen(remote.key.as_ref()) > seen_gen
                || quarantined.coord_gen(*sha, remote) > seen_gen
            {
                return false;
            }
            index.edit(sha, |entry| {
                if entry.remote.as_ref() == Some(remote) {
                    entry.clear_remote();
                }
                if entry.hinted.as_ref() == Some(remote) {
                    entry.hinted = None;
                }
                entry.retire_coord(remote.clone(), RetireReason::PayloadCorrupt);
            });
            retired.insert((*sha, remote.clone()), RetireReason::PayloadCorrupt);
            quarantined.bump_coord(*sha, remote);
            self.uploads.retire(sha, remote);
            self.mark_pending_alternate_lookup(std::iter::once(Digest {
                sha: *sha,
                size: remote.stored.raw_len,
            }));
        }
        true
    }

    /// Forgets that the blob `sha` is in the bucket at `remote`: it isn't, or isn't the blob
    /// (review 501 finding 3162); noted so in both `index` and `retired` so that eviction cannot
    /// resurrect it from old manifests (review 509 finding 3224, review 562 #3607).
    #[cfg(test)]
    pub(crate) fn retire(&self, sha: &Sha, remote: &Remote) {
        {
            let mut index = self.index.lock().unwrap();
            index.edit(sha, |entry| {
                if entry.remote.as_ref() == Some(remote) {
                    entry.clear_remote();
                }
                if entry.hinted.as_ref() == Some(remote) {
                    entry.hinted = None;
                }
                entry.retire_coord(remote.clone(), RetireReason::PayloadCorrupt);
            });
            self.retired
                .lock()
                .unwrap()
                .insert((*sha, remote.clone()), RetireReason::PayloadCorrupt);
            let mut quarantined = self.conflict_quarantined_packs.lock().unwrap();
            quarantined.bump_coord(*sha, remote);
            // Hold `index` across `uploads.retire` so clearing `index`/`retired` and invalidating
            // waiting / in-flight action admissions happen atomically under strict
            // `index` -> `retired` -> `conflict_quarantined_packs` -> `progress` lock order (review
            // 527 finding 3395, board 15996, board 16259).
            self.uploads.retire(sha, remote);
            self.mark_pending_alternate_lookup(std::iter::once(Digest {
                sha: *sha,
                size: remote.stored.raw_len,
            }));
        }
    }

    /// Forgets that `holder` holds the blob `sha`: it said it doesn't.
    fn forget_holder(&self, sha: &Sha, holder: &str) {
        let mut index = self.index.lock().unwrap();
        index.edit(sha, |entry| {
            entry.holders.retain(|known| **known != *holder);
        });
    }

    /// Forgets the blobs of `packs`, given back or dropped, as on this host's disk.
    fn forget_local(&self, packs: &[Arc<store::Pack>]) {
        let mut index = self.index.lock().unwrap();
        for pack in packs {
            for (sha, _) in pack.entries() {
                index.edit(&sha, |entry| {
                    if entry.local.is_some_and(|local| local.pack == pack.id) {
                        entry.local = None;
                    }
                });
            }
        }
    }

    /// Forgets that the blob `sha` is on this host's disk at `(pack, stored)`: it isn't the blob
    /// there. Acquires `self.index` BEFORE marking `(pack, sha, stored)` corrupt in `self.store`
    /// (`index -> store.packs -> pack.corrupt`) so concurrent `lookup_local_batch` + `Cas::place`
    /// snapshots can never reinstall the corrupt placement while `Pack.entries` stays intact for
    /// `upload::check` `DATA_LOSS` reporting AND a repair `PutBlob` appended at a fresh offset in
    /// the same open pack remains visible (review 562 #3606, review 563 #3617/#3618, review 564
    /// #3631).
    fn forget_placed(&self, sha: &Sha, pack: store::PackId, stored: Stored) {
        let mut index = self.index.lock().unwrap();
        self.store.forget_entry(pack, sha, stored);
        index.edit(sha, |entry| {
            if entry.local.is_some_and(|local| local.pack == pack && local.stored == stored) {
                entry.local = None;
            }
        });
    }

    /// Whether this CAS stores its packs on `disk`.
    pub(crate) fn uses_disk(&self, disk: &Arc<HostDisk>) -> bool {
        Arc::ptr_eq(self.store.disk(), disk)
    }

    /// Triggers background eviction of evictable CAS packs (and seals any open `.copen` cache
    /// pack) to bring total CAS bytes within `disk_bytes.min(spare_for_cas())` (review 571 #3674).
    pub(crate) fn trim_disk(&self) {
        self.evict_soon(self.settings.disk_bytes);
    }

    /// Marks recovered `.up` pack `key` as confirmed present in a durable bucket manifest during
    /// startup `bootstrap`, verifying the manifest's `remote_table` matches the local `.up`
    /// pack's entries before marking the local pack verified and evictable. If the local `.up`
    /// pack has a corrupt table or different entries (a replacement pack lives at `key`), discards
    /// the stale local `.up` pack without marking it verified so evicted-index lookups can never
    /// resurrect false remote coordinates (board 16051, review 595 #3765/#3768, review 612 #3860).
    pub(crate) fn mark_up_manifested(&self, key: &str, remote_table: &format::Table) {
        if *self.up_reconciled.borrow() {
            return;
        }
        let (removed, now_empty) = {
            let mut unverified = self.unverified_up.lock().unwrap();
            let removed = unverified.remove(key);
            (removed, unverified.is_empty())
        };
        if let Some(pack) = removed {
            if pack.has_corrupt_local_table() || pack.entries() != remote_table.entries {
                log::warn!(
                    "cladefsd: CAS: manifest for {key} does not match recovered local .up table: \
                     discarding stale local .up pack"
                );
                let key_arc: Arc<str> = Arc::from(key);
                self.replace_pack_entries_from_manifest(&key_arc, remote_table);
                local_cell::upload::blocking(|| {
                    let _unlink = self.unlink_lock.lock().unwrap();
                    self.store.discard(&pack);
                    self.forget_local(std::slice::from_ref(&pack));
                });
            } else {
                let allow_local = {
                    let retired_packs = self.retired_packs.lock().unwrap();
                    let mut pending = self.pending_reconcile_packs.lock().unwrap();
                    let quarantined = self.conflict_quarantined_packs.lock().unwrap();
                    let is_quarantined = quarantined.keys.contains_key(key);
                    if !is_quarantined {
                        pending.remove(key);
                    }
                    !is_quarantined && retired_packs.peek(&Arc::<str>::from(key)).is_none()
                };
                // File is already named `.up`; `manifested` flips it out of `pending_manifest` into
                // `evictable` without any filesystem rename, and only now do we index its local
                // copy (review 622 #3924).
                let _ = self.store.manifested(&pack);
                if allow_local {
                    self.learn_pack(&pack);
                }
                self.evict_soon(self.settings.disk_bytes);
            }
            if now_empty {
                self.mark_up_reconciled();
            }
        }
    }

    /// Snapshot of recovered `.up` packs still not observed in any bucket manifest (board 16051).
    pub(crate) fn unverified_up_packs(&self) -> Vec<(Arc<str>, Arc<store::Pack>)> {
        self.unverified_up
            .lock()
            .unwrap()
            .iter()
            .map(|(k, p)| (Arc::clone(k), Arc::clone(p)))
            .collect()
    }

    /// Discards a recovered `.up` pack whose bucket object is missing (`404`), corrupt, or
    /// replaced with different content/size so subsequent `FindMissingBlobs` / `PutBlob` /
    /// `PutActionResult` treat its blobs as absent locally and write durably. Only adds `key` to
    /// `retired_packs` when `retire_remote_key` is `true` (missing or corrupt remote object), so a
    /// valid replacement object at `key` stays discoverable (review 595 #3765/#3766/#3767, review
    /// 605 #3831).
    pub(crate) fn retire_recovered_up(
        &self,
        key: &Arc<str>,
        pack: &Arc<store::Pack>,
        retire_remote_key: bool,
    ) {
        self.unverified_up.lock().unwrap().remove(key.as_ref());
        {
            let mut pending = self.pending_reconcile_packs.lock().unwrap();
            let quarantined = self.conflict_quarantined_packs.lock().unwrap();
            if !quarantined.keys.contains_key(key.as_ref()) {
                pending.remove(key.as_ref());
            }
        }
        if retire_remote_key {
            self.retire_pack(key);
        }
        local_cell::upload::blocking(|| {
            let _unlink = self.unlink_lock.lock().unwrap();
            self.store.discard(pack);
            self.forget_local(std::slice::from_ref(pack));
        });
    }

    /// Commits one bounded reconciled batch of verified unmanifested legacy `.up` packs: removes
    /// them from `unverified_up` (preserving progress across retries while `pending_manifest`
    /// keeps their `.up` files pinned on disk and `pending_reconcile_packs` keeps them out of
    /// authoritative remote deduplication until `write_manifests` succeeds), and queues
    /// lightweight pack metadata (never cloning or retaining full remote tables in
    /// `progress.listed`; board 16051, review 595 #3765/#3766/#3767, review 605 #3832, review 612
    /// #3861, board 16140 / review 620 #3910).
    pub(crate) fn enqueue_reconciled_up_batch(
        &self,
        batch: Vec<(Arc<str>, Arc<store::Pack>, (u64, [u8; 32], bool), u64)>,
    ) {
        if batch.is_empty() {
            return;
        }
        {
            let mut unverified = self.unverified_up.lock().unwrap();
            for (key, _, _, _) in &batch {
                unverified.remove(key.as_ref());
            }
        }
        self.uploads.queue_pending_manifests(batch);
    }

    /// Marks startup legacy `.up` reconciliation complete once `unverified_up` is empty,
    /// unblocking `Flush` and allowing `uploads.manifests` to advance past `0` (board 16051,
    /// review 595 #3768, review 691 #4321).
    pub(crate) fn mark_up_reconciled(&self) {
        self.uploads.mark_up_reconciled();
        self.up_reconciled.send_replace(true);
    }

    /// Effective live CAS disk cap for durable puts (`enforce_zero = true, enforce_cas_cap = true`),
    /// best-effort cache fills (`enforce_zero = false, enforce_cas_cap = true`), or corruption
    /// repair repacks (`enforce_cas_cap = false`, which still enforces `spare_for_cas()`; review
    /// 605 #3840).
    fn write_disk_cap(&self, enforce_zero: bool, enforce_cas_cap: bool) -> u64 {
        let spare = self.store.disk().spare_for_cas();
        if !enforce_cas_cap || (!enforce_zero && self.settings.disk_bytes == 0) {
            spare
        } else {
            self.settings.disk_bytes.min(spare)
        }
    }

    /// Whether physical disk commitment (`evictable_bytes + non_evictable`) currently exceeds the
    /// live CAS disk cap while evictable packs occupy disk space (board 16099).
    fn needs_evict_for_write(&self) -> bool {
        self.needs_evict_for_write_with(true, true)
    }

    fn needs_evict_for_write_with(&self, enforce_zero: bool, enforce_cas_cap: bool) -> bool {
        let (evictable, non_evictable) = self.store.committed_parts();
        if evictable == 0 {
            return false;
        }
        evictable.saturating_add(non_evictable) > self.write_disk_cap(enforce_zero, enforce_cas_cap)
    }

    /// Blocking implementation of write-time physical eviction shared by async puts/cache fills,
    /// pack-rollover trailer reservations (review 605 #3835), and repair repacks (review 605
    /// #3840).
    pub(crate) fn evict_for_write_blocking(
        &self,
        enforce_zero: bool,
        enforce_cas_cap: bool,
    ) -> Result<(), Status> {
        if !self.needs_evict_for_write_with(enforce_zero, enforce_cas_cap) {
            return Ok(());
        }
        let _unlink = self.unlink_lock.lock().unwrap();
        let mut failed_unlinks = 0usize;
        loop {
            let cap = self.write_disk_cap(enforce_zero, enforce_cas_cap);
            let chosen = self.store.select_for_committed(cap);
            if chosen.is_empty() {
                break;
            }
            self.forget_local(&chosen);
            failed_unlinks = self.store.remove(chosen);
            if failed_unlinks > 0 {
                break;
            }
        }
        let (evictable, non_evictable) = self.store.committed_parts();
        let live_cap = self.write_disk_cap(enforce_zero, enforce_cas_cap);
        let total = evictable.saturating_add(non_evictable);
        if failed_unlinks > 0 && evictable > 0 && total > live_cap {
            Err(Status::resource_exhausted(format!(
                "CAS failed to reclaim evictable packs to fit {total} committed bytes within \
                 {live_cap} byte disk allowance ({evictable} evictable bytes remain on disk)"
            )))
        } else {
            Ok(())
        }
    }

    /// Synchronously unlinks evictable cache/uploaded packs on the CAS runtime's blocking pool
    /// until `evictable_bytes + non_evictable <= cap`, accounting for ALL concurrent admitted
    /// writes and failing with `RESOURCE_EXHAUSTED` if required unlinks fail to free physical
    /// headroom (review 578 #3718, board 16099 / review 582 #3730).
    async fn evict_for_write(self: &Arc<Self>) -> Result<(), Status> {
        self.evict_for_write_with(true).await
    }

    async fn evict_for_write_with(self: &Arc<Self>, enforce_zero: bool) -> Result<(), Status> {
        if !self.needs_evict_for_write_with(enforce_zero, true) {
            return Ok(());
        }
        let cas = Arc::clone(self);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        self.runtime.off_workers(move || {
            let outcome = cas.evict_for_write_blocking(enforce_zero, true);
            let _ = done_tx.send(outcome);
        });
        match done_rx.await {
            Ok(outcome) => outcome,
            Err(_) => Err(Status::unavailable("CAS eviction worker stopped")),
        }
    }

    /// Gives back packs until all take `most` of the disk at most, oldest first, off the runtime's
    /// workers and with no lock held as their files are removed (review 501 finding 3146): one
    /// eviction at a time, which leaves the least asked of it meanwhile.
    fn evict_soon(&self, most: u64) {
        let most = most.min(self.store.disk().spare_for_cas());
        if self.store.bytes() <= most && self.store.cache_pinned() <= most {
            return;
        }
        if self.store.cache_pinned() > 0 {
            self.writer.seal_cache_soon();
        }
        if self.store.bytes() <= most {
            return;
        }
        self.evicting.asked.fetch_min(most, Ordering::SeqCst);
        if self.evicting.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(cas) = self.me.upgrade() else { return };
        self.runtime.off_workers(move || cas.evict_asked());
    }

    /// Gives back what was asked ([`Cas::evict_soon`]) until nothing more is.
    fn evict_asked(&self) {
        loop {
            let most = self.evicting.asked.swap(u64::MAX, Ordering::SeqCst);
            if most != u64::MAX {
                let _unlink = self.unlink_lock.lock().unwrap();
                let chosen = self.store.select(most);
                // Out of the store, then forgotten: a place of one of them being noted meanwhile
                // finds it gone, or is forgotten here ([`Cas::place`]).
                self.forget_local(&chosen);
                self.store.remove(chosen);
                continue;
            }
            self.evicting.running.store(false, Ordering::SeqCst);
            if self.evicting.asked.load(Ordering::SeqCst) == u64::MAX
                || self.evicting.running.swap(true, Ordering::SeqCst)
            {
                return;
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
        bucket_cell::buggify::probe("cas_trim_memory");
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
        #[cfg(test)]
        {
            let override_ms = self.test_now_ms.load(Ordering::Acquire);
            if override_ms != 0 {
                return override_ms;
            }
        }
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

    /// The blob `sha` from this host alone, whatever its length, using an optional pre-batched
    /// local pack-table `fallback` (review 562 #3612, review 563 #3626).
    async fn held_with(&self, sha: &Sha, fallback: Option<Local>) -> Option<Arc<[u8]>> {
        let mem_size = self.memory.lock().unwrap().peek(sha).map(|blob| blob.len() as u64);
        let size = if let Some(size) = mem_size {
            size
        } else if let Some(size) =
            self.index.lock().unwrap().peek(sha).filter(|e| e.local.is_some()).map(|e| e.size)
        {
            size
        } else {
            fallback?.stored.raw_len
        };
        self.here_with(&Digest { sha: *sha, size }, fallback).await
    }

    /// The blob `digest` from this host alone: its memory, then its disk (`index`, or `fallback`
    /// from a batched local pack-table scan), checked.
    async fn here_with(&self, digest: &Digest, fallback: Option<Local>) -> Option<Arc<[u8]>> {
        if let Some(blob) = self.memory.lock().unwrap().get(&digest.sha) {
            if blob.len() as u64 == digest.size {
                bucket_cell::buggify::probe("cas_hit_memory");
                self.counts.from_memory.fetch_add(1, Ordering::Relaxed);
                return Some(Arc::clone(blob));
            }
            return None;
        }
        let local = self
            .index
            .lock()
            .unwrap()
            .get(&digest.sha)
            .and_then(|entry| entry.local)
            .or(fallback)?;
        if local.stored.raw_len != digest.size {
            return None;
        }
        match self.store.read(local.pack, &digest.sha, &local.stored) {
            Ok(Some(blob)) => {
                let blob: Arc<[u8]> = blob.into();
                bucket_cell::buggify::probe("cas_hit_disk");
                self.counts.from_disk.fetch_add(1, Ordering::Relaxed);
                self.remember(digest.sha, &blob);
                Some(blob)
            }
            // Given back since.
            Ok(None) => None,
            Err(store::Unread::Corrupt(err)) => {
                bucket_cell::buggify::probe("cas_corrupt_detected");
                self.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                log::error!(
                    "cladefsd: CAS: {} on this host's disk: {err}",
                    format::hex(&digest.sha)
                );
                self.forget_placed(&digest.sha, local.pack, local.stored);
                None
            }
            // The disk, or the process, failing a moment: its place kept, read again as the blob
            // is next asked for (review 509 finding 3236).
            Err(store::Unread::Failed(err)) => {
                log::warn!(
                    "cladefsd: CAS: reading {} on this host's disk: {err}: read again as it is \
                     next asked for",
                    format::hex(&digest.sha)
                );
                None
            }
        }
    }

    /// Keeps blobs given: each checked against its digest, kept on this host's disk durably,
    /// noted, and its owner told, before it answers; for each, whether it was kept. One kept
    /// already counts only if in a pack of this host's own blobs, or in the bucket as the bucket
    /// says: one cached from elsewhere is kept again as given (review 501 finding 3148).
    pub(crate) async fn put(
        self: &Arc<Self>,
        blobs: Vec<(Digest, Vec<u8>)>,
    ) -> Vec<Result<(), Status>> {
        self.put_with_permit(blobs, None).await
    }

    /// Implementation of [`Self::put`] that optionally adopts an already-acquired writer memory
    /// permit (used by streaming `PutBlob` so small-blob buffering stays charged to the writer's
    /// budget with zero gap; review 861 #5045).
    async fn put_with_permit(
        self: &Arc<Self>,
        blobs: Vec<(Digest, Vec<u8>)>,
        mut pre_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Vec<Result<(), Status>> {
        let total: u64 = blobs.iter().map(|(_, data)| data.len() as u64).sum();
        let check = || blobs.iter().map(check_blob).collect::<Vec<_>>();
        let mut answers = match total >= 1 << 20 {
            true => host_fs::blocking_async(check).await,
            false => check(),
        };
        let push_below = self.settings.push_below_bytes;
        let mut small = Vec::new();
        let mut large = Vec::new();
        let mut told = Vec::new();
        for (at, (digest, data)) in blobs.into_iter().enumerate() {
            if answers[at].is_err() {
                continue;
            }
            let (kept, dirty) = {
                let index = self.index.lock().unwrap();
                let entry = index.peek(&digest.sha).filter(|entry| entry.size == digest.size);
                let local_own_pack =
                    entry.and_then(|entry| entry.local).filter(|local| local.own).map(|l| l.pack);
                let remote = {
                    let retired_packs = self.retired_packs.lock().unwrap();
                    // Only live-verified bucket coordinates authorize durable deduplication:
                    // unverified manifest-only entries must never cause `PutBlob` to discard
                    // supplied bytes (board 16453).
                    entry.is_some_and(|entry| entry.live_verified_remote(&retired_packs).is_some())
                };
                // Deduplicate on `local.own` ONLY while that own pack is still dirty/pinned and
                // scheduled to upload on `Flush`: an already-uploaded evictable `.up` pack whose
                // bucket key was retired will not be re-uploaded and can be evicted (board 16053 /
                // review 565 #3632). Lock order: `retired_packs` dropped before `store.packs`.
                let own_dirty = !remote
                    && local_own_pack.is_some_and(|pack| self.store.is_dirty_own_pack(pack));
                (own_dirty || remote, own_dirty)
            };
            if kept {
                bucket_cell::buggify::probe("cas_put_dedup");
                self.counts.kept_already.fetch_add(1, Ordering::Relaxed);
                // Found through this host alone still: its owner told again, as it may have
                // failed to be (review 501 finding 3164).
                if dirty {
                    let small = digest.size < push_below;
                    told.push((digest.sha, peer::location(&digest, None, small.then_some(&*data))));
                }
                continue;
            }
            match data.len() as u64 >= self.settings.large_blob_bytes {
                true => large.push((at, digest, data)),
                false => small.push((at, digest, data)),
            }
        }
        let level = self.settings.level;
        // Process `large` blobs FIRST and release their raw payload buffers before awaiting the
        // small-blob writer queue so mixed batches never hold uncharged multi-MiB large blobs on
        // the suspended future's stack (review 571 #3676).
        let mut large = std::collections::VecDeque::from(large);
        while let Some((at, digest, data)) = large.pop_front() {
            if let Err(refused) = self.store.check_writable() {
                answers[at] = Err(refused);
                continue;
            }
            let record =
                host_fs::blocking_async(|| format::Record::of(digest.sha, &data, level)).await;
            let packed = store::packed_bytes(std::slice::from_ref(&record));
            let retained_large =
                || {
                    (data.capacity() as u64)
                        .saturating_add(record.stored.capacity() as u64)
                        .saturating_add(format::HEADER)
                        .saturating_add(
                            large.iter().fold(0u64, |acc, (_, _, d)| {
                                acc.saturating_add(d.capacity() as u64)
                            }),
                        )
                        .saturating_add(
                            small.iter().fold(0u64, |acc, (_, _, d)| {
                                acc.saturating_add(d.capacity() as u64)
                            }),
                        )
                        .saturating_add(told.iter().fold(0u64, |acc, (_, loc)| {
                            acc.saturating_add(loc.data.capacity() as u64)
                        }))
                };
            let reservation = match self.store.admit(packed) {
                Ok(reservation) => reservation,
                Err(_) if self.store.cache_pinned() > 0 => {
                    // Charge EVERY buffer still retained on this future's stack before awaiting
                    // `reclaim_cache` / `evict_for_write` so stalled writers cannot accumulate
                    // uncharged put batches (review 578 #3716).
                    let _mem_permit = match self.writer.try_reserve_memory(retained_large()) {
                        Ok(permit) => permit,
                        Err(err) => {
                            answers[at] = Err(Status::resource_exhausted(err.to_string()));
                            continue;
                        }
                    };
                    self.writer.reclaim_cache().await;
                    match self.store.admit(packed) {
                        Ok(reservation) => reservation,
                        Err(refused) => {
                            answers[at] = Err(refused);
                            continue;
                        }
                    }
                }
                Err(refused) => {
                    answers[at] = Err(refused);
                    continue;
                }
            };
            // Ensure sealed evictable cache packs are physically unlinked before writing `pack_of`
            // across all concurrent admitted puts while holding a bounded memory permit across the
            // await (review 578 #3716, #3718, board 16099).
            if self.needs_evict_for_write() {
                let _mem_permit = match self.writer.try_reserve_memory(retained_large()) {
                    Ok(permit) => permit,
                    Err(err) => {
                        drop(reservation);
                        answers[at] = Err(Status::resource_exhausted(err.to_string()));
                        continue;
                    }
                };
                if let Err(refused) = self.evict_for_write().await {
                    drop(reservation);
                    answers[at] = Err(refused);
                    continue;
                }
            }
            let written = host_fs::blocking_async(|| {
                self.store.pack_of(std::slice::from_ref(&record), reservation.total())
            })
            .await;
            match written {
                Ok(pack) => {
                    let _ = reservation.commit();
                    self.learn_pack(&pack);
                    self.uploads.sealed(pack);
                    self.counts.puts.fetch_add(1, Ordering::Relaxed);
                    self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
                    let inline = (digest.size < push_below).then_some(data.as_slice());
                    told.push((digest.sha, peer::location(&digest, None, inline)));
                }
                Err(err) => {
                    drop(reservation);
                    log::error!("cladefsd: CAS: keeping {}: {err}", format::hex(&digest.sha));
                    answers[at] = Err(Status::unavailable(format!(
                        "keeping the blob on the host's disk: {err}"
                    )));
                }
            }
        }
        let mut kept: Vec<(Digest, Arc<[u8]>)> = Vec::new();
        if !small.is_empty() {
            let written = match self.store.check_writable() {
                Err(refused) => Err(refused),
                Ok(()) => {
                    let records = host_fs::blocking_async(|| {
                        small
                            .iter()
                            .map(|(_, digest, data)| format::Record::of(digest.sha, data, level))
                            .collect::<Vec<_>>()
                    })
                    .await;
                    let records_bytes = store::records_disk_bytes(&records);
                    // Charge EVERY buffer retained across both `reclaim_cache().await` and
                    // `writer.append_with_permit(...).await` BEFORE awaiting the writer (review
                    // 570 #3663, review 571 #3676, review 578 #3716).
                    let raw_retained: u64 = small
                        .iter()
                        .fold(0u64, |acc, (_, _, data)| acc.saturating_add(data.capacity() as u64));
                    let records_retained: u64 = records.iter().fold(0u64, |acc, record| {
                        acc.saturating_add(
                            (record.stored.capacity() as u64).saturating_add(format::HEADER),
                        )
                    });
                    let told_retained: u64 = told
                        .iter()
                        .fold(0u64, |acc, (_, loc)| acc.saturating_add(loc.data.capacity() as u64));
                    let retained_bytes =
                        raw_retained.saturating_add(records_retained).saturating_add(told_retained);
                    let reserved_permit = match pre_permit.take() {
                        Some(existing) => {
                            self.writer.upgrade_memory_permit(existing, retained_bytes)
                        }
                        None => self.writer.try_reserve_memory(retained_bytes),
                    };
                    match reserved_permit {
                        Err(err) => Err(Status::resource_exhausted(err.to_string())),
                        Ok(mem_permit) => {
                            let admitted = match self.store.admit_for_open(
                                records_bytes,
                                records.len(),
                                self.settings.pack_bytes,
                            ) {
                                Ok(reservation) => Ok(reservation),
                                Err(_) if self.store.cache_pinned() > 0 => {
                                    // Reclaim space pinned by partial `.copen` cache packs before
                                    // retrying admission (review 571 #3672, review 578 #3718).
                                    self.writer.reclaim_cache().await;
                                    self.store.admit_for_open(
                                        records_bytes,
                                        records.len(),
                                        self.settings.pack_bytes,
                                    )
                                }
                                Err(refused) => Err(refused),
                            };
                            match admitted {
                                Err(refused) => Err(refused),
                                Ok(reservation) => match self.evict_for_write().await {
                                    Err(refused) => {
                                        drop(reservation);
                                        Err(refused)
                                    }
                                    Ok(()) => {
                                        // `reservation` and `mem_permit` move into
                                        // `Command::Append` so canceling this future or failing in
                                        // the writer releases both disk and memory reservations
                                        // automatically (review 570 #3664, review 578 #3716).
                                        self.writer
                                            .append_with_permit(records, reservation, mem_permit)
                                            .await
                                            .map_err(|err| {
                                                if err.kind() == std::io::ErrorKind::WouldBlock {
                                                    Status::resource_exhausted(err.to_string())
                                                } else {
                                                    log::error!(
                                                        "cladefsd: CAS: keeping blobs on the \
                                                         host's disk: {err}"
                                                    );
                                                    Status::unavailable(format!(
                                                        "keeping blobs on the host's disk: {err}"
                                                    ))
                                                }
                                            })
                                    }
                                },
                            }
                        }
                    }
                }
            };
            match written {
                Ok(placed) => {
                    for ((_, digest, data), (pack, stored)) in small.into_iter().zip(placed) {
                        self.place(digest.sha, digest.size, pack, stored, true);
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
        for (digest, blob) in &kept {
            self.counts.puts.fetch_add(1, Ordering::Relaxed);
            self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
            self.remember(digest.sha, blob);
            let small = digest.size < push_below;
            told.push((digest.sha, peer::location(digest, None, small.then_some(&**blob))));
        }
        self.announce(told).await;
        answers
    }

    /// Streams a single blob of arbitrary size (up to [`MAX_BLOB`]) from a client-streaming
    /// `PutBlob` RPC (board 15908, hotbed question 710): small blobs (`< large_blob_bytes`) are
    /// collected into the group-commit `put()` path; large blobs stream directly to a standalone
    /// pack on disk while hashing SHA-256 and CRC32C so the blob is never held whole in memory.
    pub(crate) async fn put_stream(
        self: &Arc<Self>,
        mut stream: tonic::Streaming<proto::PutBlobRequest>,
    ) -> Result<(), Status> {
        use sha2::Digest as _;
        let Some(first) = stream.message().await? else {
            return Err(Status::invalid_argument("empty PutBlob stream"));
        };
        let digest = Digest::of(first.digest.as_ref())?;
        if first.offset != 0 {
            return Err(Status::invalid_argument(format!(
                "{}: first PutBlob chunk offset {} != 0",
                format::hex(&digest.sha),
                first.offset
            )));
        }
        if first.data.len() > format::STREAM_CHUNK {
            return Err(Status::out_of_range(format!(
                "{}: PutBlob chunk {} bytes past {}",
                format::hex(&digest.sha),
                first.data.len(),
                format::STREAM_CHUNK
            )));
        }
        if (first.data.len() as u64) > digest.size {
            return Err(Status::invalid_argument(format!(
                "{}: chunk exceeds declared size {}",
                format::hex(&digest.sha),
                digest.size
            )));
        }
        let check_next = |chunk: &proto::PutBlobRequest, expected_off: u64| -> Result<(), Status> {
            if let Some(d) = chunk.digest.as_ref() {
                let next_digest = Digest::of(Some(d))?;
                if next_digest != digest {
                    return Err(Status::invalid_argument(format!(
                        "{}: PutBlob stream changed digest mid-stream",
                        format::hex(&digest.sha)
                    )));
                }
            }
            if chunk.data.len() > format::STREAM_CHUNK {
                return Err(Status::out_of_range(format!(
                    "{}: PutBlob chunk {} bytes past {}",
                    format::hex(&digest.sha),
                    chunk.data.len(),
                    format::STREAM_CHUNK
                )));
            }
            if chunk.offset != expected_off {
                return Err(Status::invalid_argument(format!(
                    "{}: PutBlob chunk offset {} != expected {expected_off}",
                    format::hex(&digest.sha),
                    chunk.offset
                )));
            }
            if expected_off.checked_add(chunk.data.len() as u64).is_none_or(|end| end > digest.size)
            {
                return Err(Status::invalid_argument(format!(
                    "{}: PutBlob stream exceeded declared size {}",
                    format::hex(&digest.sha),
                    digest.size
                )));
            }
            Ok(())
        };
        // Small blobs (`< large_blob_bytes`, default 2 MiB): reserve writer backlog memory upfront
        // so slow/overlapping streams cannot hold uncharged buffers outside the writer's memory
        // limit, then transfer the permit directly into `put_with_permit` (review 861 #5045).
        if digest.size < self.settings.large_blob_bytes {
            let stream_permit = self
                .writer
                .try_reserve_memory(digest.size)
                .map_err(|err| Status::resource_exhausted(err.to_string()))?;
            let mut buf = Vec::with_capacity(digest.size as usize);
            buf.extend_from_slice(&first.data);
            while let Some(chunk) = stream.message().await? {
                check_next(&chunk, buf.len() as u64)?;
                buf.extend_from_slice(&chunk.data);
            }
            let answer = self
                .put_with_permit(vec![(digest, buf)], Some(stream_permit))
                .await
                .into_iter()
                .next();
            return answer.unwrap_or_else(|| Err(Status::internal("no answer for the blob")));
        }
        // Large blobs (`>= large_blob_bytes`): check whether already durably kept first. If so,
        // still drain and verify the incoming stream's length + SHA-256 in O(1) RAM before
        // deduplicating so corrupt bytes are always refused, then re-verify durability after drain
        // so a concurrent retirement cannot lose the only copy (review 861 #5050).
        let is_durably_kept = || {
            let index = self.index.lock().unwrap();
            let entry = index.peek(&digest.sha).filter(|entry| entry.size == digest.size);
            let local_own_pack =
                entry.and_then(|entry| entry.local).filter(|local| local.own).map(|l| l.pack);
            let remote = {
                let retired_packs = self.retired_packs.lock().unwrap();
                entry.is_some_and(|entry| entry.live_verified_remote(&retired_packs).is_some())
            };
            let own_dirty =
                !remote && local_own_pack.is_some_and(|pack| self.store.is_dirty_own_pack(pack));
            (own_dirty || remote, own_dirty)
        };
        let (kept, _) = is_durably_kept();
        if kept {
            let mut hasher = sha2::Sha256::new();
            let mut written = first.data.len() as u64;
            hasher.update(&first.data);
            while let Some(chunk) = stream.message().await? {
                check_next(&chunk, written)?;
                hasher.update(&chunk.data);
                written += chunk.data.len() as u64;
            }
            if written != digest.size {
                return Err(Status::invalid_argument(format!(
                    "{}: {written} bytes given, not {}",
                    format::hex(&digest.sha),
                    digest.size
                )));
            }
            let actual: Sha = hasher.finalize().into();
            if actual != digest.sha {
                return Err(Status::invalid_argument(format!(
                    "{}: the bytes given are {}, not it",
                    format::hex(&digest.sha),
                    format::hex(&actual)
                )));
            }
            let (kept_still, dirty_still) = is_durably_kept();
            if !kept_still {
                return Err(Status::aborted(format!(
                    "{}: existing durable copy disappeared during streaming PutBlob; retry",
                    format::hex(&digest.sha)
                )));
            }
            bucket_cell::buggify::probe("cas_put_dedup");
            self.counts.kept_already.fetch_add(1, Ordering::Relaxed);
            if dirty_still {
                self.announce(vec![(digest.sha, peer::location(&digest, None, None))]).await;
            }
            return Ok(());
        }
        self.store.check_writable()?;
        let packed = format::HEADER
            .saturating_add(digest.size)
            .saturating_add(format::ENTRY)
            .saturating_add(format::TRAILER);
        let reservation = match self.store.admit(packed) {
            Ok(reservation) => reservation,
            Err(_) if self.store.cache_pinned() > 0 => {
                self.writer.reclaim_cache().await;
                self.store.admit(packed)?
            }
            Err(refused) => return Err(refused),
        };
        if self.needs_evict_for_write()
            && let Err(refused) = self.evict_for_write().await
        {
            drop(reservation);
            return Err(refused);
        }
        let mut streaming_pack =
            host_fs::blocking_async(|| self.store.begin_stream_pack(digest.size, reservation))
                .await
                .map_err(|err| {
                    Status::unavailable(format!("keeping the blob on the host's disk: {err}"))
                })?;
        let mut written = first.data.len() as u64;
        if !first.data.is_empty()
            && let Err(err) =
                host_fs::blocking_async(|| streaming_pack.write_chunk(&first.data)).await
        {
            host_fs::blocking_async(|| streaming_pack.abort()).await;
            return Err(Status::unavailable(format!("keeping the blob on the host's disk: {err}")));
        }
        loop {
            let next = match stream.message().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(status) => {
                    host_fs::blocking_async(|| streaming_pack.abort()).await;
                    return Err(status);
                }
            };
            if let Err(status) = check_next(&next, written) {
                host_fs::blocking_async(|| streaming_pack.abort()).await;
                return Err(status);
            }
            if !next.data.is_empty() {
                if let Err(err) =
                    host_fs::blocking_async(|| streaming_pack.write_chunk(&next.data)).await
                {
                    host_fs::blocking_async(|| streaming_pack.abort()).await;
                    return Err(Status::unavailable(format!(
                        "keeping the blob on the host's disk: {err}"
                    )));
                }
                written += next.data.len() as u64;
            }
        }
        let pack = match host_fs::blocking_async(|| streaming_pack.finish(digest.sha)).await {
            Ok(pack) => pack,
            Err(store::StreamFinishError::Mismatch(msg)) => {
                return Err(Status::invalid_argument(msg));
            }
            Err(store::StreamFinishError::Io(err)) => {
                log::error!("cladefsd: CAS: keeping {}: {err}", format::hex(&digest.sha));
                return Err(Status::unavailable(format!(
                    "keeping the blob on the host's disk: {err}"
                )));
            }
        };
        self.learn_pack(&pack);
        self.uploads.sealed(pack);
        self.counts.puts.fetch_add(1, Ordering::Relaxed);
        self.counts.put_bytes.fetch_add(digest.size, Ordering::Relaxed);
        self.announce(vec![(digest.sha, peer::location(&digest, None, None))]).await;
        Ok(())
    }

    /// Streams a blob (or byte range `[offset .. offset + limit]`) in `<= STREAM_CHUNK` (1 MiB)
    /// responses without holding large blobs whole in memory (board 15908, hotbed question 710):
    /// local memory/disk -> hinted peer -> owner-located holders -> bucket ranged GETs.
    pub(crate) async fn get_stream(
        self: &Arc<Self>,
        digest: Digest,
        hint: String,
        offset: u64,
        limit: u64,
    ) -> Result<service::GetBlobStream, Status> {
        if offset > digest.size {
            return Err(Status::out_of_range(format!(
                "{}: offset {offset} past blob size {}",
                format::hex(&digest.sha),
                digest.size
            )));
        }
        let want = if limit == 0 { digest.size - offset } else { limit.min(digest.size - offset) };
        if digest.intrinsic() {
            let chunk = proto::GetBlobResponse { data: Vec::new(), offset };
            return Ok(Box::pin(futures::stream::iter([Ok(chunk)])));
        }
        // Small/medium full reads (`<= MAX_UNARY_BLOB`): reuse the full hardened `get()` path
        // (including caching, batch discovery, and retired-pack probing) and stream the result in
        // `<= STREAM_CHUNK` frames.
        if digest.size <= format::MAX_UNARY_BLOB && offset == 0 && want == digest.size {
            let found = self.get(&[digest], &hint).await.into_iter().next();
            let blob = found.unwrap_or_else(|| Err(Status::internal("no answer for the blob")))?;
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<proto::GetBlobResponse, Status>>(4);
            self.spawn(async move {
                let mut pos = 0usize;
                while pos < blob.len() {
                    let take = (blob.len() - pos).min(format::STREAM_CHUNK);
                    if tx
                        .send(Ok(proto::GetBlobResponse {
                            data: blob[pos..pos + take].to_vec(),
                            offset: pos as u64,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    pos += take;
                }
            });
            return Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)));
        }
        // Large blobs (`> MAX_UNARY_BLOB`) or ranged reads: stream end-to-end without buffering
        // the blob whole in memory.
        let cas = Arc::clone(self);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<proto::GetBlobResponse, Status>>(4);
        self.spawn(async move {
            cas.stream_large_or_ranged(digest, &hint, offset, want, &tx).await;
        });
        Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }

    /// Streams `want` bytes starting at `offset` of `digest` into `tx` from local disk, peers, or
    /// the bucket without buffering large blobs whole in memory (board 15908).
    async fn stream_large_or_ranged(
        self: &Arc<Self>,
        digest: Digest,
        hint: &str,
        offset: u64,
        want: u64,
        tx: &tokio::sync::mpsc::Sender<Result<proto::GetBlobResponse, Status>>,
    ) {
        use sha2::Digest as _;
        let req_end = offset.saturating_add(want);
        // 1. Local memory hit.
        let mem_blob = self.memory.lock().unwrap().get(&digest.sha).cloned();
        if let Some(blob) = mem_blob
            && blob.len() as u64 == digest.size
        {
            bucket_cell::buggify::probe("cas_hit_memory");
            self.counts.from_memory.fetch_add(1, Ordering::Relaxed);
            if want == 0 {
                let _ = tx.send(Ok(proto::GetBlobResponse { data: Vec::new(), offset })).await;
                return;
            }
            let mut pos = 0u64;
            while pos < want {
                let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                let off = offset + pos;
                if tx
                    .send(Ok(proto::GetBlobResponse {
                        data: blob[off as usize..off as usize + take].to_vec(),
                        offset: off,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                pos += take as u64;
            }
            return;
        }
        // 2. Local disk hit (index, plus batched fallback if index evicted).
        let mut local = self.index.lock().unwrap().get(&digest.sha).and_then(|entry| entry.local);
        if local.is_none() && self.index_has_evictions() {
            let missed = HashSet::from([digest.sha]);
            let hits =
                host_fs::blocking_async(|| self.store.lookup_local_batch(&missed, &self.settings))
                    .await;
            if let Some(&(pack, stored, own, ref remote_key)) = hits.get(&digest.sha) {
                self.place(digest.sha, stored.raw_len, pack, stored, own);
                if let Some((key, remote_verified)) = remote_key {
                    self.learn_remote_with(
                        digest.sha,
                        Remote { key: Arc::clone(key), stored },
                        *remote_verified,
                    );
                }
                local = Some(Local { pack, stored, own });
            }
        }
        if let Some(local) = local
            && local.stored.raw_len == digest.size
        {
            if local.stored.encoding == format::Encoding::Raw {
                // Keep raw reads strictly on the bounded streaming path (never fall back to
                // `here_with` whole-blob allocation; review 861 #5044), read via per-slice
                // `Pack::read_slice` so no FD is pinned across `.await` (#5048), and verify
                // full-blob CRC32C + SHA-256 even for ranged/zero-length reads (#5039/#5040).
                if local.stored.len == local.stored.raw_len
                    && let Some(pack) = self.store.pack(local.pack)
                {
                    let mut crc = extent_frame::Crc::new();
                    let mut hasher = sha2::Sha256::new();
                    let mut sent_any = false;
                    let mut pos = 0u64;
                    let mut held_final: Option<(u64, Vec<u8>)> = None;
                    let mut ok = true;
                    while pos < digest.size {
                        if tx.is_closed() {
                            return;
                        }
                        let take = (digest.size - pos).min(format::STREAM_CHUNK as u64) as usize;
                        let Some(file_off) = local.stored.offset.checked_add(pos) else {
                            if sent_any {
                                let _ = tx
                                    .send(Err(Status::data_loss("local pack offset overflow")))
                                    .await;
                                return;
                            }
                            ok = false;
                            break;
                        };
                        let pack_ref = Arc::clone(&pack);
                        let read =
                            host_fs::blocking_async(move || pack_ref.read_slice(file_off, take))
                                .await;
                        let buf = match read {
                            Ok(buf) => buf,
                            Err(err) => {
                                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                                    self.forget_placed(&digest.sha, local.pack, local.stored);
                                }
                                if sent_any {
                                    let _ = tx
                                        .send(Err(Status::unavailable(format!(
                                            "reading local pack mid-stream: {err}"
                                        ))))
                                        .await;
                                    return;
                                }
                                ok = false;
                                break;
                            }
                        };
                        crc.update(&buf);
                        hasher.update(&buf);
                        let slice_end = pos + take as u64;
                        let emit_start = pos.max(offset);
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
                                sent_any = true;
                                if tx
                                    .send(Ok(proto::GetBlobResponse { data, offset: emit_start }))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                        pos += take as u64;
                    }
                    if ok {
                        let actual_crc = crc.finish();
                        let actual_sha: Sha = hasher.finalize().into();
                        if actual_crc != local.stored.crc || actual_sha != digest.sha {
                            bucket_cell::buggify::probe("cas_corrupt_detected");
                            self.counts.corrupt.fetch_add(1, Ordering::Relaxed);
                            self.forget_placed(&digest.sha, local.pack, local.stored);
                            if sent_any {
                                let _ = tx
                                    .send(Err(Status::data_loss(format!(
                                        "{}: corrupt local pack",
                                        format::hex(&digest.sha)
                                    ))))
                                    .await;
                                return;
                            }
                        } else {
                            if want == 0 {
                                let _ = tx
                                    .send(Ok(proto::GetBlobResponse { data: Vec::new(), offset }))
                                    .await;
                            } else if let Some((chunk_off, buf)) = held_final {
                                let _ = tx
                                    .send(Ok(proto::GetBlobResponse {
                                        data: buf,
                                        offset: chunk_off,
                                    }))
                                    .await;
                            }
                            bucket_cell::buggify::probe("cas_hit_disk");
                            self.counts.from_disk.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            } else if let Some(blob) = self.here_with(&digest, Some(local)).await {
                if want == 0 {
                    let _ = tx.send(Ok(proto::GetBlobResponse { data: Vec::new(), offset })).await;
                    return;
                }
                let mut pos = 0u64;
                while pos < want {
                    let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                    let off = offset + pos;
                    if tx
                        .send(Ok(proto::GetBlobResponse {
                            data: blob[off as usize..off as usize + take].to_vec(),
                            offset: off,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    pos += take as u64;
                }
                return;
            }
        }
        // 3. Hinted peer (streaming `Peer.CasRead`).
        if !hint.is_empty() {
            match self.stream_from_peer(hint, &digest, offset, want, tx).await {
                PeerStreamAttempt::Streamed => {
                    bucket_cell::buggify::probe("cas_hit_peer_hint");
                    self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                PeerStreamAttempt::Cancelled | PeerStreamAttempt::FailedAfterPartial => return,
                PeerStreamAttempt::NotFound => {}
            }
        }
        // 4. Owner-located holders (streaming `Peer.CasRead`) and remote hint.
        let located = self.locate(vec![digest.sha]).await.into_iter().next().flatten();
        let mut remote_hint: Option<Remote> = None;
        if let Some(location) = located {
            if let Some(blob) = location.data.filter(|blob| check_found(&digest, blob)) {
                bucket_cell::buggify::probe("cas_hit_peer_inline");
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                if want == 0 {
                    let _ = tx.send(Ok(proto::GetBlobResponse { data: Vec::new(), offset })).await;
                    return;
                }
                let mut pos = 0u64;
                while pos < want {
                    let take = (want - pos).min(format::STREAM_CHUNK as u64) as usize;
                    let off = offset + pos;
                    if tx
                        .send(Ok(proto::GetBlobResponse {
                            data: blob[off as usize..off as usize + take].to_vec(),
                            offset: off,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    pos += take as u64;
                }
                return;
            }
            remote_hint = location.remote;
            for holder in location.holders {
                match self.stream_from_peer(&holder, &digest, offset, want, tx).await {
                    PeerStreamAttempt::Streamed => {
                        bucket_cell::buggify::probe("cas_hit_peer_holder");
                        self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    PeerStreamAttempt::Cancelled | PeerStreamAttempt::FailedAfterPartial => return,
                    PeerStreamAttempt::NotFound => {}
                }
            }
        }
        // 5. Bucket fallback (streaming ranged GETs via `remote::read_stream`, sharing `get()`'s
        //    targeted retired-pack absence proofs and bounded alternate-pack recovery; review 861
        //    #5041).
        bucket_cell::buggify::probe("cas_peer_miss_bucket_fallback");
        self.indexed().await;
        let mut last_err: Option<String> = None;
        let mut failed_coord = false;
        let initial_remote = {
            let index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            remote_hint.filter(|r| retired_packs.peek(&r.key).is_none()).or_else(|| {
                index.peek(&digest.sha).and_then(|e| e.live_in_bucket(&retired_packs).cloned())
            })
        };
        if let Some(remote) = initial_remote {
            let seen_gen = self.quarantine_gen();
            match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx).await {
                remote::StreamReadOutcome::Streamed => return,
                remote::StreamReadOutcome::Failed(err) => last_err = Some(err),
                remote::StreamReadOutcome::Missing | remote::StreamReadOutcome::Superseded => {
                    failed_coord = true;
                }
            }
        }
        if last_err.is_none() {
            if let Err(err) = self.refresher.refresh_manifests().await {
                last_err = Some(err);
            }
            let auth_remote = {
                let index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                index.peek(&digest.sha).and_then(|e| e.live_remote(&retired_packs).cloned())
            };
            if let Some(remote) = auth_remote {
                let seen_gen = self.quarantine_gen();
                match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx).await
                {
                    remote::StreamReadOutcome::Streamed => return,
                    remote::StreamReadOutcome::Failed(err) => last_err = Some(err),
                    remote::StreamReadOutcome::Missing | remote::StreamReadOutcome::Superseded => {
                        failed_coord = true;
                    }
                }
            }
        }
        let mut prioritized_retired: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
        let mut retired_baseline = 0u64;
        if last_err.is_none() {
            retired_baseline = self.refresher.retired_probe_pass();
            prioritized_retired = self.collect_retired_pack_keys_for_digests([digest]);
            let mut last_progress = Instant::now();
            let mut passes = 0usize;
            loop {
                let mut unproved_keys: Vec<Arc<str>> = Vec::new();
                if let Some(keys) = prioritized_retired.get(&digest.sha) {
                    for key in keys {
                        if self.is_pack_not_found_retired(key)
                            && !self
                                .refresher
                                .was_retired_pack_proved_absent_since(key, retired_baseline)
                        {
                            unproved_keys.push(Arc::clone(key));
                        }
                    }
                }
                if passes > 0 && unproved_keys.is_empty() {
                    break;
                }
                let unproved_before = unproved_keys.len();
                if !unproved_keys.is_empty() {
                    self.refresher.prioritize_retired_probes(unproved_keys);
                }
                if let Err(err) = self.refresher.refresh_packs().await {
                    last_err.get_or_insert(err);
                }
                passes += 1;
                let auth_remote = {
                    let index = self.index.lock().unwrap();
                    let retired_packs = self.retired_packs.lock().unwrap();
                    index.peek(&digest.sha).and_then(|e| e.live_remote(&retired_packs).cloned())
                };
                if let Some(remote) = auth_remote {
                    let seen_gen = self.quarantine_gen();
                    match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx)
                        .await
                    {
                        remote::StreamReadOutcome::Streamed => return,
                        remote::StreamReadOutcome::Failed(err) => {
                            last_err = Some(err);
                            break;
                        }
                        remote::StreamReadOutcome::Missing
                        | remote::StreamReadOutcome::Superseded => {
                            failed_coord = true;
                        }
                    }
                }
                if last_err.is_some() || unproved_before == 0 {
                    break;
                }
                let mut unproved_after = 0usize;
                let mut real_io_err = false;
                if let Some(keys) = prioritized_retired.get(&digest.sha) {
                    for key in keys {
                        if self.is_pack_not_found_retired(key)
                            && !self
                                .refresher
                                .was_retired_pack_proved_absent_since(key, retired_baseline)
                        {
                            unproved_after += 1;
                            if self
                                .refresher
                                .retired_probe_error_info(key)
                                .is_some_and(|(_, deferred)| !deferred)
                            {
                                real_io_err = true;
                            }
                        }
                    }
                }
                if unproved_after < unproved_before {
                    last_progress = Instant::now();
                }
                if unproved_after == 0
                    || real_io_err
                    || (unproved_after >= unproved_before && passes > 1)
                    || Instant::now() >= last_progress + remote::REFRESH_WAIT / 2
                {
                    break;
                }
            }
        }
        let scan_all_evicted = self.index_has_evictions()
            || self.has_reject_all_replaced_packs()
            || self.pending_alternate_lookup_overflowed();
        if last_err.is_none()
            && (scan_all_evicted || failed_coord || self.needs_alternate_lookup(&digest))
        {
            let mut tried: HashSet<(Sha, Remote)> = HashSet::new();
            for round in 0..MAX_EVICTED_RETRIES {
                if last_err.is_some() {
                    break;
                }
                let alt_gen = self.pending_alternate_lookup_gen();
                if !self.refresher.might_be_in_bucket(&digest) {
                    bucket_cell::buggify::probe("cas_bloom_reject");
                    self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                    break;
                }
                let wanted_set = HashSet::from([digest]);
                let (recovered, err) = remote::lookup_evicted(self, &wanted_set, &tried).await;
                if let Some(err) = err {
                    last_err.get_or_insert(err);
                    break;
                }
                let Some(remote) = recovered.get(&digest).cloned() else {
                    self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                    break;
                };
                self.learn_remote(digest.sha, remote.clone());
                tried.insert((digest.sha, remote.clone()));
                let seen_gen = self.quarantine_gen();
                match remote::read_stream(self, &digest, &remote, seen_gen, offset, want, tx).await
                {
                    remote::StreamReadOutcome::Streamed => return,
                    remote::StreamReadOutcome::Failed(err) => {
                        last_err = Some(err);
                        break;
                    }
                    remote::StreamReadOutcome::Missing | remote::StreamReadOutcome::Superseded => {
                        if round + 1 == MAX_EVICTED_RETRIES {
                            last_err = Some(format!(
                                "evicted coordinate recovery exhausted {MAX_EVICTED_RETRIES} \
                                 stale-candidate retries"
                            ));
                        }
                    }
                }
            }
        }
        if last_err.is_none()
            && let Some(keys) = prioritized_retired.get(&digest.sha)
        {
            for key in keys {
                if self.is_pack_not_found_retired(key)
                    && !self.refresher.was_retired_pack_proved_absent_since(key, retired_baseline)
                {
                    let err = self.refresher.retired_probe_error(key).unwrap_or_else(|| {
                        format!(
                            "checking retired pack {key}: not conclusively probed during refresh"
                        )
                    });
                    last_err = Some(err);
                    break;
                }
            }
        }
        let sha = format::hex(&digest.sha);
        let status = match last_err {
            Some(why) => Status::unavailable(format!("{sha}: the bucket: {why}")),
            None => {
                self.counts.missing.fetch_add(1, Ordering::Relaxed);
                Status::not_found(format!("{sha}: no host has it, nor the bucket"))
            }
        };
        let _ = tx.send(Err(status)).await;
    }

    /// Streams `want` bytes starting at `offset` of `digest` from peer `address` into `tx`.
    async fn stream_from_peer(
        &self,
        address: &str,
        digest: &Digest,
        offset: u64,
        want: u64,
        tx: &tokio::sync::mpsc::Sender<Result<proto::GetBlobResponse, Status>>,
    ) -> PeerStreamAttempt {
        let Some(mut guard) = self.admit_peer(address) else {
            return PeerStreamAttempt::NotFound;
        };
        if let Err(err) = self.ensure_peer_site(address, &mut guard).await {
            guard.failed(self, err);
            return PeerStreamAttempt::NotFound;
        }
        match peer::read_blob_stream(self, address, guard.peer_gen(), digest, offset, want, tx)
            .await
        {
            Ok(peer::PeerStreamOutcome::Streamed) => {
                guard.succeeded();
                PeerStreamAttempt::Streamed
            }
            Ok(peer::PeerStreamOutcome::Missing) => {
                guard.succeeded();
                PeerStreamAttempt::NotFound
            }
            Ok(peer::PeerStreamOutcome::Cancelled) => {
                // Drop `guard` without calling `succeeded()` or `failed()` so a half-open probe
                // slot is released without marking an unverified peer healthy (review 861 #5047).
                drop(guard);
                PeerStreamAttempt::Cancelled
            }
            Ok(peer::PeerStreamOutcome::FailedAfterPartial(err)) => {
                guard.failed(self, err);
                PeerStreamAttempt::FailedAfterPartial
            }
            Err(err) => {
                guard.failed(self, err);
                PeerStreamAttempt::NotFound
            }
        }
    }

    /// Tells each blob's owner, if another host, what `located` says of it: that this host holds
    /// it, where in the bucket it is once it is, and its bytes if small; waiting for their
    /// answers, a peer's deadline at most. A failure is counted, logged, and kept to be told again
    /// ([`Cas::reannounce`]), not the caller's: the blob is found through this host, or the
    /// bucket, all the same.
    async fn announce(&self, located: Vec<(Sha, peer::proto::CasLocation)>) {
        let Some((me, addresses)) = self.peers() else { return };
        let mut by_owner: HashMap<&str, Vec<(Sha, peer::proto::CasLocation)>> = HashMap::new();
        for (sha, location) in located {
            match Self::owner_of(&addresses, &sha) {
                Some(owner) if owner != me => {
                    by_owner.entry(owner).or_default().push((sha, location))
                }
                _ => {}
            }
        }
        let told = by_owner.into_iter().map(|(owner, located)| async move {
            let remember_failed = |located: Vec<(Sha, peer::proto::CasLocation)>| {
                let mut again = self.announcing.failed.lock().unwrap();
                for (sha, mut location) in located {
                    // Its bytes not kept: its owner told where it is, and by whom.
                    location.data = Vec::new();
                    location.has_data = false;
                    again.insert(sha, location);
                }
            };
            let Some(mut guard) = self.admit_peer(owner) else {
                self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                remember_failed(located);
                return;
            };
            let has_inline = located.iter().any(|(_, loc)| loc.has_data);
            if has_inline && let Err(err) = self.ensure_peer_site(owner, &mut guard).await {
                if !matches!(err, peer::CallError::Removed) {
                    self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                }
                let foreign = matches!(err, peer::CallError::Foreign(_));
                guard.failed(self, err);
                if !foreign {
                    remember_failed(located);
                }
                return;
            }
            let locations = located.iter().map(|(_, location)| location.clone()).collect();
            match peer::announce(self, owner, guard.peer_gen(), locations).await {
                Ok(()) => guard.succeeded(),
                Err(err) => {
                    if !matches!(err, peer::CallError::Removed) {
                        self.counts.announces_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    let foreign = matches!(err, peer::CallError::Foreign(_));
                    guard.failed(self, err);
                    if !foreign {
                        remember_failed(located);
                    }
                }
            }
        });
        futures::future::join_all(told).await;
    }

    /// Tells the owners of the blobs found through this host alone, those not in the bucket yet,
    /// what they may not know: all of them, to their owners now, once the hosts sharing the bucket
    /// change (and as the CAS starts, those it recovered); those whose telling failed, otherwise
    /// (review 501 finding 3164). In the background, one telling at a time.
    fn reannounce(&self) {
        let Some((_, addresses)) = self.peers() else { return };
        let changed = {
            let mut members = self.announcing.members.lock().unwrap();
            let changed = members.as_ref() != Some(&addresses);
            *members = Some(addresses);
            changed
        };
        if !changed && self.announcing.failed.lock().unwrap().is_empty() {
            return;
        }
        if self.announcing.running.swap(true, Ordering::SeqCst) {
            // Told as the next looks.
            if changed {
                *self.announcing.members.lock().unwrap() = None;
            }
            return;
        }
        let Some(cas) = self.me.upgrade() else { return };
        self.spawn(async move {
            let again = std::mem::take(&mut *cas.announcing.failed.lock().unwrap());
            let located: Vec<(Sha, peer::proto::CasLocation)> = match changed {
                true => {
                    let dirty = host_fs::blocking_async(|| cas.store.dirty_entries()).await;
                    let digests =
                        dirty.into_iter().map(|(sha, stored)| Digest { sha, size: stored.raw_len });
                    digests
                        .map(|digest| (digest.sha, peer::location(&digest, None, None)))
                        .collect()
                }
                false => again.into_iter().collect(),
            };
            cas.announce(located).await;
            cas.announcing.running.store(false, Ordering::SeqCst);
        });
    }

    /// The blobs `wanted`, each from wherever it is (the .proto's order: this host, the hinted
    /// peer, its owner and the peers it names, the bucket), checked; NOT_FOUND for each found
    /// nowhere, UNAVAILABLE for one the bucket may hold and didn't answer for.
    pub(crate) async fn get(
        self: &Arc<Self>,
        wanted: &[Digest],
        hint: &str,
    ) -> Vec<Result<Arc<[u8]>, Status>> {
        let mut found: Vec<Option<Arc<[u8]>>> = Vec::with_capacity(wanted.len());
        for digest in wanted {
            let blob = match digest.intrinsic() {
                true => Some(Arc::from(Vec::new())),
                false => self.here_with(digest, None).await,
            };
            found.push(blob);
        }
        // If any digests missed memory and the bounded index and evictions have occurred, scan
        // durable local pack tables in ONE batched pass off the async runtime worker (review 562
        // #3605/#3610).
        if self.index_has_evictions() && found.iter().any(Option::is_none) {
            let missed: HashSet<Sha> = (0..wanted.len())
                .filter(|at| found[*at].is_none())
                .map(|at| wanted[at].sha)
                .collect();
            let hits =
                host_fs::blocking_async(|| self.store.lookup_local_batch(&missed, &self.settings))
                    .await;
            if !hits.is_empty() {
                bucket_cell::buggify::probe("cas_local_batch_fallback");
                for (&sha, &(pack, stored, own, ref remote_key)) in &hits {
                    self.place(sha, stored.raw_len, pack, stored, own);
                    if let Some((key, remote_verified)) = remote_key {
                        self.learn_remote_with(
                            sha,
                            Remote { key: Arc::clone(key), stored },
                            *remote_verified,
                        );
                    }
                }
                for (at, digest) in wanted.iter().enumerate() {
                    if found[at].is_none()
                        && let Some(&(pack, stored, own, _)) = hits.get(&digest.sha)
                    {
                        found[at] = self.here_with(digest, Some(Local { pack, stored, own })).await;
                    }
                }
            }
        }
        // The hinted peer, if one of the active same-site hosts sharing the bucket, and not this
        // one (`read_from` enforces membership and circuit breaking via `admit_peer`).
        if !hint.is_empty() && found.iter().any(Option::is_none) {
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
                bucket_cell::buggify::probe("cas_hit_peer_inline");
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                self.cache(digest, &blob);
                found[*at] = Some(blob);
                continue;
            }
            if let Some(remote) = location.remote {
                remotes.insert(*at, remote);
            }
            for holder in location.holders {
                holders.entry(holder).or_default().push(*at);
            }
        }
        // The same-site peers holding them, queried concurrently via `FuturesUnordered`: track
        // remaining candidate holders per digest so exhausted digests and already-found digests
        // stop waiting immediately without stalling on redundant holders (review 517 #3319,
        // review 526 #3390).
        if !holders.is_empty() {
            let mut remaining: HashMap<usize, usize> = HashMap::new();
            let mut in_flight = futures::stream::FuturesUnordered::new();
            for (holder, ats) in holders {
                let ats: Vec<usize> = ats.into_iter().filter(|at| found[*at].is_none()).collect();
                if ats.is_empty() {
                    continue;
                }
                for &at in &ats {
                    *remaining.entry(at).or_default() += 1;
                }
                let asked: Vec<Digest> = ats.iter().map(|at| wanted[*at]).collect();
                let cas = Arc::clone(self);
                in_flight.push(async move {
                    let got = cas.fetch_from(&holder, &asked).await;
                    ats.into_iter().zip(got).collect::<Vec<_>>()
                });
            }
            while let Some(batch) = in_flight.next().await {
                for (at, blob) in batch {
                    if found[at].is_none()
                        && let Some(blob) = blob
                    {
                        bucket_cell::buggify::probe("cas_hit_peer_holder");
                        self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                        self.cache(&wanted[at], &blob);
                        found[at] = Some(blob);
                        remaining.remove(&at);
                    } else if let Some(left) = remaining.get_mut(&at) {
                        *left = left.saturating_sub(1);
                        if *left == 0 {
                            remaining.remove(&at);
                        }
                    }
                }
                if remaining.is_empty() {
                    break;
                }
            }
        }
        // The bucket, once this host knows what it holds.
        // 1. Try any coordinates already known (from owner hints or local index) first so normal
        //    reads do 0 R2 LIST calls, and any stale/deleted/out-of-range peer hint is retired
        //    before discovery (review 517 #3320, review 526 #3392).
        // 2. If any blob is still unresolved, run a coalesced, linearizable on-demand R2
        //    `_cas/index/` refresh and retry authoritative reads even after a partial scan failure
        //    so newly learned blobs still succeed (review 526 #3387); if still unresolved, scan
        //    unlisted `_cas/packs/` suffix tables and retry once more.
        // 3. Propagate any bucket/discovery error only to blobs that remain unresolved as
        //    UNAVAILABLE rather than NOT_FOUND (review 517 #3312).
        let mut unavailable: HashMap<usize, String> = HashMap::new();
        let mut failed_coords: HashSet<usize> = HashSet::new();
        let mut discovery_err: Option<String> = None;
        if found.iter().any(Option::is_none) {
            bucket_cell::buggify::probe("cas_peer_miss_bucket_fallback");
            self.indexed().await;
            let initial_reads: Vec<(usize, Remote)> = {
                let index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                (0..wanted.len())
                    .filter(|at| found[*at].is_none())
                    .filter_map(|at| {
                        let remote = remotes
                            .remove(&at)
                            .filter(|remote| retired_packs.peek(&remote.key).is_none())
                            .or_else(|| {
                                index
                                    .peek(&wanted[at].sha)
                                    .and_then(|entry| entry.live_in_bucket(&retired_packs).cloned())
                            })?;
                        Some((at, remote))
                    })
                    .collect()
            };
            self.read_bucket_batch(
                wanted,
                initial_reads,
                &mut found,
                &mut unavailable,
                &mut failed_coords,
            )
            .await;
            let needs_discovery =
                |found: &[Option<Arc<[u8]>>], unavailable: &HashMap<usize, String>| {
                    (0..wanted.len())
                        .any(|at| found[at].is_none() && !unavailable.contains_key(&at))
                };
            if needs_discovery(&found, &unavailable) {
                if let Err(err) = self.refresher.refresh_manifests().await {
                    discovery_err.get_or_insert(err);
                }
                let reads = self.authoritative_reads(wanted, &found, &unavailable);
                self.read_bucket_batch(
                    wanted,
                    reads,
                    &mut found,
                    &mut unavailable,
                    &mut failed_coords,
                )
                .await;
            }
            let mut prioritized_retired: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
            let mut retired_baseline = 0u64;
            if discovery_err.is_none() && needs_discovery(&found, &unavailable) {
                retired_baseline = self.refresher.retired_probe_pass();
                prioritized_retired = self.collect_retired_pack_keys_for_digests(
                    (0..wanted.len())
                        .filter(|at| found[*at].is_none() && !unavailable.contains_key(at))
                        .map(|at| wanted[at]),
                );
                let mut last_progress = Instant::now();
                let mut passes = 0usize;
                loop {
                    let mut unproved_keys: Vec<Arc<str>> = Vec::new();
                    let mut seen_keys: HashSet<Arc<str>> = HashSet::new();
                    for (at, &digest) in wanted.iter().enumerate() {
                        if found[at].is_some() || unavailable.contains_key(&at) {
                            continue;
                        }
                        if let Some(keys) = prioritized_retired.get(&digest.sha) {
                            for key in keys {
                                if self.is_pack_not_found_retired(key)
                                    && !self
                                        .refresher
                                        .was_retired_pack_proved_absent_since(key, retired_baseline)
                                    && seen_keys.insert(Arc::clone(key))
                                {
                                    unproved_keys.push(Arc::clone(key));
                                }
                            }
                        }
                    }
                    if passes > 0 && unproved_keys.is_empty() {
                        break;
                    }
                    let unproved_before = unproved_keys.len();
                    if !unproved_keys.is_empty() {
                        self.refresher.prioritize_retired_probes(unproved_keys);
                    }
                    if let Err(err) = self.refresher.refresh_packs().await {
                        discovery_err.get_or_insert(err);
                    }
                    passes += 1;
                    let reads = self.authoritative_reads(wanted, &found, &unavailable);
                    self.read_bucket_batch(
                        wanted,
                        reads,
                        &mut found,
                        &mut unavailable,
                        &mut failed_coords,
                    )
                    .await;
                    if discovery_err.is_some()
                        || !needs_discovery(&found, &unavailable)
                        || unproved_before == 0
                    {
                        break;
                    }
                    let mut unproved_after = 0usize;
                    let mut real_io_err = false;
                    let mut counted = HashSet::new();
                    for (at, &digest) in wanted.iter().enumerate() {
                        if found[at].is_some() || unavailable.contains_key(&at) {
                            continue;
                        }
                        if let Some(keys) = prioritized_retired.get(&digest.sha) {
                            for key in keys {
                                if self.is_pack_not_found_retired(key)
                                    && !self
                                        .refresher
                                        .was_retired_pack_proved_absent_since(key, retired_baseline)
                                    && counted.insert(Arc::clone(key))
                                {
                                    unproved_after += 1;
                                    if self
                                        .refresher
                                        .retired_probe_error_info(key)
                                        .is_some_and(|(_, deferred)| !deferred)
                                    {
                                        real_io_err = true;
                                    }
                                }
                            }
                        }
                    }
                    if unproved_after < unproved_before {
                        last_progress = Instant::now();
                    }
                    // Continue as long as the finite `unproved` set strictly shrinks (bounded
                    // termination: at most `initial_unproved + 1` passes) and halt promptly on
                    // any stall or I/O error (review 834 #4914).
                    if unproved_after == 0
                        || real_io_err
                        || (unproved_after >= unproved_before && passes > 1)
                        || Instant::now() >= last_progress + remote::REFRESH_WAIT / 2
                    {
                        break;
                    }
                }
            }
            // If the bounded digest index has evicted entries, a `RejectAll` replacement exists,
            // a bucket read failed and retired a coordinate during this call, OR a prior call
            // retired a coordinate without yet completing an error-free alternate-pack scan
            // (board 16481, review 787 #4689), run a bounded, targeted on-demand scan for ONLY the
            // still-missing digests, retrying up to `MAX_EVICTED_RETRIES` times if a newer
            // candidate was stale/retired so an alternate intact copy is still discovered.
            let scan_all_evicted = self.index_has_evictions()
                || self.has_reject_all_replaced_packs()
                || self.pending_alternate_lookup_overflowed();
            let any_pending_alt = (0..wanted.len()).any(|at| {
                found[at].is_none()
                    && !unavailable.contains_key(&at)
                    && (failed_coords.contains(&at) || self.needs_alternate_lookup(&wanted[at]))
            });
            if discovery_err.is_none()
                && needs_discovery(&found, &unavailable)
                && (scan_all_evicted || any_pending_alt)
            {
                let mut tried: HashSet<(Sha, Remote)> = HashSet::new();
                for round in 0..MAX_EVICTED_RETRIES {
                    if discovery_err.is_some() || !needs_discovery(&found, &unavailable) {
                        break;
                    }
                    let alt_gen = self.pending_alternate_lookup_gen();
                    let mut still_wanted: HashSet<Digest> = HashSet::new();
                    for at in 0..wanted.len() {
                        if found[at].is_some() || unavailable.contains_key(&at) {
                            continue;
                        }
                        if !(scan_all_evicted
                            || failed_coords.contains(&at)
                            || self.needs_alternate_lookup(&wanted[at]))
                        {
                            continue;
                        }
                        let digest = wanted[at];
                        if self.refresher.might_be_in_bucket(&digest) {
                            still_wanted.insert(digest);
                        } else {
                            bucket_cell::buggify::probe("cas_bloom_reject");
                            self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                        }
                    }
                    if still_wanted.is_empty() {
                        break;
                    }
                    let (recovered, err) =
                        remote::lookup_evicted(self, &still_wanted, &tried).await;
                    if let Some(err) = err {
                        discovery_err.get_or_insert(err);
                    } else {
                        for digest in &still_wanted {
                            if !recovered.contains_key(digest) {
                                self.clear_pending_alternate_lookup_if_before(digest, alt_gen);
                            }
                        }
                    }
                    for (digest, remote) in &recovered {
                        self.learn_remote(digest.sha, remote.clone());
                    }
                    let reads: Vec<(usize, Remote)> = (0..wanted.len())
                        .filter(|at| found[*at].is_none() && !unavailable.contains_key(at))
                        .filter_map(|at| {
                            let remote = recovered.get(&wanted[at])?;
                            Some((at, remote.clone()))
                        })
                        .collect();
                    if reads.is_empty() {
                        break;
                    }
                    let attempted: Vec<usize> = reads.iter().map(|(at, _)| *at).collect();
                    for (at, remote) in &reads {
                        tried.insert((wanted[*at].sha, remote.clone()));
                    }
                    self.read_bucket_batch(
                        wanted,
                        reads,
                        &mut found,
                        &mut unavailable,
                        &mut failed_coords,
                    )
                    .await;
                    if round + 1 == MAX_EVICTED_RETRIES {
                        for at in attempted {
                            if found[at].is_none() {
                                unavailable.entry(at).or_insert_with(|| {
                                    format!(
                                        "evicted coordinate recovery exhausted \
                                         {MAX_EVICTED_RETRIES} stale-candidate retries"
                                    )
                                });
                            }
                        }
                    }
                }
            }
            for (at, blob) in found.iter().enumerate() {
                if blob.is_none()
                    && discovery_err.is_none()
                    && !unavailable.contains_key(&at)
                    && let Some(keys) = prioritized_retired.get(&wanted[at].sha)
                {
                    for key in keys {
                        if self.is_pack_not_found_retired(key)
                            && !self
                                .refresher
                                .was_retired_pack_proved_absent_since(key, retired_baseline)
                        {
                            let err = self.refresher.retired_probe_error(key).unwrap_or_else(|| {
                                format!(
                                    "checking retired pack {key}: not conclusively probed during \
                                     refresh"
                                )
                            });
                            unavailable.insert(at, err);
                            break;
                        }
                    }
                }
            }
        }
        found
            .into_iter()
            .zip(wanted)
            .enumerate()
            .map(|(at, (blob, digest))| {
                blob.ok_or_else(|| {
                    let sha = format::hex(&digest.sha);
                    match unavailable.remove(&at).or_else(|| discovery_err.clone()) {
                        Some(why) => Status::unavailable(format!("{sha}: the bucket: {why}")),
                        None => {
                            self.counts.missing.fetch_add(1, Ordering::Relaxed);
                            Status::not_found(format!("{sha}: no host has it, nor the bucket"))
                        }
                    }
                })
            })
            .collect()
    }

    /// Collects authoritative (`entry.remote`) bucket coordinates for still-unresolved blobs,
    /// skipping any pack proved missing (`404`) in the bucket (review 564 #3628).
    fn authoritative_reads(
        &self,
        wanted: &[Digest],
        found: &[Option<Arc<[u8]>>],
        unavailable: &HashMap<usize, String>,
    ) -> Vec<(usize, Remote)> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        (0..wanted.len())
            .filter(|at| found[*at].is_none() && !unavailable.contains_key(at))
            .filter_map(|at| {
                let remote = index
                    .peek(&wanted[at].sha)
                    .and_then(|entry| entry.live_remote(&retired_packs).cloned())?;
                Some((at, remote))
            })
            .collect()
    }

    /// Collects historical `404 NotFound`-retired pack keys previously known to hold any digest in
    /// `digests` (from `entry.retired`, `entry.remote`, or `entry.hinted`, so sibling digests in a
    /// pack retired by another digest's 404 also prioritize it) without mutating the priority queue
    /// yet (board 16551, review 781 #4657, review 787 #4686/#4688, review 799 #4757).
    fn collect_retired_pack_keys_for_digests(
        &self,
        digests: impl IntoIterator<Item = Digest>,
    ) -> HashMap<Sha, Vec<Arc<str>>> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        if retired_packs.is_empty() {
            return HashMap::new();
        }
        let mut by_sha: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
        for digest in digests {
            let Some(entry) = index.peek(&digest.sha) else { continue };
            let candidates = [
                entry
                    .retired
                    .as_ref()
                    .filter(|(_, reason)| *reason == RetireReason::Replaced)
                    .map(|(remote, _)| &remote.key),
                entry.remote.as_ref().map(|remote| &remote.key),
                entry.hinted.as_ref().map(|remote| &remote.key),
            ];
            for key in candidates.into_iter().flatten() {
                if retired_packs.peek(key).is_some_and(|info| !info.corrupt_object) {
                    let sha_keys = by_sha.entry(digest.sha).or_default();
                    if !sha_keys.iter().any(|existing| existing == key) {
                        sha_keys.push(Arc::clone(key));
                    }
                }
            }
        }
        by_sha
    }

    /// Reads `reads` from the bucket up to 32 at a time, caching successful blobs, recording
    /// per-digest bucket outages in `unavailable`, and noting indexes whose coordinate failed
    /// verification or returned 404 in `failed_coords` (board 16481).
    async fn read_bucket_batch(
        self: &Arc<Self>,
        wanted: &[Digest],
        reads: Vec<(usize, Remote)>,
        found: &mut [Option<Arc<[u8]>>],
        unavailable: &mut HashMap<usize, String>,
        failed_coords: &mut HashSet<usize>,
    ) {
        if reads.is_empty() {
            return;
        }
        // Made first, then polled 32 at once: a stream mapping a closure that borrows is no
        // future a `Send` service's can hold (rust-lang/rust#102211).
        let mut reading = Vec::with_capacity(reads.len());
        for (at, remote) in reads {
            let digest = wanted[at];
            reading.push(async move {
                let blob = remote::read(self, &digest, &remote)
                    .await
                    .map(|opt| opt.map(|outcome| outcome.bytes));
                if let Ok(Some(blob)) = &blob {
                    self.cache(&digest, blob);
                }
                (at, blob)
            });
        }
        let read: Vec<(usize, Result<Option<Arc<[u8]>>, String>)> =
            futures::stream::iter(reading).buffer_unordered(32).collect().await;
        for (at, blob) in read {
            match blob {
                Ok(Some(blob)) => found[at] = Some(blob),
                Ok(None) => {
                    failed_coords.insert(at);
                }
                Err(why) => drop(unavailable.insert(at, why)),
            }
        }
    }

    /// Fetches `wanted` from `address`, checking digests without caching (callers deduplicate and
    /// cache the winning reply once; review 517 finding 3319).
    async fn fetch_from(&self, address: &str, wanted: &[Digest]) -> Vec<Option<Arc<[u8]>>> {
        let mut got = vec![None; wanted.len()];
        let Some(mut guard) = self.admit_peer(address) else {
            return got;
        };
        if let Err(err) = self.ensure_peer_site(address, &mut guard).await {
            guard.failed(self, err);
            return got;
        }
        let mut asking: BTreeMap<Sha, Vec<usize>> = BTreeMap::new();
        for at in 0..wanted.len() {
            asking.entry(wanted[at].sha).or_default().push(at);
        }
        let shas: Vec<Sha> = asking.keys().copied().collect();
        for chunk in shas.chunks(MOST_PEER_DIGESTS) {
            let given = match peer::read(self, address, guard.peer_gen(), chunk).await {
                Ok(given) => given,
                Err(err) => {
                    guard.failed(self, err);
                    return got;
                }
            };
            for (sha, blob) in given {
                for at in asking.get(&sha).into_iter().flatten() {
                    let digest = &wanted[*at];
                    if got[*at].is_none() && check_found(digest, &blob) {
                        got[*at] = Some(Arc::clone(&blob));
                    }
                }
            }
        }
        guard.succeeded();
        got
    }

    /// Reads those of `wanted` not `found` yet from the peer at `address`, each checked, then kept
    /// in memory and on this host's disk as a cache: each blob asked once, however many times it
    /// is wanted.
    async fn read_from(
        self: &Arc<Self>,
        address: &str,
        wanted: &[Digest],
        found: &mut [Option<Arc<[u8]>>],
    ) {
        let missing: Vec<usize> = (0..wanted.len()).filter(|at| found[*at].is_none()).collect();
        if missing.is_empty() {
            return;
        }
        let asked: Vec<Digest> = missing.iter().map(|at| wanted[*at]).collect();
        let got = self.fetch_from(address, &asked).await;
        for (at, blob) in missing.into_iter().zip(got) {
            if let Some(blob) = blob {
                bucket_cell::buggify::probe("cas_hit_peer_hint");
                self.counts.from_peers.fetch_add(1, Ordering::Relaxed);
                self.cache(&wanted[at], &blob);
                found[at] = Some(blob);
            }
        }
    }

    /// Keeps a blob read from elsewhere, checked: in memory, and on this host's disk as a cache
    /// (best-effort, bounded by disk write policy/allowance and detached cache-fill memory and
    /// concurrency caps; boards 15951, 15952).
    fn cache(&self, digest: &Digest, blob: &Arc<[u8]>) {
        self.remember(digest.sha, blob);
        let needed_kib = bytes_to_kib(blob.len() as u64);
        if needed_kib > self.cache_fill_limit_kib {
            return;
        }
        let Ok(byte_permit) = self.cache_fill_kib.clone().try_acquire_many_owned(needed_kib) else {
            return;
        };
        let Ok(slot_permit) = self.cache_fill_slots.clone().try_acquire_owned() else {
            return;
        };
        let packed_upper = format::HEADER
            .saturating_add(blob.len() as u64)
            .saturating_add(format::ENTRY)
            .saturating_add(format::TRAILER);
        let Some(disk_reservation) = self.store.reserve_cache(packed_upper) else {
            return;
        };
        let local = self.index.lock().unwrap().peek(&digest.sha).is_some_and(|e| e.local.is_some());
        if local || !self.caching.lock().unwrap().insert(digest.sha) {
            return;
        }
        let Some(cas) = self.me.upgrade() else {
            self.caching.lock().unwrap().remove(&digest.sha);
            return;
        };
        let (digest, blob) = (*digest, Arc::clone(blob));
        self.spawn(async move {
            let _byte_permit = byte_permit;
            let _slot_permit = slot_permit;
            let record = {
                let Ok(_compress) = cas.cache_compress.acquire().await else {
                    cas.caching.lock().unwrap().remove(&digest.sha);
                    return;
                };
                let level = cas.settings.level;
                host_fs::blocking_async(|| format::Record::of(digest.sha, &blob, level)).await
            };
            // Synchronously reclaim sealed evictable packs if needed so best-effort cache fills
            // never combine with sealed packs and concurrent puts to exceed `disk_bytes` or
            // `spare_for_cas()` (review 595 #3775).
            if cas.evict_for_write_with(false).await.is_err() {
                drop(disk_reservation);
                cas.caching.lock().unwrap().remove(&digest.sha);
                return;
            }
            match cas.writer.cache(record, disk_reservation).await {
                Ok((pack, stored)) => {
                    cas.place(digest.sha, digest.size, pack, stored, false);
                    bucket_cell::buggify::probe("cas_cache_disk");
                    cas.counts.cached.fetch_add(1, Ordering::Relaxed);
                }
                Err(err) => log::warn!("cladefsd: CAS: caching a blob on the host's disk: {err}"),
            }
            cas.caching.lock().unwrap().remove(&digest.sha);
        });
    }

    /// What is known of where each of `shas` is: this host's index's, and, unless that says where
    /// in the bucket it is, its owner's, if another host: each blob asked of it once, its answer
    /// every place it is wanted's (review 501 finding 3163). In their order.
    async fn locate(&self, shas: Vec<Sha>) -> Vec<Option<Located>> {
        let mut located: Vec<Option<Located>> =
            shas.iter().map(|sha| self.located_here(sha)).collect();
        let mut by_owner: HashMap<String, BTreeMap<Sha, Vec<usize>>> = HashMap::new();
        for (at, sha) in shas.iter().enumerate() {
            if located[at].as_ref().is_some_and(|here| here.remote.is_some()) {
                continue;
            }
            if let Some(owner) = self.other_owner(sha) {
                by_owner.entry(owner).or_default().entry(*sha).or_default().push(at);
            }
        }
        let asked = by_owner.into_iter().map(|(owner, wanted)| async move {
            let Some(mut guard) = self.admit_peer(&owner) else {
                return (wanted, Vec::new());
            };
            if let Err(err) = self.ensure_peer_site(&owner, &mut guard).await {
                guard.failed(self, err);
                return (wanted, Vec::new());
            }
            let shas: Vec<Sha> = wanted.keys().copied().collect();
            let mut answers = Vec::new();
            for chunk in shas.chunks(MOST_PEER_DIGESTS) {
                match peer::locate(self, &owner, guard.peer_gen(), chunk).await {
                    Ok((found, verified_inc)) => {
                        if verified_inc.is_some() {
                            guard.mark_site_verified(verified_inc);
                        }
                        answers.extend(found);
                    }
                    Err(err) => {
                        guard.failed(self, err);
                        return (wanted, answers);
                    }
                }
            }
            guard.succeeded();
            (wanted, answers)
        });
        for (wanted, answers) in futures::future::join_all(asked).await {
            for (sha, location) in answers {
                // An answer of a blob not asked is none.
                let Some(ats) = wanted.get(&sha) else { continue };
                // Drop peer-returned coordinates already retired locally (either per-blob or via
                // `retired_packs`) BEFORE both hint caching and returning `Located`, so
                // unconfirmed `FindMissingBlobs` never suppresses a repair upload on a peer's
                // stale pack coordinate (board 16054 / review 565 #3633).
                let live_remote = location.remote.filter(|remote| !self.is_retired(&sha, remote));
                if let Some(remote) = &live_remote {
                    self.learn_hint(sha, remote.clone());
                }
                for at in ats {
                    let known = located[*at].get_or_insert_with(|| Located {
                        size: location.size,
                        ..Located::default()
                    });
                    known.data = known.data.take().or_else(|| location.data.clone());
                    known.remote = known.remote.take().or_else(|| live_remote.clone());
                    add_holders(&mut known.holders, &location.holders);
                }
            }
        }
        located
    }

    /// What this host's index says of where `sha` is, if anywhere (excluding retired packs;
    /// review 564 #3628).
    fn located_here(&self, sha: &Sha) -> Option<Located> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let entry = index.peek(sha).filter(|entry| entry.live_anywhere(&retired_packs))?;
        Some(Located {
            size: entry.size,
            data: None,
            remote: entry.live_in_bucket(&retired_packs).cloned(),
            holders: entry.holders.clone(),
        })
    }

    /// Reads, and checks, each of `wanted` the bucket holds as a peer says alone: the place it was
    /// read at counts as the bucket's say-so then, and one it isn't at is forgotten
    /// ([`remote::read`]).
    async fn check_hints(&self, wanted: &[Digest]) {
        let hinted: Vec<(Digest, Remote)> = {
            let index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let hinted = wanted.iter().filter_map(|digest| {
                let entry = index
                    .peek(&digest.sha)
                    .filter(|entry| entry.live_remote(&retired_packs).is_none())?;
                Some((*digest, entry.live_hinted(&retired_packs).cloned()?))
            });
            hinted.collect()
        };
        let mut reading = Vec::with_capacity(hinted.len());
        for (digest, remote) in hinted {
            reading.push(async move {
                // Verified, it is noted (without materializing multi-GiB raw blobs; review 861
                // #5042); not there, forgotten; the bucket out of reach, checked again next time.
                if let Err(err) = remote::verify(self, &digest, &remote).await {
                    log::warn!("cladefsd: CAS: checking where a peer says a blob is: {err}");
                }
            });
        }
        futures::stream::iter(reading).buffer_unordered(HINTS_AT_ONCE).collect::<Vec<()>>().await;
    }

    /// Those of `wanted` no host has, nor the bucket, as far as this host and their owners know;
    /// never the empty blob, which every host has. If `confirm`, what a peer says alone counts
    /// only once checked (review 509 finding 3224): bytes it gave, against their digest, then kept
    /// here; a place in the bucket it named, read there; and a blob held by peers alone, as far as
    /// this host knows, only if one of them says it holds it still (review 501 finding 3175): a
    /// host gone since it said so holds nothing. Each blob looked at once, however many times it
    /// is wanted (review 509 finding 3232). Returns `UNAVAILABLE` if on-demand bucket discovery
    /// fails or times out so durable blobs are not falsely reported missing (review 517 finding
    /// 3312).
    pub(crate) async fn find_missing(
        &self,
        wanted: &[Digest],
        confirm: bool,
    ) -> Result<Vec<Digest>, Status> {
        self.find_missing_with_remotes(wanted, confirm).await.map(|(missing, _)| missing)
    }

    /// Implementation of [`Self::find_missing`] that also returns any authoritative bucket
    /// coordinates recovered directly during this call so [`Self::resolve_and_admit`] preserves
    /// them even when `wanted.len() > index_entries` (review 562 #3611).
    async fn find_missing_with_remotes(
        &self,
        wanted: &[Digest],
        confirm: bool,
    ) -> Result<(Vec<Digest>, HashMap<Sha, Remote>), Status> {
        let mut recovered_remotes: HashMap<Sha, Remote> = HashMap::new();
        let known = |index: &mut DigestIndex,
                     retired_packs: &RetiredPacks,
                     recovered: &mut HashMap<Sha, Remote>,
                     digest: &Digest| {
            if digest.intrinsic() {
                return true;
            }
            let Some(entry) = index.get(&digest.sha) else {
                return false;
            };
            if entry.size != digest.size {
                return false;
            }
            let live_remote = match confirm {
                false => entry.live_remote(retired_packs),
                true => entry.live_verified_remote(retired_packs),
            };
            if let Some(remote) = live_remote {
                recovered.entry(digest.sha).or_insert_with(|| remote.clone());
            }
            match confirm {
                false => entry.live_anywhere(retired_packs),
                true => entry.local.is_some() || live_remote.is_some(),
            }
        };
        let all_known = {
            let mut index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            wanted
                .iter()
                .all(|digest| known(&mut index, &retired_packs, &mut recovered_remotes, digest))
        };
        if !all_known {
            self.indexed().await;
        }
        let unknown: Vec<usize> = {
            let mut index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            (0..wanted.len())
                .filter(|at| {
                    !known(&mut index, &retired_packs, &mut recovered_remotes, &wanted[*at])
                })
                .collect()
        };
        let located = self.locate(unknown.iter().map(|at| wanted[*at].sha).collect()).await;
        let mut missing: Vec<usize> = Vec::new();
        // What a peer says alone of each blob, to check: where it says it is, who holds it, and
        // where it is wanted.
        let mut checks: HashMap<Sha, (Option<Remote>, Vec<Arc<str>>, Vec<usize>)> = HashMap::new();
        // Those whose bytes a peer gave, checked.
        let mut given: HashSet<Sha> = HashSet::new();
        for (at, location) in unknown.into_iter().zip(located) {
            let digest = wanted[at];
            let Some(location) = location.filter(|location| location.size == digest.size) else {
                missing.push(at);
                continue;
            };
            if !confirm {
                let anywhere = location.remote.is_some()
                    || location.data.is_some()
                    || !location.holders.is_empty();
                if !anywhere {
                    missing.push(at);
                }
                continue;
            }
            // Each blob looked at once, however many times wanted: its bytes checked, and kept,
            // once (review 527 finding 3396).
            if given.contains(&digest.sha) {
                continue;
            }
            if let Some(check) = checks.get_mut(&digest.sha) {
                check.2.push(at);
                continue;
            }
            if let Some(blob) = location.data.filter(|blob| check_found(&digest, blob)) {
                self.cache(&digest, &blob);
                given.insert(digest.sha);
                continue;
            }
            checks.insert(digest.sha, (location.remote, location.holders, vec![at]));
        }
        if !checks.is_empty() {
            let mut reading = Vec::new();
            for (sha, (remote, _, ats)) in &checks {
                let Some(remote) = remote.clone() else { continue };
                let digest = Digest { sha: *sha, size: wanted[ats[0]].size };
                reading.push(async move {
                    let verified = remote::verify(self, &digest, &remote).await;
                    matches!(verified, Ok(Some(true))).then_some((digest.sha, remote))
                });
            }
            let read_map: HashMap<Sha, Remote> = futures::stream::iter(reading)
                .buffer_unordered(HINTS_AT_ONCE)
                .filter_map(|read| async move { read })
                .collect()
                .await;
            for (sha, remote) in &read_map {
                recovered_remotes.insert(*sha, remote.clone());
            }
            let held_alone: Vec<(Sha, Vec<Arc<str>>)> = checks
                .iter()
                .filter(|(sha, (_, holders, _))| {
                    !read_map.contains_key(*sha) && !holders.is_empty()
                })
                .map(|(sha, (_, holders, _))| (*sha, holders.clone()))
                .collect();
            let confirmed = match held_alone.is_empty() {
                true => HashSet::new(),
                false => self.confirm_held(&held_alone).await,
            };
            for (sha, (_, _, ats)) in checks {
                if !read_map.contains_key(&sha) && !confirmed.contains(&sha) {
                    missing.extend(ats);
                }
            }
            missing.sort_unstable();
        }
        let mut missing: Vec<Digest> = missing.into_iter().map(|at| wanted[at]).collect();
        if !missing.is_empty() {
            let mut refresh_err: Option<String> = None;
            if confirm {
                if let Err(err) = self.verify_unverified_manifest_packs(&missing).await {
                    refresh_err.get_or_insert(err);
                }
                let mut index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                missing.retain(|digest| {
                    !known(&mut index, &retired_packs, &mut recovered_remotes, digest)
                });
            }
            if !missing.is_empty() && refresh_err.is_none() {
                refresh_err = self.refresher.refresh_manifests().await.err();
                if confirm && refresh_err.is_none() {
                    if let Err(err) = self.verify_unverified_manifest_packs(&missing).await {
                        refresh_err.get_or_insert(err);
                    }
                }
                let mut index = self.index.lock().unwrap();
                let retired_packs = self.retired_packs.lock().unwrap();
                missing.retain(|digest| {
                    !known(&mut index, &retired_packs, &mut recovered_remotes, digest)
                });
            }
            // Match `get()`: discover packs uploaded after `flush_ms` before their host writes a
            // periodic index manifest when a peer is unreachable or crashed (board 16031), and
            // advance through bounded retired-pack probe passes so large batches (> 32 retired
            // historical packs) always make forward progress to completion (review 799 #4757).
            let mut prioritized_retired: HashMap<Sha, Vec<Arc<str>>> = HashMap::new();
            let mut retired_baseline = 0u64;
            if !missing.is_empty() && refresh_err.is_none() {
                retired_baseline = self.refresher.retired_probe_pass();
                prioritized_retired =
                    self.collect_retired_pack_keys_for_digests(missing.iter().copied());
                let mut last_progress = Instant::now();
                let mut passes = 0usize;
                loop {
                    let mut unproved_keys: Vec<Arc<str>> = Vec::new();
                    let mut seen_keys: HashSet<Arc<str>> = HashSet::new();
                    for &digest in &missing {
                        if let Some(keys) = prioritized_retired.get(&digest.sha) {
                            for key in keys {
                                if self.is_pack_not_found_retired(key)
                                    && !self
                                        .refresher
                                        .was_retired_pack_proved_absent_since(key, retired_baseline)
                                    && seen_keys.insert(Arc::clone(key))
                                {
                                    unproved_keys.push(Arc::clone(key));
                                }
                            }
                        }
                    }
                    if passes > 0 && unproved_keys.is_empty() {
                        break;
                    }
                    let unproved_before = unproved_keys.len();
                    if !unproved_keys.is_empty() {
                        self.refresher.prioritize_retired_probes(unproved_keys);
                    }
                    refresh_err = self.refresher.refresh_packs().await.err();
                    passes += 1;
                    {
                        let mut index = self.index.lock().unwrap();
                        let retired_packs = self.retired_packs.lock().unwrap();
                        missing.retain(|digest| {
                            !known(&mut index, &retired_packs, &mut recovered_remotes, digest)
                        });
                    }
                    if refresh_err.is_some() || missing.is_empty() || unproved_before == 0 {
                        break;
                    }
                    let mut unproved_after = 0usize;
                    let mut real_io_err = false;
                    let mut counted = HashSet::new();
                    for &digest in &missing {
                        if let Some(keys) = prioritized_retired.get(&digest.sha) {
                            for key in keys {
                                if self.is_pack_not_found_retired(key)
                                    && !self
                                        .refresher
                                        .was_retired_pack_proved_absent_since(key, retired_baseline)
                                    && counted.insert(Arc::clone(key))
                                {
                                    unproved_after += 1;
                                    if self
                                        .refresher
                                        .retired_probe_error_info(key)
                                        .is_some_and(|(_, deferred)| !deferred)
                                    {
                                        real_io_err = true;
                                    }
                                }
                            }
                        }
                    }
                    if unproved_after < unproved_before {
                        last_progress = Instant::now();
                    }
                    // Continue as long as the finite `unproved` set strictly shrinks (bounded
                    // termination: at most `initial_unproved + 1` passes) and halt promptly on
                    // any stall or I/O error (review 834 #4914).
                    if unproved_after == 0
                        || real_io_err
                        || (unproved_after >= unproved_before && passes > 1)
                        || Instant::now() >= last_progress + remote::REFRESH_WAIT / 2
                    {
                        break;
                    }
                }
            }
            // If the bounded digest index has evicted entries, scan durable local pack tables in
            // ONE batched pass off the worker thread, then run a bounded targeted bucket scan for
            // only the remaining digests so evicted coordinates remain discoverable even when
            // `missing.len() > index_entries` (boards 15954, 15979, review 562 #3605/#3610/#3611).
            if !missing.is_empty() && self.index_has_evictions() {
                let missed: HashSet<Sha> = missing.iter().map(|d| d.sha).collect();
                let hits = host_fs::blocking_async(|| {
                    self.store.lookup_local_batch(&missed, &self.settings)
                })
                .await;
                if !hits.is_empty() {
                    bucket_cell::buggify::probe("cas_local_batch_fallback");
                    missing.retain(|digest| {
                        let Some(&(pack, stored, own, ref remote_key)) = hits.get(&digest.sha)
                        else {
                            return true;
                        };
                        if stored.raw_len != digest.size {
                            return true;
                        }
                        let placed = self.place(digest.sha, stored.raw_len, pack, stored, own);
                        let mut has_remote = false;
                        if let Some((key, remote_verified)) = remote_key {
                            let remote = Remote { key: Arc::clone(key), stored };
                            if !self.is_retired(&digest.sha, &remote) {
                                self.learn_remote_with(
                                    digest.sha,
                                    remote.clone(),
                                    *remote_verified,
                                );
                                if *remote_verified || !confirm {
                                    if *remote_verified {
                                        recovered_remotes.insert(digest.sha, remote);
                                    }
                                    has_remote = true;
                                }
                            }
                        }
                        !(placed || has_remote)
                    });
                }
            }
            let scan_all_evicted = self.index_has_evictions()
                || self.has_reject_all_replaced_packs()
                || self.pending_alternate_lookup_overflowed();
            if !missing.is_empty()
                && refresh_err.is_none()
                && (scan_all_evicted || missing.iter().any(|d| self.needs_alternate_lookup(d)))
            {
                let alt_gen = self.pending_alternate_lookup_gen();
                let mut still_wanted: HashSet<Digest> = HashSet::new();
                for &digest in &missing {
                    if !(scan_all_evicted || self.needs_alternate_lookup(&digest)) {
                        continue;
                    }
                    if self.refresher.might_be_in_bucket(&digest) {
                        still_wanted.insert(digest);
                    } else {
                        bucket_cell::buggify::probe("cas_bloom_reject");
                        self.clear_pending_alternate_lookup_if_before(&digest, alt_gen);
                    }
                }
                if !still_wanted.is_empty() {
                    let empty_exclude = HashSet::new();
                    let mut remaining = still_wanted.clone();
                    let mut verified: HashMap<Digest, Remote> = HashMap::new();
                    let mut last_err: Option<String> = None;
                    for attempt in 0..2 {
                        let (recovered, err) = remote::lookup_evicted_with_provenance(
                            self,
                            &remaining,
                            &empty_exclude,
                        )
                        .await;
                        if let Some(err) = err {
                            last_err.get_or_insert(err);
                        }
                        // If either bounded retirement map has ever overflowed, conservatively
                        // revalidate recovered coordinates via `remote::read` / `read_at_gen` before
                        // trusting them as present so overflowed negative history can never
                        // resurrect known-bad coordinates (review 563 #3623). Phase 2 live-suffix
                        // coordinates carry the generation captured BEFORE reading the pack suffix
                        // so a replacement reconciled between suffix discovery and payload GET is
                        // rejected rather than combining two pack versions, and triggers one retry
                        // of discovery (review 680 #4288, review 683 #4303).
                        let mut retry_stale: HashSet<Digest> = HashSet::new();
                        if self.retirement_overflowed() {
                            let mut checks = Vec::with_capacity(recovered.len());
                            for (digest, (remote, live_suffix_gen)) in recovered {
                                checks.push(async move {
                                    let seen_gen =
                                        live_suffix_gen.unwrap_or_else(|| self.quarantine_gen());
                                    match remote::verify_at_gen(self, &digest, &remote, seen_gen)
                                        .await
                                    {
                                        Ok(remote::VerifyAtGen::Found {
                                            confirmed,
                                            verified_direct,
                                        }) if confirmed
                                            || (live_suffix_gen.is_some() && verified_direct) =>
                                        {
                                            Ok((digest, Some(remote), false))
                                        }
                                        Ok(remote::VerifyAtGen::Found { .. })
                                            if live_suffix_gen.is_some() =>
                                        {
                                            Ok((digest, None, true))
                                        }
                                        Ok(remote::VerifyAtGen::Superseded) => {
                                            Ok((digest, None, true))
                                        }
                                        Ok(
                                            remote::VerifyAtGen::Found { .. }
                                            | remote::VerifyAtGen::Missing,
                                        ) => Ok((digest, None, false)),
                                        Err(err) => Err(err),
                                    }
                                });
                            }
                            let results: Vec<Result<(Digest, Option<Remote>, bool), String>> =
                                futures::stream::iter(checks)
                                    .buffer_unordered(HINTS_AT_ONCE)
                                    .collect()
                                    .await;
                            for res in results {
                                match res {
                                    Ok((digest, Some(remote), _)) => {
                                        verified.insert(digest, remote);
                                    }
                                    Ok((digest, None, true)) => {
                                        retry_stale.insert(digest);
                                    }
                                    Ok((_, None, false)) => {}
                                    Err(read_err) => {
                                        refresh_err.get_or_insert(read_err);
                                    }
                                }
                            }
                        } else {
                            for (d, (r, _)) in recovered {
                                verified.insert(d, r);
                            }
                        }
                        if retry_stale.is_empty() {
                            break;
                        }
                        if attempt == 1 {
                            // If a concurrent pack replacement superseded revalidation a second
                            // time, surface a retriable UNAVAILABLE error rather than falsely
                            // reporting a durable output as missing (review 685 #4305, board
                            // 16310).
                            refresh_err.get_or_insert_with(|| {
                                "pack metadata superseded concurrently during revalidation"
                                    .to_owned()
                            });
                            break;
                        }
                        remaining = retry_stale;
                    }
                    for (digest, remote) in &verified {
                        self.learn_remote(digest.sha, remote.clone());
                        self.clear_pending_alternate_lookup_if_before(digest, alt_gen);
                        recovered_remotes.insert(digest.sha, remote.clone());
                    }
                    missing.retain(|digest| !verified.contains_key(digest));
                    if last_err.is_none() && refresh_err.is_none() {
                        for digest in &still_wanted {
                            if !verified.contains_key(digest) {
                                self.clear_pending_alternate_lookup_if_before(digest, alt_gen);
                            }
                        }
                    } else if still_wanted.iter().any(|digest| !verified.contains_key(digest))
                        && let Some(err) = last_err
                    {
                        refresh_err.get_or_insert(err);
                    }
                }
            }
            if !missing.is_empty() && refresh_err.is_none() {
                for digest in &missing {
                    if let Some(keys) = prioritized_retired.get(&digest.sha) {
                        for key in keys {
                            if self.is_pack_not_found_retired(key)
                                && !self
                                    .refresher
                                    .was_retired_pack_proved_absent_since(key, retired_baseline)
                            {
                                refresh_err = Some(
                                    self.refresher.retired_probe_error(key).unwrap_or_else(|| {
                                        format!(
                                            "checking retired pack {key}: not conclusively probed \
                                             during refresh"
                                        )
                                    }),
                                );
                                break;
                            }
                        }
                    }
                    if refresh_err.is_some() {
                        break;
                    }
                }
            }
            if !missing.is_empty()
                && let Some(why) = refresh_err
            {
                return Err(Status::unavailable(format!("the bucket: {why}")));
            }
        }
        Ok((missing, recovered_remotes))
    }

    /// Of `held`, blobs and the peers said to hold them, those one of them says it holds now, as
    /// its answer to `CasLocate` names itself among their holders: a peer that answers it doesn't
    /// forgotten as one.
    async fn confirm_held(&self, held: &[(Sha, Vec<Arc<str>>)]) -> HashSet<Sha> {
        let mut by_holder: HashMap<Arc<str>, Vec<Sha>> = HashMap::new();
        for (sha, holders) in held {
            for holder in holders {
                by_holder.entry(Arc::clone(holder)).or_default().push(*sha);
            }
        }
        let asked = by_holder.into_iter().map(|(holder, shas)| async move {
            let mut held = HashSet::new();
            let Some(mut guard) = self.admit_peer(&holder) else {
                return held;
            };
            if let Err(err) = self.ensure_peer_site(&holder, &mut guard).await {
                guard.failed(self, err);
                return held;
            }
            for chunk in shas.chunks(MOST_PEER_DIGESTS) {
                match peer::locate(self, &holder, guard.peer_gen(), chunk).await {
                    Ok((answers, verified_inc)) => {
                        if verified_inc.is_some() {
                            guard.mark_site_verified(verified_inc);
                        }
                        // Answers of blobs asked alone (`peer::locate`).
                        for (sha, location) in answers {
                            let holds = location.data.is_some()
                                || location.holders.iter().any(|named| *named == holder);
                            if holds {
                                held.insert(sha);
                            }
                        }
                        for sha in chunk.iter().filter(|sha| !held.contains(*sha)) {
                            self.forget_holder(sha, &holder);
                        }
                    }
                    Err(err) => {
                        guard.failed(self, err);
                        return held;
                    }
                }
            }
            guard.succeeded();
            held
        });
        futures::future::join_all(asked).await.into_iter().flatten().collect()
    }

    /// Resolves `outputs` and registers the resulting [`ActionResult`] in [`Uploads`] atomically
    /// under `index` -> `retired` -> `progress` lock order so any subsequent [`Cas::retire`]
    /// directly strips matching output locations without replay logs or overflow, while preserving
    /// coordinates recovered directly during `find_missing_with_remotes` even when
    /// `outputs.len() > index_entries` (board 15996, review 554 #3575/#3578, review 562
    /// #3607/#3611). FAILED_PRECONDITION if an output is found nowhere.
    async fn resolve_and_admit(
        &self,
        outputs: &[Digest],
        result: Vec<u8>,
    ) -> Result<(upload::PublishAdmission<'_>, Arc<ActionResult>), Status> {
        let (missing, recovered) = self.find_missing_with_remotes(outputs, true).await?;
        if let Some(first) = missing.first() {
            return Err(Status::failed_precondition(format!(
                "{} of its outputs found nowhere, {} among them: put them first",
                missing.len(),
                format::hex(&first.sha)
            )));
        }
        let unplaced: Vec<Output> = outputs
            .iter()
            .map(|digest| {
                let at = recovered
                    .get(&digest.sha)
                    .filter(|remote| remote.stored.raw_len == digest.size)
                    .map(|remote| (Arc::clone(&remote.key), remote.stored));
                Output { sha: digest.sha, size: digest.size, at }
            })
            .collect();
        let index = self.index.lock().unwrap();
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        let resolved = Self::outputs_known_in(
            &index,
            &retired,
            &retired_packs,
            &replaced_packs,
            &pending_reconcile,
            &unplaced,
        );
        let kept = Arc::new(ActionResult { result, outputs: resolved });
        // Hold `index`, `retired`, `retired_packs`, `replaced_packs`, and
        // `pending_reconcile_packs` across `admit_resolved` (strict lock order) so no retirement
        // or pack replacement can slip between reading them and indexing the admission in
        // `Uploads` (review 622 #3923).
        let admission = self.uploads.admit_resolved(Arc::clone(&kept));
        drop(pending_reconcile);
        drop(replaced_packs);
        drop(retired_packs);
        drop(retired);
        drop(index);
        let admission = admission?;
        Ok((admission, kept))
    }

    /// `outputs`, each with where in the bucket it is, as the bucket says: where this host's index
    /// says now, of the output's length (review 509 finding 3225); or, the index saying nowhere,
    /// where `outputs` says, unless a read found it isn't there since (review 509 finding 3221,
    /// review 562 #3607, review 563 #3623, review 622 #3923).
    fn outputs_known(&self, outputs: &[Output]) -> Vec<Output> {
        let index = self.index.lock().unwrap();
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        Self::outputs_known_in(
            &index,
            &retired,
            &retired_packs,
            &replaced_packs,
            &pending_reconcile,
            outputs,
        )
    }

    fn outputs_known_in(
        index: &DigestIndex,
        retired: &Bounded<(Sha, Remote), RetireReason>,
        retired_packs: &RetiredPacks,
        replaced_packs: &ReplacedPacks,
        pending_reconcile: &HashSet<Arc<str>>,
        outputs: &[Output],
    ) -> Vec<Output> {
        let is_retired = |sha: &Sha, remote: &Remote| {
            retired.peek(&(*sha, remote.clone())).is_some()
                || retired_packs.peek(&remote.key).is_some()
                || replaced_packs.rejects(*sha, remote)
                || pending_reconcile.contains(&remote.key)
        };
        let at = |output: &Output| {
            let entry = index.peek(&output.sha);
            let remote =
                entry.filter(|entry| entry.remote_verified).and_then(|entry| entry.remote.as_ref());
            if let Some(remote) = remote
                .filter(|remote| remote.stored.raw_len == output.size)
                .filter(|remote| !is_retired(&output.sha, remote))
            {
                return Some((Arc::clone(&remote.key), remote.stored));
            }
            let (key, stored) = output.at.as_ref()?;
            let said = Remote { key: Arc::clone(key), stored: *stored };
            let retired_hit = entry.is_some_and(|entry| entry.is_retired_coord(&said))
                || is_retired(&output.sha, &said);
            (stored.raw_len == output.size && !retired_hit).then_some((said.key, said.stored))
        };
        outputs
            .iter()
            .map(|output| Output { sha: output.sha, size: output.size, at: at(output) })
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
        let (admission, kept) = self.resolve_and_admit(outputs, result).await?;
        self.actions.lock().unwrap().insert(action, Arc::clone(&kept));
        if let Some(owner) = self.other_owner(&action)
            && let Some(mut guard) = self.admit_peer(&owner)
        {
            match self.ensure_peer_site(&owner, &mut guard).await {
                Ok(()) => {
                    match peer::put_action(self, &owner, guard.peer_gen(), &action, &kept).await {
                        Ok(()) => guard.succeeded(),
                        Err(err) => guard.failed(self, err),
                    }
                }
                Err(err) => guard.failed(self, err),
            }
        }
        admission.publish(action);
        Ok(())
    }

    /// Keeps the result of `action` a peer gave this host, its owner: where it says its outputs
    /// are in the bucket a peer's say-so.
    pub(crate) fn keep_action(&self, action: Sha, kept: ActionResult) {
        self.learn_outputs(&kept.outputs);
        self.actions.lock().unwrap().insert(action, Arc::new(kept));
    }

    /// Notes where in the bucket each of `outputs` says it lives as an unverified hint rather than
    /// an authoritative remote coordinate: `get_action`'s subsequent `find_missing(..., true)`
    /// checks already-indexed manifests with zero extra GETs and range-verifies any unindexed
    /// coordinate before promoting it, so an old action wrapper from before a pack replacement can
    /// never restore a stale coordinate after restart (board 16140, review 623 #3930).
    fn learn_outputs(&self, outputs: &[Output]) {
        for output in outputs {
            if let Some((key, stored)) = &output.at {
                let remote = Remote { key: Arc::clone(key), stored: *stored };
                self.learn_hint(output.sha, remote);
            }
        }
    }

    /// The result of `action` this host holds, if any.
    pub(crate) fn held_action(&self, action: &Sha) -> Option<Arc<ActionResult>> {
        self.actions.lock().unwrap().get(action).cloned()
    }

    /// The result of `action`: this host's, its owner's, or the bucket's; none if none of them has
    /// one, or one of its outputs is found nowhere (a result whose outputs are lost is no result),
    /// those held by peers alone asked whether they hold them still.
    pub(crate) async fn get_action(
        self: &Arc<Self>,
        action: Sha,
    ) -> Result<Option<Arc<ActionResult>>, Status> {
        let mut found = self.held_action(&action);
        if found.is_none()
            && let Some(owner) = self.other_owner(&action)
            && let Some(mut guard) = self.admit_peer(&owner)
        {
            match self.ensure_peer_site(&owner, &mut guard).await {
                Ok(()) => match peer::get_action(self, &owner, guard.peer_gen(), &action).await {
                    Ok(kept) => {
                        guard.succeeded();
                        found = kept.map(Arc::new);
                    }
                    Err(err) => guard.failed(self, err),
                },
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
        if !self.find_missing(&outputs, true).await?.is_empty() {
            return Ok(None);
        }
        self.actions.lock().unwrap().insert(action, Arc::clone(&found));
        Ok(Some(found))
    }

    /// Returns once every blob given before it, and every action result kept before it, is in the
    /// bucket (or, a result whose outputs never reach it, given up): UNAVAILABLE if a pack fails to
    /// close, FAILED_PRECONDITION if a result outstanding was given up.
    pub(crate) async fn flush(self: &Arc<Self>) -> Result<(), Status> {
        // Begun before the blobs given before it are sealed, so that it is told every outcome
        // of theirs, and of the results kept before it, as it comes (review 509 finding 3217).
        let flush = self.uploads.flush();
        self.writer.seal().await.map_err(|err| {
            Status::unavailable(format!("closing the blobs given on the host's disk: {err}"))
        })?;
        // Wait for startup legacy `.up` manifest reconciliation before waiting on manifests so
        // `Flush` never succeeds before any unmanifested legacy `.up` pack has a durable manifest
        // published in `_cas/index/` (board 16051).
        if !*self.up_reconciled.borrow() {
            let _ = self.up_reconciled.subscribe().wait_for(|done| *done).await;
        }
        flush.wait().await
    }

    /// The daemon drains: everything flushed, within what is left of the drain's bound; the
    /// flush's failure the drain's (review 509 finding 3219).
    pub(crate) async fn drain(self: &Arc<Self>) -> Result<(), Status> {
        let flushed = self.flush().await;
        match &flushed {
            Ok(()) => {
                bucket_cell::buggify::probe("cas_drain_ok");
                log::info!("cladefsd: CAS drained: every blob given is in the bucket");
            }
            Err(status) => {
                bucket_cell::buggify::probe("cas_drain_err");
                log::error!("cladefsd: CAS drained: {}", status.message());
            }
        }
        flushed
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
             cached={} disk-bytes={} disk-dirty={} memory-bytes={}",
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
            count(&counts.cached),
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
