// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Simulated host lifecycle, control connections and seeded buckets for both madsim harnesses.

use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use cladefs::cladefsd::Daemon;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The control API's port, on each host's address.
const CONTROL: u16 = 7000;

/// The address of host `host`'s daemon's control API.
pub fn control(host: u8) -> SocketAddr {
    SocketAddr::new(host_ip(host), CONTROL)
}

/// cladefs: host `host`'s address on the simulated network.
pub fn host_ip(host: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, host))
}

/// The port of the daemons' peers' service, on each host's address.
const PEERS: u16 = 7001;

/// The address of host `host`'s daemon's peers' service.
pub fn peer(host: u8) -> SocketAddr {
    SocketAddr::new(control(host).ip(), PEERS)
}

/// What hosts' daemons keep, beyond their cells and their control API.
#[derive(Clone, Copy, Debug)]
pub struct Kept {
    /// Simulate an ephemeral first disk on a single or mixed storage host.
    pub scratch_first: bool,
    /// Of how many hosts, 1 to it, all serving their peers and asking each other: every host given
    /// the same list, itself among them, so that each finds a part's owner the same.
    pub peers: Option<u8>,
    /// Whether the host opens a local disk part cache (`CLADEFSD_PART_CACHE`), even without peers.
    pub part_cache: bool,
    /// Whether they keep ephemeral cells (doc-25).
    pub ephemeral: bool,
    /// cladefs: of hosts with a part cache, how many directories their part caches keep their
    /// shards in beyond the first, each a disk of a JBOD of its own (`CLADEFSD_PART_CACHE`,
    /// board 15001).
    pub more_shards: u8,
    /// cladefs: the most their part caches keep, if not all they can (`CLADEFSD_PART_CACHE_BYTES`):
    /// so that they evict.
    pub cache_bytes: Option<u64>,
    /// cladefs (board 16717): whether each host mounts a shared durable volume
    /// (`[disk].shared_volume_dir`) at [`wal_dir`], separate from its local JBOD root so crashes
    /// and StatefulSet PVC reattachment can be simulated independently.
    pub wal: bool,
    /// cladefs (board 16996): additional `ReadWrite` JBOD disks (`disk-1..disk-N`) alongside
    /// `disk-0`, each under its own sibling directory (`<root>/disk0`, `<root>/disk1`, ...) so
    /// per-disk volumes, single-disk `kill_disk`, and per-disk `stall_disk` faults are completely
    /// isolated from one another.
    pub extra_rw_disks: u8,
    /// cladefs (board 16996): when `extra_rw_disks > 0` and `wal == false`, mount each durable
    /// disk at a separate top-level PVC directory (`<root>/pvc{i}`) so per-disk PVCs can be
    /// detached and reattached independently across hosts.
    pub per_disk_wal_pvcs: bool,
    /// Optional `[disk].detach_idle_secs` override for tests exercising idle detach while open.
    pub wal_detach_idle_secs: Option<u64>,
    /// Optional `[daemon].drain_mode` override (`Bucket` default, `Wal` for fast SIGTERM).
    pub drain_mode: cladefs_core::config::DrainMode,
    /// When true, places `part-cache` on a separate local NVMe mount (`<root>/nvme-part-cache`)
    /// via `[disk].part_cache_dirs` so cross-device seeding is exercised (board 17308).
    pub nvme_part_cache: bool,
    /// `[bucket].ratchet`: whether booting ratchets the buckets to this build's latest (board
    /// 17383).
    pub ratchet: cladefs_core::config::RatchetPolicy,
}

impl Kept {
    /// Nothing more.
    pub const NONE: Self = Self {
        scratch_first: false,
        peers: None,
        part_cache: false,
        ephemeral: false,
        more_shards: 0,
        cache_bytes: None,
        wal: false,
        extra_rw_disks: 0,
        per_disk_wal_pvcs: false,
        wal_detach_idle_secs: None,
        drain_mode: cladefs_core::config::DrainMode::Bucket,
        nvme_part_cache: false,
        ratchet: cladefs_core::config::RatchetPolicy::Manual,
    };

    /// Durable volume (`Fsync::Wal`, board 16717).
    pub const fn wal() -> Self {
        Self { wal: true, ..Self::NONE }
    }

    /// Multi-disk JBOD host (`1 + extra` independent `ReadWrite` durable disks, board 16996).
    pub const fn multi_disk(extra: u8) -> Self {
        Self { extra_rw_disks: extra, ..Self::NONE }
    }

    /// Multi-disk JBOD host with separate per-disk PVC directories (`<root>/pvc{i}`, board 16996).
    pub const fn multi_disk_pvc_wals(extra: u8) -> Self {
        Self { extra_rw_disks: extra, per_disk_wal_pvcs: true, ..Self::NONE }
    }

    /// Multi-disk JBOD host forced onto a single shared `[disk].shared_volume_dir` (for comparing
    /// single-volume vs per-disk multi-volume behavior on identical JBOD topologies).
    pub const fn multi_disk_shared_wal(extra: u8) -> Self {
        Self { wal: true, extra_rw_disks: extra, ..Self::NONE }
    }

    /// Overrides `[disk].detach_idle_secs` on booted hosts.
    pub const fn with_wal_detach_idle_secs(mut self, secs: u64) -> Self {
        self.wal_detach_idle_secs = Some(secs);
        self
    }

    /// Overrides `[daemon].drain_mode` on booted hosts (board 17273).
    pub const fn with_drain_mode(mut self, mode: cladefs_core::config::DrainMode) -> Self {
        self.drain_mode = mode;
        self
    }

    /// Overrides `[bucket].ratchet` on booted hosts (board 17383).
    pub const fn with_ratchet(mut self, ratchet: cladefs_core::config::RatchetPolicy) -> Self {
        self.ratchet = ratchet;
        self
    }

    /// Places `part-cache` on a separate local NVMe directory via `[disk].part_cache_dirs` (board 17308).
    pub const fn with_nvme_part_cache(mut self) -> Self {
        self.nvme_part_cache = true;
        self
    }

    /// Local disk part cache without peer sharing.
    pub const fn part_cache() -> Self {
        Self { part_cache: true, ..Self::NONE }
    }

    /// Of `count` hosts, peers serving each other parts of the bucket's objects (TASK-406.2).
    pub const fn peers(count: u8) -> Self {
        Self { peers: Some(count), part_cache: true, ..Self::NONE }
    }

    /// Of `count` hosts, peers keeping ephemeral cells.
    pub fn ephemeral(count: u8) -> Self {
        Self { peers: Some(count), part_cache: true, ephemeral: true, ..Self::NONE }
    }

    /// cladefs: the `<disk>/part-cache` directories of a host whose primary root is `root`, if it
    /// keeps a part cache: each on its own simulated disk (`host_fs::faults::kill_disk` kills one
    /// shard alone).
    pub fn shards(&self, root: &Path) -> Vec<PathBuf> {
        if !self.part_cache && self.peers.is_none() && self.more_shards == 0 {
            return Vec::new();
        }
        std::iter::once(root.join("part-cache"))
            .chain(
                (1..=self.more_shards).map(|shard| root.join(format!("cache{shard}/part-cache"))),
            )
            .collect()
    }
}

/// cladefs: who a booting daemon is on the simulated network (board 15001): at address `ip`, its
/// control API at [`CONTROL`] there and its peers' service at [`PEERS`], at placement token
/// `token`, its peers at the addresses `peers` (its [`Kept::peers`] count's hosts', or its own
/// alone). A host is at its own number's address, token and peers ([`Seat::host`]); a shadow
/// (`workloads::reopen`) at an address of its own, with the host's token, its own peer.
#[derive(Clone, Debug)]
pub struct Seat {
    pub ip: IpAddr,
    pub token: u64,
    pub peers: Option<Vec<IpAddr>>,
}

impl Seat {
    /// Host `host`'s seat, its peers as `kept` says.
    pub fn host(host: u8, kept: Kept) -> Self {
        let peers = kept.peers.map(|count| (1..=count).map(host_ip).collect());
        Self { ip: host_ip(host), token: u64::from(host), peers }
    }
}

/// The master key of the bucket KMS of the hosts sharing a bucket ([`Home::Shared`]).
pub fn master_key() -> String {
    "ab".repeat(32)
}

/// Where a host's daemon keeps its cells, and under what KMS.
#[derive(Clone)]
pub enum Home {
    /// In the bucket the simulation's hosts share, given it as a test gives a daemon its bucket
    /// (`Daemon::use_bucket`), its tenants' KEKs kept in it, under [`master_key`].
    Shared(Arc<RoutedBucket>),
    /// In the bucket at `url`, which it opens itself, as a host does its `[bucket].url`
    /// (board 14521): the simulation serves it there (`bucket_cell::clouds`), with typed host
    /// config overrides (KMS URL, local-KMS trust, peer list, part cache).
    At {
        url: String,
        kms_url: Option<String>,
        allow_local: bool,
        peer_address: Option<String>,
        peers: Vec<String>,
        part_cache: bool,
    },
}

/// Boots host `host`'s daemon, its cell directories under `root`, its cells in `home`'s bucket, at
/// placement token `host`, keeping what `kept` says, and serves for as long as the host runs.
pub async fn boot(host: u8, root: &Path, home: Home, kept: Kept) {
    boot_at(Seat::host(host, kept), root, home, kept).await;
}

/// Boots a daemon at `seat`, as [`boot`] boots a host's.
pub async fn boot_at(seat: Seat, root: &Path, home: Home, kept: Kept) {
    boot_daemon(seat, root, home, kept, None).await;
}

/// The seed runner and byte-tape fuzzer share the topology and boot path.
/// Each fuzz input has its own daemon registry and skips post-boot gate
/// reads, which would otherwise change its schedule of bucket faults.
#[derive(Clone)]
pub enum World {
    Seeded,
    Fuzz(Arc<DaemonRegistry<u8>>),
}

impl World {
    pub fn hosts(
        &self,
        count: u8,
        bucket: &Arc<RoutedBucket>,
        kept: Kept,
    ) -> (Vec<madsim::runtime::NodeHandle>, Vec<PathBuf>) {
        let base = match self {
            Self::Seeded => ROOTS,
            Self::Fuzz(_) => "/fuzz-hosts",
        };
        let roots: Vec<_> =
            (1..=count).map(|host| Path::new(base).join(format!("host{host}"))).collect();
        let nodes = (1..=count)
            .zip(&roots)
            .map(|(host, root)| {
                let (root, bucket, world) = (root.clone(), bucket.clone(), self.clone());
                node_local::build_node(
                    |b| b.name(format!("host{host}")).ip(host_ip(host)),
                    move || {
                        let (root, home, world) =
                            (root.clone(), Home::Shared(bucket.clone()), world.clone());
                        async move {
                            let fuzz = match &world {
                                Self::Seeded => None,
                                Self::Fuzz(registry) => Some((host, registry.as_ref())),
                            };
                            boot_daemon(Seat::host(host, kept), &root, home, kept, fuzz).await
                        }
                    },
                )
            })
            .collect();
        (nodes, roots)
    }

    pub fn manager(&self) -> madsim::runtime::NodeHandle {
        let name = match self {
            Self::Seeded => "vm manager",
            Self::Fuzz(_) => "fuzz-manager",
        };
        madsim::runtime::Handle::current().create_node().name(name).ip(host_ip(100)).build()
    }
}

async fn boot_daemon(
    seat: Seat,
    root: &Path,
    home: Home,
    kept: Kept,
    fuzz: Option<(u8, &DaemonRegistry<u8>)>,
) {
    use cladefs_core::config::{ByteSize, Config, DiskEntryConfig, PlacementSpec};

    let Seat { ip, token, peers } = seat;
    // As a host's process boots: its statics anew, its node started again by madsim itself too, as
    // after a boot failing (`BOOT_FAILED`), which `node_local::restart` doesn't start.
    node_local::starting();
    // If the test fenced this host for final quiescence (`fence_host`, review 696 #4333), park
    // immediately so a delayed `restart_on_panic_matching` timer cannot touch disk or bucket.
    if fuzz.is_none() && is_fenced(madsim::plugin::node()) {
        std::future::pending::<()>().await;
    }
    // Its root on its own disk, in memory, which a kill crashes (host_fs, TASK-685.4): as a host's
    // root is, there before its daemon, durable. Made by its setup, which retries a call its disk
    // fails as the seed says (a stat's among them, board 14722) until it is made.
    host_fs::may_block(|| {
        while let Err(err) = host_fs::create_dir_all_durably(root) {
            if fuzz.is_some() {
                log::debug!(
                    "madsim_fuzz: retrying create_dir_all_durably({}): {err}",
                    root.display()
                );
            } else {
                log::info!("madsim: making {}, as the seed failed it: {err}", root.display());
            }
        }
    });
    let mut cfg = Config::default();
    cfg.daemon.vm_socket = Some(root.join("vms.sock"));
    cfg.daemon.token = Some(token);
    cfg.daemon.control_socket = Some(PathBuf::from(SocketAddr::new(ip, CONTROL).to_string()));
    cfg.daemon.tenants_dir = Some(root.join("tenants"));
    cfg.daemon.drain_mode = kept.drain_mode;
    cfg.bucket.ratchet = kept.ratchet;
    cfg.memory.bytes = Some(ByteSize(if fuzz.is_some() { 64 << 20 } else { 256 << 20 }));
    if kept.extra_rw_disks > 0 {
        for idx in 0..=kept.extra_rw_disks {
            let disk_path = if kept.wal {
                wal_dir(root).join(format!("disk{idx}"))
            } else if kept.per_disk_wal_pvcs {
                root.join(format!("pvc{idx}"))
            } else {
                root.join(format!("disk{idx}"))
            };
            cfg.disks.push(DiskEntryConfig {
                id: Some(format!("disk-{idx}")),
                path: disk_path,
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: PlacementSpec::ReadWrite,
                durable: !kept.scratch_first || idx != 0,
            });
        }
    } else {
        // When `kept.wal` is set, mount `disk-0` itself at `wal_dir(root)` (`<root>-wal`) so
        // `volume.sb` + `cells/` live together on the simulated EBS/PVC volume while `<root>`
        // holds ephemeral host state (boards 16717, 17308).
        let disk0_path = if kept.wal { wal_dir(root) } else { root.to_path_buf() };
        cfg.disks.push(DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: disk0_path,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: PlacementSpec::ReadWrite,
            durable: !kept.scratch_first,
        });
        for shard in 1..=kept.more_shards {
            cfg.disks.push(DiskEntryConfig {
                id: Some(format!("disk-{shard}")),
                path: root.join(format!("cache{shard}")),
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                // Drain placement keeps cells on disk-0 while letting this shard cache parts and
                // survive simulated `kill_disk` independently (board 15001, board 15027).
                placement: PlacementSpec::Drain,
                durable: true,
            });
        }
    }
    cfg.disk.part_cache =
        kept.part_cache || kept.nvme_part_cache || kept.peers.is_some() || kept.more_shards > 0;
    if kept.nvme_part_cache {
        cfg.disk.part_cache_dirs = vec![root.join("nvme-part-cache")];
    }
    cfg.disk.cache_cap = kept.cache_bytes.map(ByteSize);
    if kept.ephemeral {
        cfg.disk.ephemeral_journal = Some(root.join("ephemeral"));
    }
    if kept.wal && kept.extra_rw_disks > 0 {
        cfg.disk.shared_volume_dir = Some(wal_dir(root));
    }
    if let Some(secs) = kept.wal_detach_idle_secs {
        cfg.disk.detach_idle_secs = Some(secs);
    }
    if let Some(peers) = peers {
        cfg.peers.address = Some(SocketAddr::new(ip, PEERS).to_string());
        cfg.peers.peers =
            peers.into_iter().map(|ip| SocketAddr::new(ip, PEERS).to_string()).collect();
        // The tests' peer credentials (board 8437), read as a host's are: the simulated network
        // has no TLS.
        cfg.peers.tls_dir =
            Some(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/peer-tls")));
    }

    let (shared, env_vars) = match home {
        Home::Shared(bucket) => {
            cfg.bucket.url = Some("memory:///cells".to_owned());
            (Some(bucket), vec![("CLADEFS_MASTER_KEY", master_key())])
        }
        Home::At { url, kms_url, allow_local, peer_address, peers, part_cache } => {
            cfg.bucket.url = Some(url);
            cfg.kms.url = kms_url;
            cfg.kms.allow_local = Some(allow_local);
            if let Some(address) = peer_address {
                cfg.peers.address = Some(address);
                cfg.peers.peers = peers;
                cfg.peers.tls_dir =
                    Some(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/peer-tls")));
            }
            if part_cache {
                cfg.disk.part_cache = true;
            }
            (None, Vec::new())
        }
    };
    node_local::env::set_vars(env_vars);
    let daemon = cladefs::cladefsd::Daemon::new();
    if let Some((host, registry)) = fuzz {
        registry.register(host, daemon.clone());
    } else {
        set_daemon(daemon.clone());
    }
    // Only the world checking live ratchets retains the bucket through boot.
    let observed = if fuzz.is_none() { shared.clone() } else { None };
    if let Some(bucket) = shared {
        daemon.use_bucket(bucket);
    }
    // The live ratchets of its bucket landed before it boots: those after, and one under way, it
    // may boot on either side of (board 17461). A bucket's ratchets land in the order made, one at
    // a time ([`ratchet_live`]), so those landed come first.
    let ratchets_before = observed.as_ref().map_or(0, |bucket| {
        live_ratchets_of(bucket).iter().take_while(|ratchet| ratchet.landed).count()
    });
    if let Err(err) = daemon.boot_embedded(cfg).await {
        // As its supervisor starts a daemon whose boot failed again: kill immediately and let
        // `node_local::exit_and_restart` schedule a `node_local::restart` backoff (board 16201,
        // review 698 #4339).
        if let Some((host, _)) = fuzz {
            log::debug!("madsim_fuzz: host {host} boot failed, restarting: {err:#}");
        } else {
            log::error!("madsim: {BOOT_FAILED}: {err:#}");
        }
        node_local::exit_and_restart();
        std::future::pending::<()>().await;
    }
    if fuzz.is_some() {
        std::future::pending::<()>().await;
    }
    // Every world's buckets are this build's, made empty or given their gates first: none is
    // pre-ratchet (which daemons refuse hard). A daemon booting leaves its bucket's gates written,
    // before anything else of its own, and loads what it says: one that left them unwritten would
    // make the bucket look pre-ratchet once its first objects landed, causing hosts booting after
    // it to refuse the bucket (board 16149). Another host's ratchet may have advanced it since,
    // never lowered it (board 17383).
    let gates = daemon.host().bucket_host().ratchet().snapshot();
    let home = daemon.home_bucket().expect("a booted daemon's home bucket");
    let written = bucket_cell::gates::get(&*home.own()).await;
    let raced = observed
        .as_ref()
        .map_or_else(Vec::new, |bucket| live_ratchets_of(bucket).split_off(ratchets_before));
    check_booted_gates(ip, gates, written, &raced);
    // As cladefsd's main parks once it booted: a node whose init returns exits, its tasks with it.
    std::future::pending::<()>().await;
}

/// [`boot_at`]'s oracle: the host at `ip` booted on `gates`, its bucket's `formats` being
/// `written` once it had, the bucket ratcheted live `raced` meanwhile ([`ratchet_live`]).
///
/// With no ratchet between its boot and the check, the host booted on what `formats` says, exactly
/// (board 16149). An operator's ratchet may land at any moment of a host's boot, as `cladefsctl
/// ratchet` does: the host then boots on `formats` as it read it, before the ratchet or after, and
/// its events poller advances it after (board 17461). So both what it booted on and what the
/// check reads are what `formats` held at some moment of the window, and the host is never ahead
/// of its bucket: never older gates than its bucket held when it began to boot, as a host booting
/// stale or pinned to the oldest would have.
fn check_booted_gates(
    ip: IpAddr,
    gates: formats::Gates,
    written: Result<Option<formats::Gates>, bucket_cell::Error>,
    raced: &[Ratcheted],
) {
    let Some(first) = raced.first() else {
        // Another host's boot under `[bucket] ratchet = "latest"` ratchets the bucket, or spreads
        // its gates to it, unrecorded: the host booted on what the bucket said, or older gates
        // it said before such a ratchet, never newer (board 17383).
        assert!(
            matches!(written, Ok(Some(written)) if written.merge_monotonic(gates) == written),
            "host at {ip} booted on gates {gates:?}, its bucket's gates being {written:?}"
        );
        return;
    };
    let held: Vec<formats::Gates> =
        std::iter::once(first.from).chain(raced.iter().map(|ratchet| ratchet.to)).collect();
    let held_as_it_booted = match &written {
        Ok(Some(written)) => {
            held.contains(&gates)
                && held.contains(written)
                && gates.storage <= written.storage
                && gates.removed_fxfs <= written.removed_fxfs
        }
        _ => false,
    };
    assert!(
        held_as_it_booted,
        "host at {ip} booted on gates {gates:?}, its bucket's `formats` being {written:?}, \
         ratcheted live {raced:?} meanwhile: not what `formats` held as it booted"
    );
}

/// A live ratchet of a world's bucket ([`ratchet_live`]): its `formats` from and to, and whether
/// `formats` says `to` yet.
#[derive(Clone, Copy, Debug)]
struct Ratcheted {
    from: formats::Gates,
    to: formats::Gates,
    landed: bool,
}

/// The live ratchets of every world's shared bucket ([`ratchet_live`]), in the order made, each by
/// its bucket, held weakly: a bucket's address is its own while an entry names it.
fn live_ratchets() -> &'static std::sync::Mutex<Vec<(std::sync::Weak<RoutedBucket>, Ratcheted)>> {
    static RATCHETS: std::sync::OnceLock<
        std::sync::Mutex<Vec<(std::sync::Weak<RoutedBucket>, Ratcheted)>>,
    > = std::sync::OnceLock::new();
    RATCHETS.get_or_init(Default::default)
}

/// The live ratchets made of `bucket` so far, in order.
fn live_ratchets_of(bucket: &Arc<RoutedBucket>) -> Vec<Ratcheted> {
    live_ratchets()
        .lock()
        .unwrap()
        .iter()
        .filter(|(of, _)| std::ptr::eq(of.as_ptr(), Arc::as_ptr(bucket)))
        .map(|&(_, ratchet)| ratchet)
        .collect()
}

/// Gives `bucket`, a world's empty one, its `formats` at storage `storage` before any host boots
/// on it, as a formatting by an older build left it: its hosts boot gated there.
pub async fn format_at_storage(bucket: &Arc<RoutedBucket>, storage: u32) {
    let gates =
        formats::gates::Gates { storage, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS };
    bucket_cell::Bucket::put(
        &**bucket,
        bucket_cell::layout::FORMATS,
        formats_v1(gates).into(),
        bucket_cell::bucket::PutMode::Create,
    )
    .await
    .unwrap();
    bucket_cell::Bucket::ratchet(&**bucket).load(gates).unwrap();
}

/// Ratchets `bucket`'s `formats` to `storage` while its hosts run, as an operator's `cladefsctl
/// ratchet` does (`bucket_cell::gates::ratchet`, then the process's own handle advanced): hosts
/// learn it as they poll `formats`, and one booting meanwhile boots on either side of it, as
/// [`check_booted_gates`] allows (board 17461). Recorded before `formats` changes, so that no
/// check sees the change without it, and marked landed once it has, so that a host beginning to
/// boot meanwhile takes it for racing its boot.
pub async fn ratchet_live(bucket: &Arc<RoutedBucket>, storage: u32) -> formats::Gates {
    let from = bucket_cell::gates::get(&**bucket)
        .await
        .unwrap()
        .expect("a live ratchet's bucket has its `formats`");
    let (to, changed) = from.ratchet(Some(storage), None).unwrap();
    assert!(changed, "ratcheting {from:?} to storage {storage} changes nothing");
    {
        let mut ratchets = live_ratchets().lock().unwrap();
        ratchets.retain(|(of, _)| of.strong_count() > 0);
        ratchets.push((Arc::downgrade(bucket), Ratcheted { from, to, landed: false }));
    }
    let gates = bucket_cell::gates::ratchet(&**bucket, Some(storage), None).await.unwrap().to;
    assert_eq!(gates, to, "a live ratchet raced another of {from:?}");
    for (of, ratchet) in live_ratchets().lock().unwrap().iter_mut() {
        if std::ptr::eq(of.as_ptr(), Arc::as_ptr(bucket)) {
            ratchet.landed = true;
        }
    }
    bucket_cell::Bucket::ratchet(&**bucket).advance(gates).unwrap();
    gates
}

/// Each fuzz input owns a registry keyed by host number. The test suite shares
/// one across runs and distinguishes nodes by both thread and node ID.
pub struct DaemonRegistry<K>(Mutex<HashMap<K, Arc<Daemon>>>);

impl<K> Default for DaemonRegistry<K> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<K: Eq + std::hash::Hash> DaemonRegistry<K> {
    fn register(&self, key: K, daemon: Arc<Daemon>) {
        self.0.lock().unwrap().insert(key, daemon);
    }

    pub fn get(&self, key: K) -> Option<Arc<Daemon>> {
        self.0.lock().unwrap().get(&key).cloned()
    }

    pub fn forget(&self, key: K) {
        self.0.lock().unwrap().remove(&key);
    }
}

type NodeKey = (std::thread::ThreadId, madsim::task::NodeId);

/// A bucket's `formats` holding `gates` as builds before the move to `metadata.json` wrote it
/// (format gates 1): what a bucket formatted or ratcheted by such a build holds (board 17383).
pub fn formats_v1(gates: formats::Gates) -> Vec<u8> {
    format!("cladefs format 1\nstorage {}\nfxfs {}\n", gates.storage, gates.removed_fxfs)
        .into_bytes()
}

/// Per-simulated-node `Arc<Daemon>` registry for the test harness (replaces `cladefsd`'s old
/// `node_local!` statics; each `boot` installs a fresh `Daemon` for its node).
fn daemons() -> &'static DaemonRegistry<NodeKey> {
    static DAEMONS: std::sync::OnceLock<DaemonRegistry<NodeKey>> = std::sync::OnceLock::new();
    DAEMONS.get_or_init(Default::default)
}

fn set_daemon(daemon: Arc<cladefs::cladefsd::Daemon>) {
    let key = (std::thread::current().id(), madsim::plugin::node());
    daemons().register(key, daemon);
}

pub fn current_daemon() -> Option<Arc<cladefs::cladefsd::Daemon>> {
    daemon_on(madsim::plugin::node())
}

/// cladefs: the daemon simulated node `node` booted last, if it booted one.
pub fn daemon_on(node: madsim::task::NodeId) -> Option<Arc<cladefs::cladefsd::Daemon>> {
    let key = (std::thread::current().id(), node);
    daemons().get(key)
}

/// The daemon simulated node `node` runs now, as a weak reference: none if it runs none. Another
/// there later ([`started_again_since`]) is a host started again since (board 16380).
pub fn daemon_now(node: madsim::task::NodeId) -> std::sync::Weak<cladefs::cladefsd::Daemon> {
    daemon_on(node).map_or_else(std::sync::Weak::new, |daemon| Arc::downgrade(&daemon))
}

/// Whether simulated node `node`'s daemon is another than `then` ([`daemon_now`]), or none: a host
/// started again since, or down.
pub fn started_again_since(
    node: madsim::task::NodeId,
    then: &std::sync::Weak<cladefs::cladefsd::Daemon>,
) -> bool {
    !matches!((then.upgrade(), daemon_on(node)), (Some(then), Some(now)) if Arc::ptr_eq(&then, &now))
}

/// cladefs: forgets the daemon simulated node `node` booted, the node killed.
pub fn forget_daemon(node: madsim::task::NodeId) {
    let key = (std::thread::current().id(), node);
    daemons().forget(key);
}

/// Simulated host nodes fenced against delayed `restart_on_panic_matching` reboots during final
/// quiescence and garbage checks (board 16324, review 696 #4333).
fn fenced_hosts() -> &'static std::sync::Mutex<Vec<(std::thread::ThreadId, madsim::task::NodeId)>> {
    static FENCED: std::sync::OnceLock<
        std::sync::Mutex<Vec<(std::thread::ThreadId, madsim::task::NodeId)>>,
    > = std::sync::OnceLock::new();
    FENCED.get_or_init(Default::default)
}

fn is_fenced(node: madsim::task::NodeId) -> bool {
    let key = (std::thread::current().id(), node);
    fenced_hosts().lock().unwrap().contains(&key)
}

pub fn unfence_host(node: madsim::task::NodeId) {
    let key = (std::thread::current().id(), node);
    fenced_hosts().lock().unwrap().retain(|entry| *entry != key);
}

/// Kills `node` and retries until `node_local::kill` confirms it stayed down through the full
/// drain window, then forgets its daemon handle so a delayed `exit_and_restart` timer from an
/// earlier failed boot cannot leave the node running before `host_fs::lose` or quiet checks
/// (board 17030).
pub async fn kill_down(node: madsim::task::NodeId) {
    while !node_local::kill(node).await {}
    forget_daemon(node);
}

/// Fences `node` so any delayed supervised restart parks before touching disk or bucket, then
/// kills it until `node_local::kill` observes it stayed down through its full drain (board 16324,
/// review 696 #4333).
pub async fn fence_host(node: madsim::task::NodeId) {
    let key = (std::thread::current().id(), node);
    {
        let mut fenced = fenced_hosts().lock().unwrap();
        if !fenced.contains(&key) {
            fenced.push(key);
        }
    }
    kill_down(node).await;
}

/// cladefs: kills simulated host `node` and starts it again, as `node_local::restart` does, its
/// daemon forgotten between: so that none takes the killed one, which says it serves still, for
/// the one its start boots (board 15001).
pub async fn restart_host(node: madsim::task::NodeId) {
    restart_with(node, || forget_daemon(node)).await;
}

pub async fn restart_with(node: madsim::task::NodeId, forget: impl FnOnce()) {
    // Down still or started again meanwhile, `start` kills and replaces it next.
    let _ = node_local::kill(node).await;
    forget();
    node_local::start(node);
}

/// What a host's daemon whose boot failed says as it exits, which has its node started again, as a
/// host's supervisor starts its daemon (board 5654: a disk's fault may fail a boot).
const BOOT_FAILED: &str = "the daemon's boot failed";

/// The odds a call changing a host's disk fails at in the profiles with disk faults (board 5654),
/// and a read of a file's data (board 5748).
pub const DISK_FAULTS: host_fs::faults::Odds = host_fs::faults::Odds { fail: 0.002, reads: 0.002 };

/// How long a host's control API may not answer, its daemon started again: madsim starts a node
/// whose boot failed ([`BOOT_FAILED`]) again 1 to 10 s after (`restart_on_panic_matching`), and
/// a boot of the next may fail too, as a disk's fault may fail any (board 5721: a caller giving
/// up within 5 s took a host whose boot failed once for one never started again). A boot may also
/// wait up to 5 s before it starts (cladefsd's late-boot BUGGIFY, `boot::LATE_BOOT_HOLD`, board
/// 17462): a try costs up to 15 s, four of them fitting.
pub const STARTED_WITHIN: Duration = Duration::from_secs(60);

/// The daemon at `host`'s control API, once it answers.
pub async fn connect(
    host: u8,
) -> cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient<tonic::transport::Channel> {
    connect_with(host, STARTED_WITHIN, Duration::from_millis(100), "").await
}

pub async fn connect_with(
    host: u8,
    timeout: Duration,
    poll: Duration,
    prefix: &str,
) -> cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient<tonic::transport::Channel> {
    let mut failed = None;
    for _ in 0..(timeout.as_millis() / poll.as_millis()).max(1) {
        match cladefs::cladefsd::control::connect(control(host)).await {
            Ok(client) => return client,
            Err(err) => failed = Some(err),
        }
        madsim::time::sleep(poll).await;
    }
    panic!("{prefix}host {host}'s control API never answered: {failed:?}");
}

/// Where the hosts' roots are: on their own disks, simulated, each simulation's own (`host_fs`),
/// the same every run. Board 5471: a temporary directory of the real host's named them before,
/// its name drawn from the test's thread's ID, which libtest gives its threads in the order the
/// real host ran them: something outside the simulation, a seed's outcome changing with it.
pub const ROOTS: &str = "/hosts";

/// Separate mount directory for a host's POSIX WAL volume (outside its JBOD root so local JBOD
/// loss and StatefulSet PVC detach/reattach operate independently; board 16717).
pub fn wal_dir(root: &Path) -> PathBuf {
    let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("host");
    root.with_file_name(format!("{name}-wal"))
}

/// cladefs: a run's cuts of the simulated network, each counted by the fault windows that hold it.
/// madsim keeps one set of clogged links and nodes, not who clogged them, so two windows cutting
/// one link had the first to end mend it for the other: a shifting partition's mending let the VM
/// manager's take land on a host a stale placement's episode had cut off from it, and the ask
/// meant for the earlier placement deleted the latest (board 18667). Every window cuts through its
/// run's `Cuts`, and what it cut is mended as its [`Cut`] drops, unless another window holds it.
#[derive(Clone, Default)]
pub struct Cuts(Arc<Mutex<Held>>);

/// What a run's windows hold, and the heal's count, which ends every hold made before it.
#[derive(Default)]
struct Held {
    clogs: std::collections::BTreeMap<Clog, usize>,
    heals: u64,
}

/// One cut of madsim's network: a link, one way, or what comes into or goes out of a node.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Clog {
    Link(madsim::task::NodeId, madsim::task::NodeId),
    In(madsim::task::NodeId),
    Out(madsim::task::NodeId),
}

impl Clog {
    fn set(self, sim: &madsim::net::NetSim, clogged: bool) {
        match (self, clogged) {
            (Clog::Link(from, to), true) => sim.clog_link(from, to),
            (Clog::Link(from, to), false) => sim.unclog_link(from, to),
            (Clog::In(node), true) => sim.clog_node_in(node),
            (Clog::In(node), false) => sim.unclog_node_in(node),
            (Clog::Out(node), true) => sim.clog_node_out(node),
            (Clog::Out(node), false) => sim.unclog_node_out(node),
        }
    }
}

/// A fault window's hold on its cuts ([`Cuts`]): each mended as it drops, unless another holds it,
/// or a heal since mended them all.
#[must_use = "a cut is mended as its hold drops"]
pub struct Cut {
    cuts: Cuts,
    /// The network it cut, which it mends: its own, not the runtime current as it drops, which may
    /// be none by then (review 1383).
    sim: Arc<madsim::net::NetSim>,
    clogs: Vec<Clog>,
    heals: u64,
}

impl Cuts {
    /// The link from `from` to `to` cut, one way.
    pub fn link(&self, from: madsim::task::NodeId, to: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::Link(from, to)])
    }

    /// The links between `a` and `b` cut, both ways.
    pub fn both_ways(&self, a: madsim::task::NodeId, b: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::Link(a, b), Clog::Link(b, a)])
    }

    /// Everything coming into `node` cut.
    pub fn node_in(&self, node: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::In(node)])
    }

    /// Everything going out of `node` cut.
    pub fn node_out(&self, node: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::Out(node)])
    }

    /// `node` cut off, both ways.
    pub fn node(&self, node: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::In(node), Clog::Out(node)])
    }

    fn cut(&self, clogs: Vec<Clog>) -> Cut {
        let sim = madsim::net::NetSim::current();
        let mut held = self.0.lock().unwrap();
        for &clog in &clogs {
            let holds = held.clogs.entry(clog).or_insert(0);
            if *holds == 0 {
                clog.set(&sim, true);
            }
            *holds += 1;
        }
        Cut { cuts: self.clone(), sim, clogs, heals: held.heals }
    }

    /// The heal's: every cut of `nodes`' network mended, whoever holds it, and every hold made
    /// before it ended, so that a window aborted at the heal mends nothing after it as it drops.
    pub fn mend_all(&self, nodes: &[madsim::task::NodeId]) {
        let sim = madsim::net::NetSim::current();
        let mut held = self.0.lock().unwrap();
        held.clogs.clear();
        held.heals += 1;
        for &node in nodes {
            sim.unclog_node(node);
            for &other in nodes {
                sim.unclog_link(node, other);
            }
        }
    }
}

impl Drop for Cut {
    fn drop(&mut self) {
        let mut held = self.cuts.0.lock().unwrap();
        if held.heals != self.heals {
            return;
        }
        for clog in std::mem::take(&mut self.clogs) {
            let std::collections::btree_map::Entry::Occupied(mut holds) = held.clogs.entry(clog)
            else {
                unreachable!("a cut held is counted: {clog:?}");
            };
            *holds.get_mut() -= 1;
            if *holds.get() == 0 {
                holds.remove();
                clog.set(&self.sim, false);
            }
        }
    }
}

/// How often the bucket lets a waiting request go ([`bucket_cell::faults::Seeded::schedule`]).
pub const SCHEDULED_EVERY: Duration = Duration::from_micros(200);

/// How the buckets' requests fail, as the seed draws it: the in-memory bucket's ([`world`]) and the
/// simulated GCS node's (`gcs_world`).
pub const ODDS: bucket_cell::faults::Odds = bucket_cell::faults::Odds {
    fail_before: 0.05,
    fail_after: 0.05,
    out_of_reach: 0.01,
    out_for: Duration::from_millis(500),
};

/// What every test's hosts share: their logger, and a bucket in memory, its requests ordered and
/// failed as the seed says, and what heals it. Their KMS's master key is each host's own
/// environment's ([`boot`]).
pub fn world() -> (Arc<RoutedBucket>, Arc<bucket_cell::faults::Gate>) {
    let (bucket, seeded, _) = world_of_objects();
    (bucket, seeded)
}

/// cladefs: what [`world`] makes, with the objects its bucket keeps, as they landed, behind its
/// faults: what a shadow's copy of the bucket is made of (`reopen`, board 15001).
pub fn world_of_objects()
-> (Arc<RoutedBucket>, Arc<bucket_cell::faults::Gate>, Arc<object_store::memory::InMemory>) {
    world_spaced(Duration::ZERO)
}

/// cladefs: what [`world_of_objects`] makes, its bucket spacing its writes of one key `every`
/// apart, as GCS takes them a second apart (board 16307): what a request path waits for them shows
/// in simulated time, as no bucket of the world's showed it before (board 16305).
pub fn world_spaced(
    every: Duration,
) -> (Arc<RoutedBucket>, Arc<bucket_cell::faults::Gate>, Arc<object_store::memory::InMemory>) {
    // Once a process: a determinism check runs the test twice in it.
    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::enable(madsim::runtime::Handle::current().seed());
    // What an earlier run in this process found (a determinism check's): its own.
    drop(bucket_cell::buggify::violations());
    let objects = Arc::new(object_store::memory::InMemory::new());
    let (bucket, seeded) = seeded_bucket(objects.clone(), ODDS, every);
    (bucket, seeded, objects)
}

/// cladefs: a bucket of `objects`, its requests ordered and failed as the seed and `odds` say, its
/// writes of one key spaced `every` apart.
pub fn seeded_bucket(
    objects: Arc<object_store::memory::InMemory>,
    odds: bucket_cell::faults::Odds,
    every: Duration,
) -> (Arc<RoutedBucket>, Arc<bucket_cell::faults::Gate>) {
    let (bucket, gate, _scheduler) = seeded_bucket_with_scheduler(objects, odds, every);
    (bucket, gate)
}

/// Like [`seeded_bucket`], also returning the scheduler task's [`madsim::task::AbortHandle`] so
/// repeated simulations in one process can abort and drain the runner-node scheduler before
/// dropping the madsim runtime.
pub fn seeded_bucket_with_scheduler(
    objects: Arc<object_store::memory::InMemory>,
    odds: bucket_cell::faults::Odds,
    every: Duration,
) -> (Arc<RoutedBucket>, Arc<bucket_cell::faults::Gate>, madsim::task::AbortHandle) {
    // Board 14493: its requests let go one at a time, the one the seed picks of all waiting, as
    // local_cell::sim's bucket completes them: one may wait out any number of others.
    // Boards 18881/18894 (review 1467 finding 6293): on half of seeds (drawn from the madsim
    // seed, not RewindVM-only `fires_named`), paginate both flat `list` and delimited
    // `list_delimited` at 2 entries per `Gate` turn so multi-page listings interleave with
    // concurrent writes and deletes as they do on S3/GCS.
    let mut seeded = bucket_cell::faults::Seeded::new(objects, madsim::rand::random(), odds);
    let paged = madsim::rand::random::<bool>();
    if paged {
        seeded = seeded.with_list_page(2);
    }
    let seeded = Arc::new(seeded);
    let scheduler = madsim::task::spawn(seeded.gate().schedule(SCHEDULED_EVERY)).abort_handle();
    let backend = Arc::new(bucket_cell::faults::SeededBackend(seeded.clone()));
    let (objects_backend, pages): (
        Arc<dyn object_store::ObjectStore>,
        Option<Arc<dyn object_store::list::PaginatedListStore>>,
    ) = if !every.is_zero() {
        let faults = bucket_cell::faults::Faults::new(Duration::ZERO, None);
        faults.set(bucket_cell::faults::Fault { rewrite_every: every, ..Default::default() });
        let faulty: Arc<dyn object_store::ObjectStore> =
            Arc::new(bucket_cell::faults::Faulty::new(backend.clone(), faults.clone()));
        let pages = paged.then(|| {
            Arc::new(bucket_cell::faults::FaultyPages::new(
                backend as Arc<dyn object_store::list::PaginatedListStore>,
                faults,
            )) as Arc<dyn object_store::list::PaginatedListStore>
        });
        (faulty, pages)
    } else {
        let pages =
            paged.then(|| backend.clone() as Arc<dyn object_store::list::PaginatedListStore>);
        (backend as Arc<dyn object_store::ObjectStore>, pages)
    };
    let bucket = ObjectBucket::paged(objects_backend, pages, "").rewriting_every(every);
    (Arc::new(bucket.unrouted()), seeded.gate(), scheduler)
}

/// Board 18667: [`Cuts`] are counted: of two windows cutting one link, the first to end mends it
/// not, the last does; and a heal mends every cut, a hold from before it mending nothing after.
#[madsim::test]
async fn cuts_held_by_two_windows_mend_as_the_last_ends() {
    let handle = madsim::runtime::Handle::current();
    let from = handle.create_node().name("from").ip("10.9.0.1".parse().unwrap()).build();
    let to = handle.create_node().name("to").ip("10.9.0.2".parse().unwrap()).build();
    let at: SocketAddr = "10.9.0.2:7".parse().unwrap();
    to.spawn(async move {
        let listener = madsim::net::TcpListener::bind(at).await.unwrap();
        loop {
            drop(listener.accept().await.unwrap());
        }
    });
    madsim::time::sleep(Duration::from_millis(10)).await;
    let reaches = || from.spawn(async move { madsim::net::TcpStream::connect(at).await.is_ok() });
    let cuts = Cuts::default();
    assert!(reaches().await.unwrap(), "the link whole at first");
    let first = cuts.link(from.id(), to.id());
    let second = cuts.link(from.id(), to.id());
    assert!(!reaches().await.unwrap(), "the link cut");
    drop(first);
    assert!(!reaches().await.unwrap(), "the first window's end mended the second's cut");
    drop(second);
    assert!(reaches().await.unwrap(), "the last window's end left the link cut");
    let before = cuts.link(from.id(), to.id());
    cuts.mend_all(&[from.id(), to.id()]);
    assert!(reaches().await.unwrap(), "the heal left the link cut");
    let after = cuts.link(from.id(), to.id());
    drop(before);
    assert!(!reaches().await.unwrap(), "a hold from before the heal mended a cut made after it");
    drop(after);
    assert!(reaches().await.unwrap(), "the hold made after the heal left the link cut");
}

/// Review 1467 findings 6293, 6294, 6297 and review 1468 finding 6305: `Seeded::with_list_page`
/// takes multiple `Gate` turns on flat listings without retry starvation under `ODDS`, respects
/// outages across continuation pages, and `PaginatedListStore` orders slash-terminated prefixes
/// consistently so `"a-b/"` is never dropped after `"a/"`.
#[madsim::test]
async fn seeded_small_page_lists_paginate_and_complete_under_faults() {
    use bucket_cell::bucket::{Bucket as _, Page};
    use futures::StreamExt as _;
    use object_store::{ObjectStore as _, ObjectStoreExt as _};

    // 1. 400-key flat listing under ODDS with 2-key pages takes >= 200 Gate turns and completes.
    {
        let objects = Arc::new(object_store::memory::InMemory::new());
        for i in 0..400u32 {
            let path = object_store::path::Path::from(format!("cell/k{i:04}"));
            objects.put(&path, object_store::PutPayload::new()).await.unwrap();
        }
        let seeded = Arc::new(
            bucket_cell::faults::Seeded::new(objects, madsim::rand::random(), ODDS)
                .with_list_page(2),
        );
        madsim::task::spawn(seeded.clone().schedule(SCHEDULED_EVERY));
        let backend = Arc::new(bucket_cell::faults::SeededBackend(seeded));
        let bucket = ObjectBucket::paged(backend.clone(), Some(backend), "");
        let start = tokio::time::Instant::now();
        let listed = bucket_cell::bucket::list(&bucket, "cell/").await.unwrap();
        assert_eq!(listed.len(), 400);
        assert!(
            start.elapsed() >= SCHEDULED_EVERY * 100,
            "expected multi-page Gate turns, elapsed {:?}",
            start.elapsed()
        );
    }

    // 2. Delimiter pagination at page size 1 preserves both `a-b/` and `a/` across pages.
    {
        let objects = Arc::new(object_store::memory::InMemory::new());
        for key in ["p/a/x", "p/a-b/y"] {
            let path = object_store::path::Path::from(key);
            objects.put(&path, object_store::PutPayload::new()).await.unwrap();
        }
        let seeded = Arc::new(
            bucket_cell::faults::Seeded::new(
                objects,
                madsim::rand::random(),
                bucket_cell::faults::Odds::NONE,
            )
            .with_list_page(1),
        );
        madsim::task::spawn(seeded.clone().schedule(SCHEDULED_EVERY));
        let backend = Arc::new(bucket_cell::faults::SeededBackend(seeded));
        let bucket = ObjectBucket::paged(backend.clone(), Some(backend), "");
        let mut prefixes = Vec::new();
        let mut after: Option<String> = None;
        let mut pages = 0usize;
        loop {
            let page = Page { after: after.as_deref(), max: 1000 };
            let listing = bucket.list_delimited("p/", page).await.unwrap();
            pages += 1;
            prefixes.extend(listing.prefixes);
            match listing.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 2, "expected 2 single-entry pages");
        assert_eq!(prefixes, vec!["p/a-b/".to_owned(), "p/a/".to_owned()]);
    }

    // 3. Review 1468 finding 6305: forcing a gate outage after page 1 fails continuation pages
    // rather than reading through the outage, and listing succeeds again once healed.
    {
        let objects = Arc::new(object_store::memory::InMemory::new());
        for key in ["o/k1", "o/k2", "o/k3"] {
            let path = object_store::path::Path::from(key);
            objects.put(&path, object_store::PutPayload::new()).await.unwrap();
        }
        let seeded = Arc::new(
            bucket_cell::faults::Seeded::new(
                objects,
                madsim::rand::random(),
                bucket_cell::faults::Odds::NONE,
            )
            .with_list_page(1),
        );
        madsim::task::spawn(seeded.clone().schedule(SCHEDULED_EVERY));
        let backend = Arc::new(bucket_cell::faults::SeededBackend(seeded.clone()));
        let mut stream = backend.list(Some(&object_store::path::Path::from("o")));
        assert!(stream.next().await.unwrap().is_ok(), "page 1 should succeed");
        seeded
            .set(bucket_cell::faults::Odds { fail_before: 1.0, ..bucket_cell::faults::Odds::NONE });
        assert!(
            stream.next().await.unwrap().is_err(),
            "continuation page must fail while gate is forced offline"
        );
        seeded.set(bucket_cell::faults::Odds::NONE);
        let bucket = ObjectBucket::paged(backend.clone(), Some(backend), "");
        assert_eq!(bucket_cell::bucket::list(&bucket, "o/").await.unwrap().len(), 3);
    }
}
