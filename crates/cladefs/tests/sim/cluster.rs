// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Unified simulated cluster lifecycle, network cuts, seeded buckets, and daemon boot/teardown.
//!
//! Replaces the old `madsim/world.rs` split (`World::Seeded` vs `World::Fuzz`) with a single
//! instance-scoped [`Cluster`] that owns its daemon registry, fenced-host set, live ratchets,
//! network `Cuts`, and bucket scheduler — zero process-global state leaks across fuzz iterations.

use super::config::{BucketFaultLevel, ClusterConfig};
use super::coverage_guards::BucketBackend;
use bucket_cell::object_bucket::{GCS_REWRITE_EVERY, ObjectBucket};
use cladefs::cladefsd::Daemon;
use cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient;
use cladefs_core::config::{ByteSize, Config, DiskEntryConfig, PlacementSpec, RatchetPolicy};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

/// Control API TCP port on each simulated host.
pub const CONTROL: u16 = 7000;
/// Peer service TCP port on each simulated host.
pub const PEERS: u16 = 7001;
/// Simulated GCS gRPC server address (its own node, never killed).
pub const GCS_ADDRESS: &str = "10.0.0.102:443";
/// Simulated harness node IP for GCS worlds.
pub const HARNESS_IP: &str = "10.0.0.103";
/// Host roots base path on the simulated `host_fs` disk.
pub const ROOTS: &str = "/hosts";
/// How often the bucket gate dispatches a waiting request.
pub const SCHEDULED_EVERY: Duration = Duration::from_micros(200);
/// Default bucket fault odds for seeded attrition runs.
pub const ODDS: bucket_cell::faults::Odds = bucket_cell::faults::Odds {
    fail_before: 0.05,
    fail_after: 0.05,
    out_of_reach: 0.01,
    out_for: Duration::from_millis(500),
};
/// Default host disk fault odds.
pub const DISK_FAULTS: host_fs::faults::Odds = host_fs::faults::Odds { fail: 0.002, reads: 0.002 };
/// How long a host's control API may take to come up across disk-faulted boot retries + BUGGIFY.
pub const STARTED_WITHIN: Duration = Duration::from_secs(60);
/// Maximum time a fuzz schedule waits for a control API / guest connection.
pub const FUZZ_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Message logged when a simulated daemon boot fails and triggers supervised restart.
const BOOT_FAILED: &str = "the daemon's boot failed";

pub fn host_ip(host: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, host))
}

pub fn control(host: u8) -> SocketAddr {
    SocketAddr::new(host_ip(host), CONTROL)
}

pub fn peer(host: u8) -> SocketAddr {
    SocketAddr::new(host_ip(host), PEERS)
}

pub fn master_key() -> String {
    "ab".repeat(32)
}

/// A bucket's `formats` holding `gates` in format-gates v1 text form.
pub fn formats_v1(gates: formats::Gates) -> Vec<u8> {
    format!("cladefs format 1\nstorage {}\nfxfs {}\n", gates.storage, gates.removed_fxfs)
        .into_bytes()
}

/// Writes initial `formats` at `storage` on an empty bucket before hosts boot.
pub async fn format_at_storage(bucket: &Arc<ObjectBucket>, storage: u32) {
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

/// Reference-counted network cuts on `madsim::net::NetSim` so overlapping fault windows never
/// prematurely mend each other's cuts (board 18667).
#[derive(Clone, Default)]
pub struct Cuts(Arc<Mutex<Held>>);

#[derive(Default)]
struct Held {
    clogs: BTreeMap<Clog, usize>,
    heals: u64,
}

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

#[must_use = "a cut is mended as its hold drops"]
pub struct Cut {
    cuts: Cuts,
    sim: Arc<madsim::net::NetSim>,
    clogs: Vec<Clog>,
    heals: u64,
}

impl Cuts {
    pub fn link(&self, from: madsim::task::NodeId, to: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::Link(from, to)])
    }

    pub fn both_ways(&self, a: madsim::task::NodeId, b: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::Link(a, b), Clog::Link(b, a)])
    }

    pub fn node_in(&self, node: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::In(node)])
    }

    pub fn node_out(&self, node: madsim::task::NodeId) -> Cut {
        self.cut(vec![Clog::Out(node)])
    }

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

/// Per-cluster live ratchet event record for validating racing daemon boots.
#[derive(Clone, Copy, Debug)]
struct Ratcheted {
    from: formats::Gates,
    to: formats::Gates,
    landed: bool,
}

/// Per-cluster registry of daemons, fenced nodes, and live ratchets (no process-global statics).
#[derive(Default)]
pub struct ClusterState {
    daemons: Mutex<HashMap<u8, Arc<Daemon>>>,
    fenced: Mutex<BTreeSet<madsim::task::NodeId>>,
    ratchets: Mutex<Vec<Ratcheted>>,
}

impl ClusterState {
    pub fn register(&self, host: u8, daemon: Arc<Daemon>) {
        self.daemons.lock().unwrap().insert(host, daemon);
    }

    pub fn daemon(&self, host: u8) -> Option<Arc<Daemon>> {
        self.daemons.lock().unwrap().get(&host).cloned()
    }

    pub fn forget(&self, host: u8) {
        self.daemons.lock().unwrap().remove(&host);
    }

    pub fn is_fenced(&self, node: madsim::task::NodeId) -> bool {
        self.fenced.lock().unwrap().contains(&node)
    }

    pub fn fence(&self, node: madsim::task::NodeId) {
        self.fenced.lock().unwrap().insert(node);
    }

    pub fn unfence(&self, node: madsim::task::NodeId) {
        self.fenced.lock().unwrap().remove(&node);
    }

    fn landed_ratchet_count(&self) -> usize {
        self.ratchets.lock().unwrap().iter().take_while(|r| r.landed).count()
    }

    fn ratchets_since(&self, before: usize) -> Vec<Ratcheted> {
        let g = self.ratchets.lock().unwrap();
        if before >= g.len() { Vec::new() } else { g[before..].to_vec() }
    }
}

/// One self-contained simulated cluster of 2..=4 hosts, a manager node, optional GCS & collector
/// nodes, and clean RAII teardown so repeated coverage-guided runs share one process cleanly.
pub struct Cluster {
    pub config: ClusterConfig,
    pub state: Arc<ClusterState>,
    pub bucket: Arc<ObjectBucket>,
    pub faults: Arc<bucket_cell::faults::Gate>,
    pub objects: Option<Arc<object_store::memory::InMemory>>,
    pub cuts: Cuts,
    pub host_nodes: Vec<madsim::task::NodeId>,
    pub host_roots: Vec<PathBuf>,
    pub manager: madsim::task::NodeId,
    pub collector: madsim::task::NodeId,
    pub gcs_node: Option<madsim::task::NodeId>,
    pub extra_nodes: Vec<madsim::task::NodeId>,
    pub background: Vec<madsim::task::AbortHandle>,
    pub down_hosts: BTreeSet<u8>,
    pub lost_ephemeral_incarnations: BTreeSet<u64>,
}

impl Cluster {
    /// Boots a fresh simulated cluster according to `config`.
    pub async fn boot(config: ClusterConfig) -> Self {
        let _ = cladefs::cladefsd::logging::to_stderr();
        let initial_odds = config.initial_bucket_faults.odds();
        let mut background = Vec::new();

        let (bucket, faults, objects, gcs_node) = match config.bucket {
            BucketBackend::InMemory => {
                let objs = Arc::new(object_store::memory::InMemory::new());
                let (b, g, sched) =
                    seeded_bucket_with_scheduler(objs.clone(), initial_odds, Duration::ZERO);
                background.push(sched);
                (b, g, Some(objs), None)
            }
            BucketBackend::InMemorySpaced => {
                let objs = Arc::new(object_store::memory::InMemory::new());
                let (b, g, sched) =
                    seeded_bucket_with_scheduler(objs.clone(), initial_odds, GCS_REWRITE_EVERY);
                background.push(sched);
                (b, g, Some(objs), None)
            }
            BucketBackend::GcsRegional | BucketBackend::GcsZonal => {
                let layout = config.bucket.gcs_layout().unwrap();
                let server =
                    Arc::new(bucket_cell::gcs_server::GcsServer::new(&[("cells", layout)]));
                let address: SocketAddr = GCS_ADDRESS.parse().unwrap();
                server.at(address);
                let serving = server.clone();
                let node = madsim::runtime::Handle::current()
                    .create_node()
                    .name("gcs")
                    .ip(address.ip())
                    .init(move || serving.serving())
                    .build();
                let gate =
                    Arc::new(bucket_cell::faults::Gate::new(madsim::rand::random(), initial_odds));
                let sched =
                    madsim::task::spawn(gate.clone().schedule(SCHEDULED_EVERY)).abort_handle();
                background.push(sched);
                server.gate("cells", gate.clone());
                let b = Arc::new(server.reached("cells", ""));
                (b, gate, None, Some(node.id()))
            }
        };

        let manager = madsim::runtime::Handle::current()
            .create_node()
            .name("sim-manager")
            .ip(host_ip(100))
            .build()
            .id();

        // Optional pre-ratchet formatting (e.g. storage v11 rolling-upgrade floor).
        // Must run on a node with an IP address (`manager`) so GCS gRPC buckets are reachable.
        if let Some(storage) = config.initial_storage {
            faults.set(bucket_cell::faults::Odds::NONE);
            let b = bucket.clone();
            Self::node_handle(manager)
                .spawn(async move {
                    format_at_storage(&b, storage).await;
                })
                .await
                .unwrap();
            faults.set(initial_odds);
        }

        if config.nvme_latency {
            host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
        }

        let state = Arc::new(ClusterState::default());
        let host_count = config.host_count.clamp(2, 4);
        let mut host_nodes = Vec::with_capacity(usize::from(host_count));
        let mut host_roots = Vec::with_capacity(usize::from(host_count));

        for host in 1..=host_count {
            let root = Path::new("/sim-hosts").join(format!("host{host}"));
            let root_init = root.clone();
            let bucket_init = bucket.clone();
            let state_init = state.clone();
            let node = node_local::build_node(
                |b| b.name(format!("host{host}")).ip(host_ip(host)),
                move || {
                    let root = root_init.clone();
                    let bucket = bucket_init.clone();
                    let state = state_init.clone();
                    async move {
                        boot_cluster_host(host, &root, bucket, config, state).await;
                    }
                },
            );
            host_nodes.push(node.id());
            host_roots.push(root);
        }

        let collector_bucket = bucket.clone();
        let collector = node_local::build_node(
            |b| b.name("sim-collector").ip("10.0.0.101".parse().unwrap()),
            move || {
                let bucket = collector_bucket.clone();
                async move {
                    let vars = [
                        ("CLADEFSD_BUCKET", "memory:///cells".to_owned()),
                        ("CLADEFSD_TOKEN", "1000".to_owned()),
                        ("CLADEFS_MASTER_KEY", master_key()),
                    ];
                    node_local::env::set_vars(vars);
                    let daemon = Daemon::new();
                    daemon.use_bucket(bucket);
                    std::future::pending::<()>().await;
                }
            },
        )
        .id();

        if config.background_collector {
            let bg_bucket = bucket.clone();
            let col_handle = Self::node_handle(collector);
            let task = col_handle.spawn(async move {
                for holder in 1..=u64::MAX {
                    let pause = Duration::from_millis(madsim::rand::Rng::gen_range(
                        &mut madsim::rand::thread_rng(),
                        150..800,
                    ));
                    madsim::time::sleep(pause).await;
                    let mut gc = bucket_cell::collector::Collector::new();
                    let _ = gc.collect(&*bg_bucket, holder).await;
                }
            });
            background.push(task.abort_handle());
        }

        Self {
            config,
            state,
            bucket,
            faults,
            objects,
            cuts: Cuts::default(),
            host_nodes,
            host_roots,
            manager,
            collector,
            gcs_node,
            extra_nodes: Vec::new(),
            background,
            down_hosts: BTreeSet::new(),
            lost_ephemeral_incarnations: BTreeSet::new(),
        }
    }

    pub fn node_handle(id: madsim::task::NodeId) -> madsim::runtime::NodeHandle {
        madsim::runtime::Handle::current()
            .get_node(id)
            .expect("simulated node must remain registered")
    }

    pub fn host_node(&self, host: u8) -> madsim::task::NodeId {
        self.host_nodes[usize::from(host - 1)]
    }

    pub fn manager_handle(&self) -> madsim::runtime::NodeHandle {
        Self::node_handle(self.manager)
    }

    pub fn collector_handle(&self) -> madsim::runtime::NodeHandle {
        Self::node_handle(self.collector)
    }

    pub fn all_reachable_nodes(&self) -> Vec<madsim::task::NodeId> {
        self.host_nodes
            .iter()
            .copied()
            .chain([self.manager, self.collector])
            .chain(self.gcs_node)
            .collect()
    }

    /// Connects to host `host`'s control API (waiting until serving up to `FUZZ_CONNECT_TIMEOUT`).
    pub async fn connect(
        &self,
        host: u8,
    ) -> Result<CladefsdClient<tonic::transport::Channel>, String> {
        let poll = Duration::from_millis(25);
        let attempts = (FUZZ_CONNECT_TIMEOUT.as_millis() / poll.as_millis()).max(1);
        let mut last = None;
        for _ in 0..attempts {
            match cladefs::cladefsd::control::connect(control(host)).await {
                Ok(cli) => return Ok(cli),
                Err(err) => last = Some(err),
            }
            madsim::time::sleep(poll).await;
        }
        Err(format!("host {host}'s control API never answered: {last:?}"))
    }

    /// Connects an in-memory guest directly to host `host`'s serving daemon (running on `host`'s
    /// MadSim node so `host_fs` / `node_local` state belongs to that host).
    pub async fn connect_guest(&self, host: u8) -> Result<cladefs::cladefsd::guest::Guest, String> {
        let poll = Duration::from_millis(25);
        let attempts = (FUZZ_CONNECT_TIMEOUT.as_millis() / poll.as_millis()).max(1);
        let node = Self::node_handle(self.host_node(host));
        for _ in 0..attempts {
            if let Some(daemon) = self.state.daemon(host).filter(|d| d.serving()) {
                return node
                    .spawn(async move {
                        cladefs::cladefsd::guest::Guest::connect(&daemon)
                            .map_err(|err| format!("guest connect host {host}: {err}"))
                    })
                    .await
                    .map_err(|join| format!("guest connect host {host} join: {join}"))?;
            }
            madsim::time::sleep(poll).await;
        }
        Err(format!("host {host}'s daemon never became serving"))
    }

    /// Kills host `host`, optionally wiping its ephemeral local NVMe disk (`host_fs::lose`), and
    /// optionally restarts it immediately.
    pub async fn crash_host(&mut self, host: u8, lose_disk: bool, restart_now: bool) {
        let node = self.host_node(host);
        // Capture ephemeral incarnation before wipe if the host was running ephemeral cells.
        if lose_disk
            && self.config.ephemeral
            && let Some(daemon) = self.state.daemon(host)
            && let Ok(eph) = cladefs::ephemeral_host::host_on(daemon.host())
        {
            self.lost_ephemeral_incarnations.insert(eph.incarnation());
        }
        if !restart_now {
            self.state.fence(node);
        }
        while !node_local::kill(node).await {}
        self.state.forget(host);
        if lose_disk {
            host_fs::lose(node);
        }
        if restart_now {
            self.state.unfence(node);
            self.down_hosts.remove(&host);
            node_local::start(node);
        } else {
            self.down_hosts.insert(host);
        }
    }

    /// Restarts a previously stopped/down host `host`.
    pub async fn restart_host(&mut self, host: u8) {
        let node = self.host_node(host);
        self.state.unfence(node);
        self.down_hosts.remove(&host);
        let _ = node_local::kill(node).await;
        self.state.forget(host);
        node_local::start(node);
    }

    /// Performs a controlled `SIGTERM` daemon drain on `host` (triggering Peer WAL make-before-break
    /// handoff or orphan self-drain), returning whether drain completed cleanly.
    pub async fn drain_host(&self, host: u8, timeout: Duration) -> Result<(), String> {
        let Some(daemon) = self.state.daemon(host) else {
            return Err("host not running".to_owned());
        };
        let node = Self::node_handle(self.host_node(host));
        match node.spawn(async move { daemon.drain(timeout).await }).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(format!("drain failed: {err:?}")),
            Err(join) => Err(format!("drain cancelled: {join}")),
        }
    }

    /// Ratchets the cluster's bucket live to `target_storage` (running on `manager` so GCS gRPC
    /// buckets are reachable over the simulated network).
    pub async fn ratchet_live(&self, target_storage: u32) -> Result<formats::Gates, String> {
        let b = self.bucket.clone();
        let state = self.state.clone();
        self.manager_handle()
            .spawn(async move {
                let Some(from) =
                    bucket_cell::gates::get(&*b).await.map_err(|e| format!("gates::get: {e}"))?
                else {
                    return Err("bucket has no gates yet".to_owned());
                };
                let (to, changed) = from
                    .ratchet(Some(target_storage), None)
                    .map_err(|e| format!("gates::ratchet: {e}"))?;
                if !changed {
                    return Ok(from);
                }
                {
                    state.ratchets.lock().unwrap().push(Ratcheted { from, to, landed: false });
                }
                let gates = bucket_cell::gates::ratchet(&*b, Some(target_storage), None)
                    .await
                    .map_err(|e| format!("bucket_cell::gates::ratchet: {e}"))?
                    .to;
                for r in state.ratchets.lock().unwrap().iter_mut() {
                    if r.to == gates {
                        r.landed = true;
                    }
                }
                bucket_cell::Bucket::ratchet(&*b)
                    .advance(gates)
                    .map_err(|e| format!("ratchet advance: {e}"))?;
                Ok(gates)
            })
            .await
            .map_err(|join| format!("ratchet_live join: {join}"))?
    }

    /// Runs `bucket_cell::upgrade::sweep_bucket` live on `manager` against this cluster's bucket
    /// while daemons actively serve cells (board 19258).
    pub async fn sweep_storage_live(
        &self,
        dry_run: bool,
        shrink: bool,
        settle_wait: Duration,
    ) -> Result<bucket_cell::upgrade::Report, String> {
        let b = self.bucket.clone();
        let state = self.state.clone();
        self.manager_handle()
            .spawn(async move {
                let to = formats::Gates::current();
                if !dry_run {
                    if let Ok(Some(from)) = bucket_cell::gates::get(&*b).await
                        && from.storage < to.storage
                    {
                        state.ratchets.lock().unwrap().push(Ratcheted { from, to, landed: false });
                    }
                }
                let mk = extent_keys::kms::master::MasterKeys::parse(
                    &master_key(),
                    extent_keys::kms::master::MASTER_KEY_VAR,
                )
                .map_err(|e| format!("master keys: {e}"))?;
                let kms = bucket_cell::keys::CachingKms::new(Arc::new(
                    bucket_cell::bucket_kms::BucketKms::new(b.clone(), mk),
                ));
                let options =
                    bucket_cell::upgrade::Options { dry_run, concurrency: 4, settle_wait, shrink };
                let report =
                    bucket_cell::upgrade::sweep_bucket(&*b, (!dry_run).then_some(&kms), options)
                        .await
                        .map_err(|e| format!("sweep_bucket: {e}"))?;
                if !dry_run {
                    for r in state.ratchets.lock().unwrap().iter_mut() {
                        if r.to == to {
                            r.landed = true;
                        }
                    }
                }
                Ok(report)
            })
            .await
            .map_err(|join| format!("sweep_storage_live join: {join}"))?
    }

    /// Heals all bucket, network, and disk faults and restarts every stopped host.
    pub async fn heal_all(&mut self) {
        self.faults.set(bucket_cell::faults::Odds::NONE);
        host_fs::faults::set(host_fs::faults::Odds::NONE);
        host_fs::faults::set_crash_cut(host_fs::faults::CrashCut::NONE);
        madsim::net::NetSim::current().update_config(|c| *c = madsim::net::Config::default());
        let all = self.all_reachable_nodes();
        self.cuts.mend_all(&all);
        let down: Vec<u8> = self.down_hosts.iter().copied().collect();
        for host in down {
            self.restart_host(host).await;
        }
        let handle = madsim::runtime::Handle::current();
        for h in 1..=self.config.host_count {
            let node = self.host_node(h);
            if handle.is_exit(node) {
                self.restart_host(h).await;
            }
        }
    }

    /// Cleanly tears down all nodes, aborts background tasks, resets thread-local fault hooks,
    /// and drains `exit_and_restart` supervisor timers so repeated runs in one process leak zero
    /// daemons or sockets.
    pub async fn teardown(mut self) {
        self.faults.set(bucket_cell::faults::Odds::NONE);
        host_fs::faults::set(host_fs::faults::Odds::NONE);
        host_fs::faults::set_latency(host_fs::faults::Latency::NONE);
        host_fs::faults::set_crash_cut(host_fs::faults::CrashCut::NONE);
        madsim::net::NetSim::current().update_config(|c| *c = madsim::net::Config::default());
        for abort in self.background.drain(..) {
            abort.abort();
        }
        for &node in self
            .host_nodes
            .iter()
            .chain(self.extra_nodes.iter())
            .chain([&self.manager, &self.collector])
            .chain(self.gcs_node.iter())
        {
            self.state.fence(node);
            while !node_local::kill(node).await {}
        }
        for h in 1..=self.config.host_count {
            self.state.forget(h);
        }
        // Advance virtual clock past `exit_and_restart`'s max 10s backoff so stale supervisor
        // timers on runner node 0 observe the bumped generation and exit without leaking.
        madsim::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn boot_cluster_host(
    host: u8,
    root: &Path,
    bucket: Arc<ObjectBucket>,
    config: ClusterConfig,
    state: Arc<ClusterState>,
) {
    let ip = host_ip(host);
    node_local::starting();
    if state.is_fenced(madsim::plugin::node()) {
        std::future::pending::<()>().await;
    }
    host_fs::may_block(|| while host_fs::create_dir_all_durably(root).is_err() {});

    let mut cfg = Config::default();
    cfg.daemon.vm_socket = Some(root.join("vms.sock"));
    cfg.daemon.token = Some(u64::from(host));
    cfg.daemon.control_socket = Some(PathBuf::from(SocketAddr::new(ip, CONTROL).to_string()));
    cfg.daemon.tenants_dir = Some(root.join("tenants"));
    cfg.daemon.events_poll_ms = Some(2000);
    cfg.bucket.url = Some("memory:///cells".to_owned());
    cfg.bucket.zstd_level = Some(if config.compress_segments { 1 } else { 0 });
    cfg.bucket.defer_warm = config.defer_warm;
    cfg.bucket.inline_cleanup = config.inline_cleanup;
    cfg.bucket.ratchet = config.ratchet_policy;
    cfg.memory.bytes = Some(ByteSize(u64::from(config.memory_mib) << 20));

    if config.extra_rw_disks > 0 {
        for idx in 0..=config.extra_rw_disks {
            cfg.disks.push(DiskEntryConfig {
                id: Some(format!("disk-{idx}")),
                path: root.join(format!("disk{idx}")),
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: PlacementSpec::ReadWrite,
            });
        }
    } else {
        cfg.disks.push(DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: root.to_path_buf(),
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: PlacementSpec::ReadWrite,
        });
        for shard in 1..=config.more_cache_shards {
            cfg.disks.push(DiskEntryConfig {
                id: Some(format!("disk-{shard}")),
                path: root.join(format!("cache{shard}")),
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: PlacementSpec::Drain,
            });
        }
    }

    cfg.disk.part_cache =
        config.part_cache || config.nvme_part_cache || config.peers || config.more_cache_shards > 0;
    if config.nvme_part_cache {
        cfg.disk.part_cache_dirs = vec![root.join("nvme-part-cache")];
    }
    if config.tight_part_cache {
        cfg.disk.cache_cap = Some(ByteSize(64 << 10));
    }
    if config.ephemeral {
        cfg.disk.ephemeral_journal = Some(root.join("ephemeral"));
    }
    if config.peers {
        cfg.peers.address = Some(SocketAddr::new(ip, PEERS).to_string());
        cfg.peers.peers = (1..=config.host_count).map(|h| peer(h).to_string()).collect();
        if config.scoped_site {
            cfg.peers.site = Some("site-a".to_owned());
        }
        if config.alternating_zones {
            cfg.peers.zone = Some(format!("zone-{}", host % 2));
        }
        cfg.peers.tls_dir =
            Some(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/peer-tls")));
    }

    node_local::env::set_vars([("CLADEFS_MASTER_KEY", master_key())]);
    let daemon = Daemon::new();
    state.register(host, daemon.clone());
    daemon.use_bucket(bucket.clone());

    let ratchets_before = state.landed_ratchet_count();
    if let Err(err) = daemon.boot_embedded(cfg).await {
        log::debug!("sim: host {host} boot failed, restarting: {err:#}");
        node_local::exit_and_restart();
        std::future::pending::<()>().await;
    }

    // Verify boot gates invariant when bucket isn't black-holed and defer_warm is off.
    if !config.defer_warm && config.initial_bucket_faults == BucketFaultLevel::Healthy {
        let gates = daemon.host().bucket_host().ratchet().snapshot();
        if let Some(home) = daemon.home_bucket()
            && let Ok(written) = bucket_cell::gates::get(&*home).await
        {
            let raced = state.ratchets_since(ratchets_before);
            check_booted_gates(ip, gates, Ok(written), &raced);
        }
    }
    std::future::pending::<()>().await;
}

/// Validates that a booted daemon observed gates consistent with its bucket's `formats` and any
/// concurrent live ratchets (boards 16149, 17383, 17461).
fn check_booted_gates(
    ip: IpAddr,
    gates: formats::Gates,
    written: Result<Option<formats::Gates>, bucket_cell::Error>,
    raced: &[Ratcheted],
) {
    let Some(first) = raced.first() else {
        assert!(
            matches!(written, Ok(Some(written)) if written.merge_monotonic(gates) == written),
            "host at {ip} booted on gates {gates:?}, its bucket's gates being {written:?}"
        );
        return;
    };
    let held: Vec<formats::Gates> =
        std::iter::once(first.from).chain(raced.iter().map(|r| r.to)).collect();
    let ok = match &written {
        Ok(Some(written)) => {
            held.contains(&gates)
                && held.contains(written)
                && gates.storage <= written.storage
                && gates.removed_fxfs <= written.removed_fxfs
        }
        _ => false,
    };
    assert!(
        ok,
        "host at {ip} booted on gates {gates:?}, bucket gates {written:?}, raced {raced:?}"
    );
}

/// Creates a seeded bucket whose request gate dispatches waiting requests deterministically and
/// returns `(bucket, gate, scheduler_abort_handle)`.
pub fn seeded_bucket_with_scheduler(
    objects: Arc<object_store::memory::InMemory>,
    odds: bucket_cell::faults::Odds,
    every: Duration,
) -> (Arc<ObjectBucket>, Arc<bucket_cell::faults::Gate>, madsim::task::AbortHandle) {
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
        let mut spaced = bucket_cell::faults::Fault::default();
        spaced.rewrite_every = every;
        faults.set(spaced);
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
    (Arc::new(bucket), seeded.gate(), scheduler)
}

pub fn seeded_bucket(
    objects: Arc<object_store::memory::InMemory>,
    odds: bucket_cell::faults::Odds,
    every: Duration,
) -> (Arc<ObjectBucket>, Arc<bucket_cell::faults::Gate>) {
    let (bucket, gate, _sched) = seeded_bucket_with_scheduler(objects, odds, every);
    (bucket, gate)
}

// ================================================================================================
// Compatibility helpers for standalone scenario suites (cold_base, gates, post_copy, read_only,
// reopen, sqlite, staging, wal) so `madsim/world.rs` can be deleted cleanly.
// ================================================================================================

/// What a standalone scenario host keeps beyond cells and control API.
#[derive(Clone, Copy, Debug)]
pub struct Kept {
    pub peers: Option<u8>,
    pub part_cache: bool,
    pub ephemeral: bool,
    pub more_shards: u8,
    pub cache_bytes: Option<u64>,
    pub extra_rw_disks: u8,
    pub alternating_zones: bool,
    pub nvme_part_cache: bool,
    pub ratchet: RatchetPolicy,
}

impl Kept {
    pub const NONE: Self = Self {
        peers: None,
        part_cache: false,
        ephemeral: false,
        more_shards: 0,
        cache_bytes: None,
        extra_rw_disks: 0,
        alternating_zones: false,
        nvme_part_cache: false,
        ratchet: RatchetPolicy::Manual,
    };

    pub const fn peer_wal(count: u8) -> Self {
        Self { peers: Some(count), ..Self::NONE }
    }

    pub const fn multi_disk(extra: u8) -> Self {
        Self { extra_rw_disks: extra, ..Self::NONE }
    }

    pub const fn with_alternating_zones(mut self) -> Self {
        self.alternating_zones = true;
        self
    }

    pub const fn with_ratchet(mut self, ratchet: RatchetPolicy) -> Self {
        self.ratchet = ratchet;
        self
    }

    pub const fn with_nvme_part_cache(mut self) -> Self {
        self.nvme_part_cache = true;
        self
    }

    pub const fn part_cache() -> Self {
        Self { part_cache: true, ..Self::NONE }
    }

    pub const fn peers(count: u8) -> Self {
        Self { peers: Some(count), part_cache: true, ..Self::NONE }
    }

    pub fn ephemeral(count: u8) -> Self {
        Self { peers: Some(count), part_cache: true, ephemeral: true, ..Self::NONE }
    }

    pub fn shards(&self, root: &Path) -> Vec<PathBuf> {
        if !self.part_cache && self.peers.is_none() && self.more_shards == 0 {
            return Vec::new();
        }
        std::iter::once(root.join("part-cache"))
            .chain((1..=self.more_shards).map(|s| root.join(format!("cache{s}/part-cache"))))
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct Seat {
    pub ip: IpAddr,
    pub token: u64,
    pub peers: Option<Vec<IpAddr>>,
}

impl Seat {
    pub fn host(host: u8, kept: Kept) -> Self {
        let peers = kept.peers.map(|count| (1..=count).map(host_ip).collect());
        Self { ip: host_ip(host), token: u64::from(host), peers }
    }
}

#[derive(Clone)]
pub enum Home {
    Shared(Arc<ObjectBucket>),
    At {
        url: String,
        kms_url: Option<String>,
        allow_local: bool,
        peer_address: Option<String>,
        peers: Vec<String>,
        part_cache: bool,
    },
}

type NodeKey = (std::thread::ThreadId, madsim::task::NodeId);

fn scenario_daemons() -> &'static Mutex<HashMap<NodeKey, Arc<Daemon>>> {
    static DAEMONS: OnceLock<Mutex<HashMap<NodeKey, Arc<Daemon>>>> = OnceLock::new();
    DAEMONS.get_or_init(Default::default)
}

fn scenario_fenced() -> &'static Mutex<Vec<NodeKey>> {
    static FENCED: OnceLock<Mutex<Vec<NodeKey>>> = OnceLock::new();
    FENCED.get_or_init(Default::default)
}

fn scenario_ratchets() -> &'static Mutex<Vec<(Weak<ObjectBucket>, Ratcheted)>> {
    static RATCHETS: OnceLock<Mutex<Vec<(Weak<ObjectBucket>, Ratcheted)>>> = OnceLock::new();
    RATCHETS.get_or_init(Default::default)
}

fn scenario_ratchets_of(bucket: &Arc<ObjectBucket>) -> Vec<Ratcheted> {
    scenario_ratchets()
        .lock()
        .unwrap()
        .iter()
        .filter(|(of, _)| std::ptr::eq(of.as_ptr(), Arc::as_ptr(bucket)))
        .map(|&(_, r)| r)
        .collect()
}

pub fn current_daemon() -> Option<Arc<Daemon>> {
    daemon_on(madsim::plugin::node())
}

pub fn daemon_on(node: madsim::task::NodeId) -> Option<Arc<Daemon>> {
    let key = (std::thread::current().id(), node);
    scenario_daemons().lock().unwrap().get(&key).cloned()
}

pub fn daemon_now(node: madsim::task::NodeId) -> Weak<Daemon> {
    daemon_on(node).map_or_else(Weak::new, |d| Arc::downgrade(&d))
}

pub fn started_again_since(node: madsim::task::NodeId, then: &Weak<Daemon>) -> bool {
    !matches!((then.upgrade(), daemon_on(node)), (Some(a), Some(b)) if Arc::ptr_eq(&a, &b))
}

pub fn forget_daemon(node: madsim::task::NodeId) {
    let key = (std::thread::current().id(), node);
    scenario_daemons().lock().unwrap().remove(&key);
}

fn is_fenced_scenario(node: madsim::task::NodeId) -> bool {
    let key = (std::thread::current().id(), node);
    scenario_fenced().lock().unwrap().contains(&key)
}

pub fn unfence_host(node: madsim::task::NodeId) {
    let key = (std::thread::current().id(), node);
    scenario_fenced().lock().unwrap().retain(|entry| *entry != key);
}

pub async fn kill_down(node: madsim::task::NodeId) {
    while !node_local::kill(node).await {}
    forget_daemon(node);
}

pub async fn fence_host(node: madsim::task::NodeId) {
    let key = (std::thread::current().id(), node);
    {
        let mut g = scenario_fenced().lock().unwrap();
        if !g.contains(&key) {
            g.push(key);
        }
    }
    kill_down(node).await;
}

pub async fn restart_host(node: madsim::task::NodeId) {
    let _ = node_local::kill(node).await;
    forget_daemon(node);
    node_local::start(node);
}

pub async fn boot(host: u8, root: &Path, home: Home, kept: Kept) {
    boot_at(Seat::host(host, kept), root, home, kept).await;
}

pub async fn boot_at(seat: Seat, root: &Path, home: Home, kept: Kept) {
    let Seat { ip, token, peers } = seat;
    node_local::starting();
    if is_fenced_scenario(madsim::plugin::node()) {
        std::future::pending::<()>().await;
    }
    host_fs::may_block(|| {
        while let Err(err) = host_fs::create_dir_all_durably(root) {
            log::info!("madsim: making {}, as the seed failed it: {err}", root.display());
        }
    });
    let mut cfg = Config::default();
    cfg.daemon.vm_socket = Some(root.join("vms.sock"));
    cfg.daemon.token = Some(token);
    cfg.daemon.control_socket = Some(PathBuf::from(SocketAddr::new(ip, CONTROL).to_string()));
    cfg.daemon.tenants_dir = Some(root.join("tenants"));
    cfg.bucket.ratchet = kept.ratchet;
    cfg.memory.bytes = Some(ByteSize(256 << 20));
    if kept.extra_rw_disks > 0 {
        for idx in 0..=kept.extra_rw_disks {
            cfg.disks.push(DiskEntryConfig {
                id: Some(format!("disk-{idx}")),
                path: root.join(format!("disk{idx}")),
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: PlacementSpec::ReadWrite,
            });
        }
    } else {
        cfg.disks.push(DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: root.to_path_buf(),
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: PlacementSpec::ReadWrite,
        });
        for shard in 1..=kept.more_shards {
            cfg.disks.push(DiskEntryConfig {
                id: Some(format!("disk-{shard}")),
                path: root.join(format!("cache{shard}")),
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: PlacementSpec::Drain,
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
    if let Some(peers) = peers {
        cfg.peers.address = Some(SocketAddr::new(ip, PEERS).to_string());
        cfg.peers.peers =
            peers.into_iter().map(|ip| SocketAddr::new(ip, PEERS).to_string()).collect();
        if kept.alternating_zones {
            let host_octet = match ip {
                IpAddr::V4(v4) => v4.octets()[3],
                IpAddr::V6(_) => 0,
            };
            cfg.peers.zone = Some(format!("zone-{}", host_octet % 2));
        }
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
    let daemon = Daemon::new();
    let key = (std::thread::current().id(), madsim::plugin::node());
    scenario_daemons().lock().unwrap().insert(key, daemon.clone());
    let observed = shared.clone();
    if let Some(bucket) = shared {
        daemon.use_bucket(bucket);
    }
    let ratchets_before = observed
        .as_ref()
        .map_or(0, |b| scenario_ratchets_of(b).iter().take_while(|r| r.landed).count());
    if let Err(err) = daemon.boot_embedded(cfg).await {
        log::error!("madsim: {BOOT_FAILED}: {err:#}");
        node_local::exit_and_restart();
        std::future::pending::<()>().await;
    }
    let gates = daemon.host().bucket_host().ratchet().snapshot();
    let home = daemon.home_bucket().expect("a booted daemon's home bucket");
    let written = bucket_cell::gates::get(&*home).await;
    let raced = observed
        .as_ref()
        .map_or_else(Vec::new, |b| scenario_ratchets_of(b).split_off(ratchets_before));
    check_booted_gates(ip, gates, written, &raced);
    std::future::pending::<()>().await;
}

pub async fn ratchet_live(bucket: &Arc<ObjectBucket>, storage: u32) -> formats::Gates {
    let from = bucket_cell::gates::get(&**bucket)
        .await
        .unwrap()
        .expect("a live ratchet's bucket has its `formats`");
    let (to, changed) = from.ratchet(Some(storage), None).unwrap();
    assert!(changed, "ratcheting {from:?} to storage {storage} changes nothing");
    {
        let mut ratchets = scenario_ratchets().lock().unwrap();
        ratchets.retain(|(of, _)| of.strong_count() > 0);
        ratchets.push((Arc::downgrade(bucket), Ratcheted { from, to, landed: false }));
    }
    let gates = bucket_cell::gates::ratchet(&**bucket, Some(storage), None).await.unwrap().to;
    assert_eq!(gates, to, "a live ratchet raced another of {from:?}");
    for (of, r) in scenario_ratchets().lock().unwrap().iter_mut() {
        if std::ptr::eq(of.as_ptr(), Arc::as_ptr(bucket)) {
            r.landed = true;
        }
    }
    bucket_cell::Bucket::ratchet(&**bucket).advance(gates).unwrap();
    gates
}

pub fn hosts_keeping(
    count: u8,
    bucket: &Arc<ObjectBucket>,
    kept: Kept,
) -> (Vec<madsim::runtime::NodeHandle>, Vec<PathBuf>) {
    let roots: Vec<_> =
        (1..=count).map(|host| Path::new(ROOTS).join(format!("host{host}"))).collect();
    let nodes = (1..=count)
        .zip(&roots)
        .map(|(host, root)| {
            let (root, bucket) = (root.clone(), bucket.clone());
            node_local::build_node(
                |b| b.name(format!("host{host}")).ip(host_ip(host)),
                move || {
                    let (root, home) = (root.clone(), Home::Shared(bucket.clone()));
                    async move { boot(host, &root, home, kept).await }
                },
            )
        })
        .collect();
    (nodes, roots)
}

pub fn manager_node() -> madsim::runtime::NodeHandle {
    madsim::runtime::Handle::current().create_node().name("vm manager").ip(host_ip(100)).build()
}

pub async fn connect(host: u8) -> CladefsdClient<tonic::transport::Channel> {
    connect_with(host, STARTED_WITHIN, Duration::from_millis(100), "").await
}

pub async fn connect_with(
    host: u8,
    timeout: Duration,
    poll: Duration,
    prefix: &str,
) -> CladefsdClient<tonic::transport::Channel> {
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

pub fn world() -> (Arc<ObjectBucket>, Arc<bucket_cell::faults::Gate>) {
    let (bucket, gate, _) = world_of_objects();
    (bucket, gate)
}

pub fn world_of_objects()
-> (Arc<ObjectBucket>, Arc<bucket_cell::faults::Gate>, Arc<object_store::memory::InMemory>) {
    world_spaced(Duration::ZERO)
}

pub fn world_spaced(
    every: Duration,
) -> (Arc<ObjectBucket>, Arc<bucket_cell::faults::Gate>, Arc<object_store::memory::InMemory>) {
    let _ = cladefs::cladefsd::logging::to_stderr();
    bucket_cell::buggify::enable(madsim::runtime::Handle::current().seed());
    drop(bucket_cell::buggify::violations());
    let objects = Arc::new(object_store::memory::InMemory::new());
    let (bucket, seeded) = seeded_bucket(objects.clone(), ODDS, every);
    (bucket, seeded, objects)
}
