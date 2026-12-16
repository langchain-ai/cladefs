// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided byte-tape fuzzer driving a deterministic 2-host `cladefsd` simulation under
//! `madsim`.
//!
//! Built with `--config=madsim-fuzz`, LLVM SanCov 8-bit edge counters and CmpLog feedback guide
//! mutations of the compact byte tape (`fuzz_engine::InputCursor`) across simulated schedules,
//! exploring `cladefsd`, `local_cell`, and `bucket_cell` paths while checking linearizability and
//! durability invariants across syncs, forks, handoffs, bucket fault windows, and daemon restarts.

#![cfg(madsim)]

use bucket_cell::faults::Odds;
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use cladefs::cladefsd::Daemon;
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, DropCellRequest, ForkCellRequest, MakeVersionRequest,
    StatCellRequest, SyncCellRequest, cladefsd_client::CladefsdClient,
};
use cladefs::{CellId, Commit, Errno, ExtentId};
use fuzz_engine::{FuzzConfig, InputCursor};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

/// Control API port on each simulated host.
const CONTROL_PORT: u16 = 7000;
/// Peer service port on each simulated host.
const PEERS_PORT: u16 = 7001;
/// Simulated filesystem root holding per-host directories.
const ROOTS: &str = "/fuzz-hosts";
/// How often the seeded bucket scheduler releases one waiting request.
const SCHEDULED_EVERY: Duration = Duration::from_micros(200);
/// Block size used for extent payloads (4 KiB).
const BLOCK_LEN: usize = 4096;
/// Maximum number of simultaneously tracked cells per fuzz schedule.
const MAX_CELLS: usize = 3;
/// Maximum wall-simulated time to wait for a host daemon to answer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

type DaemonRegistry = Arc<Mutex<HashMap<u8, Arc<Daemon>>>>;

fn host_ip(host: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, host))
}

fn control_addr(host: u8) -> SocketAddr {
    SocketAddr::new(host_ip(host), CONTROL_PORT)
}

fn master_key() -> String {
    "ab".repeat(32)
}

/// Releases `host_fs::sim` tables owned by this thread once the `madsim::runtime::Runtime` drops.
struct ThreadStateCleanup;

impl Drop for ThreadStateCleanup {
    fn drop(&mut self) {
        host_fs::clear_thread_state();
    }
}

#[derive(Clone, Copy, Debug)]
struct HostFeatures {
    part_cache: bool,
    peers: bool,
}

async fn boot_host(
    host: u8,
    root: PathBuf,
    bucket: Arc<RoutedBucket>,
    features: HostFeatures,
    registry: DaemonRegistry,
) {
    use cladefs_core::config::{ByteSize, Config, DiskEntryConfig, PlacementSpec};

    node_local::starting();
    host_fs::may_block(|| {
        while let Err(err) = host_fs::create_dir_all_durably(&root) {
            log::debug!("madsim_fuzz: retrying create_dir_all_durably({}): {err}", root.display());
        }
    });

    let ip = host_ip(host);
    let mut cfg = Config::default();
    cfg.daemon.vm_socket = Some(root.join("vms.sock"));
    cfg.daemon.token = Some(u64::from(host));
    cfg.daemon.control_socket = Some(PathBuf::from(SocketAddr::new(ip, CONTROL_PORT).to_string()));
    cfg.daemon.tenants_dir = Some(root.join("tenants"));
    cfg.memory.bytes = Some(ByteSize(64 << 20));
    cfg.disks.push(DiskEntryConfig {
        id: Some("disk-0".to_owned()),
        path: root,
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: PlacementSpec::ReadWrite,
        durable: true,
        wal_dir: None,
    });
    cfg.disk.part_cache = features.part_cache || features.peers;
    if features.peers {
        cfg.peers.address = Some(SocketAddr::new(ip, PEERS_PORT).to_string());
        cfg.peers.peers = (1..=2u8)
            .map(|peer_host| SocketAddr::new(host_ip(peer_host), PEERS_PORT).to_string())
            .collect();
        cfg.peers.tls_dir =
            Some(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/peer-tls")));
    }
    cfg.bucket.url = Some("memory:///cells".to_owned());

    node_local::env::set_vars(vec![("CLADEFS_MASTER_KEY", master_key())]);
    let daemon = Daemon::new();
    registry.lock().unwrap().insert(host, daemon.clone());
    daemon.use_bucket(bucket);

    if let Err(err) = daemon.boot_embedded(cfg).await {
        log::debug!("madsim_fuzz: host {host} boot failed, restarting: {err:#}");
        node_local::exit_and_restart();
        std::future::pending::<()>().await;
    }

    // Keep the simulated host alive until killed/restarted or runtime teardown.
    std::future::pending::<()>().await;
}

async fn connect(host: u8) -> CladefsdClient<tonic::transport::Channel> {
    const POLL: Duration = Duration::from_millis(25);
    let attempts = (CONNECT_TIMEOUT.as_millis() / POLL.as_millis()).max(1);
    let mut last_err = None;
    for _ in 0..attempts {
        match cladefs::cladefsd::control::connect(control_addr(host)).await {
            Ok(client) => return client,
            Err(err) => last_err = Some(err),
        }
        madsim::time::sleep(POLL).await;
    }
    panic!("madsim_fuzz: host {host}'s control API never answered: {last_err:?}");
}

async fn connect_guest(host: u8, registry: &DaemonRegistry) -> cladefs::cladefsd::guest::Guest {
    const POLL: Duration = Duration::from_millis(25);
    let attempts = (CONNECT_TIMEOUT.as_millis() / POLL.as_millis()).max(1);
    for _ in 0..attempts {
        let daemon = registry.lock().unwrap().get(&host).cloned();
        if let Some(daemon) = daemon.filter(|d| d.serving()) {
            return cladefs::cladefsd::guest::Guest::connect(&daemon)
                .expect("in-memory guest connection to serving daemon");
        }
        madsim::time::sleep(POLL).await;
    }
    panic!("madsim_fuzz: host {host}'s daemon never became serving");
}

async fn restart_host(host: u8, node: madsim::task::NodeId, registry: &DaemonRegistry) {
    // Down still or started again meanwhile, `start` kills and replaces it next.
    let _ = node_local::kill(node).await;
    registry.lock().unwrap().remove(&host);
    node_local::start(node);
}

fn is_loss_error(message: &str) -> bool {
    ["lost:", "corrupt:", "missing during recovery"].iter().any(|needle| message.contains(needle))
}

fn make_block(cell: u64, sequence: u64, salt: u8) -> Vec<u8> {
    let mut out = vec![0u8; BLOCK_LEN];
    let mut state = cell.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ sequence.wrapping_mul(0xbf58_476d_1ce4_e5b9)
        ^ u64::from(salt).wrapping_mul(0x94d0_49bb_1331_11eb);
    for chunk in out.chunks_exact_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes());
    }
    out
}

/// Model of one cell's expected linearizable/durable state across hosts, faults, and restarts.
#[derive(Clone, Debug)]
struct CellModel {
    cell: u64,
    capacity: u64,
    owner: u8,
    token: u64,
    next_seq: u64,
    /// True once an `Uploaded` commit, `sync_cell`, or observed bucket head confirmed durability.
    head_durable: bool,
    /// True after the owning host restarted and the cell may need `create_cell` takeover/reopen.
    needs_reopen: bool,
    /// Extents acknowledged durable (`Commit::Uploaded`, `sync_cell`, or inherited by fork).
    durable: BTreeMap<ExtentId, Vec<u8>>,
    /// Extents acknowledged freed durably (`free` + `Commit::Uploaded`/`sync_cell`).
    freed: BTreeSet<ExtentId>,
    /// Extents written with `Commit::Ordered` since last sync/upload on `owner`.
    ordered_pending: BTreeMap<ExtentId, Vec<u8>>,
    /// Extents freed with `Commit::Ordered` since last sync/upload on `owner`.
    ordered_freed: BTreeSet<ExtentId>,
    /// Extents whose write or free was interrupted by error, crash, or handoff before ack:
    /// allowed to read either exact expected bytes or `ENOENT`, never corrupted bytes.
    unsure: BTreeMap<ExtentId, Vec<u8>>,
}

impl CellModel {
    fn promote_ordered(&mut self) {
        self.head_durable = true;
        for (extent, data) in std::mem::take(&mut self.ordered_pending) {
            self.freed.remove(&extent);
            self.unsure.remove(&extent);
            self.durable.insert(extent, data);
        }
        for extent in std::mem::take(&mut self.ordered_freed) {
            self.durable.remove(&extent);
            self.unsure.remove(&extent);
            self.freed.insert(extent);
        }
    }

    fn demote_ordered_to_unsure(&mut self) {
        for (extent, data) in std::mem::take(&mut self.ordered_pending) {
            self.unsure.insert(extent, data);
        }
        for extent in std::mem::take(&mut self.ordered_freed) {
            if let Some(prev) = self.durable.remove(&extent) {
                self.unsure.insert(extent, prev);
            }
        }
    }
}

async fn try_take_cell(
    host: u8,
    cell: u64,
    capacity: u64,
    token: u64,
    max_attempts: usize,
) -> Result<(), String> {
    let mut daemon = connect(host).await;
    let req = CreateCellRequest {
        capacity,
        token: Some(token),
        tenant: 0,
        cell,
        kind: CellKind::Disk.into(),
        ..CreateCellRequest::default()
    };
    let mut last = String::new();
    for _ in 0..max_attempts {
        match daemon.create_cell(req.clone()).await {
            Ok(_) => return Ok(()),
            Err(status) if status.code() == tonic::Code::AlreadyExists => {
                // Drop stale local copy from an earlier placement on this host before re-taking.
                if let Err(drop_err) = daemon.drop_cell(DropCellRequest { tenant: 0, cell }).await {
                    assert!(
                        !is_loss_error(drop_err.message()),
                        "drop_cell reported data loss on host {host} cell {cell}: {drop_err}"
                    );
                    last = format!("AlreadyExists (drop_cell: {drop_err})");
                } else {
                    last = "AlreadyExists".to_owned();
                }
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
            Err(status) if is_loss_error(status.message()) => {
                panic!("host {host} taking cell {cell} reported loss/corruption: {status}");
            }
            Err(status) => {
                last = status.to_string();
                madsim::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    Err(format!("host {host} did not take cell {cell} within {max_attempts} attempts: {last}"))
}

fn host_node(id: madsim::task::NodeId) -> madsim::runtime::NodeHandle {
    madsim::runtime::Handle::current()
        .get_node(id)
        .expect("simulated host node should remain registered after restart")
}

async fn verify_cell_on_host(
    host: u8,
    node_id: madsim::task::NodeId,
    registry: &DaemonRegistry,
    model: &CellModel,
) {
    let cell = model.cell;
    let durable: Vec<(ExtentId, Vec<u8>)> =
        model.durable.iter().map(|(&id, bytes)| (id, bytes.clone())).collect();
    let freed: Vec<ExtentId> = model.freed.iter().copied().collect();
    let unsure: Vec<(ExtentId, Vec<u8>)> =
        model.unsure.iter().map(|(&id, bytes)| (id, bytes.clone())).collect();
    let reg = registry.clone();

    host_node(node_id)
        .spawn(async move {
        let guest = connect_guest(host, &reg).await;
        guest.open_cell(CellId { tenant: 0, id: cell }).await.unwrap_or_else(|errno| {
            panic!("final verify: host {host} failed to open durable cell {cell}: {errno:?}")
        });
        for (extent, expected) in durable {
            let actual = guest.read(extent, 0, expected.len() as u64).await.unwrap_or_else(|e| {
                panic!(
                    "final verify: durable extent {extent:?} in cell {cell} on host {host} \
                     unreadable: {e:?}"
                )
            });
            assert_eq!(
                actual, expected,
                "final verify: durable extent {extent:?} in cell {cell} on host {host} corrupted"
            );
        }
        for extent in freed {
            match guest.read(extent, 0, BLOCK_LEN as u64).await {
                Err(Errno::ENOENT) => {}
                Ok(_) => panic!(
                    "final verify: durably freed extent {extent:?} in cell {cell} reappeared \
                     on host {host}"
                ),
                Err(other) => panic!(
                    "final verify: reading freed extent {extent:?} in cell {cell} returned \
                     unexpected errno {other:?}"
                ),
            }
        }
        for (extent, expected) in unsure {
            match guest.read(extent, 0, expected.len() as u64).await {
                Ok(actual) => assert_eq!(
                    actual, expected,
                    "final verify: unsure extent {extent:?} in cell {cell} on host {host} \
                     returned corrupted bytes"
                ),
                Err(Errno::ENOENT) => {}
                Err(other) => panic!(
                    "final verify: unsure extent {extent:?} in cell {cell} on host {host} \
                     returned unexpected errno {other:?}"
                ),
            }
        }
        guest.close();
    })
    .await
    .unwrap();
}

/// Decodes `input` into a deterministic 2-host simulated schedule and verifies all invariants.
fn run_madsim_schedule(input: &[u8]) {
    let mut cur = InputCursor::new(input);

    // Deterministic RNG, buggify, and fault-profile parameters derived from the fuzz tape.
    let madsim_seed = u64::from(cur.u32());
    let buggify_param = cur.u16();
    let config_byte = cur.u8();
    let op_count = 6 + cur.usize_below(7); // 6..=12 ops per iteration

    let enable_buggify = (config_byte & 0x01) != 0;
    let fault_level = (config_byte >> 1) & 0x03;
    let initial_faults_on = (config_byte & 0x08) != 0;
    let features =
        HostFeatures { part_cache: (config_byte & 0x10) != 0, peers: (config_byte & 0x20) != 0 };

    let fault_odds = match fault_level {
        0 => Odds::NONE,
        1 => Odds {
            fail_before: 0.03,
            fail_after: 0.02,
            out_of_reach: 0.0,
            out_for: Duration::from_millis(100),
        },
        2 => Odds {
            fail_before: 0.05,
            fail_after: 0.05,
            out_of_reach: 0.01,
            out_for: Duration::from_millis(200),
        },
        _ => Odds {
            fail_before: 0.08,
            fail_after: 0.08,
            out_of_reach: 0.02,
            out_for: Duration::from_millis(300),
        },
    };

    // Consume remaining tape bytes before entering the async block so the closure owns them.
    let mut ops_bytes = Vec::with_capacity(op_count * 4);
    for _ in 0..op_count {
        ops_bytes.push(cur.u8()); // opcode
        ops_bytes.push(cur.u8()); // cell / host selector
        ops_bytes.push(cur.u8()); // flags / durability / target
        ops_bytes.push(cur.u8()); // payload salt
    }

    // `_cleanup` is declared before `runtime` so `runtime` drops first, then `host_fs` releases
    // its per-thread simulated disks cleanly before the next fuzz iteration.
    let _cleanup = ThreadStateCleanup;
    let runtime = madsim::runtime::Runtime::with_seed_and_config(madsim_seed, Default::default());

    runtime.block_on(async move {
        if enable_buggify {
            bucket_cell::buggify::enable(madsim_seed ^ u64::from(buggify_param));
        } else {
            bucket_cell::buggify::disable();
        }
        // Clear any leftover violation buffer from an earlier run.
        drop(bucket_cell::buggify::violations());

        let objects = Arc::new(object_store::memory::InMemory::new());
        let initial_odds = if initial_faults_on { fault_odds } else { Odds::NONE };
        let seeded = Arc::new(bucket_cell::faults::Seeded::new(
            objects,
            madsim::rand::random(),
            initial_odds,
        ));
        madsim::task::spawn(seeded.clone().schedule(SCHEDULED_EVERY));
        let gate = seeded.gate();
        let backend = bucket_cell::faults::SeededBackend(seeded);
        let bucket = Arc::new(ObjectBucket::new(Arc::new(backend), "").unrouted());

        let registry: DaemonRegistry = Arc::new(Mutex::new(HashMap::new()));
        let node_ids: Vec<madsim::task::NodeId> = (1..=2u8)
            .map(|host| {
                let root = Path::new(ROOTS).join(format!("host{host}"));
                let bucket = bucket.clone();
                let reg = registry.clone();
                node_local::build_node(
                    |b| b.name(format!("host{host}")).ip(host_ip(host)),
                    move || {
                        boot_host(host, root.clone(), bucket.clone(), features, reg.clone())
                    },
                )
                .id()
            })
            .collect();

        let manager = madsim::runtime::Handle::current()
            .create_node()
            .name("fuzz-manager")
            .ip("10.0.0.100".parse().unwrap())
            .build();

        let mut cells: Vec<CellModel> = Vec::new();
        let mut next_token: u64 = 10;
        let mut faults_active = initial_faults_on;

        for step in ops_bytes.chunks_exact(4) {
            let opcode = step[0] % 9;
            let sel = step[1];
            let arg = step[2];
            let salt = step[3];

            // Ensure at least one cell exists before running cell-targeted operations.
            let effective_op = if cells.is_empty() && opcode != 6 && opcode != 7 {
                0
            } else {
                opcode
            };

            match effective_op {
                // 0: Create a new persistent disk cell on host 1 or host 2.
                0 => {
                    if cells.len() >= MAX_CELLS {
                        continue;
                    }
                    let host = (sel & 1) + 1;
                    let capacity = if (arg & 1) == 0 { 16 << 20 } else { 64 << 20 };
                    next_token += 1;
                    let token = next_token;
                    let created = manager
                        .spawn(async move {
                            let mut cli = connect(host).await;
                            cli.create_cell(CreateCellRequest {
                                capacity,
                                kind: CellKind::Disk.into(),
                                token: Some(token),
                                ..CreateCellRequest::default()
                            })
                            .await
                        })
                        .await
                        .unwrap();
                    match created {
                        Ok(resp) => {
                            let inner = resp.into_inner();
                            cells.push(CellModel {
                                cell: inner.cell,
                                capacity,
                                owner: host,
                                token,
                                next_seq: 1,
                                head_durable: false,
                                needs_reopen: false,
                                durable: BTreeMap::new(),
                                freed: BTreeSet::new(),
                                ordered_pending: BTreeMap::new(),
                                ordered_freed: BTreeSet::new(),
                                unsure: BTreeMap::new(),
                            });
                        }
                        Err(status) => {
                            assert!(
                                !is_loss_error(status.message()),
                                "create_cell on host {host} reported loss: {status}"
                            );
                        }
                    }
                }

                // 1: Write and commit an extent (Uploaded or Ordered) on the owning host.
                1 => {
                    let idx = usize::from(sel) % cells.len();
                    if cells[idx].needs_reopen {
                        continue;
                    }
                    let owner = cells[idx].owner;
                    let cell = cells[idx].cell;
                    let seq = cells[idx].next_seq;
                    cells[idx].next_seq += 1;
                    let extent = ExtentId { cell, sequence: seq };
                    let payload = make_block(cell, seq, salt);
                    let level = if (arg & 1) == 0 { Commit::Uploaded } else { Commit::Ordered };
                    let reg = registry.clone();
                    let write_payload = payload.clone();

                    let res: Result<(), (bool, Errno)> =
                        host_node(node_ids[usize::from(owner - 1)])
                            .spawn(async move {
                            let guest = connect_guest(owner, &reg).await;
                            if let Err(e) = guest.open_cell(CellId { tenant: 0, id: cell }).await {
                                guest.close();
                                return Err((false, e));
                            }
                            if let Err(e) = guest.write(extent, 0, &write_payload).await {
                                guest.close();
                                return Err((false, e));
                            }
                            let committed = guest.commit(level).await;
                            guest.close();
                            committed.map_err(|e| (true, e))
                        })
                        .await
                        .unwrap();

                    match res {
                        Ok(()) => match level {
                            Commit::Uploaded => {
                                cells[idx].promote_ordered();
                                cells[idx].durable.insert(extent, payload);
                            }
                            Commit::Ordered => {
                                cells[idx].ordered_pending.insert(extent, payload);
                            }
                        },
                        Err((attempted_commit, _errno)) => {
                            if attempted_commit {
                                cells[idx].demote_ordered_to_unsure();
                                cells[idx].unsure.insert(extent, payload);
                            }
                        }
                    }
                }

                // 2: SyncCell on the owning host.
                2 => {
                    let idx = usize::from(sel) % cells.len();
                    if cells[idx].needs_reopen {
                        continue;
                    }
                    let owner = cells[idx].owner;
                    let cell = cells[idx].cell;
                    let synced = manager
                        .spawn(async move {
                            let mut cli = connect(owner).await;
                            cli.sync_cell(SyncCellRequest { tenant: 0, cell }).await
                        })
                        .await
                        .unwrap();
                    match synced {
                        Ok(_) => cells[idx].promote_ordered(),
                        Err(status) => {
                            assert!(
                                !is_loss_error(status.message()),
                                "sync_cell on host {owner} cell {cell} reported loss: {status}"
                            );
                        }
                    }
                }

                // 3: StatCell on the owning host and verify metadata invariants.
                3 => {
                    let idx = usize::from(sel) % cells.len();
                    let owner = cells[idx].owner;
                    let cell = cells[idx].cell;
                    let expected_cap = cells[idx].capacity;
                    let statted = manager
                        .spawn(async move {
                            let mut cli = connect(owner).await;
                            cli.stat_cell(StatCellRequest { tenant: 0, cell }).await
                        })
                        .await
                        .unwrap();
                    match statted {
                        Ok(resp) => {
                            let stat = resp.into_inner();
                            assert_eq!(
                                stat.cell, cell,
                                "stat_cell returned wrong cell ID on host {owner}"
                            );
                            assert_eq!(
                                stat.capacity, expected_cap,
                                "stat_cell capacity mismatch on host {owner} cell {cell}"
                            );
                        }
                        Err(status) => {
                            assert!(
                                !is_loss_error(status.message()),
                                "stat_cell on host {owner} cell {cell} reported loss: {status}"
                            );
                        }
                    }
                }

                // 4: MakeVersion + SyncCell + ForkCell (same host or cross-host).
                4 => {
                    if cells.len() >= MAX_CELLS {
                        continue;
                    }
                    let idx = usize::from(sel) % cells.len();
                    if cells[idx].needs_reopen {
                        continue;
                    }
                    let base_owner = cells[idx].owner;
                    let base_cell = cells[idx].cell;
                    let fork_host = if (arg & 1) == 0 {
                        base_owner
                    } else if base_owner == 1 {
                        2
                    } else {
                        1
                    };
                    next_token += 1;
                    let fork_token = next_token;

                    let ver_res = manager
                        .spawn(async move {
                            let mut cli = connect(base_owner).await;
                            let ver = cli
                                .make_version(MakeVersionRequest {
                                    tenant: 0,
                                    cell: base_cell,
                                    keep_last: 0,
                                })
                                .await?
                                .into_inner()
                                .version;
                            cli.sync_cell(SyncCellRequest { tenant: 0, cell: base_cell }).await?;
                            Ok::<u64, tonic::Status>(ver)
                        })
                        .await
                        .unwrap();

                    let version = match ver_res {
                        Ok(v) => {
                            cells[idx].promote_ordered();
                            v
                        }
                        Err(status) => {
                            assert!(
                                !is_loss_error(status.message()),
                                "make_version/sync_cell on cell {base_cell} reported loss: {status}"
                            );
                            continue;
                        }
                    };

                    let inherited_durable = cells[idx].durable.clone();
                    let inherited_freed = cells[idx].freed.clone();
                    let inherited_unsure = cells[idx].unsure.clone();
                    let base_cap = cells[idx].capacity;

                    let forked = manager
                        .spawn(async move {
                            let mut cli = connect(fork_host).await;
                            cli.fork_cell(ForkCellRequest {
                                tenant: 0,
                                cell: base_cell,
                                version,
                                token: Some(fork_token),
                                ..Default::default()
                            })
                            .await
                        })
                        .await
                        .unwrap();

                    match forked {
                        Ok(resp) => {
                            let child = resp.into_inner().cell;
                            cells.push(CellModel {
                                cell: child,
                                capacity: base_cap,
                                owner: fork_host,
                                token: fork_token,
                                next_seq: 1,
                                head_durable: false,
                                needs_reopen: false,
                                durable: inherited_durable,
                                freed: inherited_freed,
                                ordered_pending: BTreeMap::new(),
                                ordered_freed: BTreeSet::new(),
                                unsure: inherited_unsure,
                            });
                        }
                        Err(status) => {
                            assert!(
                                !is_loss_error(status.message()),
                                "fork_cell of {base_cell} v{version} on host {fork_host} \
                                 reported loss: {status}"
                            );
                        }
                    }
                }

                // 5: Handoff / takeover a cell to the other host at a higher placement token.
                5 => {
                    let idx = usize::from(sel) % cells.len();
                    let cur_owner = cells[idx].owner;
                    let cell = cells[idx].cell;
                    if !cells[idx].head_durable {
                        if cells[idx].needs_reopen {
                            continue;
                        }
                        let synced = manager
                            .spawn(async move {
                                let mut cli = connect(cur_owner).await;
                                cli.sync_cell(SyncCellRequest { tenant: 0, cell }).await
                            })
                            .await
                            .unwrap();
                        if synced.is_ok() {
                            cells[idx].promote_ordered();
                        } else {
                            continue;
                        }
                    }

                    let target_host = if cur_owner == 1 { 2 } else { 1 };
                    let cap = cells[idx].capacity;
                    next_token += 1;
                    let token = next_token;
                    cells[idx].demote_ordered_to_unsure();

                    let taken = manager
                        .spawn(try_take_cell(target_host, cell, cap, token, 6))
                        .await
                        .unwrap();
                    if taken.is_ok() {
                        cells[idx].owner = target_host;
                        cells[idx].token = token;
                        cells[idx].needs_reopen = false;
                    }
                }

                // 6: Toggle bucket fault windows on/off.
                6 => {
                    faults_active = !faults_active;
                    if faults_active {
                        gate.set(fault_odds);
                    } else {
                        gate.set(Odds::NONE);
                    }
                }

                // 7: Crash and restart one host daemon.
                7 => {
                    let host = (sel & 1) + 1;
                    let node_id = node_ids[usize::from(host - 1)];
                    restart_host(host, node_id, &registry).await;

                    // Reconcile models for cells that were owned by the crashed host.
                    let mut kept = Vec::with_capacity(cells.len());
                    for mut model in cells {
                        if model.owner != host {
                            kept.push(model);
                            continue;
                        }
                        model.demote_ordered_to_unsure();
                        if model.head_durable {
                            model.needs_reopen = true;
                            kept.push(model);
                            continue;
                        }
                        // Cell was created/forked locally without an acknowledged sync/upload.
                        // Check the bucket head invariant (with faults temporarily paused for the
                        // oracle's out-of-band inspection) so we catch any headless segment upload.
                        gate.set(Odds::NONE);
                        let id = bucket_cell::layout::CellId { tenant: 0, id: model.cell };
                        let head_state = bucket_cell::head::get(&*bucket, id)
                            .await
                            .expect("oracle bucket head get");
                        let objects = bucket_cell::bucket::list(&*bucket, &id.prefix())
                            .await
                            .expect("oracle bucket list");
                        if faults_active {
                            gate.set(fault_odds);
                        }
                        let head_key = bucket_cell::layout::head(id);
                        let gc_prefix = format!("{}gc/", id.prefix());
                        let non_head: Vec<_> = objects
                            .iter()
                            .filter(|meta| {
                                meta.key != head_key && !meta.key.starts_with(&gc_prefix)
                            })
                            .collect();
                        let made = match head_state {
                            None => false,
                            Some(head) if head.deleted() => false,
                            Some(head) => head.forking().is_none(),
                        };
                        if made {
                            model.head_durable = true;
                            model.needs_reopen = true;
                            kept.push(model);
                        } else {
                            assert!(
                                non_head.is_empty(),
                                "cell {} has bucket objects {:?} without a finalized head after \
                                 host {host} restart",
                                model.cell,
                                non_head
                            );
                        }
                    }
                    cells = kept;
                }

                // 8: Free an existing durable extent on the owning host (or read-verify if none).
                _ => {
                    let idx = usize::from(sel) % cells.len();
                    if cells[idx].needs_reopen {
                        continue;
                    }
                    let owner = cells[idx].owner;
                    let cell = cells[idx].cell;
                    // Only free extents minted by this cell itself (not inherited parent extents).
                    let candidate = cells[idx]
                        .durable
                        .keys()
                        .copied()
                        .find(|ext| ext.cell == cell);
                    if let Some(extent) = candidate {
                        let level = if (arg & 1) == 0 { Commit::Uploaded } else { Commit::Ordered };
                        let reg = registry.clone();
                        let res: Result<(), (bool, Errno)> =
                            host_node(node_ids[usize::from(owner - 1)])
                                .spawn(async move {
                                let guest = connect_guest(owner, &reg).await;
                                if let Err(e) =
                                    guest.open_cell(CellId { tenant: 0, id: cell }).await
                                {
                                    guest.close();
                                    return Err((false, e));
                                }
                                if let Err(e) = guest.free(extent).await {
                                    guest.close();
                                    return Err((false, e));
                                }
                                let committed = guest.commit(level).await;
                                guest.close();
                                committed.map_err(|e| (true, e))
                            })
                            .await
                            .unwrap();

                        match res {
                            Ok(()) => match level {
                                Commit::Uploaded => {
                                    cells[idx].promote_ordered();
                                    cells[idx].durable.remove(&extent);
                                    cells[idx].freed.insert(extent);
                                }
                                Commit::Ordered => {
                                    cells[idx].ordered_freed.insert(extent);
                                }
                            },
                            Err((attempted_commit, _)) => {
                                if attempted_commit {
                                    cells[idx].demote_ordered_to_unsure();
                                    if let Some(prev) = cells[idx].durable.remove(&extent) {
                                        cells[idx].unsure.insert(extent, prev);
                                    }
                                }
                            }
                        }
                    } else if let Some((&extent, expected)) = cells[idx].durable.iter().next() {
                        let expected = expected.clone();
                        let expected_len = expected.len() as u64;
                        let reg = registry.clone();
                        let read_res = host_node(node_ids[usize::from(owner - 1)])
                            .spawn(async move {
                                let guest = connect_guest(owner, &reg).await;
                                let out = match guest.open_cell(CellId { tenant: 0, id: cell }).await {
                                    Ok(_) => guest.read(extent, 0, expected_len).await,
                                    Err(e) => Err(e),
                                };
                                guest.close();
                                out
                            })
                            .await
                            .unwrap();
                        if let Ok(actual) = read_res {
                            assert_eq!(
                                actual, expected,
                                "mid-run read of durable extent {extent:?} in cell {cell} on \
                                 host {owner} returned corrupted bytes"
                            );
                        }
                    }
                }
            }
        }

        // Final verification pass: heal all bucket faults, hand off every durable cell across
        // hosts (exercising full bucket recovery + fencing), and assert exact linearizability.
        gate.set(Odds::NONE);
        for mut model in cells {
            if !model.head_durable {
                continue;
            }
            model.demote_ordered_to_unsure();
            let verify_host = if model.owner == 1 { 2 } else { 1 };
            next_token += 1;
            let token = next_token;
            manager
                .spawn(try_take_cell(verify_host, model.cell, model.capacity, token, 100))
                .await
                .unwrap()
                .unwrap_or_else(|err| {
                    panic!(
                        "final verify: durable cell {} failed takeover on host {verify_host}: {err}",
                        model.cell
                    )
                });
            verify_cell_on_host(
                verify_host,
                node_ids[usize::from(verify_host - 1)],
                &registry,
                &model,
            )
            .await;
        }

        let violations = bucket_cell::buggify::violations();
        assert!(
            violations.is_empty(),
            "madsim_fuzz detected protocol violations: {}",
            violations.join("; ")
        );
    });
}

fn seed_corpus() -> Vec<Vec<u8>> {
    // Format: [madsim_seed: 4B][buggify_param: 2B][config: 1B][op_count_sel: 1B][ops: 4B each]
    vec![
        // Seed 1: create -> write Uploaded -> stat -> sync -> handoff -> write Uploaded
        vec![
            1, 0, 0, 0, 1, 0, 0x01, 0, // seed=1, buggify on, clean bucket, 6 ops
            0, 0, 0, 1, // create on host 1
            1, 0, 0, 7, // write Uploaded
            3, 0, 0, 0, // stat
            2, 0, 0, 0, // sync
            5, 0, 0, 0, // handoff to host 2
            1, 0, 0, 9, // write Uploaded on host 2
        ],
        // Seed 2: create -> write Ordered -> sync -> fork (cross-host) -> write child -> handoff
        vec![
            2, 0, 0, 0, 3, 0, 0x13, 1, // seed=2, buggify + part_cache + light faults, 7 ops
            0, 0, 1, 2, // create on host 1
            1, 0, 1, 11, // write Ordered
            2, 0, 0, 0, // sync
            4, 0, 1, 0, // fork onto host 2
            1, 1, 0, 22, // write Uploaded on child
            5, 1, 0, 0, // handoff child to host 1
            8, 1, 0, 0, // free extent on child
        ],
        // Seed 3: bucket fault window + host restart + recovery
        vec![
            3, 0, 0, 0, 7, 0, 0x0d, 2, // seed=3, buggify + medium faults initially on, 8 ops
            0, 1, 0, 5, // create on host 2
            1, 0, 0, 13, // write Uploaded
            6, 0, 0, 0, // toggle faults off
            1, 0, 0, 17, // write Uploaded
            6, 0, 0, 0, // toggle faults on
            7, 1, 0, 0, // restart host 2
            6, 0, 0, 0, // heal faults
            5, 0, 0, 0, // handoff to host 1
        ],
        // Seed 4: peers + part_cache enabled with two cells, fork, and restart
        vec![
            4, 0, 0, 0, 11, 0, 0x35,
            3, // seed=4, buggify + peers + part_cache + medium faults
            0, 0, 0, 1, // create cell A on host 1
            1, 0, 0, 31, // write Uploaded on A
            0, 1, 1, 2, // create cell B on host 2
            1, 1, 0, 41, // write Uploaded on B
            4, 0, 0, 0, // fork A locally on host 1
            7, 0, 0, 0, // restart host 1
            5, 1, 0, 0, // handoff B to host 1
            3, 1, 0, 0, // stat B
            8, 0, 0, 0, // free/read on surviving cell
        ],
    ]
}

#[test]
fn madsim_byte_tape_fuzz() {
    let mut cfg = FuzzConfig::new("madsim_two_host")
        .max_len(128)
        .heap_limit_bytes(512 * 1024 * 1024)
        .seeds(seed_corpus());

    if fuzz_engine::sancov_active() {
        cfg = cfg.max_duration(Duration::from_secs(3));
    } else {
        cfg = cfg.max_duration(Duration::from_secs(2)).max_iters(Some(8));
    }

    let stats = fuzz_engine::run(cfg, run_madsim_schedule);

    assert!(stats.executions > 0, "expected at least one madsim fuzz execution");
    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters to be registered");
        assert!(stats.covered_edges > 0, "expected SanCov to record covered edges");
    }
}
