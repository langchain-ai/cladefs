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

#[path = "madsim/world.rs"]
pub mod world;
use world::{Kept, World, seeded_bucket_with_scheduler};

use bucket_cell::faults::Odds;
use cladefs::cladefsd::control::proto::{
    CellKind, CreateCellRequest, DropCellRequest, ForkCellRequest, MakeVersionRequest,
    StatCellRequest, SyncCellRequest, cladefsd_client::CladefsdClient,
};
use cladefs::{CellId, Commit, Errno, ExtentId};
use fuzz_engine::{FuzzConfig, InputCursor, StateTrace};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

/// Block size used for extent payloads (4 KiB).
const BLOCK_LEN: usize = 4096;
/// Maximum number of simultaneously tracked cells per fuzz schedule.
const MAX_CELLS: usize = 3;
/// Maximum wall-simulated time to wait for a host daemon to answer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

type DaemonRegistry = Arc<world::DaemonRegistry<u8>>;

struct ThreadStateCleanup;

impl Drop for ThreadStateCleanup {
    fn drop(&mut self) {
        host_fs::clear_thread_state();
        node_local::prune_dead_runtimes();
    }
}

const POLL: Duration = Duration::from_millis(25);

async fn connect(host: u8) -> CladefsdClient<tonic::transport::Channel> {
    world::connect_with(host, CONNECT_TIMEOUT, POLL, "madsim_fuzz: ").await
}

async fn connect_guest(host: u8, registry: &DaemonRegistry) -> cladefs::cladefsd::guest::Guest {
    let attempts = (CONNECT_TIMEOUT.as_millis() / POLL.as_millis()).max(1);
    for _ in 0..attempts {
        let daemon = registry.get(host);
        if let Some(daemon) = daemon.filter(|d| d.serving()) {
            return cladefs::cladefsd::guest::Guest::connect(&daemon)
                .expect("in-memory guest connection to serving daemon");
        }
        madsim::time::sleep(POLL).await;
    }
    panic!("madsim_fuzz: host {host}'s daemon never became serving");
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
    /// True for a cell forked from another's version.
    forked: bool,
    /// How many times the cell was handed to the other host.
    moves: u8,
}

impl CellModel {
    fn new(cell: u64, capacity: u64, owner: u8, token: u64) -> Self {
        Self {
            cell,
            capacity,
            owner,
            token,
            next_seq: 1,
            head_durable: false,
            needs_reopen: false,
            durable: BTreeMap::new(),
            freed: BTreeSet::new(),
            ordered_pending: BTreeMap::new(),
            ordered_freed: BTreeSet::new(),
            unsure: BTreeMap::new(),
            forked: false,
            moves: 0,
        }
    }

    /// The model of `child`, forked on `owner` from this cell's latest version: it inherits what
    /// that version holds, and is durable only once its own head is.
    fn fork(&self, child: u64, owner: u8, token: u64) -> Self {
        Self {
            durable: self.durable.clone(),
            freed: self.freed.clone(),
            unsure: self.unsure.clone(),
            forked: true,
            ..Self::new(child, self.capacity, owner, token)
        }
    }

    /// The cell's abstract state: the facts of its model the protocol's paths branch on, not the
    /// counts (which extents, how many), so that schedules meaningfully share states.
    fn state(&self) -> CellState {
        let bit = |set: bool, at: u16| u16::from(set) << at;
        CellState(
            bit(self.head_durable, 0)
                | bit(self.needs_reopen, 1)
                | bit(!self.ordered_pending.is_empty() || !self.ordered_freed.is_empty(), 2)
                | bit(!self.unsure.is_empty(), 3)
                | bit(!self.freed.is_empty(), 4)
                | bit(self.durable.keys().any(|extent| extent.cell == self.cell), 5)
                | bit(self.forked, 6)
                | (u16::from(self.moves.min(2)) << 7),
        )
    }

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

/// A cell's abstract state ([`CellModel::state`]).
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct CellState(u16);

/// The failures in force: the bucket's fault level while its window is open (`0` closed), and
/// whether BUGGIFY's sites fire.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct Failures {
    faults: u8,
    buggify: bool,
}

/// How a step came out, by class: an error by its code, not its message.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Outcome {
    Done,
    /// The model ruled the step out (a cell awaiting reopen, no room for another cell).
    Skipped,
    /// A commit acknowledged; `true` for `Uploaded`, `false` for `Ordered`.
    Committed(bool),
    Forked {
        cross_host: bool,
    },
    /// A takeover that never got the cell in its attempts.
    GaveUp,
    /// The control API refused, with this `tonic::Code`.
    Refused(i32),
    /// The guest failed, with this errno, at the commit or before it.
    Failed {
        at_commit: bool,
        errno: i32,
    },
}

impl Outcome {
    fn refused(status: &tonic::Status) -> Self {
        Self::Refused(status.code() as i32)
    }
}

/// What became of a cell its host crashed under.
#[derive(Clone, Copy, Debug, Hash)]
enum Survived {
    /// Its head was durable before the crash: it reopens from the bucket.
    Durable,
    /// Its head was made in the bucket, unacknowledged, before the crash.
    Made,
    /// Never made: gone with the host.
    Lost,
}

/// One step of a schedule, as the engine's state feedback sees it.
#[derive(Clone, Copy, Debug, Hash)]
struct Step {
    op: u8,
    outcome: Outcome,
    /// The target cell's abstract state before and after (`None` for a step on no one cell).
    before: Option<CellState>,
    after: Option<CellState>,
    failures: Failures,
}

/// What the harness tells the fuzz engine of a schedule beside its edges (`fuzz_engine::state`):
/// each step's operation, outcome, and target cell's abstract state before and after, under the
/// failures in force; each pair of consecutive steps' operations and outcomes; what each crash
/// left of each cell, and what each cell's final verification found. A schedule reaching a
/// combination no earlier one did is kept, though it ran no new edge: a handoff of a cell holding
/// unsure extents in a fault window runs the edges of a clean one's.
struct Observer<'a> {
    trace: &'a mut StateTrace,
    last: Option<Step>,
    fault_level: u8,
    buggify: bool,
}

impl Observer<'_> {
    fn failures(&self, faults_active: bool) -> Failures {
        Failures { faults: if faults_active { self.fault_level } else { 0 }, buggify: self.buggify }
    }

    fn observe(&mut self, state: impl Hash) {
        self.trace.observe(state);
    }

    fn step(&mut self, step: Step) {
        self.trace.observe(("step", step));
        if let Some(last) = self.last.replace(step) {
            // Coarser than the steps themselves, so that a sequence's novelty is its order, not
            // its cells' states (which the steps carry).
            self.trace.observe_transition(
                (last.op, last.outcome, last.failures.faults > 0),
                (step.op, step.outcome, step.failures.faults > 0),
            );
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
) -> Resolved {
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
        let mut resolved = Resolved { present: false, absent: false };
        for (extent, expected) in unsure {
            match guest.read(extent, 0, expected.len() as u64).await {
                Ok(actual) => {
                    assert_eq!(
                        actual, expected,
                        "final verify: unsure extent {extent:?} in cell {cell} on host {host} \
                         returned corrupted bytes"
                    );
                    resolved.present = true;
                }
                Err(Errno::ENOENT) => resolved.absent = true,
                Err(other) => panic!(
                    "final verify: unsure extent {extent:?} in cell {cell} on host {host} \
                     returned unexpected errno {other:?}"
                ),
            }
        }
        guest.close();
        resolved
    })
    .await
    .unwrap()
}

/// How a cell's unsure extents read back in its final verification: any of them there, any gone.
#[derive(Clone, Copy, Debug, Hash)]
struct Resolved {
    present: bool,
    absent: bool,
}

/// Decodes `input` into a deterministic 2-host simulated schedule, verifies all invariants, and
/// observes into `states` the abstract states it passed through ([`Observer`]).
fn run_madsim_schedule(input: &[u8], states: &mut StateTrace) {
    let mut cur = InputCursor::new(input);

    // Deterministic RNG, buggify, and fault-profile parameters derived from the fuzz tape.
    let madsim_seed = u64::from(cur.u32());
    let buggify_param = cur.u16();
    let config_byte = cur.u8();
    let op_count = 6 + cur.usize_below(7); // 6..=12 ops per iteration

    let enable_buggify = (config_byte & 0x01) != 0;
    let fault_level = (config_byte >> 1) & 0x03;
    let initial_faults_on = (config_byte & 0x08) != 0;
    let features = Kept {
        part_cache: (config_byte & 0x10) != 0,
        peers: ((config_byte & 0x20) != 0).then_some(2),
        ..Kept::NONE
    };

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

    let mut observer = Observer { trace: states, last: None, fault_level, buggify: enable_buggify };
    observer.observe((
        "config",
        features.part_cache,
        features.peers.is_some(),
        fault_level,
        initial_faults_on,
        enable_buggify,
    ));

    let registry = DaemonRegistry::default();
    let tracked_nodes: Arc<std::sync::Mutex<Vec<madsim::task::NodeId>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let tracked_scheduler: Arc<std::sync::Mutex<Option<madsim::task::AbortHandle>>> =
        Arc::new(std::sync::Mutex::new(None));
    let registry_for_body = registry.clone();
    let tracked_for_body = tracked_nodes.clone();
    let scheduler_for_body = tracked_scheduler.clone();

    let body = async move {
        let registry = registry_for_body;
        let tracked = tracked_for_body;
        if enable_buggify {
            bucket_cell::buggify::enable(madsim_seed ^ u64::from(buggify_param));
        } else {
            bucket_cell::buggify::disable();
        }
        // Clear any leftover violation buffer from an earlier run.
        drop(bucket_cell::buggify::violations());

        let objects = Arc::new(object_store::memory::InMemory::new());
        let initial_odds = if initial_faults_on { fault_odds } else { Odds::NONE };
        let (bucket, gate, scheduler) =
            seeded_bucket_with_scheduler(objects, initial_odds, Duration::ZERO);
        *scheduler_for_body.lock().unwrap() = Some(scheduler);
        let world = World::Fuzz(registry.clone());
        let (nodes, _) = world.hosts(2, &bucket, features);
        let node_ids: Vec<_> = nodes.into_iter().map(|node| node.id()).collect();
        let manager = world.manager();
        {
            let mut tracked = tracked.lock().unwrap();
            tracked.extend(node_ids.iter().copied());
            tracked.push(manager.id());
        }

        let mut cells: Vec<CellModel> = Vec::new();
        let mut next_token: u64 = 10;
        let mut faults_active = initial_faults_on;

        for step in ops_bytes.chunks_exact(4) {
            let opcode = step[0] % 9;
            let sel = step[1];
            let arg = step[2];
            let salt = step[3];

            // Ensure at least one cell exists before running cell-targeted operations.
            let effective_op =
                if cells.is_empty() && opcode != 6 && opcode != 7 { 0 } else { opcode };
            // The cell a cell-targeted operation acts on, and its state before it does.
            let target = match effective_op {
                0 | 6 | 7 => None,
                _ => Some(usize::from(sel) % cells.len()),
            };
            let before = target.map(|idx| cells[idx].state());
            let failures = observer.failures(faults_active);

            let outcome = 'step: {
                match effective_op {
                    // 0: Create a new persistent disk cell on host 1 or host 2.
                    0 => {
                        if cells.len() >= MAX_CELLS {
                            break 'step Outcome::Skipped;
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
                                cells.push(CellModel::new(inner.cell, capacity, host, token));
                                Outcome::Done
                            }
                            Err(status) => {
                                assert!(
                                    !is_loss_error(status.message()),
                                    "create_cell on host {host} reported loss: {status}"
                                );
                                Outcome::refused(&status)
                            }
                        }
                    }

                    // 1: Write and commit an extent (Uploaded or Ordered) on the owning host.
                    1 => {
                        let idx = target.expect("cell-targeted");
                        if cells[idx].needs_reopen {
                            break 'step Outcome::Skipped;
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
                                    if let Err(e) =
                                        guest.open_cell(CellId { tenant: 0, id: cell }).await
                                    {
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
                            Ok(()) => {
                                match level {
                                    Commit::Uploaded => {
                                        cells[idx].promote_ordered();
                                        cells[idx].durable.insert(extent, payload);
                                    }
                                    Commit::Ordered => {
                                        cells[idx].ordered_pending.insert(extent, payload);
                                    }
                                }
                                Outcome::Committed(matches!(level, Commit::Uploaded))
                            }
                            Err((attempted_commit, errno)) => {
                                if attempted_commit {
                                    cells[idx].demote_ordered_to_unsure();
                                    cells[idx].unsure.insert(extent, payload);
                                }
                                Outcome::Failed { at_commit: attempted_commit, errno: errno.raw() }
                            }
                        }
                    }

                    // 2: SyncCell on the owning host.
                    2 => {
                        let idx = target.expect("cell-targeted");
                        if cells[idx].needs_reopen {
                            break 'step Outcome::Skipped;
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
                            Ok(_) => {
                                cells[idx].promote_ordered();
                                Outcome::Done
                            }
                            Err(status) => {
                                assert!(
                                    !is_loss_error(status.message()),
                                    "sync_cell on host {owner} cell {cell} reported loss: {status}"
                                );
                                Outcome::refused(&status)
                            }
                        }
                    }

                    // 3: StatCell on the owning host and verify metadata invariants.
                    3 => {
                        let idx = target.expect("cell-targeted");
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
                                Outcome::Done
                            }
                            Err(status) => {
                                assert!(
                                    !is_loss_error(status.message()),
                                    "stat_cell on host {owner} cell {cell} reported loss: {status}"
                                );
                                Outcome::refused(&status)
                            }
                        }
                    }

                    // 4: MakeVersion + SyncCell + ForkCell (same host or cross-host).
                    4 => {
                        let idx = target.expect("cell-targeted");
                        if cells.len() >= MAX_CELLS || cells[idx].needs_reopen {
                            break 'step Outcome::Skipped;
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
                                cli.sync_cell(SyncCellRequest { tenant: 0, cell: base_cell })
                                    .await?;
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
                                    "make_version/sync_cell on cell {base_cell} reported loss: \
                                     {status}"
                                );
                                break 'step Outcome::refused(&status);
                            }
                        };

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
                                let child = cells[idx].fork(child, fork_host, fork_token);
                                cells.push(child);
                                Outcome::Forked { cross_host: fork_host != base_owner }
                            }
                            Err(status) => {
                                assert!(
                                    !is_loss_error(status.message()),
                                    "fork_cell of {base_cell} v{version} on host {fork_host} \
                                     reported loss: {status}"
                                );
                                Outcome::refused(&status)
                            }
                        }
                    }

                    // 5: Handoff / takeover a cell to the other host at a higher placement token.
                    5 => {
                        let idx = target.expect("cell-targeted");
                        let cur_owner = cells[idx].owner;
                        let cell = cells[idx].cell;
                        if !cells[idx].head_durable {
                            if cells[idx].needs_reopen {
                                break 'step Outcome::Skipped;
                            }
                            let synced = manager
                                .spawn(async move {
                                    let mut cli = connect(cur_owner).await;
                                    cli.sync_cell(SyncCellRequest { tenant: 0, cell }).await
                                })
                                .await
                                .unwrap();
                            match synced {
                                Ok(_) => cells[idx].promote_ordered(),
                                Err(status) => break 'step Outcome::refused(&status),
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
                            cells[idx].moves = cells[idx].moves.saturating_add(1);
                            Outcome::Done
                        } else {
                            Outcome::GaveUp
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
                        Outcome::Done
                    }

                    // 7: Crash and restart one host daemon.
                    7 => {
                        let host = (sel & 1) + 1;
                        let node_id = node_ids[usize::from(host - 1)];
                        world::restart_with(node_id, || registry.forget(host)).await;

                        // Reconcile models for cells that were owned by the crashed host.
                        let mut kept = Vec::with_capacity(cells.len());
                        for mut model in cells {
                            if model.owner != host {
                                kept.push(model);
                                continue;
                            }
                            let crashed_in = model.state();
                            model.demote_ordered_to_unsure();
                            if model.head_durable {
                                model.needs_reopen = true;
                                observer.observe((
                                    "crash",
                                    crashed_in,
                                    Survived::Durable,
                                    failures,
                                ));
                                kept.push(model);
                                continue;
                            }
                            // Cell was created/forked locally without an acknowledged sync/upload.
                            // Check the bucket head invariant (with faults temporarily paused for
                            // the oracle's out-of-band inspection) so we catch any headless segment
                            // upload.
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
                                observer.observe(("crash", crashed_in, Survived::Made, failures));
                                kept.push(model);
                            } else {
                                assert!(
                                    non_head.is_empty(),
                                    "cell {} has bucket objects {:?} without a finalized head \
                                     after host {host} restart",
                                    model.cell,
                                    non_head
                                );
                                observer.observe(("crash", crashed_in, Survived::Lost, failures));
                            }
                        }
                        cells = kept;
                        Outcome::Done
                    }

                    // 8: Free an existing durable extent on the owning host (or read-verify if
                    // none).
                    _ => {
                        let idx = target.expect("cell-targeted");
                        if cells[idx].needs_reopen {
                            break 'step Outcome::Skipped;
                        }
                        let owner = cells[idx].owner;
                        let cell = cells[idx].cell;
                        // Only free extents minted by this cell itself (not inherited parent
                        // extents).
                        let candidate =
                            cells[idx].durable.keys().copied().find(|ext| ext.cell == cell);
                        if let Some(extent) = candidate {
                            let level =
                                if (arg & 1) == 0 { Commit::Uploaded } else { Commit::Ordered };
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
                                Ok(()) => {
                                    match level {
                                        Commit::Uploaded => {
                                            cells[idx].promote_ordered();
                                            cells[idx].durable.remove(&extent);
                                            cells[idx].freed.insert(extent);
                                        }
                                        Commit::Ordered => {
                                            cells[idx].ordered_freed.insert(extent);
                                        }
                                    }
                                    Outcome::Committed(matches!(level, Commit::Uploaded))
                                }
                                Err((attempted_commit, errno)) => {
                                    if attempted_commit {
                                        cells[idx].demote_ordered_to_unsure();
                                        if let Some(prev) = cells[idx].durable.remove(&extent) {
                                            cells[idx].unsure.insert(extent, prev);
                                        }
                                    }
                                    Outcome::Failed {
                                        at_commit: attempted_commit,
                                        errno: errno.raw(),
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
                                    let out =
                                        match guest.open_cell(CellId { tenant: 0, id: cell }).await
                                        {
                                            Ok(_) => guest.read(extent, 0, expected_len).await,
                                            Err(e) => Err(e),
                                        };
                                    guest.close();
                                    out
                                })
                                .await
                                .unwrap();
                            match read_res {
                                Ok(actual) => {
                                    assert_eq!(
                                        actual, expected,
                                        "mid-run read of durable extent {extent:?} in cell \
                                         {cell} on host {owner} returned corrupted bytes"
                                    );
                                    Outcome::Done
                                }
                                Err(errno) => {
                                    Outcome::Failed { at_commit: false, errno: errno.raw() }
                                }
                            }
                        } else {
                            Outcome::Skipped
                        }
                    }
                }
            };

            // The state after: the new cell's for a create that made one, the target's otherwise
            // (a restart's cells are each observed as it reconciles them).
            let after = match effective_op {
                0 if outcome == Outcome::Done => cells.last().map(CellModel::state),
                0 | 6 | 7 => None,
                _ => target.map(|idx| cells[idx].state()),
            };
            observer.step(Step { op: effective_op, outcome, before, after, failures });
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
            let resolved = verify_cell_on_host(
                verify_host,
                node_ids[usize::from(verify_host - 1)],
                &registry,
                &model,
            )
            .await;
            observer.observe(("verify", model.state(), resolved));
        }

        let violations = bucket_cell::buggify::violations();
        assert!(
            violations.is_empty(),
            "madsim_fuzz detected protocol violations: {}",
            violations.join("; ")
        );
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(body)));

    // madsim 0.2.34's `Spawner::spawn_inner` creates a strong `RawTask -> future -> TaskInfo ->
    // Waker -> RawTask` cycle for every unfinished task. Kill and drain every simulated node and
    // let any 1..10s `node_local::exit_and_restart` supervisor timer on runner node 0 finish
    // before dropping `runtime`, even when unwinding a panic (e.g. during crash minimization), so
    // daemons, buckets, and simulated sockets do not accumulate across fuzz iterations.
    let nodes_to_kill = std::mem::take(&mut *tracked_nodes.lock().unwrap());
    let scheduler_to_abort = tracked_scheduler.lock().unwrap().take();
    let teardown = || {
        let reg = registry.clone();
        runtime.block_on(async move {
            for node in nodes_to_kill {
                while !node_local::kill(node).await {}
            }
            if let Some(scheduler) = scheduler_to_abort {
                scheduler.abort();
            }
            reg.forget(1);
            reg.forget(2);
            // Wait past `exit_and_restart`'s max 10s backoff so stale supervisor timers on runner
            // node 0 observe the bumped generation and exit cleanly instead of leaking.
            madsim::time::sleep(Duration::from_secs(10)).await;
        });
    };
    if result.is_ok() {
        teardown();
    } else {
        // Teardown runs while unwinding a schedule failure; preserve the original panic.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(teardown));
    }
    registry.forget(1);
    registry.forget(2);
    drop(runtime);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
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

    let stats = fuzz_engine::run_stateful(cfg, run_madsim_schedule);

    assert!(stats.executions > 0, "expected at least one madsim fuzz execution");
    assert!(stats.state_features > 0, "expected the schedules to report their states");
    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters to be registered");
        assert!(stats.covered_edges > 0, "expected SanCov to record covered edges");
    }
}

#[test]
fn madsim_schedules_release_heap_across_iterations() {
    let seeds = seed_corpus();

    // Warm up one-time process statics (metrics, tracing, etc.) before taking the baseline.
    for seed in &seeds {
        let mut trace = StateTrace::default();
        run_madsim_schedule(seed, &mut trace);
    }

    let live_before = fuzz_engine::BoundedAlloc::live();
    for _ in 0..4 {
        for seed in &seeds {
            let mut trace = StateTrace::default();
            run_madsim_schedule(seed, &mut trace);
        }
    }
    let live_after = fuzz_engine::BoundedAlloc::live();
    let retained = live_after.saturating_sub(live_before);
    eprintln!(
        "madsim_fuzz heap check: before={live_before} after={live_after} retained={retained}"
    );
    assert!(
        retained < 512 * 1024,
        "16 madsim schedules retained {retained} bytes (before={live_before}, after={live_after})"
    );
}
