// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the OS/process boundary shim for the full-stack madsim simulation (doc-24, board 10962).
//!
//! Each daemon keeps its own state on an explicit host/daemon object (`Daemon`, `cladefs::Host`,
//! `local_cell::Host`, `bucket_cell::Host`), never in per-node statics. Only the OS/process
//! boundary that madsim does not virtualize lives here:
//!
//! - [`env`]: process environment variables, per simulated node under `--cfg madsim` and
//!   [`std::env`] otherwise.
//! - [`dying`]: whether the simulated node this runs in has been killed.
//! - [`generation`], [`starting`], [`kill`], [`restart`] (under `--cfg madsim`): simulated node
//!   lifecycle — draining a killed node's tasks before its restart runs, clearing its simulated
//!   environment, and advancing its generation so `host_fs` crashes its in-memory disk on next use.

pub mod env;

/// An `i32` configuration slot that is process-wide outside `--cfg madsim` and scoped per
/// simulated node incarnation under `--cfg madsim` so co-located simulated hosts never overwrite
/// each other's settings (review 424 #2646, review 427 #2670).
///
/// Retains at most one slot per `(Option<RuntimeId>, ThreadId, Option<NodeId>)`, updating in place
/// and treating mismatched generations as reset to `default` so repeated node restarts never leak
/// entries.
pub struct NodeAtomicI32 {
    #[cfg(not(madsim))]
    value: std::sync::atomic::AtomicI32,
    #[cfg(madsim)]
    default: i32,
    #[cfg(madsim)]
    by_node: std::sync::Mutex<
        Vec<((Option<RuntimeId>, std::thread::ThreadId, Option<madsim::task::NodeId>), u64, i32)>,
    >,
}

impl NodeAtomicI32 {
    pub const fn new(default: i32) -> Self {
        Self {
            #[cfg(not(madsim))]
            value: std::sync::atomic::AtomicI32::new(default),
            #[cfg(madsim)]
            default,
            #[cfg(madsim)]
            by_node: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn load(&self) -> i32 {
        #[cfg(not(madsim))]
        {
            self.value.load(std::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(madsim)]
        {
            let key = Self::key();
            let epoch = generation();
            self.by_node
                .lock()
                .unwrap()
                .iter()
                .find(|(k, _, _)| *k == key)
                .filter(|(_, g, _)| *g == epoch)
                .map_or(self.default, |(_, _, v)| *v)
        }
    }

    pub fn store(&self, value: i32) {
        #[cfg(not(madsim))]
        {
            self.value.store(value, std::sync::atomic::Ordering::Relaxed);
        }
        #[cfg(madsim)]
        {
            let key = Self::key();
            let epoch = generation();
            let mut map = self.by_node.lock().unwrap();
            if value == self.default {
                map.retain(|(k, _, _)| *k != key);
                return;
            }
            match map.iter_mut().find(|(k, _, _)| *k == key) {
                Some((_, slot_gen, slot_val)) => {
                    *slot_gen = epoch;
                    *slot_val = value;
                }
                None => map.push((key, epoch, value)),
            }
        }
    }

    #[cfg(madsim)]
    fn key() -> (Option<RuntimeId>, std::thread::ThreadId, Option<madsim::task::NodeId>) {
        let runtime = current_runtime_id();
        let node = runtime.map(|_| madsim::plugin::node());
        (runtime, std::thread::current().id(), node)
    }
}

/// Unique identity of a live madsim [`Runtime`](madsim::runtime::Runtime), distinguishing distinct
/// runtimes driven on the same thread (review 697 #4338).
#[cfg(madsim)]
pub(crate) type RuntimeId = u64;

/// A simulated node, unique across every simulation runtime the process creates: its runtime
/// identity and its node ID within that runtime (review 697 #4338).
#[cfg(madsim)]
pub(crate) type Node = (RuntimeId, madsim::task::NodeId);

/// Identifies the currently entered madsim runtime via its per-runtime [`NetSim`] allocation,
/// pruning dropped runtimes before matching so reused addresses never alias an older runtime
/// (review 697 #4338).
#[cfg(madsim)]
fn current_runtime_id() -> Option<RuntimeId> {
    madsim::runtime::Handle::try_current().ok()?;
    let net = madsim::net::NetSim::current();
    let ptr = std::sync::Arc::as_ptr(&net);
    static RUNTIMES: std::sync::Mutex<Vec<(std::sync::Weak<madsim::net::NetSim>, RuntimeId)>> =
        std::sync::Mutex::new(Vec::new());
    static NEXT_RUNTIME: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut runtimes = RUNTIMES.lock().unwrap();
    runtimes.retain(|(weak, _)| weak.strong_count() > 0);
    if let Some((_, id)) = runtimes.iter().find(|(weak, _)| weak.as_ptr() == ptr) {
        return Some(*id);
    }
    let id = NEXT_RUNTIME.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    runtimes.push((std::sync::Arc::downgrade(&net), id));
    Some(id)
}

#[cfg(madsim)]
pub(crate) fn current_node() -> Option<Node> {
    Some((current_runtime_id()?, madsim::plugin::node()))
}

#[cfg(madsim)]
fn node_of(id: madsim::task::NodeId) -> Node {
    (current_runtime_id().expect("node_local called outside a madsim runtime"), id)
}

#[cfg(madsim)]
struct NodeState {
    generation: u64,
    starts: u64,
    /// Generation already reset synchronously inside [`build_node`]'s restart hook, so the new
    /// `init` future's leading [`starting`] call does not double-bump `generation` and invalidate
    /// incarnations captured on the replacement node before `init` was first polled (review 697
    /// #4337).
    sync_reset_gen: Option<u64>,
}

/// Each simulated node's boot generation and start count, updated on [`starting`], [`kill`],
/// [`start`], and [`build_node`] restarts so `host_fs` crashes disks on restart, [`kill`] detects
/// concurrent starts, and [`Incarnation`] detects killed/replaced incarnations immediately.
#[cfg(madsim)]
static NODES: std::sync::Mutex<Vec<(Node, NodeState)>> = std::sync::Mutex::new(Vec::new());

/// The current simulated node's boot generation: `0` outside a simulation node, incremented each
/// time the node is killed or started anew ([`kill`], [`starting`], [`build_node`]).
#[cfg(madsim)]
pub fn generation() -> u64 {
    let Some(node) = current_node() else {
        return 0;
    };
    generation_of(node)
}

#[cfg(madsim)]
fn generation_of(node: Node) -> u64 {
    NODES.lock().unwrap().iter().find(|(of, _)| *of == node).map_or(0, |(_, s)| s.generation)
}

/// Clears `node`'s simulated environment and advances its generation.
#[cfg(madsim)]
fn reset(node: Node) {
    env::clear(node);
    let mut nodes = NODES.lock().unwrap();
    match nodes.iter_mut().find(|(of, _)| *of == node) {
        Some((_, state)) => {
            state.generation += 1;
            state.sync_reset_gen = None;
        }
        None => nodes.push((node, NodeState { generation: 1, starts: 0, sync_reset_gen: None })),
    }
}

/// How many times `node` was started.
#[cfg(madsim)]
fn starts(node: Node) -> u64 {
    NODES.lock().unwrap().iter().find(|(of, _)| *of == node).map_or(0, |(_, s)| s.starts)
}

/// Counts `node` started once more.
#[cfg(madsim)]
fn started(node: Node) {
    let mut nodes = NODES.lock().unwrap();
    match nodes.iter_mut().find(|(of, _)| *of == node) {
        Some((_, state)) => state.starts += 1,
        None => nodes.push((node, NodeState { generation: 0, starts: 1, sync_reset_gen: None })),
    }
}

/// Synchronously advances `node`'s start count and generation inside madsim's
/// `TaskHandle::restart`, marking `sync_reset_gen` so the replacement `init` future's leading
/// [`starting`] call does not double-bump (review 697 #4337).
#[cfg(madsim)]
fn sync_restart(node: Node) {
    env::clear(node);
    let mut nodes = NODES.lock().unwrap();
    match nodes.iter_mut().find(|(of, _)| *of == node) {
        Some((_, state)) => {
            state.starts += 1;
            state.generation += 1;
            state.sync_reset_gen = Some(state.generation);
        }
        None => nodes.push((node, NodeState { generation: 1, starts: 1, sync_reset_gen: Some(1) })),
    }
}

/// cladefs: the incarnation of the simulated host something was made on (board 14567): what its
/// drop asks whether that incarnation died since, killed or started anew, so that what it had under
/// way goes as a killed process's does, waiting for nothing and closing nothing. madsim drops a
/// killed node's tasks only as they next run, so a task one of their drops spawned may be dropped
/// after the node started again, no longer [`dying`]. Built normally, never gone.
#[derive(Clone, Copy, Debug)]
pub struct Incarnation {
    #[cfg(madsim)]
    node: Option<Node>,
    #[cfg(madsim)]
    generation: u64,
}

/// Whether `id` is madsim's runner node 0 (`madsim-main`), which madsim 0.2.34 keeps in
/// `main_info` instead of `nodes` so `Handle::is_exit` panics on it (review 696 #4331).
#[cfg(madsim)]
fn is_runner_node(id: madsim::task::NodeId) -> bool {
    use std::fmt::Write as _;
    struct Buf {
        bytes: [u8; 2],
        len: usize,
    }
    impl std::fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            for &b in s.as_bytes() {
                if self.len < self.bytes.len() {
                    self.bytes[self.len] = b;
                }
                self.len += 1;
            }
            Ok(())
        }
    }
    let mut out = Buf { bytes: [0; 2], len: 0 };
    // Writing into an infallible in-memory buffer never fails.
    let _ = write!(out, "{id}");
    out.len == 1 && out.bytes[0] == b'0'
}

impl Incarnation {
    /// The incarnation of the host this runs on.
    pub fn now() -> Self {
        #[cfg(madsim)]
        let node = match madsim::runtime::Handle::try_current() {
            Ok(handle) => {
                let id = madsim::plugin::node();
                // Runner node 0 cannot be killed and is absent from madsim's `nodes` map.
                if !is_runner_node(id) && handle.get_node(id).is_some() {
                    current_node()
                } else {
                    None
                }
            }
            // Outside a madsim runtime there is no simulated node to track.
            Err(_) => None,
        };
        Self {
            #[cfg(madsim)]
            generation: node.map_or(0, generation_of),
            #[cfg(madsim)]
            node,
        }
    }

    /// Whether it died: its host dying, or started anew since.
    pub fn is_gone(&self) -> bool {
        #[cfg(madsim)]
        if let Some(node) = self.node {
            if generation_of(node) != self.generation {
                return true;
            }
            if current_runtime_id() == Some(node.0)
                && let Ok(handle) = madsim::runtime::Handle::try_current()
                && !is_runner_node(node.1)
                && handle.get_node(node.1).is_some()
                && handle.is_exit(node.1)
            {
                return true;
            }
        }
        false
    }
}

/// Draws a 64-bit random value from madsim's seeded simulator RNG when inside a simulation runtime
/// under `--cfg madsim`, so determinism checks replay identically without drawing from process
/// entropy (board 16322). Returns `None` outside madsim so callers fall back to `rand::random()`.
pub fn sim_random_u64() -> Option<u64> {
    #[cfg(madsim)]
    if madsim::runtime::Handle::try_current().is_ok() {
        return Some(madsim::rand::random());
    }
    None
}

/// Whether the simulated node this runs in is dying: killed, its tasks dropped, as a host's process
/// dies, closing nothing, waiting for nothing. Never, built normally, nor outside a node. A node
/// [`restart`] starts again is dying until every task of its kill is dropped.
pub fn dying() -> bool {
    #[cfg(madsim)]
    if let Ok(handle) = madsim::runtime::Handle::try_current() {
        let id = madsim::plugin::node();
        return !is_runner_node(id) && handle.get_node(id).is_some() && handle.is_exit(id);
    }
    false
}

/// Builds a simulated node whose `init` factory synchronously closes sockets, clears the
/// environment, and advances the node's start count and generation inside madsim's
/// `TaskHandle::restart` — *before* any killed task of the replaced incarnation can be dropped or
/// the replacement `init` future is first polled (review 697 #4337).
#[cfg(madsim)]
pub fn build_node<F, Fut>(
    builder: madsim::runtime::NodeBuilder<'_>,
    new_task: F,
) -> madsim::runtime::NodeHandle
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future + 'static,
{
    let slot: std::sync::Arc<std::sync::OnceLock<(Node, std::sync::Weak<madsim::net::NetSim>)>> =
        std::sync::Arc::new(std::sync::OnceLock::new());
    let slot_init = slot.clone();
    let handle = builder
        .init(move || {
            if let Some((node, net)) = slot_init.get() {
                // Runs synchronously inside `TaskHandle::restart`, while `TaskHandle.nodes` is
                // locked and before any killed task of the replaced incarnation can be popped and
                // dropped. `NetSim::reset_node` locks only `NetSim.network`, never `TaskHandle`.
                if let Some(net) = net.upgrade() {
                    net.reset_node(node.1);
                }
                sync_restart(*node);
            }
            let fut = new_task();
            let slot_poll = slot_init.clone();
            async move {
                // Populates `slot` on first poll when `build_node` ran outside `block_on`.
                slot_poll.get_or_init(|| {
                    (
                        current_node().expect("madsim init task runs inside a runtime"),
                        std::sync::Arc::downgrade(&madsim::net::NetSim::current()),
                    )
                });
                fut.await
            }
        })
        .build();
    if let Some(runtime) = current_runtime_id() {
        let net = std::sync::Arc::downgrade(&madsim::net::NetSim::current());
        // `slot` is populated once; `get_or_init` handles both `build_node` and first-poll paths.
        slot.get_or_init(|| ((runtime, handle.id()), net));
    }
    handle
}

/// Clears the simulated node's environment and sockets and advances its generation, as it starts:
/// what a node's `init` calls first, so that a node madsim starts again itself, as one whose panic
/// its `restart_on_panic` matches, starts afresh as a process does at its boot. One [`kill`] or
/// [`restart`] killed was reset already; one built with [`build_node`] was already reset
/// synchronously inside `TaskHandle::restart` and consumes that marker here without bumping
/// generation a second time (review 697 #4337).
///
/// cladefs: its sockets closed here, whoever started it: madsim's own restart (its
/// `restart_on_panic` timer's) kills the incarnation it replaces without closing that one's
/// sockets, as only its kill does, so that an incarnation another restart started meanwhile left
/// its listeners bound, and the new one's binding the same addresses failed, its daemon exiting
/// (board 16186, seeds 11 and 28: "serving the control API: transport error"). No socket of the
/// node is this incarnation's yet: its `init` runs this first.
#[cfg(madsim)]
pub fn starting() {
    let id = madsim::plugin::node();
    let node = node_of(id);
    {
        let mut nodes = NODES.lock().unwrap();
        if let Some((_, state)) = nodes.iter_mut().find(|(of, _)| *of == node)
            && state.sync_reset_gen == Some(state.generation)
        {
            state.sync_reset_gen = None;
            return;
        }
    }
    madsim::net::NetSim::current().reset_node(id);
    started(node);
    reset(node);
}

/// Kills simulated `node` as a host's process dies: returns once its tasks are dropped, each seeing
/// it [`dying`], and its environment cleared and generation bumped, so that nothing of it is left
/// for its start to find. madsim drops a killed node's tasks only as it next runs them, which the
/// kill wakes, in its run queue's random order, moving its clock on 50 to 100 ns at each:
/// [`DRAINED`] is their dropping's bound, says no more of it than madsim does (0.2.34).
///
/// cladefs: whether `node` is down still, as this kill left it: not if another's [`restart`], or
/// madsim's own, started it again as its tasks drained, an incarnation of no kill of this one's,
/// which it leaves as it is, resetting nothing of it, whether it runs or another kill took it down
/// again (counted by [`NODES`], and whether it is down: review 636 #4003, review 640 #4031). What a kill goes on to do to a host down
/// (`host_fs::lose`, its disk replaced) waits for `true`: done to the incarnation started meanwhile,
/// it took that one's disk from under it as it ran, and its generation bumped crashed its disk at
/// its next call (board 16186, seed 63: a running daemon's cell directories on a disk made anew,
/// whose inodes its footprints' ledger had counted already, "store named twice").
#[cfg(madsim)]
pub async fn kill(node: madsim::task::NodeId) -> bool {
    let handle = madsim::runtime::Handle::current();
    let key = node_of(node);
    let before = starts(key);
    handle.kill(node);
    madsim::time::sleep(DRAINED).await;
    // Started since, whether up or taken down again; or started by madsim's own restart, its
    // `init` not yet run to count it (review 640 #4031).
    if starts(key) != before || !handle.is_exit(node) {
        return false;
    }
    reset(key);
    true
}

/// How long a killed node's tasks take to be dropped, at most ([`kill`]): ten million tasks' worth,
/// more than a simulation holds.
#[cfg(madsim)]
const DRAINED: std::time::Duration = std::time::Duration::from_secs(1);

/// Kills simulated `node` ([`kill`]), killed or exited already or not, and starts it again, as a
/// host's process restarts: no task of its start runs before its kill's are gone, nor sees the
/// previous boot's environment or generation (board 5908: madsim's own restart drops the killed
/// node's tasks as its start runs).
///
/// cladefs: killed again at once as it starts again, with nothing between: an incarnation another
/// restart started while this one's kill drained (two of a workload's at once, or madsim's own after
/// a panic) is killed by this start, its sockets closed and the generation advanced as it is, so
/// that its tasks, dropped only as they next run, maybe after the new `init`'s first, find
/// themselves gone ([`Incarnation`], board 16186).
#[cfg(madsim)]
pub async fn restart(node: madsim::task::NodeId) {
    // Down still or started again meanwhile, it is killed again by its start.
    kill(node).await;
    start(node);
}

/// cladefs: starts simulated `node` again at once, killing whatever incarnation of it is up, its
/// sockets closed and its generation advanced with nothing between, as [`restart`] does once its
/// kill drained: what a harness that kills a node and starts it again itself calls, after its own
/// [`kill`] (review 636 #4004).
#[cfg(madsim)]
pub fn start(node: madsim::task::NodeId) {
    let handle = madsim::runtime::Handle::current();
    let key = node_of(node);
    handle.kill(node);
    reset(key);
    started(key);
    handle.restart(node);
}
