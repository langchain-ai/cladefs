// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: explicit per-daemon context (`Arc<Daemon>`), owning every subsystem of one extent
//! daemon and its consolidated Tokio runtime (Wave 4C.5, board 10774).
//!
//! Replacing `node_local!` statics with `Arc<Daemon>` lets multiple daemons coexist cleanly in one
//! process (tests and `madsim` simulations) without per-node static indirection or manual reset
//! hooks, and consolidates the daemon's four async service runtimes (`IO`, `control`, `peers`,
//! `memory governor`) into one shared multi-threaded runtime (`cladefsd`).
//!
//! **Latency isolation:** `crate::cache` keeps its dedicated `cladefs pager` runtime (`PAGER_THREADS`
//! workers) separate from `Daemon::runtime` because page-ins run synchronous decompression, disk
//! reads, and `slab.write` directly on pager worker threads and size their 1 MiB scratch buffer
//! pool to `PAGER_THREADS` (`process::PAGE_INS`). Merging them would either let control/peer/metric
//! RPCs delay latency-critical DAX page faults or let synchronous decompression starve control and
//! VM socket I/O.

#[cfg(not(madsim))]
use crate::control;
use crate::{
    cells, disk, drain, governor, memory, migration, peers, pool, process, promote, server, stats,
};
use bucket_cell::cache::Cache;
use bucket_cell::object_bucket::RoutedBucket;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock, PoisonError, Weak};
use tokio::sync::{Semaphore, watch};

/// Worker threads for the daemon's consolidated async runtime (`cladefsd`), replacing the separate
/// `IO` (2), `control` (2), `peers` (2), and `memory governor` (1) runtimes.
#[cfg(not(madsim))]
const RUNTIME_THREADS: usize = 4;

/// One managed cell authorized on a per-VM cell-scoped Unix socket
/// ([`Daemon::serve_vm_socket_for_cells`]).
#[cfg(not(madsim))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmCellGrant {
    /// The managed cell ID (`id != 0`).
    pub cell: cladefs_core::CellId,
    /// When true, `cladefsd` opens the cell's disk read-only and refuses all guest mutations
    /// (writes, discards, commits, direct commit virtqueue flushes, and resizes) with `EROFS`.
    pub read_only: bool,
    /// Nonzero selects only this uploaded disk version and requires read_only.
    pub version: u64,
}

/// Guard for a per-VM cell-scoped Unix socket listener started by
/// [`Daemon::serve_vm_socket_for_cell`], [`Daemon::serve_vm_socket_for_cells`], or
/// [`Daemon::serve_vm_socket_for_version`]. Dropping stops accepting new connections, unlinks the
/// socket path, and joins the listener thread (drop off Tokio worker threads, e.g. via
/// `spawn_blocking`).
#[cfg(not(madsim))]
pub struct VmSocketGuard {
    daemon: Arc<Daemon>,
    stop: Arc<server::StopAccepting>,
    socket: Option<PathBuf>,
    listener_thread: Option<std::thread::JoinHandle<()>>,
    connections: Arc<server::ListenerConnections>,
}

#[cfg(not(madsim))]
impl VmSocketGuard {
    fn stop_and_unlink(
        daemon: &Daemon,
        stop: &Arc<server::StopAccepting>,
        socket: Option<PathBuf>,
        handle: Option<std::thread::JoinHandle<()>>,
    ) {
        server::stop_listener(daemon, stop);
        if let Some(socket) = socket {
            // Real host Unix socket file cleanup, outside the simulation.
            let _ = std::fs::remove_file(&socket);
        }
        if let Some(handle) = handle {
            // Joining for teardown; a panicked supervised thread already aborted the daemon.
            let _ = handle.join();
        }
    }

    /// Stops accepting new connections, unlinks the socket, joins the listener thread (dropping
    /// its [`server::Tenant`] and any pinned [`cladefs_core::read_only::VersionReader`]), and
    /// signals and drains every connection previously accepted on this socket (board 17360).
    pub(crate) async fn close_and_drain(self) {
        server::stop_listener(&self.daemon, &self.stop);
        let connections = Arc::clone(&self.connections);
        // Move `self` into the blocking task so `VmSocketGuard::drop` unlinks the socket and joins
        // the listener thread off Tokio workers; even if the blocking pool rejects the closure
        // during runtime shutdown, dropping the closure still runs `Drop` so the listener is never
        // detached or left accepting.
        if let Err(err) = cells::blocking(move || {
            drop(self);
            Ok(())
        })
        .await
        {
            log::warn!("cladefsd: closing VM socket off-runtime failed ({err}); dropped inline");
        }
        // Once the listener thread has exited, no new connections can be accepted or tracked.
        connections.close_and_drain().await;
    }
}

#[cfg(not(madsim))]
impl Drop for VmSocketGuard {
    fn drop(&mut self) {
        let socket = self.socket.take();
        let handle = self.listener_thread.take();
        if socket.is_some() || handle.is_some() {
            Self::stop_and_unlink(&self.daemon, &self.stop, socket, handle);
        }
    }
}

/// One opened durable EBS/PVC volume managed by [`Daemon`] (boards 16717, 16996, 17308): either
/// bound to a single managed disk (`disk_id = Some(...)`, `cells_dir = Some(...)`) or shared
/// across all managed disks when `[disk].shared_volume_dir` is explicitly configured
/// (`disk_id = None`, `cells_dir = None`).
pub(super) struct ManagedWal {
    /// Owning managed disk ID (`[[disks]].id`), or `None` for a shared `[disk].shared_volume_dir`.
    pub(super) disk_id: Option<String>,
    /// Canonical `<disk>/cells` prefix routed to this volume, or `None` for a shared
    /// `[disk].shared_volume_dir`.
    pub(super) cells_dir: Option<PathBuf>,
    /// The opened [`local_cell::wal_volume::WalVolume`] instance (`volume.sb` +
    /// `volume.lock`).
    pub(super) wal: Arc<local_cell::wal_volume::WalVolume>,
    /// Open directory descriptor for periodic `fstatvfs` space sampling.
    pub(super) dir: Option<host_fs::File>,
    /// Most recent cached `fstatvfs` sample of this volume directory (read by `/metrics` without
    /// syscalls).
    pub(super) device_space: Mutex<Option<bucket_cell::host_disk::Sample>>,
}

impl ManagedWal {
    /// Prometheus `disk` label value identifying this WAL (`<disk_id>` or `"shared"`).
    pub(super) fn metric_label(&self) -> &str {
        self.disk_id.as_deref().unwrap_or("shared")
    }

    /// Returns the most recently cached `fstatvfs` sample of this WAL directory without issuing a
    /// syscall during Prometheus scrapes.
    pub(super) fn device_space(&self) -> Option<bucket_cell::host_disk::Sample> {
        *self.device_space.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Explicit state and runtime of one extent daemon instance.
pub struct Daemon {
    /// Explicit per-host context owning `local_cell::Host`, `bucket_cell::Host`, slabs, extent
    /// cache, bucket/KMS state, ephemeral host, halts, evidence, and collectors (board 10962).
    pub(crate) host: Arc<cladefs_core::Host>,
    /// Whether the daemon accepts VM processes' connections (`serve`), reported by gRPC health.
    pub(super) serving: watch::Sender<bool>,
    /// Whether the control API's health service has reported the latest `serving` state.
    pub(super) reported: watch::Sender<bool>,
    /// Whether this daemon serves the control API.
    pub(super) control_serving: AtomicBool,
    /// Whether the daemon is draining (`drain`), refusing new work and starting graceful teardown.
    pub(super) draining: watch::Sender<bool>,
    /// Whether the daemon has moved past export shutdown and is disconnecting established VM
    /// storage connections (board 16073, review 575 #3683).
    pub(super) closing_connections: watch::Sender<bool>,
    /// Signals the published control API listener to shut down and release its Unix socket / flock
    /// at the end of `drain_daemon` (after health/calls/uploaders finish; board 16769).
    pub(super) control_shutdown: watch::Sender<bool>,
    /// Active VM socket and HTTP accept loops counted for drain so `drain_daemon` waits until every
    /// listening socket is actually closed (required on macOS where `shutdown(2)` on a listener is
    /// a no-op; board 13065, board 15191, board 16769).
    pub(super) accepting_work: drain::Work,
    /// Active control API listener task counted for drain so `drain_daemon` waits until the
    /// control Unix listener and `.lock` flock are released (board 16769).
    pub(super) control_listener_work: drain::Work,
    /// Active VM connections counted for drain.
    pub(super) connections_work: drain::Work,
    /// Active control API calls counted for drain.
    pub(super) calls_work: drain::Work,
    /// Active peer gRPC calls counted for drain (board 5380).
    pub(super) peers_work: drain::Work,
    /// Active peer gRPC transport server awaiting HTTP/2 response flush during drain (review 463 #2954).
    pub(super) peer_transport: drain::Work,
    /// Detached cell teardown/discard/sync tasks handed off when an RPC caller disconnects or a
    /// kept cell is evicted, awaited during drain before reporting shutdown complete (board 14867,
    /// hotbed review 264 #1447).
    pub(super) cleanup_work: drain::Work,
    /// cladefs: cells open in the daemon's process (`embedded`), counted for drain as connections
    /// are: a drain waits for their holders to let them go, and refuses more (board 13909).
    pub(super) embedded_work: drain::Work,
    /// Consolidated Tokio runtime for VM socket I/O, control gRPC, peer gRPC, and memory governor.
    /// Under `madsim`, tasks spawn directly onto the simulated node's runtime.
    #[cfg(not(madsim))]
    runtime: OnceLock<tokio::runtime::Runtime>,
    /// Open cell registry and holds (`CellTable`).
    pub(super) table: cells::Table,
    /// Per-cell uploader interval overrides configured via `CreateCellRequest` (hotbed question
    /// 534), keyed by canonical cell directory path and cleared when the cell is deleted/dropped.
    pub(super) upload_intervals: Mutex<std::collections::HashMap<PathBuf, std::time::Duration>>,
    /// Default upload interval for new cells (`[bucket].upload_interval_secs`).
    pub(super) default_upload_interval: OnceLock<std::time::Duration>,
    /// Explicit uploader backpressure for the degraded-bucket soak (board 17411).
    #[cfg(test)]
    pub(super) max_lag_bytes: OnceLock<u64>,
    /// The daemon's bucket handle, initialized on first use or injected in tests.
    pub(super) bucket: OnceLock<Arc<RoutedBucket>>,
    /// The daemon's part cache, opened once from `CLADEFSD_PART_CACHE`.
    pub(super) part_cache: Mutex<Option<Option<Arc<Cache>>>>,
    /// Opened durable volumes: either one per healthy durable disk (`[[disks]].durable = true`,
    /// default) or a single shared volume (`[disk].shared_volume_dir`) (boards 16717, 16996).
    pub(super) wals: OnceLock<Arc<[ManagedWal]>>,
    /// The legacy rings of disks that aren't durable, checked at boot, their `wal.lock`s held
    /// until a drain lets go of the volumes' too, as a volume holds its own: an older build,
    /// whose `[wal].dir` could name a ring outside its disks, can't write to them meanwhile
    /// (board 18528).
    pub(super) legacy_rings: Mutex<Vec<local_cell::wal_volume::LegacyRing>>,
    /// Configured `[disk].detach_idle_secs` (`None` = keep `Record::wal` attached while writable,
    /// board 17272).
    pub(super) wal_detach_idle: OnceLock<Option<std::time::Duration>>,
    /// Configured `[daemon].drain_mode` (`Bucket` default, or `Wal` for fast WAL-preserving
    /// `SIGTERM` shutdown on reattachable EBS/PVC WAL volumes; board 17273).
    pub(super) drain_mode: OnceLock<cladefs_config::DrainMode>,
    /// Coordinates background POSIX WAL recovery draining with foreground opens and `SIGTERM`
    /// shutdown (board 17273).
    pub(super) wal_drainers: cladefs_core::wal_drainer::WalDrainerCoord,
    /// Listening VM socket FDs, and what stops their accepts, stopped on drain.
    pub(super) accepting: Mutex<Vec<(std::os::fd::RawFd, Arc<server::StopAccepting>)>>,
    /// Total active VM connections across all tenants.
    pub(super) connected: Mutex<usize>,
    /// Default tenant, created on first VM connection to the daemon's own socket.
    pub(super) default_tenant: OnceLock<Arc<server::Tenant>>,
    /// Resolved `CLADEFSD_ROOTS` directories, if configured.
    pub(super) roots: OnceLock<Result<Option<Arc<[PathBuf]>>, String>>,
    /// Concurrency semaphore for background cell flushes (`server::FLUSHES`).
    pub(super) flush_turns: Semaphore,
    /// Connected VM processes tracked for quarantine and watchdog.
    pub(super) vm_peers: Mutex<Vec<Arc<server::Peer>>>,
    /// Per-thread active quarantine waiters for [`server::Parking::counting`] (board 11703).
    pub(super) parking: Mutex<Vec<(std::thread::ThreadId, Arc<server::Waiting>)>>,
    /// Starts the VM peer watchdog and registers quarantine once per daemon.
    pub(super) watching_vm_peers: Once,
    /// Count of wedged VM processes (killed but not yet exited past `KILLED_EXITING`).
    pub(super) wedged: AtomicU64,
    /// Count of peers that closed their connection while still reaching pages (`Peer::gone` with
    /// `reaching && !let_go`), including same-PID test peers where `Peer::gone` does not signal
    /// (board 16949).
    pub(super) closed_reaching_pages: AtomicU64,
    /// Thread pool serving blocking VM requests.
    pool: OnceLock<pool::Pool>,
    /// Read trace output directory (`[telemetry].read_traces_dir`).
    pub(super) read_traces: OnceLock<Option<PathBuf>>,
    /// Periodic stats output file (`[telemetry].stats_file`).
    pub(super) stats_file: OnceLock<Option<PathBuf>>,
    /// Per-tenant memory limits, weights, held parts, and in-flight budgets.
    pub(super) memory: memory::State,
    /// Memory governor state (`full`, `pressured`, `fulls`, `floor`).
    pub(super) governor: governor::State,
    /// Configured per-VM clean private DAX page target (`[memory].disk_private_bytes`, board
    /// 15816).
    pub(super) disk_private_bytes: OnceLock<u64>,
    /// Per-tenant disk limits, weights, and disk governor startup state.
    pub(super) disk: disk::State,
    /// Managed JBOD disk pool (`[[disks]]`), cell-ID index, and per-disk governance (hotbed
    /// question 547).
    pub(super) disk_pool: OnceLock<Arc<crate::disks::DiskPool>>,
    /// Mutual TLS credentials directory for peer gRPC (`[peers].tls_dir`).
    pub(super) peer_tls_dir: OnceLock<Option<PathBuf>>,
    /// Whether peer gRPC goes in the clear, unauthenticated (`[peers].insecure_disable_mtls`).
    pub(super) peer_insecure_disable_mtls: OnceLock<bool>,
    /// How peer gRPC is secured, decided once (`peers::security_on`).
    pub(super) peer_security: Mutex<Option<peers::Security>>,
    /// Shared HTTP/2 peer gRPC channel pool across GetPart and migration (board
    /// 11713, board 11659).
    pub(super) peer_channels: OnceLock<peers::Channels>,
    /// Highest `PeersUpdated` `(bucket_number, generation)` installed locally on this daemon (or
    /// `Scoped` once topology-scoped peers are installed so legacy unscoped bucket `events` never
    /// overwrite them), serialized with peer list updates so a racing `SetPeers` RPC cannot
    /// overwrite a newer polled generation (hotbed review 140 #520, board 15442).
    pub(super) peers_generation: Mutex<peers::PeerGeneration>,
    /// Serializes `SetPeers` and `SetScopedPeers` RPCs so a rejected legacy flat update can never
    /// race past a concurrent `SetScopedPeers` transition and write bucket-global `events`
    /// (review 526 finding 3383).
    pub(super) peers_update: tokio::sync::Mutex<()>,
    /// What this daemon's peers asked it, and it served them (`peers::PartsServed`).
    pub(super) peers_served: peers::PartsServed,
    /// cladefs: its bucket's URL and its region, as it serves its peers and asks them
    /// (`peers::prepare_on`): what its CAS's calls of peers say of it (board 15894).
    pub(super) peer_region: OnceLock<(String, Option<cladefs_core::bucket::peers::Region>)>,
    /// cladefs: this host's peer site (`[peers].site`), empty for the default unscoped site.
    pub(super) peer_site: OnceLock<String>,
    /// cladefs: its content-addressed blob store and action cache, if `[cas]` enables it
    /// (`crate::cas`, board 15894).
    pub(super) cas: OnceLock<Arc<crate::cas::Cas>>,
    /// Idle timeout for incoming ephemeral cell migrations (`[peers].migration_idle_secs`).
    pub(super) migration_idle: OnceLock<std::time::Duration>,
    /// Outgoing and incoming ephemeral cell migration state.
    pub(super) migrations: migration::State,
    /// Active ephemeral-to-bucket promotion state (board 14975).
    pub(super) promotions: promote::State,
    /// cladefs: versions of disk cells mounted on the host as read-only block devices (board
    /// 15893).
    pub(super) mounted: crate::mounted::State,
    /// cladefs: remote filesystem exports (`Serve9p`, board 16073) served through `unkernel`.
    pub(super) exports: crate::export::State,
    /// cladefs: its FUSE mount of disk cells, if `[fuse]` names one (board 16153).
    #[cfg(not(madsim))]
    pub(super) fuse: crate::fuse::State,
    /// Live `ServeMemory` backends keyed by canonical cell directory path, allowing
    /// `PromoteEphemeralCell` to swap an open ephemeral `Kind::Memory` cell to bucket-backed
    /// without killing its VM process.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(super) memory_backends: crate::memory_backend::LiveBackends,
    /// Active VM connection reports for `GetStats` and `/metrics`.
    pub(super) stats_reports: Mutex<Vec<Weak<stats::Report>>>,
    /// Process memory budget and RSS/CPU sample state.
    pub(super) process: Mutex<process::State>,
    /// Pages dirtied writing the periodic stats file (`CLADEFSD_STATS`).
    pub(super) stats_written: AtomicU64,
    /// Guest stream listener accepts backed off and retried on transient resource exhaustion
    /// (`EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`, board 14983).
    pub(super) stream_accept_retries: AtomicU64,
    /// Counts of `EINVAL` request refusals, `ENOSPC` cell-full refusals, refused `TRANSFER`
    /// validations, and malformed VM wire replies logged by this daemon, bounding warning log
    /// volume across all connections (`count <= 1000 || count.is_power_of_two()`; board 14754,
    /// review 388 #2348).
    pub(super) einval_refusals: AtomicU64,
    pub(super) enospc_refusals: AtomicU64,
    pub(super) transfer_refusals: AtomicU64,
    pub(super) malformed_messages: AtomicU64,
    pub(super) versions: crate::versions::Versions,
    /// Canonical cell directory paths whose unborn `DeleteCell` has taken ownership of the
    /// tombstone and is finishing `sync_dir`, `lifecycle::delete_as_made`, and local directory
    /// removal in the background, scoped to the original directory `(dev, ino)` and tracking
    /// whether the tombstone is already durably synced on disk (`Syncing` vs `Durable`; board
    /// 16430, review 862 finding 5053, review 866 finding 5095).
    pub(super) pending_unborn_deletes:
        Mutex<std::collections::HashMap<PathBuf, cells::PendingUnbornDelete>>,
}

// SAFETY: Every field of `Daemon` is `Send + Sync`, verified exhaustively by
// `_assert_daemon_fields_send_sync` below. Declaring `Send`/`Sync` explicitly breaks the cyclic
// `Daemon -> Tenant/Peer/Table/LiveBackends -> Daemon` auto-trait recursion during compilation.
unsafe impl Send for Daemon {}
// SAFETY: See `unsafe impl Send for Daemon`.
unsafe impl Sync for Daemon {}

const _: () = {
    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    #[allow(dead_code)]
    fn _assert_daemon_fields_send_sync(d: &Daemon) {
        let Daemon {
            host,
            serving,
            reported,
            control_serving,
            draining,
            closing_connections,
            control_shutdown,
            accepting_work,
            control_listener_work,
            connections_work,
            calls_work,
            peers_work,
            peer_transport,
            cleanup_work,
            embedded_work,
            #[cfg(not(madsim))]
            runtime,
            table,
            upload_intervals,
            default_upload_interval,
            #[cfg(test)]
            max_lag_bytes,
            bucket,
            part_cache,
            wals,
            legacy_rings,
            wal_detach_idle,
            drain_mode,
            wal_drainers,
            accepting,
            connected,
            default_tenant,
            roots,
            flush_turns,
            vm_peers,
            parking,
            watching_vm_peers,
            wedged,
            closed_reaching_pages,
            pool,
            read_traces,
            stats_file,
            memory,
            governor,
            disk_private_bytes,
            disk,
            disk_pool,
            peer_tls_dir,
            peer_insecure_disable_mtls,
            peer_security,
            peer_channels,
            peers_generation,
            peers_update,
            peers_served,
            peer_region,
            peer_site,
            cas,
            migration_idle,
            migrations,
            promotions,
            mounted,
            exports,
            #[cfg(not(madsim))]
            fuse,
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            memory_backends,
            stats_reports,
            process,
            stats_written,
            stream_accept_retries,
            einval_refusals,
            enospc_refusals,
            transfer_refusals,
            malformed_messages,
            versions,
            pending_unborn_deletes,
        } = d;
        assert_send_sync(host);
        assert_send_sync(serving);
        assert_send_sync(reported);
        assert_send_sync(control_serving);
        assert_send_sync(draining);
        assert_send_sync(closing_connections);
        assert_send_sync(control_shutdown);
        assert_send_sync(accepting_work);
        assert_send_sync(control_listener_work);
        assert_send_sync(connections_work);
        assert_send_sync(calls_work);
        assert_send_sync(peers_work);
        assert_send_sync(peer_transport);
        assert_send_sync(cleanup_work);
        assert_send_sync(embedded_work);
        #[cfg(not(madsim))]
        assert_send_sync(runtime);
        assert_send_sync(table);
        assert_send_sync(upload_intervals);
        assert_send_sync(default_upload_interval);
        #[cfg(test)]
        assert_send_sync(max_lag_bytes);
        assert_send_sync(bucket);
        assert_send_sync(part_cache);
        assert_send_sync(wals);
        assert_send_sync(legacy_rings);
        assert_send_sync(wal_detach_idle);
        assert_send_sync(drain_mode);
        assert_send_sync(wal_drainers);
        assert_send_sync(accepting);
        assert_send_sync(connected);
        assert_send_sync(default_tenant);
        assert_send_sync(roots);
        assert_send_sync(flush_turns);
        assert_send_sync(vm_peers);
        assert_send_sync(parking);
        assert_send_sync(watching_vm_peers);
        assert_send_sync(wedged);
        assert_send_sync(closed_reaching_pages);
        assert_send_sync(pool);
        assert_send_sync(read_traces);
        assert_send_sync(stats_file);
        assert_send_sync(memory);
        assert_send_sync(governor);
        assert_send_sync(disk_private_bytes);
        assert_send_sync(disk);
        assert_send_sync(disk_pool);
        assert_send_sync(peer_tls_dir);
        assert_send_sync(peer_insecure_disable_mtls);
        assert_send_sync(peer_security);
        assert_send_sync(peer_channels);
        assert_send_sync(peers_generation);
        assert_send_sync(peers_update);
        assert_send_sync(peers_served);
        assert_send_sync(peer_region);
        assert_send_sync(peer_site);
        assert_send_sync(cas);
        assert_send_sync(migration_idle);
        assert_send_sync(migrations);
        assert_send_sync(promotions);
        assert_send_sync(mounted);
        assert_send_sync(exports);
        #[cfg(not(madsim))]
        assert_send_sync(fuse);
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        assert_send_sync(memory_backends);
        assert_send_sync(stats_reports);
        assert_send_sync(process);
        assert_send_sync(stats_written);
        assert_send_sync(stream_accept_retries);
        assert_send_sync(einval_refusals);
        assert_send_sync(enospc_refusals);
        assert_send_sync(transfer_refusals);
        assert_send_sync(malformed_messages);
        assert_send_sync(versions);
        assert_send_sync(pending_unborn_deletes);
    }
};

impl Daemon {
    /// Creates a fresh extent daemon instance with an isolated [`crate::Host`], empty registries,
    /// and its own consolidated runtime (created lazily on first async use outside `madsim`).
    pub fn new() -> Arc<Self> {
        Self::with_host(cladefs_core::Host::new())
    }

    /// Creates a fresh extent daemon instance backed by `host`.
    pub fn with_host(host: Arc<cladefs_core::Host>) -> Arc<Self> {
        let daemon = Arc::new(Self {
            host,
            serving: watch::channel(false).0,
            reported: watch::channel(false).0,
            control_serving: AtomicBool::new(false),
            draining: watch::channel(false).0,
            closing_connections: watch::channel(false).0,
            control_shutdown: watch::channel(false).0,
            accepting_work: drain::Work::new(),
            control_listener_work: drain::Work::new(),
            connections_work: drain::Work::new(),
            calls_work: drain::Work::new(),
            peers_work: drain::Work::new(),
            peer_transport: drain::Work::new(),
            cleanup_work: drain::Work::new(),
            embedded_work: drain::Work::new(),
            #[cfg(not(madsim))]
            runtime: OnceLock::new(),
            table: cells::Table::new(),
            upload_intervals: Mutex::new(std::collections::HashMap::new()),
            default_upload_interval: OnceLock::new(),
            #[cfg(test)]
            max_lag_bytes: OnceLock::new(),
            bucket: OnceLock::new(),
            part_cache: Mutex::new(None),
            wals: OnceLock::new(),
            legacy_rings: Mutex::new(Vec::new()),
            wal_detach_idle: OnceLock::new(),
            drain_mode: OnceLock::new(),
            wal_drainers: cladefs_core::wal_drainer::WalDrainerCoord::new(),
            accepting: Mutex::new(Vec::new()),
            connected: Mutex::new(0),
            default_tenant: OnceLock::new(),
            roots: OnceLock::new(),
            flush_turns: Semaphore::new(server::FLUSHES),
            vm_peers: Mutex::new(Vec::new()),
            parking: Mutex::new(Vec::new()),
            watching_vm_peers: Once::new(),
            wedged: AtomicU64::new(0),
            closed_reaching_pages: AtomicU64::new(0),
            pool: OnceLock::new(),
            read_traces: OnceLock::new(),
            stats_file: OnceLock::new(),
            memory: memory::State::new(),
            governor: governor::State::default(),
            disk_private_bytes: OnceLock::new(),
            disk: disk::State::new(),
            disk_pool: OnceLock::new(),
            peer_tls_dir: OnceLock::new(),
            peer_insecure_disable_mtls: OnceLock::new(),
            peer_security: Mutex::new(None),
            peer_channels: OnceLock::new(),
            peers_generation: Mutex::new(peers::PeerGeneration::default()),
            peers_update: tokio::sync::Mutex::new(()),
            peers_served: peers::PartsServed::default(),
            peer_region: OnceLock::new(),
            peer_site: OnceLock::new(),
            cas: OnceLock::new(),
            migration_idle: OnceLock::new(),
            migrations: migration::State::new(),
            promotions: promote::State::new(),
            mounted: crate::mounted::State::default(),
            exports: crate::export::State::default(),
            #[cfg(not(madsim))]
            fuse: crate::fuse::State::default(),
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            memory_backends: crate::memory_backend::LiveBackends::new(),
            stats_reports: Mutex::new(Vec::new()),
            process: process::State::new(),
            stats_written: AtomicU64::new(0),
            stream_accept_retries: AtomicU64::new(0),
            einval_refusals: AtomicU64::new(0),
            enospc_refusals: AtomicU64::new(0),
            transfer_refusals: AtomicU64::new(0),
            malformed_messages: AtomicU64::new(0),
            versions: Default::default(),
            pending_unborn_deletes: Mutex::new(std::collections::HashMap::new()),
        });
        server::register_daemon(&daemon);
        // cladefs: a cell made here whose head was made after its last opening here closed,
        // leaving commits not uploaded, synced in the background (board 16305).
        let synced = Arc::downgrade(&daemon);
        daemon.host.local().on_unuploaded(Arc::new(move |cell| {
            if let Some(daemon) = synced.upgrade() {
                crate::cells::sync_unuploaded(&daemon, cell);
            }
        }));
        // What it waits for its bucket's backend serving no call counted, from before it opens its
        // bucket (board 16307).
        crate::grpc::charge_uncharged();
        daemon
    }

    /// The per-host context backing this daemon.
    pub fn host(&self) -> &Arc<cladefs_core::Host> {
        &self.host
    }

    /// All opened durable volumes on this daemon (one per healthy durable disk by default, or one
    /// shared volume when `[disk].shared_volume_dir` is configured; boards 16717, 16996).
    pub(super) fn wals(&self) -> &[ManagedWal] {
        self.wals.get().map_or(&[], |wals| &wals[..])
    }

    /// Configured idle detach window for open `Fsync::Wal` cells (`[disk].detach_idle_secs`;
    /// `None` keeps `Record::wal` attached while writable, board 17272).
    pub(super) fn wal_detach_idle(&self) -> Option<std::time::Duration> {
        self.wal_detach_idle.get().copied().flatten()
    }

    /// Configured `SIGTERM` drain mode (`[daemon].drain_mode`, defaulting to `Bucket`; board
    /// 17273).
    pub fn drain_mode(&self) -> cladefs_config::DrainMode {
        self.drain_mode.get().copied().unwrap_or_default()
    }

    /// Yields any active background POSIX WAL drainer holding `cell` so a foreground open or
    /// `CreateCell` can take/adopt `cell` immediately without `EBUSY`/`EEXIST` (board 17273).
    pub(super) async fn yield_wal_drainer(&self, cell: cladefs_core::CellId) {
        self.wal_drainers.yield_for_foreground(cell).await;
    }

    /// Whether at least one durable volume is open on this daemon.
    pub fn has_wal(&self) -> bool {
        !self.wals().is_empty()
    }

    /// The daemon's primary (first) opened durable volume, if any.
    pub fn wal(&self) -> Option<&Arc<local_cell::wal_volume::WalVolume>> {
        self.wals().first().map(|entry| &entry.wal)
    }

    /// The durable volume bound to managed disk `disk_id` (or the single shared
    /// `[disk].shared_volume_dir`).
    pub fn disk_wal(&self, disk_id: &str) -> Option<&Arc<local_cell::wal_volume::WalVolume>> {
        self.wal_for_disk(disk_id).map(|entry| &entry.wal)
    }

    /// Persistent RFC 9562 UUIDv7 of this daemon's primary (first) opened durable volume, if any.
    pub fn wal_id(&self) -> Option<[u8; 16]> {
        self.wal().map(|wal| wal.id())
    }

    /// Persistent RFC 9562 UUIDv7s of all opened durable volumes on this daemon in disk/config order.
    pub fn wal_ids(&self) -> Vec<[u8; 16]> {
        self.wals().iter().map(|entry| entry.wal.id()).collect()
    }

    /// Returns the durable volume bound to managed disk `disk_id` (or the single shared
    /// `[disk].shared_volume_dir` volume when configured).
    pub(super) fn wal_for_disk(&self, disk_id: &str) -> Option<&ManagedWal> {
        let wals = self.wals();
        wals.iter()
            .find(|entry| entry.disk_id.as_deref() == Some(disk_id))
            .or_else(|| wals.iter().find(|entry| entry.disk_id.is_none()))
    }

    /// Routes a cell directory `path` to its managed disk's durable volume (or the single shared
    /// `[disk].shared_volume_dir` volume when configured). On single-disk hosts (`disks + degraded <= 1`), falls
    /// back to the sole open volume for non-pool test paths; on multi-disk hosts, never routes an
    /// unmatched path to another disk's volume regardless of whether sibling disks degraded at boot.
    pub(super) fn wal_for_path(
        &self,
        path: &Path,
    ) -> Option<&Arc<local_cell::wal_volume::WalVolume>> {
        let wals = self.wals();
        if let Some(entry) = wals
            .iter()
            .find(|entry| entry.cells_dir.as_ref().is_some_and(|dir| path.starts_with(dir)))
        {
            return Some(&entry.wal);
        }
        if let Some(shared) = wals.iter().find(|entry| entry.cells_dir.is_none()) {
            return Some(&shared.wal);
        }
        let total_disks = self.disk_pool().map_or(0, |p| p.disks().len() + p.degraded().len());
        if wals.len() == 1 && total_disks <= 1 {
            return Some(&wals[0].wal);
        }
        if self.disk_pool().is_some_and(|pool| pool.disk_id_for_path(path).is_some()) {
            return None;
        }
        if !wals.is_empty() {
            log::warn!(
                "cladefsd: cell path {} matched no managed disk's durable volume on {total_disks}-disk host",
                path.display()
            );
        }
        None
    }

    /// Installs all opened durable volumes and their directory descriptors for periodic `fstatvfs`
    /// sampling (boards 16717, 16996, 17308). Must be called on a blocking thread / inside
    /// `host_fs::blocking_async`.
    pub(super) fn set_wals(
        &self,
        entries: Vec<(
            Option<String>,
            Option<PathBuf>,
            PathBuf,
            Arc<local_cell::wal_volume::WalVolume>,
        )>,
    ) {
        let mut managed = Vec::with_capacity(entries.len());
        for (disk_id, cells_dir, wal_dir, wal) in entries {
            let dir = match host_fs::File::open(&wal_dir) {
                Ok(file) => Some(file),
                Err(err) => {
                    log::warn!(
                        "cladefsd: opening WAL volume dir {} for space metrics failed: {err}",
                        wal_dir.display()
                    );
                    None
                }
            };
            managed.push(ManagedWal {
                disk_id,
                cells_dir,
                wal,
                dir,
                device_space: Mutex::new(None),
            });
        }
        // Once initialized, keep the first registration.
        let _ = self.wals.set(managed.into());
        self.sample_wal_devices();
        self.refresh_host_disk_wal_bytes();
    }

    /// Refreshes the cached `fstatvfs` space sample of every open durable volume from the disk
    /// governor thread.
    pub(super) fn sample_wal_devices(&self) {
        for entry in self.wals() {
            let Some(dir) = &entry.dir else { continue };
            match bucket_cell::host_disk::sample_dir(dir) {
                Ok(sample) => {
                    *entry.device_space.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(sample);
                }
                Err(err) => {
                    log::warn!(
                        "cladefsd: sampling durable volume space ({}) failed: {err}",
                        entry.metric_label()
                    );
                }
            }
        }
    }

    /// Keeps `HostDisk::wal` at 0 now that durable commits live directly inside each disk's
    /// `cells/` directory and are already counted by `HostDisk::cells` (board 17308).
    pub(super) fn refresh_host_disk_wal_bytes(&self) {
        for disk in bucket_cell::host_disk::HostDisk::all_on(self.host.bucket_host()) {
            disk.wal.set(0);
        }
    }

    /// The daemon's opened part cache, if configured (`CLADEFSD_PART_CACHE`), for tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn part_cache(&self) -> Option<Arc<Cache>> {
        crate::storage::opened_cache(self)
    }

    /// Bytes currently held in the daemon's persistent NVMe part cache (0 if unconfigured).
    pub fn part_cache_bytes(&self) -> u64 {
        crate::storage::opened_cache(self).map(|c| c.bytes()).unwrap_or(0)
    }

    /// Its metrics as of now, in Prometheus' text format: what `GET /metrics` answers
    /// (`CLADEFSD_METRICS`), for a process that embeds the daemon and serves them itself, and for
    /// the simulation, whose hosts each say their own.
    pub fn metrics(&self) -> String {
        crate::metrics::render_on(self)
    }

    /// The process's default daemon instance, for standalone tests and legacy free-function entry
    /// points outside `madsim`. Shares [`crate::Host::process`] so crate-level free functions and
    /// daemon entry points act on the same host state. Under `madsim`, callers always pass an
    /// explicit `Arc<Daemon>`.
    #[cfg(not(madsim))]
    pub fn process() -> &'static Arc<Self> {
        // Outside the simulation: single default daemon for non-madsim tests/examples.
        static PROCESS: OnceLock<Arc<Daemon>> = OnceLock::new();
        PROCESS.get_or_init(|| Self::with_host(cladefs_core::Host::process().clone()))
    }

    /// The daemon's consolidated Tokio runtime (outside `madsim`), shared by VM socket I/O,
    /// control gRPC, peer gRPC, the memory governor, and its FUSE mount's disk files.
    #[cfg(not(madsim))]
    pub(crate) fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.get_or_init(|| {
            // cladefs: the daemon's seam: one consolidated runtime outside the simulation.
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(RUNTIME_THREADS)
                .max_blocking_threads(control::BLOCKING_THREADS)
                .thread_name("cladefsd")
                .enable_all()
                .build()
                .expect("cladefsd's runtime")
        })
    }

    /// Runs `future` to completion on this daemon's consolidated runtime (outside `madsim`) or via
    /// `local_cell::upload::wait_on` (under `madsim`, where binary targets still compile).
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        #[cfg(not(madsim))]
        {
            // cladefs: outside the simulation: outermost entry point (`cladefsd` binary / tests).
            self.runtime().block_on(future)
        }
        #[cfg(madsim)]
        {
            local_cell::upload::wait_on_host(self.host.local(), future)
        }
    }

    /// cladefs: runs `future` on this daemon's runtime, which the returned future waits for,
    /// on whatever executor, or none (`futures::executor::block_on`): what a process embedding the
    /// daemon awaits of it from its own runtime, where [`Daemon::block_on`] would panic (board
    /// 13471). A panic of `future`'s is the caller's again.
    #[cfg(not(madsim))]
    pub async fn run<F>(&self, future: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        match self.spawn(future).await {
            Ok(output) => output,
            Err(failed) if failed.is_panic() => std::panic::resume_unwind(failed.into_panic()),
            // Cancelled: only the runtime's going cancels it, which only the daemon's does.
            Err(failed) => panic!("the daemon's runtime went, running a caller's work: {failed}"),
        }
    }

    /// Spawns `future` on this daemon's runtime (outside `madsim`) or on the current `madsim`
    /// node's runtime (under `madsim`).
    pub(super) fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        #[cfg(not(madsim))]
        return self.runtime().spawn(future);
        #[cfg(madsim)]
        return tokio::spawn(future);
    }

    /// The thread pool serving blocking VM requests for this daemon.
    pub(super) fn pool(&self) -> &pool::Pool {
        self.pool.get_or_init(pool::Pool::requests)
    }

    /// Whether this daemon serves VM processes: booted, and not draining.
    pub fn serving(&self) -> bool {
        *self.serving.borrow()
    }

    /// Number of peers that disconnected while still reaching mapped pages (`Peer::gone` with
    /// `reaching && !let_go`), including same-PID peers where no `SIGKILL` is sent (board 16949).
    pub fn closed_reaching_pages(&self) -> u64 {
        self.closed_reaching_pages.load(Ordering::Relaxed)
    }

    /// Says this daemon stops serving, waiting for its health service (if running) to report
    /// `NOT_SERVING`.
    pub async fn stop_serving(&self) {
        self.serving.send_replace(false);
        if self.control_serving.load(Ordering::Acquire) {
            let mut reported = self.reported.subscribe();
            // The sender lives as long as `Daemon`: ends once the reporter reports.
            let _ = reported.wait_for(|serving| !*serving).await;
        }
    }

    /// The managed JBOD disk pool configured for this daemon, if initialized.
    pub(crate) fn disk_pool(&self) -> Option<&Arc<crate::disks::DiskPool>> {
        self.disk_pool.get()
    }

    /// Returns the daemon-owned host directory for `cell` in this daemon's [`super::disks::DiskPool`],
    /// if configured and known (for white-box tests inspecting encryption at rest or footprint).
    pub fn cell_path(&self, cell: cladefs_core::CellId) -> Option<PathBuf> {
        let found = self.disk_pool.get()?.find_cell(cell);
        found.unwrap_or_else(|errno| panic!("finding cell {cell}'s directory: {errno}"))
    }

    /// Starts the disk governor for this daemon instance with `config`.
    pub fn start_disk_governor(
        self: &Arc<Self>,
        config: crate::disk::DiskConfig,
    ) -> Result<(), String> {
        crate::disk::start_on(self, config)
    }

    /// Initializes the daemon's managed [`super::disks::DiskPool`] from `roots` (for tests or
    /// embedded daemons that serve the control API without calling [`Self::boot_with_config`]).
    pub fn configure_disks(&self, roots: &[PathBuf]) -> Result<(), String> {
        let pool = Arc::new(crate::disks::DiskPool::from_roots(self.host.bucket_host(), roots)?);
        let cell_roots: Arc<[PathBuf]> = pool.cell_roots().into();
        // OnceLock: repeated test calls keep the first configured roots.
        let _ = self.roots.set(Ok(Some(cell_roots)));
        // OnceLock: repeated test calls keep the first configured disk pool.
        let _ = self.disk_pool.set(pool);
        Ok(())
    }

    /// Opens a part-cache explicitly over `dirs` with aggregate `capacity` (for white-box tests
    /// outside the simulation).
    #[cfg(not(madsim))]
    pub fn configure_part_cache(&self, dirs: &[PathBuf], capacity: u64) -> Result<(), String> {
        // Synchronous test helper outside the simulation (#[cfg(not(madsim))]).
        futures::executor::block_on(crate::storage::open_part_cache_with(
            self, dirs, capacity, false,
        ))
        .map(drop)
    }

    /// Configures the periodic stats file path for white-box unit tests.
    #[cfg(test)]
    pub(crate) fn set_stats_file(&self, path: PathBuf) {
        let _ = self.stats_file.set(Some(path));
    }

    /// Configures allowed cell root directories for white-box unit tests.
    #[cfg(test)]
    pub(crate) fn set_roots(&self, roots: &[PathBuf]) -> Result<(), String> {
        let mut resolved = Vec::with_capacity(roots.len());
        for root in roots {
            resolved.push(
                host_fs::canonicalize(root)
                    .map_err(|err| format!("resolving root {}: {err}", root.display()))?,
            );
        }
        let _ = self.roots.set(Ok(Some(resolved.into())));
        Ok(())
    }

    /// Boots this daemon from a validated TOML [`cladefs_config::Config`] (hotbed question 547).
    pub async fn boot_with_config(
        self: &Arc<Self>,
        config: cladefs_config::Config,
    ) -> anyhow::Result<()> {
        crate::boot::boot_with_config(self, config).await
    }

    /// cladefs: boots this daemon from a validated [`cladefs_config::Config`], embedded in
    /// this process (libcladefs, board 13471): as [`Daemon::boot_with_config`], but serving VM
    /// processes at `daemon.vm_socket` only if it names one; the process connects its own devices
    /// ([`Daemon::connect_in_process`]) and hands it others ([`Daemon::serve_vm_process`]).
    pub async fn boot_embedded(
        self: &Arc<Self>,
        config: cladefs_config::Config,
    ) -> anyhow::Result<()> {
        crate::boot::boot_embedded(self, config).await
    }

    /// As [`Daemon::boot_embedded`], additionally applying per-daemon `(NAME, VALUE)` overrides
    /// (such as cloud credentials from an `--env-file`) without mutating process environment
    /// variables.
    pub async fn boot_embedded_with_vars(
        self: &Arc<Self>,
        config: cladefs_config::Config,
        extra_vars: Vec<(String, String)>,
    ) -> anyhow::Result<()> {
        crate::boot::boot_embedded_with_vars(self, config, extra_vars).await
    }

    /// cladefs: best-effort startup warm-up of an already-formatted home bucket (gates, identity,
    /// conditional-write probe, and initial object-ID block) for embedded/test daemons that serve
    /// the control API directly without calling [`Self::boot_embedded`] (board 16544).
    #[cfg(not(madsim))]
    pub async fn warm_home_bucket(self: &Arc<Self>) {
        crate::boot::warm_home_bucket_if_formatted(self).await;
    }

    /// cladefs: a connection of this process's own to the daemon, of its default tenant, served
    /// as a VM process's is: an end of an anonymous socket pair, which a
    /// [`crate::DaemonConnection`] opens a cell over (board 13471).
    #[cfg(not(madsim))]
    pub fn connect_in_process(self: &Arc<Self>) -> std::io::Result<std::os::unix::net::UnixStream> {
        let tenant = server::default_tenant_on(self).map_err(std::io::Error::other)?;
        server::connect_in_memory(tenant)
    }

    /// cladefs: serves the VM process `child` at the other end of `stream`, of the default tenant,
    /// as one connecting to its socket is: an end of a socket pair this process handed a VM
    /// process it started, its child, which it must not reap before the connection ends, so that
    /// its pid names it (board 13460).
    #[cfg(not(madsim))]
    pub fn serve_vm_process(
        self: &Arc<Self>,
        stream: std::os::unix::net::UnixStream,
        child: libc::pid_t,
    ) -> std::io::Result<()> {
        server::serve_stream_on(self, stream, child).map_err(std::io::Error::other)
    }

    /// Acquires the drain accounting guard and stop pipe needed before binding or publishing the
    /// default VM socket (review 895 #5252).
    #[cfg(not(madsim))]
    pub(crate) fn prepare_vm_socket(
        self: &Arc<Self>,
    ) -> anyhow::Result<(Arc<server::StopAccepting>, drain::Doing)> {
        use anyhow::Context;
        let Some(accepting) = self.accepting_work.begin(self) else {
            anyhow::bail!("daemon is draining");
        };
        let stop =
            server::StopAccepting::new().context("making stop pipe for VM socket listener")?;
        Ok((stop, accepting))
    }

    /// cladefs: serves VM processes connecting to a new socket at `socket`, of the default
    /// tenant, which only this process's user may connect to (TASK-155), on a thread of its own,
    /// until the daemon drains: as cladefsd serves its VM socket.
    #[cfg(not(madsim))]
    pub fn serve_vm_socket(self: &Arc<Self>, socket: &Path) -> anyhow::Result<()> {
        use anyhow::Context;
        let (stop, accepting) = self.prepare_vm_socket()?;
        let bound = crate::bind_daemon_socket(socket)
            .with_context(|| format!("listening at {}", socket.display()))?;
        self.serve_vm_socket_prepared(bound, stop, accepting)
    }

    /// Serves VM processes connecting to a pre-bound [`crate::OwnedListener`] using drain/stop
    /// handles prepared by [`Self::prepare_vm_socket`] (review 884 #5194, review 895 #5252).
    #[cfg(not(madsim))]
    pub(crate) fn serve_vm_socket_prepared(
        self: &Arc<Self>,
        bound: crate::OwnedListener,
        stop: Arc<server::StopAccepting>,
        accepting: drain::Doing,
    ) -> anyhow::Result<()> {
        let serving = Arc::clone(self);
        crate::run::thread("cladefsd vms", move || {
            server::Listening::new(&serving, bound.listener, stop, accepting)
                .with_lock(bound._lock)
                .serve_default();
        })?;
        Ok(())
    }

    /// Serves VM processes connecting to a new per-VM Unix socket at `socket`, scoped exclusively
    /// to the single managed cell `cell` under its owning tenant (sharing that tenant's arena and
    /// DAX `Windows`, and refusing any other cell ID or cell creation with `EACCES`). Mode `0600`,
    /// owned by `(uid, gid)` when given (for an isolated per-VM user) or this process's user
    /// otherwise. Dropping the returned [`VmSocketGuard`] stops accepting new connections and
    /// unlinks `socket`.
    #[cfg(not(madsim))]
    pub async fn serve_vm_socket_for_cell(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
        socket: PathBuf,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<VmSocketGuard, cladefs_core::Errno> {
        self.serve_vm_socket_for_cells(
            vec![VmCellGrant { version: 0, cell, read_only: false }],
            socket,
            uid,
            gid,
            None,
        )
        .await
    }

    /// Serves VM processes connecting to a new per-VM Unix socket at `socket`, scoped exclusively
    /// to the authorized managed cells in `cells` (all belonging to the same tenant, sharing that
    /// tenant's arena and DAX `Windows`, refusing any other cell ID or cell creation with
    /// `EACCES`, and enforcing per-cell `read_only` with `EROFS`). Mode `0600`, owned by
    /// `(uid, gid)` when given (for an isolated per-VM user) or this process's user otherwise.
    /// Dropping the returned [`VmSocketGuard`] stops accepting new connections and unlinks
    /// `socket`.
    #[cfg(not(madsim))]
    pub async fn serve_vm_socket_for_cells(
        self: &Arc<Self>,
        cells: Vec<VmCellGrant>,
        socket: PathBuf,
        uid: Option<u32>,
        gid: Option<u32>,
        peer_pid: Option<u32>,
    ) -> Result<VmSocketGuard, cladefs_core::Errno> {
        let mut versions = std::collections::HashMap::new();
        let Some(first) = cells.first().copied() else {
            return Err(cladefs_core::Errno::EINVAL);
        };
        let tenant = first.cell.tenant;
        let mut seen = std::collections::HashSet::with_capacity(cells.len());
        for grant in &cells {
            if grant.version != 0 {
                if !grant.read_only {
                    return Err(cladefs_core::Errno::EINVAL);
                }
                versions.insert(grant.cell, grant.version);
            }
            if grant.cell.id == 0 || grant.cell.tenant != tenant || !seen.insert(grant.cell) {
                return Err(cladefs_core::Errno::EINVAL);
            }
        }
        let pool = Arc::clone(self.disk_pool().ok_or(cladefs_core::Errno::ENOTSUP)?);
        let lookup: Vec<_> =
            cells.into_iter().filter(|g| !versions.contains_key(&g.cell)).collect();
        let resolved: Vec<(cladefs_core::CellId, PathBuf, bool)> = cells::blocking(move || {
            let mut out = Vec::with_capacity(lookup.len());
            for grant in lookup {
                let dir = pool.find_cell(grant.cell)?.ok_or(cladefs_core::Errno::ENOENT)?;
                out.push((grant.cell, dir, grant.read_only));
            }
            Ok(out)
        })
        .await?;
        let owner = match tenant {
            cladefs_core::host_cell::DEFAULT_TENANT => server::default_tenant_on(self)?,
            t => crate::memory::tenant_on(self, t).ok_or(cladefs_core::Errno::EPERM)?,
        };
        let scoped = owner.scoped_to_cells(resolved, versions);
        let Some(accepting) = self.accepting_work.begin(self) else {
            return Err(cladefs_core::Errno::ECONNABORTED);
        };
        let stop = server::StopAccepting::new().map_err(|err| {
            err.raw_os_error().map_or(cladefs_core::Errno::EIO, cladefs_core::Errno::from_raw)
        })?;
        let listener = crate::bind_given(&socket, 0o600, uid, gid).map_err(|err| {
            err.raw_os_error().map_or(cladefs_core::Errno::EIO, cladefs_core::Errno::from_raw)
        })?;
        let serving = Arc::clone(self);
        let stopping = Arc::clone(&stop);
        let connections = server::ListenerConnections::new();
        let tracked = Arc::clone(&connections);
        let handle = match crate::run::thread_joinable("cladefsd vm cell", move || {
            server::Listening::new(&serving, listener, stopping, accepting)
                .scoped(peer_pid, tracked)
                .serve_tenant(scoped);
        }) {
            Ok(handle) => handle,
            Err(err) => {
                // Real host Unix socket file cleanup on spawn failure, outside the simulation.
                let _ = std::fs::remove_file(&socket);
                return Err(err
                    .raw_os_error()
                    .map_or(cladefs_core::Errno::EIO, cladefs_core::Errno::from_raw));
            }
        };
        Ok(VmSocketGuard {
            daemon: Arc::clone(self),
            stop,
            socket: Some(socket),
            listener_thread: Some(handle),
            connections,
        })
    }

    /// Serves a per-export Unix socket at `socket` backed strictly read-only by a pinned immutable
    /// [`cladefs_core::read_only::VersionReader`] and its private slab arena. Dropping the
    /// returned [`VmSocketGuard`] stops accepting new connections and unlinks `socket`.
    #[cfg(not(madsim))]
    pub(crate) async fn serve_vm_socket_for_version(
        self: &Arc<Self>,
        version: Arc<cladefs_core::read_only::VersionReader>,
        socket: PathBuf,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<VmSocketGuard, cladefs_core::Errno> {
        let scoped = server::Tenant::for_version(self, version)?;
        let Some(accepting) = self.accepting_work.begin(self) else {
            return Err(cladefs_core::Errno::ECONNABORTED);
        };
        let stop = server::StopAccepting::new().map_err(|err| {
            err.raw_os_error().map_or(cladefs_core::Errno::EIO, cladefs_core::Errno::from_raw)
        })?;
        let listener = crate::bind_given(&socket, 0o600, uid, gid).map_err(|err| {
            err.raw_os_error().map_or(cladefs_core::Errno::EIO, cladefs_core::Errno::from_raw)
        })?;
        let serving = Arc::clone(self);
        let stopping = Arc::clone(&stop);
        let connections = server::ListenerConnections::new();
        let tracked = Arc::clone(&connections);
        let handle = match crate::run::thread_joinable("cladefsd vm ver", move || {
            server::Listening::new(&serving, listener, stopping, accepting)
                .scoped(None, tracked)
                .serve_tenant(scoped);
        }) {
            Ok(handle) => handle,
            Err(err) => {
                // Real host Unix socket file cleanup on spawn failure, outside the simulation.
                let _ = std::fs::remove_file(&socket);
                return Err(err
                    .raw_os_error()
                    .map_or(cladefs_core::Errno::EIO, cladefs_core::Errno::from_raw));
            }
        };
        Ok(VmSocketGuard {
            daemon: Arc::clone(self),
            stop,
            socket: Some(socket),
            listener_thread: Some(handle),
            connections,
        })
    }

    /// cladefs: the daemon's control API, its services (Cladefsd, health, its FUSE mount's
    /// Mount), for a process embedding it to serve on an endpoint of its own; the sockets of the
    /// tenants it grants in the directory `tenants`, made if it isn't there (board 13471).
    #[cfg(not(madsim))]
    pub async fn control_routes(
        self: &Arc<Self>,
        tenants: PathBuf,
    ) -> anyhow::Result<tonic::service::Routes> {
        use anyhow::Context;
        let made = tenants.clone();
        host_fs::blocking_async(move || host_fs::create_dir_all_durably(&made))
            .await
            .with_context(|| format!("making {}", tenants.display()))?;
        Ok(control::routes(Arc::clone(self), tenants).await)
    }

    /// Drains this daemon within `within`.
    pub async fn drain(self: &Arc<Self>, within: std::time::Duration) -> Result<(), drain::Left> {
        drain::drain_daemon(self, within).await
    }

    /// Serves VM processes connecting to `listener` as the default tenant on this daemon.
    pub fn serve(self: &Arc<Self>, listener: std::os::unix::net::UnixListener) {
        server::serve_on(self, listener);
    }

    /// Serves VM processes of `tenant` connecting to `listener` on this daemon.
    pub fn serve_tenant(
        self: &Arc<Self>,
        listener: std::os::unix::net::UnixListener,
        tenant: Arc<server::Tenant>,
    ) {
        let Some((accepting, listener)) = self.accepting_work.begin_with(self, listener) else {
            return;
        };
        // Close `listener` before dropping `accepting` on every early return (review 363 #2137, #2144).
        let listener = listener;
        match server::StopAccepting::once_made_on(self) {
            Ok(Some(stop)) => {
                server::Listening::new(self, listener, stop, accepting).serve_tenant(tenant)
            }
            Ok(None) => {}
            Err(err) => log::error!("cladefsd: serving a tenant's VM socket: {err}: serving none"),
        }
    }

    /// Serves the control API on `listener` for this daemon (outside `madsim`).
    #[cfg(not(madsim))]
    pub fn serve_control(
        self: &Arc<Self>,
        listener: std::os::unix::net::UnixListener,
        tenants: impl Into<PathBuf>,
    ) -> std::io::Result<()> {
        control::serve_control_on(self, listener, tenants)
    }

    /// Serves HTTP metrics and/or z-pages on `listener` for this daemon.
    pub fn serve_http(
        self: &Arc<Self>,
        listener: std::net::TcpListener,
        pages: crate::Pages,
    ) -> std::io::Result<()> {
        crate::http::serve_http_on(self, listener, pages)
    }

    /// Exercise the same admission and read path as a mount in the simulated world.
    #[cfg(madsim)]
    pub async fn open_version_reader(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
        version: u64,
    ) -> Result<Arc<cladefs_core::read_only::VersionReader>, cladefs_core::Errno> {
        crate::cells::pin_version(self, (cell, version)).await.map_err(|err| err.errno)
    }

    /// Injects `bucket` as this daemon's bucket before any cell opens (tests and `madsim`).
    #[cfg(any(test, madsim))]
    pub fn use_bucket(self: &Arc<Self>, bucket: Arc<RoutedBucket>) {
        crate::storage::use_bucket_on(self, bucket);
    }

    /// Its home bucket, once its boot opened it (`madsim`'s checks of what a boot left there).
    #[cfg(any(test, madsim))]
    pub fn home_bucket(&self) -> Option<Arc<RoutedBucket>> {
        self.bucket.get().cloned()
    }
}

#[cfg(not(madsim))]
impl Drop for Daemon {
    fn drop(&mut self) {
        // Shut down the consolidated runtime without blocking if the last `Arc<Daemon>` drops
        // inside another Tokio runtime (e.g. an embedded async caller or `#[tokio::test]`, board
        // 15907), avoiding Tokio's "Cannot drop a runtime in a context where blocking is not
        // allowed" panic. Outside a runtime, `Runtime::drop` runs normal blocking shutdown.
        if tokio::runtime::Handle::try_current().is_ok()
            && let Some(runtime) = self.runtime.take()
        {
            runtime.shutdown_background();
        }
    }
}
