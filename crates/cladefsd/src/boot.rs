// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the daemon's core boot sequence (`boot_with_config` / `boot_embedded`, doc-24,
//! board 15645): boots an extent daemon exclusively from a validated [`cladefs_config::Config`],
//! plumbing typed sub-configs directly to every subsystem without mutating the process
//! environment, loading and enforcing the home bucket's `formats` ratchet (doc-28) and bucket
//! registry KMS pin (board 15645) before serving any cell.

use crate::Daemon;
use anyhow::Context;
use std::sync::Arc;
use std::time::Duration;

/// Boots `daemon` from a validated TOML [`cladefs_config::Config`] (hotbed question 547, board
/// 15645): opens its managed [`super::disks::DiskPool`], part-cache shards, Fast WAL, per-disk
/// governor, peers, control API, HTTP metrics/z-pages, and VM socket.
pub(super) async fn boot_with_config(
    daemon: &Arc<Daemon>,
    config: cladefs_config::Config,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        config.daemon.vm_socket.is_some(),
        "daemon.vm_socket is required in TOML config"
    );
    boot_embedded(daemon, config).await
}

/// cladefs: boots `daemon` as [`boot_with_config`] does, embedded in a process of another's
/// (libcladefs, board 13471) or under `madsim` (doc-24): a VM socket only if `daemon.vm_socket`
/// names one, the process serving VM processes in its own ways otherwise
/// (`Daemon::connect_in_process`, `Daemon::serve_vm_process`), and serving from its boot on.
pub(super) async fn boot_embedded(
    daemon: &Arc<Daemon>,
    config: cladefs_config::Config,
) -> anyhow::Result<()> {
    boot_embedded_with_vars(daemon, config, Vec::new()).await
}

/// The longest a booting daemon waits for its BUGGIFY's late start: past the 1.5 s a migration's
/// prepares to it take to give up (`migration::PREPARE_TRIES`). Every boot may wait it, a boot
/// started again after a failed one too, so that a try of a host whose boot fails costs up to 15 s
/// (madsim's 1 to 10 s restart, then this): four tries fit in the minute a madsim test gives a
/// host's control API to answer (`STARTED_WITHIN`), against six without it.
const LATE_BOOT_HOLD: std::time::Duration = std::time::Duration::from_secs(5);

/// As [`boot_embedded`], additionally supplying per-daemon `(NAME, VALUE)` credential/option
/// overrides (for example from `--env-file`) without mutating the process environment.
pub(super) async fn boot_embedded_with_vars(
    daemon: &Arc<Daemon>,
    mut config: cladefs_config::Config,
    extra_vars: Vec<(String, String)>,
) -> anyhow::Result<()> {
    // cladefs: BUGGIFY (board 17462): the daemon booting late, as a slow supervisor, image pull or
    // disk mount starts one host's process after its peers', so that a peer names it, and a
    // manager asks of it, before it serves: a migration to it answered `ENOTCONN` meanwhile.
    if bucket_cell::buggify!(0.5) {
        bucket_cell::buggify::hold(LATE_BOOT_HOLD).await;
    }
    // Allow an orchestrator (e.g. systemd drop-in or `--env-file`) to inject the placement
    // fencing token via `CLADEFSD_TOKEN` when `[daemon].token` is omitted from the static TOML file.
    if config.daemon.token.is_none() {
        let token_raw = extra_vars
            .iter()
            .rev()
            .find(|(k, v)| k == "CLADEFSD_TOKEN" && !v.is_empty())
            .map(|(_, v)| v.clone())
            // An unset token supplies no override.
            .or_else(|| node_local::env::var("CLADEFSD_TOKEN").ok().filter(|v| !v.is_empty()));
        if let Some(raw) = token_raw {
            let token: u64 = raw.parse().with_context(|| {
                format!("CLADEFSD_TOKEN must be a positive integer, got {raw:?}")
            })?;
            config.daemon.token = Some(token);
        }
    }
    config.validate_for_daemon().map_err(anyhow::Error::msg)?;

    // Install typed host configuration (home bucket URL, token, KMS & per-bucket overrides,
    // zstd level, bucket & pager worker thread counts) before opening any bucket or cell.
    daemon.host.configure_with_vars(&config, extra_vars).map_err(anyhow::Error::msg)?;
    // Once initialized, keep the first registration.
    let _ = daemon.stats_file.set(config.telemetry.stats_file.clone());
    // Once initialized, keep the first registration.
    let _ = daemon.peer_tls_dir.set(config.peers.tls_dir.clone());
    // Once initialized, keep the first registration.
    let _ = daemon.peer_insecure_disable_mtls.set(config.peers.insecure_disable_mtls);
    daemon.exports.configure(config.serve_9p.clone(), config.serve_nfs.clone());
    // Once initialized, keep the first registration.
    let _ = daemon.migration_idle.set(
        config.peers.migration_idle_secs.map(Duration::from_secs).unwrap_or(crate::migration::IDLE),
    );

    let socket = config.daemon.vm_socket.clone();
    cladefs_core::bucket::Host::from_host(&daemon.host).map_err(anyhow::Error::msg)?;

    // Apply all host-wide memory and upload settings BEFORE opening the bucket or starting any
    // background thread (e.g. the stats thread started by `daemon_bucket_on`) so nothing can
    // observe or lock default values before config is applied (board 5390).
    if let Some(secs) = config.bucket.upload_interval_secs {
        // Once initialized, keep the first registration.
        let _ = daemon.default_upload_interval.set(Duration::from_secs(secs));
    }
    // Once initialized, keep the first registration.
    let _ = daemon.inline_cleanup.set(config.bucket.inline_cleanup);
    if let Some(disk_private) = config.memory.disk_private_bytes {
        // Once initialized, keep the first registration.
        let _ = daemon.disk_private_bytes.set(disk_private.bytes());
    }
    // cladefs: a daemon given its memory governed within it as within a constant allowance, its
    // work's bounds scaled to it ([`crate::governor::FixedBudget`], board 17698).
    let fixed = config.memory.bytes.map(|memory| {
        crate::governor::FixedBudget::of(
            memory.bytes(),
            config.bucket.upload_memory.map(cladefs_config::ByteSize::bytes),
        )
    });
    let (memory, governed) = if let Some(budget) = fixed {
        cladefs_core::pages::configure_on(
            &daemon.host,
            cladefs_core::pages::Config::with_memory(budget.caches),
        )?;
        daemon.host.local().configure_pages(budget.pages());
        log::info!(
            "cladefsd: memory fixed: {} MiB of caches, uploads within {} MiB, {} MiB dirty",
            budget.caches >> 20,
            budget.uploads >> 20,
            budget.dirty >> 20,
        );
        (budget.caches, false)
    } else {
        anyhow::ensure!(!cfg!(madsim), "a simulated host is given its memory");
        let memory = crate::governor::memory_bytes().map_err(anyhow::Error::msg)?;
        cladefs_core::pages::configure_on(
            &daemon.host,
            cladefs_core::pages::Config::with_memory(memory),
        )?;
        (memory, true)
    };
    if let Some(upload_mem) = config.bucket.upload_memory {
        cladefs_core::bucket::set_upload_memory_on(&daemon.host, upload_mem.bytes())
            .map_err(anyhow::Error::msg)?;
    } else if let Some(budget) = fixed {
        cladefs_core::bucket::set_default_upload_memory_on(&daemon.host, budget.uploads);
    } else {
        // Clamp physical host RAM to cgroup v2 `memory.max` when governed so non-evictable upload
        // buffers stay proportional to the container/slice limit (board 17253).
        let effective_memory = if governed { crate::governor::limit(memory) } else { memory };
        cladefs_core::bucket::set_default_upload_memory_on(
            &daemon.host,
            local_cell::upload::default_upload_memory_for(effective_memory),
        );
    }

    // cladefs: load and validate the home bucket's storage-version ratchet (`formats`, doc-28)
    // and its bucket-registry KMS pin (board 15645) before opening disks, ephemeral state, peers,
    // or serving any cell so a host never writes a newer format than the bucket's gate or wraps
    // keys under a different KMS than the bucket recorded at format/add time.
    let home = load_home_bucket_metadata(daemon).await?;
    cladefs_core::bucket::initialize_kms_on(&daemon.host, home.entry.as_ref())
        .map_err(anyhow::Error::msg)?;
    // Its bucket KMS told the identity boot verified, so that the first key it unwraps, a fork's,
    // reads no identity object (board 16958); none of a formatting under way (review 1013).
    if let Some(identity) = home.identified {
        cladefs_core::bucket::identify_home_kms_on(&daemon.host, identity);
    }
    // The bucket checked to be this host's (its identity against its registry, its KMS pin), its
    // gates moved to `metadata.json`, and under `[bucket] ratchet = "latest"` ratcheted, before
    // this host writes anything else there (board 17383, review 1153).
    let warm_bucket = settle_home_gates(daemon, config.bucket.ratchet, &home).await?;
    // Start home bucket conditional-write probing and initial object-ID allocation concurrently
    // with local disk / cache / peer startup, then await completion before serving control or VM
    // RPCs so the first request pays none of this setup (board 16544).
    #[cfg(not(madsim))]
    let mut warm_task = warm_bucket.map(|bucket| start_bucket_warm(daemon, bucket));
    #[cfg(madsim)]
    let _ = warm_bucket;

    // cladefs: the host checked by its doctor, every limit and kernel feature at once, refusing
    // what running without would make wrong (board 14217), outside the simulation, whose hosts
    // share its process's.
    #[cfg(not(madsim))]
    crate::doctor::at_boot(crate::doctor::Needs {
        governed: config.memory.bytes.is_none(),
        floor: config.memory.floor.map(cladefs_config::ByteSize::bytes),
        vm_cgroup_delegated: config.memory.vm_cgroup_delegated.unwrap_or(false),
    })?;

    let enable_part_cache = config.disk.part_cache;
    let separate_part_cache = !config.disk.part_cache_dirs.is_empty();
    let disk_entries = config.disks.clone();
    let disk_defaults = config.disk.clone();
    let pool = Arc::new(
        crate::disks::DiskPool::open(
            daemon.host.bucket_host(),
            &disk_entries,
            &disk_defaults,
            enable_part_cache && !separate_part_cache,
        )
        .await
        .map_err(anyhow::Error::msg)?,
    );
    let cell_roots: Arc<[std::path::PathBuf]> = pool.cell_roots().into();
    // OnceLock: boot_embedded initializes roots once for this Daemon instance.
    let _ = daemon.roots.set(Ok(Some(cell_roots)));
    // OnceLock: boot_embedded initializes disk_pool once for this Daemon instance.
    let _ = daemon.disk_pool.set(Arc::clone(&pool));

    if enable_part_cache {
        let cache_dirs = if separate_part_cache {
            config.disk.part_cache_dirs.clone()
        } else {
            pool.part_cache_dirs()
        };
        let cache_cap = config.disk.cache_cap.map_or(u64::MAX, |b| b.bytes());
        crate::storage::open_part_cache_with(daemon, &cache_dirs, cache_cap, separate_part_cache)
            .await
            .map_err(anyhow::Error::msg)?;
    }

    crate::reads::configure_on(daemon, config.telemetry.read_traces_dir.as_deref())
        .map_err(anyhow::Error::msg)?;
    let disk_cfg = crate::disk::DiskConfig::from_toml(&config.disk);
    crate::disk::start_on(daemon, disk_cfg).map_err(anyhow::Error::msg)?;

    if let Some(dir) = &config.disk.ephemeral_journal {
        let ephemeral = cladefs_core::ephemeral_host::open_on(&daemon.host, dir).await?;
        let incarnation = ephemeral.incarnation();
        let numbers = tokio::select! {
            biased;
            _ = crate::drain::started(daemon) => {
                anyhow::bail!("draining during ephemeral incarnation check")
            }
            result = startup_meta_read(
                || bucket_cell::lifecycle::ephemeral_buckets(&*home.bucket),
                "listing ephemeral buckets",
            ) => result?,
        };
        for number in numbers {
            let key = bucket_cell::layout::decommissioned(number, incarnation);
            let dead = tokio::select! {
                biased;
                _ = crate::drain::started(daemon) => {
                    anyhow::bail!("draining during ephemeral incarnation check")
                }
                result = startup_meta_read(
                    || async {
                        bucket_cell::bucket::head(&*home.bucket, &key)
                            .await
                            .map_err(bucket_cell::Error::from)
                    },
                    "checking ephemeral incarnation decommission",
                ) => result?.is_some(),
            };
            anyhow::ensure!(
                !dead,
                "ephemeral host incarnation {incarnation:x} was decommissioned and must not be \
                 reused"
            );
        }
    }
    // Reap leftover `.staging-*` and unmade ephemeral directories AFTER `ephemeral_host::open_on`
    // loads this host's persisted incarnation so `remove_unmade_bucket_cell` retires crashed v11
    // ephemeral `<child>head` records under the matching incarnation (board 19197).
    let (reaped, pending_owned) = pool.reap_staging_with_pending(daemon.host.local()).await;
    let retired = crate::cells::reap_owned_staging(daemon, pending_owned).await;
    if reaped + retired > 0 {
        log::info!(
            "cladefsd: removed {} leftover staging cell directories ({retired} owned retired)",
            reaped + retired
        );
    }
    crate::migration::handover::recover_all_boot_staging(daemon, &pool)
        .await
        .context("recovering ephemeral handover staging directories on boot")?;

    // Initialize process-scoped NVMe Peer WAL scratch storage across all healthy managed disks
    // (`docs/design/peer-wal.md`): wipes `<disk>/peer-wal/` and mints a fresh random UUIDv7
    // incarnation on every startup.
    let peer_wal_store = if !pool.disks().is_empty() {
        let disks: Vec<local_cell::peer_wal::PeerWalDisk> = pool
            .disks()
            .iter()
            .map(|disk| {
                let root = disk.cells_dir.parent().unwrap_or(&disk.cells_dir).to_path_buf();
                local_cell::peer_wal::PeerWalDisk { root, host_disk: Arc::clone(&disk.host_disk) }
            })
            .collect();
        let store = local_cell::peer_wal::PeerWalStore::open(disks)
            .await
            .context("initializing process-scoped Peer WAL scratch store")?;
        log::info!(
            "cladefsd: initialized process-scoped Peer WAL store (incarnation {})",
            bucket_cell::layout::format_wal_uuid(store.incarnation()),
        );
        daemon.set_peer_wal_store(Arc::clone(&store));
        Some(store)
    } else {
        None
    };

    match fixed {
        Some(budget) => {
            crate::governor::start_fixed_on(daemon, budget).map_err(anyhow::Error::msg)?;
        }
        None => {
            let gov_cfg = crate::governor::MemoryGovernorConfig::from_toml(&config.memory);
            crate::governor::start_on(daemon, gov_cfg).map_err(anyhow::Error::msg)?;
        }
    }

    // Record this host's peer site and optional failure-domain zone before preparing peers or
    // events (even on standalone hosts with no `[peers].address` listener).
    let site = config.peers.site.clone().unwrap_or_default();
    // OnceLock: boot_embedded initializes peer_site once for this Daemon instance.
    let _ = daemon.peer_site.set(site);
    daemon.set_peer_zone(config.peers.zone.clone());

    // Prepare peer routing (`ask_peers_on`, `serving_peers_on`) BEFORE opening control or HTTP
    // listeners so `SetPeers` / `OpenCell` never race peer initialization and peer startup errors
    // fail before control is served, while deferring the peer accept loop until after the rest of
    // boot finishes (board 5390, review 469 #2966).
    let prepared_peers = match &config.peers.address {
        Some(address) => {
            let listening =
                listen(address).with_context(|| format!("serving peers at {address}"))?;
            Some(
                crate::peers::prepare_on(daemon, address, listening, &config.peers.peers)
                    .await
                    .map_err(anyhow::Error::msg)?,
            )
        }
        None => None,
    };

    // Ensure home bucket probing and object-ID allocation finished before advertising readiness or
    // serving the first control / VM RPC, propagating permanent probe/allocator failures (board
    // 16544, review 826 #4880). When `bucket.defer_warm = true` (for ephemeral containers), detach
    // the warm task so `control.sock` binds right after metadata load and overlaps probing with
    // the first `take`'s read/recovery RTTs; conditional writes still await `probed`.
    #[cfg(not(madsim))]
    if let Some(task) = warm_task.take() {
        if config.bucket.defer_warm {
            task.detach(daemon);
        } else {
            task.finish().await?;
        }
    }

    // Prepare the control tenants directory and bind HTTP, VM, and control listeners BEFORE
    // mounting FUSE or spawning any accept loop (review 884 #5194/#5195):
    // - If tenants dir creation or HTTP bind fails, nothing is published or mounted.
    // - VM socket is bound BEFORE control socket (board 16725), held in a `BoundSocket` guard
    //   whose `Drop` unlinks the socket while STILL holding its `.lock` flock so a concurrent
    //   restart can never have its socket removed (review 884 #5194).
    // - If FUSE mount fails, both `BoundSocket` guards and `http_prepared` drop and clean up
    //   synchronously without ever serving a request (review 884 #5195).
    let control_spec = match &config.daemon.control_socket {
        Some(control) => {
            let tenants = match &config.daemon.tenants_dir {
                Some(dir) => dir.clone(),
                None => control.with_file_name("tenants"),
            };
            host_fs::aio::create_dir_all_durably(&tenants)
                .await
                .with_context(|| format!("making {}", tenants.display()))?;
            Some((control.clone(), tenants))
        }
        None => None,
    };

    #[cfg(not(madsim))]
    let http_prepared = crate::http::prepare(&config.telemetry)?;

    // cladefs: under madsim, which has no Unix sockets, its guests connect in memory.
    #[cfg(madsim)]
    let socket: Option<std::path::PathBuf> = socket.and(None);
    #[cfg(not(madsim))]
    let bound_vm = match &socket {
        Some(socket) => Some(BoundSocket::bind(socket)?),
        None => None,
    };

    #[cfg(not(madsim))]
    let bound_control = match control_spec {
        Some((control, tenants)) => {
            let bound = BoundSocket::bind(&control)?;
            bound.listener().set_nonblocking(true)?;
            Some((bound, tenants))
        }
        None => None,
    };

    // cladefs: its disk cells' files (board 16153), its disks open, before VM processes connect;
    // a daemon that can't mount them, asked to, refuses to start.
    #[cfg(not(madsim))]
    if let Some(mountpoint) = config.fuse.mountpoint.clone() {
        let (mounting, fuse) = (Arc::clone(daemon), config.fuse.clone());
        crate::cells::blocking(move || mounting.mount_fuse(&fuse))
            .await
            .with_context(|| format!("mounting disk cells' files on {}", mountpoint.display()))?;
    }
    #[cfg(madsim)]
    anyhow::ensure!(config.fuse.mountpoint.is_none(), "a simulated host mounts no FUSE disk files");

    // Start accept loops and background tasks in order: VM socket -> HTTP -> peers -> events ->
    // control socket (so a caller polling the control socket only observes readiness after every
    // listener and background task is live, and any earlier failure still drops `bound_control`
    // under its lock). Prepare VM drain/stop handles BEFORE disarming `bound_vm` so a draining
    // daemon or stop-pipe failure still unlinks `bound_vm` under its lock (review 880 #5126,
    // review 884 #5194/#5195, review 895 #5251/#5252).
    let publish_rest = (|| -> anyhow::Result<()> {
        #[cfg(not(madsim))]
        if let Some(bound_vm) = bound_vm {
            let (stop, accepting) = daemon.prepare_vm_socket()?;
            daemon.serve_vm_socket_prepared(bound_vm.into_owned(), stop, accepting)?;
        }

        #[cfg(not(madsim))]
        crate::http::serve_prepared(daemon, http_prepared)?;

        // Start accepting peer RPCs and polling cluster events before answering control RPCs.
        if let Some(peers) = prepared_peers {
            peers.serve().map_err(anyhow::Error::msg)?;
        }

        crate::events::start_on(daemon, config.daemon.events_poll_ms.map(Duration::from_millis))?;

        if let Some(store) = peer_wal_store {
            crate::peer_wal::spawn_orphan_drainer(Arc::clone(daemon), store);
        }

        #[cfg(not(madsim))]
        if let Some((bound_control, tenants)) = bound_control {
            serve_control_owned(daemon, bound_control.into_owned(), tenants)?;
        }
        #[cfg(madsim)]
        if let Some((control, tenants)) = control_spec {
            serve_control(daemon, control.as_os_str(), tenants)?;
        }
        Ok(())
    })();

    if let Err(err) = publish_rest {
        // Startup already failed. Preserve its error after bounded teardown.
        let _ = daemon.drain(Duration::from_secs(5)).await;
        daemon.serving.send_replace(false);
        return Err(err);
    }

    // For socketless / madsim daemons, mark `serving` only after all fallible startup steps
    // succeed (review 880 #5126).
    if socket.is_none() {
        daemon.serving.send_replace(true);
    }
    Ok(())
}

/// Wall-clock cap for startup home-bucket formatting / warm-up (`format_for_host`, `probed`,
/// `warm_objectid`) so transient bucket write outages (503/Unavailable) never hang daemon startup
/// indefinitely while leaving enough room for concurrent GCS hosts pacing at 1 write/s
/// (review 826 #4878/#4880, board 16705).
const STARTUP_WARM_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded retry delays for startup home-bucket metadata GETs (`formats`, `identity`, `buckets`,
/// board 16705): rides out transient 503/Unavailable glitches and brief 500ms outages (8 attempts
/// over ~1.15s) while still failing fast (< 2s) on a permanently unreachable endpoint and
/// short-circuiting immediately on corrupt or refused metadata (review 826 #4878).
const STARTUP_META_RETRY_DELAYS: [Duration; 7] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(200),
    Duration::from_millis(200),
    Duration::from_millis(200),
    Duration::from_millis(200),
];

/// Steady-state retry interval under madsim once [`STARTUP_META_RETRY_DELAYS`] are exhausted, up
/// to [`STARTUP_WARM_TIMEOUT`] of virtual time (board 16741).
#[cfg(madsim)]
const STARTUP_META_MADSIM_STEP: Duration = Duration::from_millis(500);

/// Runs a single-shot startup home-bucket metadata read (`gates::get_once`, `identity::get_once`,
/// `identity::registry_once`), retrying only transient unreachable failures
/// (`bucket_cell::identity::unreached`) across [`STARTUP_META_RETRY_DELAYS`] (board 16705). Under
/// madsim, where simulated fault bursts and concurrent booting hosts can keep a bucket out of
/// reach past 1.15s of virtual time (board 16741), continues retrying up to [`STARTUP_WARM_TIMEOUT`]
/// of virtual time while still bounding permanently unreachable endpoints and short-circuiting
/// immediately on corrupt or refused metadata.
async fn startup_meta_read<T, F, Fut>(mut op: F, context: &'static str) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, bucket_cell::Error>>,
{
    let mut delays = STARTUP_META_RETRY_DELAYS.into_iter();
    #[cfg(madsim)]
    let deadline = tokio::time::Instant::now() + STARTUP_WARM_TIMEOUT;
    loop {
        #[cfg(madsim)]
        let attempt = {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow::anyhow!(
                    "{context}: timed out after {}s",
                    STARTUP_WARM_TIMEOUT.as_secs()
                ));
            }
            match tokio::time::timeout(remaining, op()).await {
                Ok(result) => result,
                Err(_) => {
                    return Err(anyhow::anyhow!(
                        "{context}: timed out after {}s",
                        STARTUP_WARM_TIMEOUT.as_secs()
                    ));
                }
            }
        };
        #[cfg(not(madsim))]
        let attempt = op().await;
        match attempt {
            Ok(value) => return Ok(value),
            Err(err) if bucket_cell::identity::unreached(&err) => {
                let delay = match delays.next() {
                    Some(delay) => Some(delay),
                    None => {
                        #[cfg(madsim)]
                        {
                            Some(STARTUP_META_MADSIM_STEP)
                        }
                        #[cfg(not(madsim))]
                        {
                            None
                        }
                    }
                };
                let Some(delay) = delay else {
                    return Err(anyhow::anyhow!("{context}: {err}"));
                };
                #[cfg(madsim)]
                let delay = {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(anyhow::anyhow!("{context}: {err}"));
                    }
                    delay.min(remaining)
                };
                tokio::time::sleep(delay).await;
            }
            Err(err) => return Err(anyhow::anyhow!("{context}: {err}")),
        }
    }
}

/// What a daemon's boot found of its home bucket ([`load_home_bucket_metadata`]).
struct HomeMetadata {
    /// It, installed as the daemon's.
    bucket: Arc<bucket_cell::object_bucket::ObjectBucket>,
    /// Its `buckets` registry entry, if formatted and recorded (boards 15645, 16544).
    entry: Option<bucket_cell::identity::Entry>,
    /// Its identity's ID, if its identity object was found and verified against `entry`: not of a
    /// formatting under way, whose entry's ID may yet change (`identity::follow`, review 1013).
    identified: Option<u64>,
    /// Its number and registry, verified: a cluster's bucket, ready for startup probe + object-ID
    /// warm-up (board 16544) and, under `[bucket] ratchet = "latest"`, spreading (board 17383).
    cluster: Option<(u16, bucket_cell::identity::Registry)>,
    /// Whether its gates are in `metadata.json` already (board 17383).
    moved: bool,
}

/// Loads and validates the home bucket's gates (doc-28), writing nothing but an empty bucket's,
/// formatted first (board 16149): a bucket not yet checked to be this host's is never moved or
/// ratcheted here ([`settle_home_gates`] does, once it is; board 17383, review 1153). Reads and
/// verifies its identity and registry (board 15645).
async fn load_home_bucket_metadata(daemon: &Arc<Daemon>) -> anyhow::Result<HomeMetadata> {
    let host_cfg = cladefs_core::bucket::Host::from_host(&daemon.host)
        .map_err(|err| anyhow::anyhow!("resolving home bucket config: {err}"))?;
    let home_bucket =
        cladefs_core::host_cell::open_home_bucket_handle_on(&daemon.host, &host_cfg.bucket)
            .map_err(|err| anyhow::anyhow!("opening home bucket for format gates: {err:#}"))?;
    let home_own = Arc::clone(&home_bucket);
    // Fetch `metadata.json`, `identity`, and `buckets` concurrently with bounded transient retries
    // so transient 503s and brief outages succeed while unreachable endpoints fail fast and corrupt
    // metadata short-circuits immediately (board 16544, review 826 #4878, board 16705). A bucket
    // with no `metadata.json` has its gates read where it keeps them, formatted if empty (board
    // 17383).
    let (moved, mut identity, mut registry) = futures::future::try_join3(
        startup_meta_read(
            || bucket_cell::gates::moved_once(&*home_own),
            "loading home bucket format gates",
        ),
        startup_meta_read(
            || bucket_cell::identity::get_once(&*home_own),
            "reading home bucket identity",
        ),
        startup_meta_read(
            || bucket_cell::identity::registry_once(&*home_own),
            "reading home bucket registry",
        ),
    )
    .await?;
    let probe = formats::Ratchet::current();
    let moved = match moved {
        Some(gates) => {
            probe
                .load(gates)
                .map_err(|err| anyhow::anyhow!("loading home bucket format gates: {err}"))?;
            true
        }
        None => {
            let moved = tokio::time::timeout(
                STARTUP_WARM_TIMEOUT,
                bucket_cell::gates::load_or_format_empty(&*home_own, &probe),
            )
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "loading home bucket format gates: timed out after {}s",
                    STARTUP_WARM_TIMEOUT.as_secs()
                )
            })?
            .map_err(|err| anyhow::anyhow!("loading home bucket format gates: {err}"))?;
            // A concurrent formatter may have written `formats`, `buckets`, and `identity` between
            // our preliminary reads and `format_for_host` completing: reconcile any missing metadata
            // before deciding there is no KMS pin (review 826 #4879).
            if identity.is_none() || registry.is_none() {
                let (id_after, reg_after) = futures::future::try_join(
                    async {
                        if identity.is_some() {
                            Ok(None)
                        } else {
                            startup_meta_read(
                                || bucket_cell::identity::get_once(&*home_own),
                                "reading home bucket identity",
                            )
                            .await
                        }
                    },
                    async {
                        if registry.is_some() {
                            Ok(None)
                        } else {
                            startup_meta_read(
                                || bucket_cell::identity::registry_once(&*home_own),
                                "reading home bucket registry",
                            )
                            .await
                        }
                    },
                )
                .await?;
                if identity.is_none() {
                    identity = id_after;
                }
                if registry.is_none() {
                    registry = reg_after;
                }
            }
            moved
        }
    };
    drop(home_own);
    let (home_bucket, _) = cladefs_core::host_cell::install_home_bucket_on(
        &daemon.host,
        &host_cfg.bucket,
        home_bucket,
        probe.snapshot(),
    )
    .map_err(|err| anyhow::anyhow!("loading home bucket format gates: {err}"))?;
    let home_bucket = crate::storage::install_daemon_bucket_on(daemon, home_bucket);

    // Check the home bucket's identity and registry entry for pinned KMS metadata (board 15645,
    // review 424 #2634): once an identity object exists, require a matching registry entry (both
    // number and random ID) rather than silently treating incomplete metadata as unformatted.
    // This build's formatting writes the registry before the identity (`identity::format`, board
    // 16149), so neither a crash nor a host formatting beside this boot leaves a root's identity
    // without its registry; a registry with no identity is a formatting's, under way or cut short,
    // whose KMS pin this host holds to as it would the identity's entry.
    //
    // Because the preliminary `identity` and `buckets` GETs ran concurrently, a 404 on `buckets`
    // followed by a completed concurrent format can yield `(Some(identity), None)`: re-read
    // `buckets` once after seeing `identity` before rejecting the bucket as incomplete (review
    // 826 #4879).
    let home_own = Arc::clone(&home_bucket);
    if identity.is_some() && registry.is_none() {
        registry = startup_meta_read(
            || bucket_cell::identity::registry_once(&*home_own),
            "reading home bucket registry",
        )
        .await?;
    }
    let bucket = Arc::clone(&home_bucket);
    let unclustered =
        |entry| HomeMetadata { bucket, entry, identified: None, cluster: None, moved };
    let identity = match (identity, &registry) {
        (Some(identity), _) => identity,
        (None, None) => return Ok(unclustered(None)),
        (None, Some(found)) => match bucket_cell::identity::formatting(found) {
            Some(entry) => return Ok(unclustered(Some(entry.clone()))),
            // A registry of more buckets than the root, read after the identity was found missing:
            // a formatting and an addition finished meanwhile (review 675 #4246). The identity read
            // again is verified against it below; still none is no bucket to boot on.
            None => startup_meta_read(
                || bucket_cell::identity::get_once(&*home_own),
                "reading home bucket identity",
            )
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "home bucket has a buckets registry of {} buckets but no identity object: \
                     refusing to boot with incomplete cluster metadata",
                    found.buckets.len()
                )
            })?,
        },
    };
    drop(home_own);
    let registry = registry.ok_or_else(|| {
        anyhow::anyhow!(
            "home bucket {} has an identity object ({}) but no buckets registry (`buckets`): \
             refusing to boot with incomplete bucket metadata; run `cladefsctl format-bucket` to \
             finish its formatting",
            identity.number,
            identity.id
        )
    })?;
    let entry = registry.bucket(identity.number).ok_or_else(|| {
        anyhow::anyhow!(
            "home bucket {} has an identity object ({}) missing from its buckets registry",
            identity.number,
            identity.id
        )
    })?;
    bucket_cell::identity::verified(entry, Some(identity)).map_err(|err| {
        anyhow::anyhow!(
            "home bucket {} identity does not match its registry entry: {err}",
            identity.number
        )
    })?;
    Ok(HomeMetadata {
        bucket: home_bucket,
        entry: Some(entry.clone()),
        identified: Some(identity.id),
        cluster: Some((identity.number, registry)),
        moved,
    })
}

/// Settles the home bucket's gates once the boot checked the bucket is this host's (board 17383,
/// review 1153), before the daemon writes anything else to it: moved to `metadata.json` if
/// [`load_home_bucket_metadata`] found them elsewhere, ratcheted to this build's latest under
/// `ratchet` [`Latest`](cladefs_config::RatchetPolicy::Latest), then installed into the host's
/// ratchet and seeded into its object-ID cache so that startup warm-up and the first RPC never
/// re-read its gates, identity or registry (board 16544). Returns the bucket to warm up: one
/// carrying validated gates, identity and registry, so that boot never writes `probes/` or
/// `objectids/` into an unformatted bucket (board 15702).
async fn settle_home_gates(
    daemon: &Arc<Daemon>,
    ratchet: cladefs_config::RatchetPolicy,
    home: &HomeMetadata,
) -> anyhow::Result<Option<Arc<bucket_cell::object_bucket::ObjectBucket>>> {
    use cladefs_config::RatchetPolicy::{Latest, Manual};
    let host_cfg = cladefs_core::bucket::Host::from_host(&daemon.host)
        .map_err(|err| anyhow::anyhow!("resolving home bucket config: {err}"))?;
    let bucket = Arc::clone(&home.bucket);
    let held = bucket_cell::Bucket::ratchet(&*bucket).snapshot();
    let gates = match ratchet {
        Manual if home.moved => {
            held.check_writable()
                .map_err(|err| anyhow::anyhow!("home bucket format gates: {err}"))?;
            held
        }
        Latest if home.moved && held == formats::Gates::current() => held,
        Manual => {
            // Check the write floor BEFORE moving `formats` -> `metadata.json` so a bucket below
            // the floor is refused untouched (board 18791).
            held.check_writable()
                .map_err(|err| anyhow::anyhow!("home bucket format gates: {err}"))?;
            let moved = tokio::time::timeout(
                STARTUP_WARM_TIMEOUT,
                bucket_cell::gates::ensure_formatted(&*bucket),
            )
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "moving home bucket format gates to metadata.json: timed out after {}s",
                    STARTUP_WARM_TIMEOUT.as_secs()
                )
            })?
            .map_err(|err| {
                anyhow::anyhow!("moving home bucket format gates to metadata.json: {err}")
            })?;
            moved
                .check_writable()
                .map_err(|err| anyhow::anyhow!("home bucket format gates: {err}"))?;
            moved
        }
        Latest => {
            let ratcheted = ratchet_to_latest(&bucket).await?;
            ratcheted
                .check_writable()
                .map_err(|err| anyhow::anyhow!("home bucket format gates: {err}"))?;
            ratcheted
        }
    };
    let (bucket, gates) = cladefs_core::host_cell::install_home_bucket_on(
        &daemon.host,
        &host_cfg.bucket,
        bucket,
        gates,
    )
    .map_err(|err| anyhow::anyhow!("loading home bucket format gates: {err}"))?;
    log::info!(
        "cladefsd: loaded home bucket format gates (storage={}, fxfs={})",
        gates.storage,
        gates.removed_fxfs
    );
    let Some((number, _)) = &home.cluster else { return Ok(None) };
    bucket.seed_objectid_metadata(*number, gates.storage);
    Ok(Some(bucket))
}

/// `[bucket] ratchet = "latest"` (board 17383): ratchets the home bucket `home`'s gates to this
/// build's latest. An empty bucket's gates are written, a supported `formats`-only bucket moved to
/// `metadata.json`; gates another host's boot or `cladefsctl ratchet` moves meanwhile are ratcheted
/// from what they wrote (CAS), never lowered. Refuses pre-ratchet or storage < 6 buckets. Returns
/// them.
async fn ratchet_to_latest(
    home: &bucket_cell::object_bucket::ObjectBucket,
) -> anyhow::Result<formats::Gates> {
    let ratcheted = tokio::time::timeout(
        STARTUP_WARM_TIMEOUT,
        bucket_cell::gates::ratchet(
            home,
            Some(formats::gates::CURRENT_STORAGE),
            Some(formats::gates::CURRENT_REMOVED_FXFS),
        ),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "ratcheting home bucket format gates to this build's latest: timed out after {}s",
            STARTUP_WARM_TIMEOUT.as_secs()
        )
    })?
    .map_err(|err| {
        anyhow::anyhow!("ratcheting home bucket format gates to this build's latest: {err}")
    })?;
    if ratcheted.to != ratcheted.from {
        log::info!(
            "cladefsd: ratcheted home bucket format gates from storage {} to {} \
             ([bucket] ratchet = \"latest\"); hosts on builds older than this one now refuse it",
            ratcheted.from.storage,
            ratcheted.to.storage
        );
    }
    Ok(ratcheted.to)
}

/// Handle to the startup home-bucket warm-up task (`probed` + `warm_objectid`), cancelling it on
/// drop if `boot_embedded` returns early with an error before serving (board 16544).
#[cfg(not(madsim))]
struct BucketWarmTask {
    cancel: Option<tokio::sync::oneshot::Sender<bool>>,
    handle: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

#[cfg(not(madsim))]
impl BucketWarmTask {
    async fn finish(mut self) -> anyhow::Result<()> {
        let result = match self.handle.take() {
            Some(handle) => match handle.await {
                Ok(res) => res,
                Err(err) if err.is_cancelled() => Ok(()),
                Err(err) => Err(anyhow::anyhow!("home bucket warm-up task panicked: {err}")),
            },
            None => Ok(()),
        };
        // Dropping the cancellation sender disarms it.
        let _ = self.cancel.take();
        result
    }

    /// Detaches the warm-up task so it continues running in the background while `control.sock`
    /// serves immediately (`[bucket] defer_warm = true`). Still tracked by `daemon.cleanup_work`
    /// and cancelled on `daemon.draining`.
    fn detach(mut self, daemon: &Arc<Daemon>) {
        if let Some(cancel) = self.cancel.take() {
            // The worker may already have stopped.
            let _ = cancel.send(false);
        }
        if let Some(handle) = self.handle.take() {
            let work = daemon.cleanup_work.track();
            drop(daemon.spawn(async move {
                let _work = work;
                match handle.await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        log::warn!("cladefsd: deferred home bucket warm-up failed: {err:#}");
                    }
                    Err(err) if err.is_cancelled() => {}
                    Err(err) => {
                        log::warn!("cladefsd: deferred home bucket warm-up panicked: {err}");
                    }
                }
            }));
        }
    }
}

#[cfg(not(madsim))]
impl Drop for BucketWarmTask {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            // The worker may already have stopped.
            let _ = cancel.send(true);
        }
    }
}

/// Starts home bucket conditional-write probing and initial object-ID block allocation
/// concurrently during daemon boot so it overlaps with local disk/cache setup and finishes before
/// the daemon accepts its first RPC (boards 15702, 16544). Bounded by [`STARTUP_WARM_TIMEOUT`] so
/// transient write outages defer warm-up instead of hanging startup, while permanent probe or
/// allocator failures propagate to abort boot (review 826 #4880).
#[cfg(not(madsim))]
fn start_bucket_warm(
    daemon: &Arc<Daemon>,
    bucket: Arc<bucket_cell::object_bucket::ObjectBucket>,
) -> BucketWarmTask {
    let mut draining = daemon.draining.subscribe();
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<bool>();
    if *draining.borrow() {
        return BucketWarmTask { cancel: None, handle: None };
    }
    let work = daemon.cleanup_work.track();
    let daemon_for_del = Arc::clone(daemon);
    let handle = daemon.spawn(async move {
        let _work = work;
        let cancelled = async move {
            match cancel_rx.await {
                Ok(true) => {}
                // Only an explicit true cancels warm-up.
                Ok(false) | Err(_) => std::future::pending::<()>().await,
            }
        };
        let warm = async {
            let probe_fut = async {
                let probe_key = bucket
                    .probed_defer_delete(node_local::sim_random_u64().unwrap_or_else(rand::random))
                    .await
                    .map_err(|err| {
                        anyhow::anyhow!("home bucket conditional-write probe failed: {err}")
                    })?;
                if let Some(key) = probe_key {
                    let del_bucket = Arc::clone(&bucket);
                    let del_work = daemon_for_del.cleanup_work.track();
                    drop(daemon_for_del.spawn(async move {
                        let _work = del_work;
                        // Best-effort cleanup off the boot critical path; `cladefs-gc` reaps
                        // leftover probe objects if this process exits first (board 14544, 16876).
                        let _ = bucket_cell::Bucket::delete(&*del_bucket, &key).await;
                    }));
                }
                Ok(())
            };
            let ids_fut = async {
                match bucket.warm_objectid().await {
                    Ok(()) => Ok(()),
                    Err(err) if bucket_cell::identity::unreached(&err) => {
                        log::warn!(
                            "cladefsd: startup objectid warm-up deferred (bucket unreachable): \
                             {err}"
                        );
                        Ok(())
                    }
                    Err(err) => Err(anyhow::anyhow!("home bucket object-ID warm-up failed: {err}")),
                }
            };
            // Use `try_join` inside the timeout so a permanent probe or allocator failure
            // short-circuits immediately instead of being masked if the sibling arm keeps
            // retrying `Unavailable` until `STARTUP_WARM_TIMEOUT` expires (review 834 #4913).
            match tokio::time::timeout(
                STARTUP_WARM_TIMEOUT,
                futures::future::try_join(probe_fut, ids_fut),
            )
            .await
            {
                Ok(Ok(((), ()))) => Ok(()),
                Ok(Err(err)) => Err(err),
                // Startup prefetch only. An incomplete warm-up leaves normal loading to the RPC.
                Err(_) => {
                    log::warn!(
                        "cladefsd: startup home bucket warm-up timed out after {}s; deferring to \
                         first RPC",
                        STARTUP_WARM_TIMEOUT.as_secs()
                    );
                    Ok(())
                }
            }
        };
        tokio::select! {
            biased;
            _ = draining.wait_for(|&d| d) => Ok(()),
            _ = cancelled => Ok(()),
            res = warm => res,
        }
    });
    BucketWarmTask { cancel: Some(cancel_tx), handle: Some(handle) }
}

/// Best-effort home-bucket warm-up for embedded/test daemons that serve the control API directly
/// without calling `boot_embedded` (board 16544): uses single-shot reads of `formats`, `identity`,
/// and `buckets` concurrently; if the home bucket is already formatted and reachable, installs
/// its gates monotonically, seeds routing/allocator metadata, and awaits `probed()` +
/// `warm_objectid()` concurrently within [`STARTUP_WARM_TIMEOUT`] before the daemon serves its
/// first RPC. Leaves empty, pre-ratchet, or unreachable buckets untouched (review 826 #4880/#4881).
#[cfg(not(madsim))]
pub(crate) async fn warm_home_bucket_if_formatted(daemon: &Arc<Daemon>) {
    let Ok(host_cfg) = cladefs_core::bucket::Host::from_host(&daemon.host) else {
        return;
    };
    let Ok(home_bucket) =
        cladefs_core::host_cell::open_home_bucket_handle_on(&daemon.host, &host_cfg.bucket)
    else {
        return;
    };
    if home_bucket.is_warm()
        && cladefs_core::host_cell::has_loaded_gates_on(&daemon.host, &host_cfg.bucket)
    {
        crate::storage::install_daemon_bucket_on(daemon, home_bucket);
        return;
    }
    if tokio::time::timeout(STARTUP_WARM_TIMEOUT, async {
        let probe = formats::Ratchet::current();
        let (formats_res, identity_res, registry_res) = futures::future::join3(
            bucket_cell::gates::load_once_or_empty(&*home_bucket, &probe),
            bucket_cell::identity::get_once(&*home_bucket),
            bucket_cell::identity::registry_once(&*home_bucket),
        )
        .await;
        let (Ok(Some(gates)), Ok(Some(identity)), Ok(mut registry)) =
            (formats_res, identity_res, registry_res)
        else {
            return;
        };
        if gates.check_writable().is_err() {
            return;
        }
        if registry.is_none() {
            let Ok(loaded) = bucket_cell::identity::registry_once(&*home_bucket).await else {
                return;
            };
            registry = loaded;
        }
        let Some(registry) = registry else {
            return;
        };
        let Some(entry) = registry.bucket(identity.number) else {
            return;
        };
        if bucket_cell::identity::verified(entry, Some(identity)).is_err() {
            return;
        }
        let Ok((home_bucket, effective_gates)) = cladefs_core::host_cell::install_home_bucket_on(
            &daemon.host,
            &host_cfg.bucket,
            home_bucket,
            gates,
        ) else {
            return;
        };
        let home_bucket = crate::storage::install_daemon_bucket_on(daemon, home_bucket);
        home_bucket.seed_objectid_metadata(identity.number, effective_gates.storage);
        let (probed, ids) = futures::future::join(
            home_bucket
                .probed_defer_delete(node_local::sim_random_u64().unwrap_or_else(rand::random)),
            home_bucket.warm_objectid(),
        )
        .await;
        match probed {
            Ok(Some(key)) => {
                let del_bucket = Arc::clone(&home_bucket);
                let del_work = daemon.cleanup_work.track();
                drop(daemon.spawn(async move {
                    let _work = del_work;
                    // Best-effort cleanup off the boot critical path; `cladefs-gc` reaps leftover
                    // probe objects if this process exits first (board 14544, board 16876).
                    let _ = bucket_cell::Bucket::delete(&*del_bucket, &key).await;
                }));
            }
            Ok(None) => {}
            Err(err) => {
                log::warn!("cladefsd: home bucket probe warm-up failed: {err}");
            }
        }
        if let Err(err) = ids {
            log::warn!("cladefsd: home bucket objectid warm-up failed: {err}");
        }
    })
    .await
    .is_err()
    {
        log::warn!(
            "cladefsd: home bucket warm-up timed out after {}s; deferring to first RPC",
            STARTUP_WARM_TIMEOUT.as_secs()
        );
    }
}

/// cladefs: what serves at `address`: a TCP listener bound there; under madsim, the address itself,
/// on the simulated network, which its server binds.
fn listen(address: &str) -> anyhow::Result<crate::peers::Listening> {
    #[cfg(not(madsim))]
    return Ok(std::net::TcpListener::bind(address)?);
    #[cfg(madsim)]
    return Ok(address.parse()?);
}

/// RAII guard for a daemon socket bound during [`boot_embedded`] before its accept loop starts:
/// if a later boot step fails before [`Self::into_owned`] hands ownership to the listener task,
/// `Drop` verifies the path still refers to the pinned `(dev, ino)` and unlinks `path` while STILL
/// holding `OwnedListener._lock` before closing the listener and releasing the sidecar `.lock`
/// flock (review 884 #5194, review 895 #5250).
#[cfg(not(madsim))]
struct BoundSocket {
    path: std::path::PathBuf,
    bound: Option<crate::OwnedListener>,
}

#[cfg(not(madsim))]
impl BoundSocket {
    fn bind(path: &std::path::Path) -> anyhow::Result<Self> {
        let bound = crate::bind_daemon_socket(path)
            .with_context(|| format!("listening at {}", path.display()))?;
        Ok(Self { path: path.to_owned(), bound: Some(bound) })
    }

    fn listener(&self) -> &std::os::unix::net::UnixListener {
        &self.bound.as_ref().expect("BoundSocket consumed once").listener
    }

    fn into_owned(mut self) -> crate::OwnedListener {
        self.bound.take().expect("BoundSocket consumed once")
    }
}

#[cfg(not(madsim))]
impl Drop for BoundSocket {
    fn drop(&mut self) {
        if let Some(bound) = self.bound.take() {
            // Real host Unix domain socket cleanup sits outside the simulation.
            use std::os::unix::fs::MetadataExt as _;
            match std::fs::symlink_metadata(&self.path) {
                Ok(meta) if (meta.dev(), meta.ino()) == bound.dev_ino => {
                    // Real host Unix domain socket unlink sits outside the simulation.
                    if let Err(err) = std::fs::remove_file(&self.path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        log::warn!(
                            "cladefsd: removing bound socket {}: {err}",
                            self.path.display()
                        );
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    log::warn!(
                        "cladefsd: inspecting bound socket {} during rollback: {err}",
                        self.path.display()
                    );
                }
            }
            drop(bound);
        }
    }
}

/// cladefs: serves `daemon`'s control API on a pre-bound [`crate::OwnedListener`], its tenants'
/// sockets in `tenants`, as a supervised task on `daemon`'s consolidated runtime.
#[cfg(not(madsim))]
fn serve_control_owned(
    daemon: &Arc<Daemon>,
    control: crate::OwnedListener,
    tenants: std::path::PathBuf,
) -> anyhow::Result<()> {
    // Own `control` BEFORE `_listener_guard` in field drop order so the UnixListener and `.lock`
    // flock ALWAYS drop before releasing `control_listener_work` (board 16769, review 928 #5386).
    struct GuardedControl {
        control: crate::OwnedListener,
        _listener_guard: crate::drain::Doing,
    }
    let Some((listener_guard, control)) = daemon.control_listener_work.begin_with(daemon, control)
    else {
        anyhow::bail!("daemon is draining");
    };
    let guarded = GuardedControl { control, _listener_guard: listener_guard };
    let serving = Arc::clone(daemon);
    crate::run::service(daemon, "cladefsd ctl", move || async move {
        let GuardedControl { control, _listener_guard } = guarded;
        let crate::OwnedListener { listener, _lock, .. } = control;
        let res = crate::control::serve_control_async(serving, listener, tenants).await;
        drop(_lock);
        drop(_listener_guard);
        if let Err(err) = res {
            log::error!("cladefsd: serving the control API: {err}");
            std::process::exit(1);
        }
    })?;
    Ok(())
}

/// cladefs: serves `daemon`'s control API at `control`, its tenants' sockets in `tenants`, on the
/// simulated node's runtime under `madsim`.
#[cfg(madsim)]
fn serve_control(
    daemon: &Arc<Daemon>,
    control: &std::ffi::OsStr,
    tenants: std::path::PathBuf,
) -> anyhow::Result<()> {
    let address = control
        .to_str()
        .context("daemon.control_socket must be an address under madsim")?
        .parse()?;
    let serving = Arc::clone(daemon);
    drop(tokio::spawn(async move {
        if let Err(err) = crate::control::serve_control_on(serving, address, tenants).await {
            log::error!("cladefsd: serving the control API: {err}");
            // As the process exits outside the simulation: its node dies and its supervisor
            // restarts it via `node_local::restart` after backoff (board 14567, board 16201,
            // review 698 #4339). Logging alone left a simulated daemon running on with no
            // control API, every call to it refused.
            node_local::exit_and_restart();
            std::future::pending::<()>().await;
        }
    }));
    Ok(())
}
