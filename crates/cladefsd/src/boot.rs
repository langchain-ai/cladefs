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
    mut config: cladefs_config::Config,
) -> anyhow::Result<()> {
    // Allow an orchestrator (e.g. systemd drop-in) to inject the placement fencing token via
    // `CLADEFSD_TOKEN` when `[daemon].token` is omitted from the static TOML file.
    if config.daemon.token.is_none()
        && let Ok(raw) = node_local::env::var("CLADEFSD_TOKEN")
        && !raw.is_empty()
    {
        let token: u64 = raw
            .parse()
            .with_context(|| format!("CLADEFSD_TOKEN must be a positive integer, got {raw:?}"))?;
        config.daemon.token = Some(token);
    }
    config.validate_for_daemon().map_err(anyhow::Error::msg)?;

    // Install typed host configuration (home bucket URL, token, KMS & per-bucket overrides,
    // zstd level, bucket & pager worker thread counts) before opening any bucket or cell.
    daemon.host.configure(&config).map_err(anyhow::Error::msg)?;
    let _ = daemon.stats_file.set(config.telemetry.stats_file.clone());
    let _ = daemon.peer_tls_dir.set(config.peers.tls_dir.clone());
    let _ = daemon.peer_insecure_disable_mtls.set(config.peers.insecure_disable_mtls);
    daemon.exports.configure(config.serve_9p.clone(), config.serve_nfs.clone());
    let _ = daemon.migration_idle.set(
        config.peers.migration_idle_secs.map(Duration::from_secs).unwrap_or(crate::migration::IDLE),
    );

    let socket = config.daemon.vm_socket.clone();
    let _ = cladefs_core::bucket::Host::from_host(&daemon.host).map_err(anyhow::Error::msg)?;

    // Apply all host-wide memory and upload settings BEFORE opening the bucket or starting any
    // background thread (e.g. the stats thread started by `daemon_bucket_on`) so nothing can
    // observe or lock default values before config is applied (board 5390).
    if let Some(upload_mem) = config.bucket.upload_memory {
        cladefs_core::bucket::set_upload_memory_on(&daemon.host, upload_mem.bytes())
            .map_err(anyhow::Error::msg)?;
    }
    if let Some(secs) = config.bucket.upload_interval_secs {
        let _ = daemon.default_upload_interval.set(Duration::from_secs(secs));
    }
    if let Some(disk_private) = config.memory.disk_private_bytes {
        let _ = daemon.disk_private_bytes.set(disk_private.bytes());
    }
    let governed = if let Some(memory) = config.memory.bytes {
        cladefs_core::pages::configure_on(
            &daemon.host,
            cladefs_core::pages::Config::with_memory(memory.bytes()),
        )?;
        false
    } else {
        anyhow::ensure!(!cfg!(madsim), "a simulated host is given its memory");
        let memory = crate::governor::memory_bytes().map_err(anyhow::Error::msg)?;
        cladefs_core::pages::configure_on(
            &daemon.host,
            cladefs_core::pages::Config::with_memory(memory),
        )?;
        true
    };

    // cladefs: load and validate the home bucket's storage-version ratchet (`formats`, doc-28)
    // and its bucket-registry KMS pin (board 15645) before opening disks, ephemeral state, peers,
    // or serving any cell so a host never writes a newer format than the bucket's gate or wraps
    // keys under a different KMS than the bucket recorded at format/add time.
    let (home_entry, warm_bucket, identified) = load_home_bucket_metadata(daemon).await?;
    // Start home bucket conditional-write probing and initial object-ID allocation concurrently
    // with local disk / cache / peer startup, then await completion before serving control or VM
    // RPCs so the first request pays none of this setup (board 16544).
    #[cfg(not(madsim))]
    let mut warm_task = warm_bucket.map(|bucket| start_bucket_warm(daemon, bucket));
    #[cfg(madsim)]
    let _ = warm_bucket;
    cladefs_core::bucket::initialize_kms_on(&daemon.host, home_entry.as_ref())
        .map_err(anyhow::Error::msg)?;
    // Its bucket KMS told the identity boot verified, so that the first key it unwraps, a fork's,
    // reads no identity object (board 16958); none of a formatting under way (review 1013).
    if let Some(identity) = identified {
        cladefs_core::bucket::identify_home_kms_on(&daemon.host, identity);
    }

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
    let disk_entries = config.disks.clone();
    let disk_defaults = config.disk.clone();
    let pool = Arc::new(
        host_fs::blocking_async(|| {
            crate::disks::DiskPool::open(
                daemon.host.bucket_host(),
                &disk_entries,
                &disk_defaults,
                enable_part_cache,
            )
        })
        .await
        .map_err(anyhow::Error::msg)?,
    );
    let (reaped, pending_owned) =
        host_fs::blocking_async(|| pool.reap_staging_with_pending(daemon.host.local())).await;
    let retired = crate::cells::reap_owned_staging(daemon, pending_owned).await;
    if reaped + retired > 0 {
        log::info!(
            "cladefsd: removed {} leftover staging cell directories ({retired} owned retired)",
            reaped + retired
        );
    }
    let cell_roots: Arc<[std::path::PathBuf]> = pool.cell_roots().into();
    // OnceLock: boot_embedded initializes roots once for this Daemon instance.
    let _ = daemon.roots.set(Ok(Some(cell_roots)));
    // OnceLock: boot_embedded initializes disk_pool once for this Daemon instance.
    let _ = daemon.disk_pool.set(Arc::clone(&pool));

    if enable_part_cache {
        let cache_dirs = pool.part_cache_dirs();
        let cache_cap = config.disk.cache_cap.map_or(u64::MAX, |b| b.bytes());
        host_fs::blocking_async(|| {
            crate::storage::open_part_cache_with(daemon, &cache_dirs, cache_cap)
        })
        .await
        .map_err(anyhow::Error::msg)?;
    }

    crate::reads::configure_on(daemon, config.telemetry.read_traces_dir.as_deref())
        .map_err(anyhow::Error::msg)?;
    let disk_cfg = crate::disk::DiskConfig::from_toml(&config.disk);
    crate::disk::start_on(daemon, disk_cfg).map_err(anyhow::Error::msg)?;

    if let Some(dir) = &config.disk.ephemeral_journal {
        let ephemeral = cladefs_core::ephemeral_host::open_on(&daemon.host, dir).await?;
        let let_go = crate::migration::let_go_handed_over_on(daemon, &ephemeral).await?;
        log::info!("cladefsd: let go of {let_go} ephemeral cells handed over");
        let retired = ephemeral.retire_stale().await?;
        log::info!("cladefsd: retired {retired} references of ephemeral cells held no more");
    }

    let opened_wal = if let Some(dir) = &config.wal.dir {
        let mut opts = local_cell::posix_wal::WalOptions::default();
        if let Some(bytes) = config.wal.segment_bytes {
            opts.segment_bytes = bytes.bytes();
        }
        if let Some(prealloc) = config.wal.preallocate_segments {
            opts.preallocate_segments = prealloc;
        }
        if let Some(max_bytes) = config.wal.max_bytes {
            opts.max_bytes = Some(max_bytes.bytes());
        }
        let wal = local_cell::posix_wal::PosixWal::open(dir, opts)
            .await
            .with_context(|| format!("opening POSIX WAL at {}", dir.display()))?;
        let recovered = wal.recovered_cells().len();
        log::info!(
            "cladefsd: opened POSIX WAL {} at {} ({recovered} cell(s) with recovered entries)",
            bucket_cell::layout::format_wal_uuid(wal.id()),
            dir.display()
        );
        {
            let daemon = Arc::clone(daemon);
            let wal = Arc::clone(&wal);
            let dir = dir.clone();
            host_fs::blocking_async(move || daemon.set_wal(wal, &dir)).await;
        }
        Some(wal)
    } else {
        None
    };

    if governed {
        let gov_cfg = crate::governor::MemoryGovernorConfig::from_toml(&config.memory);
        crate::governor::start_on(daemon, gov_cfg).map_err(anyhow::Error::msg)?;
    }

    // Record this host's peer site before preparing peers, CAS, or events (even on standalone
    // hosts with no `[peers].address` listener).
    let site = config.peers.site.clone().unwrap_or_default();
    // OnceLock: boot_embedded initializes peer_site once for this Daemon instance.
    let _ = daemon.peer_site.set(site);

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

    // cladefs: the CAS (board 15894), after peers are prepared, whose region and addresses its
    // calls of peers name, and before the control API serves its calls.
    crate::cas::start_on(daemon, &config).await.map_err(anyhow::Error::msg)?;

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

    // Resume any bucket-backed cell deletions whose durable `delete.bucket` + `store.deleted`
    // tombstone survived a daemon crash before `FINAL` landed in the bucket (board 16430).
    crate::cells::resume_tombstoned_deletions(daemon).await?;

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
            host_fs::blocking_async(|| host_fs::create_dir_all_durably(&tenants))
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

        // Drain any cells recovered from an attached POSIX WAL (`[wal].dir`) in the background
        // once all fallible startup steps (warm-up, socket bind, FUSE mount) have succeeded, so
        // reattached PVCs clear `<C>head.wal = None` promptly even if no VM opens those cells on
        // this host (board 16717).
        if let Some(wal) = opened_wal {
            crate::cells::spawn_wal_drainer(daemon, wal);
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

/// Loads and validates the home bucket's `formats` ratchet (doc-28), writing it first in an empty
/// bucket (board 16149), and returns its `buckets` registry entry (if formatted and recorded) plus
/// the validated bucket handle when ready for startup probe + object-ID warm-up (boards 15645,
/// 16544), and the bucket's identity, if its identity object was found and verified against that
/// entry: not of a formatting under way, whose entry's ID may yet change (`identity::follow`,
/// review 1013).
async fn load_home_bucket_metadata(
    daemon: &Arc<Daemon>,
) -> anyhow::Result<(
    Option<bucket_cell::identity::Entry>,
    Option<Arc<bucket_cell::object_bucket::RoutedBucket>>,
    Option<u64>,
)> {
    let host_cfg = cladefs_core::bucket::Host::from_host(&daemon.host)
        .map_err(|err| anyhow::anyhow!("resolving home bucket config: {err}"))?;
    let home_bucket =
        cladefs_core::host_cell::open_home_bucket_handle_on(&daemon.host, &host_cfg.bucket)
            .map_err(|err| anyhow::anyhow!("opening home bucket for format gates: {err:#}"))?;
    let home_own = home_bucket.own();
    // Fetch `formats`, `identity`, and `buckets` concurrently with bounded transient retries so
    // transient 503s and brief outages succeed while unreachable endpoints fail fast and corrupt
    // metadata short-circuits immediately (board 16544, review 826 #4878, board 16705).
    let (formats_found, mut identity, mut registry) = futures::future::try_join3(
        startup_meta_read(
            || bucket_cell::gates::get_once(&*home_own),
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
    let found = match formats_found {
        Some(gates) => {
            probe
                .load(gates)
                .map_err(|err| anyhow::anyhow!("loading home bucket format gates: {err}"))?;
            Some(gates)
        }
        None => {
            let formatted = tokio::time::timeout(
                STARTUP_WARM_TIMEOUT,
                bucket_cell::gates::format_for_host(&*home_own, &probe),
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
            formatted
        }
    };
    drop(home_own);
    let (home_bucket, gates) = cladefs_core::host_cell::install_home_bucket_on(
        &daemon.host,
        &host_cfg.bucket,
        home_bucket,
        probe.snapshot(),
    )
    .map_err(|err| anyhow::anyhow!("loading home bucket format gates: {err}"))?;
    let home_bucket = crate::storage::install_daemon_bucket_on(daemon, home_bucket);
    if found.is_some() {
        log::info!(
            "cladefsd: loaded home bucket format gates (storage={}, fxfs={})",
            gates.storage,
            gates.removed_fxfs
        );
    } else {
        log::warn!(
            "cladefsd: home bucket has no `formats` object; pinning format gates to pre-ratchet \
             defaults (storage={}, fxfs={}); run `cladefsctl ratchet URL` once all nodes are \
             upgraded",
            gates.storage,
            gates.removed_fxfs
        );
    }
    let has_formats = found.is_some();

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
    let home_own = home_bucket.own();
    if identity.is_some() && registry.is_none() {
        registry = startup_meta_read(
            || bucket_cell::identity::registry_once(&*home_own),
            "reading home bucket registry",
        )
        .await?;
    }
    let identity = match (identity, &registry) {
        (Some(identity), _) => identity,
        (None, None) => return Ok((None, None, None)),
        (None, Some(found)) => match bucket_cell::identity::formatting(found) {
            Some(entry) => return Ok((Some(entry.clone()), None, None)),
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
        // An older build's formatting, or an addition, cut short: its operator finishes it.
        let finish = if identity.number == bucket_cell::identity::ROOT {
            "run `cladefsctl format-bucket` to finish its formatting"
        } else {
            "run `cladefsctl add-bucket` from the root bucket again to finish its addition"
        };
        anyhow::anyhow!(
            "home bucket {} has an identity object ({}) but no buckets registry (`buckets`): \
             refusing to boot with incomplete cluster metadata; {finish}",
            identity.number,
            identity.id
        )
    })?;
    let entry = registry.bucket(identity.number).ok_or_else(|| {
        anyhow::anyhow!(
            "home bucket {} has an identity object ({}) missing from its buckets registry: \
             finish `cladefsctl add-bucket` before booting",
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
    // Seed the validated home bucket number and storage gate into the routing and object-ID
    // caches so startup warm-up and the first RPC never re-read `formats`, `identity`, or
    // `buckets` (board 16544).
    home_bucket.seed_home_metadata(identity.number, gates.storage);
    // Only pre-warm once the home bucket already carries validated `formats`, `identity`, and
    // `buckets` registry metadata so boot never writes `probes/` or `objectids/` into an
    // unformatted empty or pre-ratchet bucket (board 15702).
    let warm_bucket = has_formats.then_some(home_bucket);
    Ok((Some(entry.clone()), warm_bucket, Some(identity.id)))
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
        let _ = self.cancel.take();
        result
    }

    /// Detaches the warm-up task so it continues running in the background while `control.sock`
    /// serves immediately (`[bucket] defer_warm = true`). Still tracked by `daemon.cleanup_work`
    /// and cancelled on `daemon.draining`.
    fn detach(mut self, daemon: &Arc<Daemon>) {
        if let Some(cancel) = self.cancel.take() {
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
    bucket: Arc<bucket_cell::object_bucket::RoutedBucket>,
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
            res = warm => res,
            _ = draining.wait_for(|&d| d) => Ok(()),
            _ = cancelled => Ok(()),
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
        let _ = crate::storage::install_daemon_bucket_on(daemon, home_bucket);
        return;
    }
    if tokio::time::timeout(STARTUP_WARM_TIMEOUT, async {
        let (formats_res, identity_res, registry_res) = futures::future::join3(
            bucket_cell::gates::get_once(&*home_bucket.own()),
            bucket_cell::identity::get_once(&*home_bucket.own()),
            bucket_cell::identity::registry_once(&*home_bucket.own()),
        )
        .await;
        let (Ok(Some(gates)), Ok(Some(identity)), mut registry) =
            (formats_res, identity_res, registry_res.ok().flatten())
        else {
            return;
        };
        if registry.is_none() {
            registry =
                bucket_cell::identity::registry_once(&*home_bucket.own()).await.ok().flatten();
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
        home_bucket.seed_home_metadata(identity.number, effective_gates.storage);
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

#[cfg(all(test, not(madsim)))]
mod tests {
    use super::*;

    /// Board 5390: `boot_embedded` must apply `bucket.upload_memory` and `pages::configure_on`
    /// BEFORE `load_home_bucket_metadata` opens the bucket and starts the background stats thread,
    /// so a slow bucket read during boot cannot cause the stats thread to lock `UPLOAD_MEMORY` at
    /// its 512 MiB default and fail startup.
    #[test]
    fn boot_applies_upload_memory_and_pages_before_slow_bucket_io() {
        use bucket_cell::object_bucket::ObjectBucket;

        #[derive(Debug)]
        struct SlowGetStore(object_store::memory::InMemory);

        impl std::fmt::Display for SlowGetStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("SlowGetStore")
            }
        }

        #[async_trait::async_trait]
        impl object_store::ObjectStore for SlowGetStore {
            async fn put_opts(
                &self,
                location: &object_store::path::Path,
                payload: object_store::PutPayload,
                opts: object_store::PutOptions,
            ) -> object_store::Result<object_store::PutResult> {
                self.0.put_opts(location, payload, opts).await
            }
            async fn put_multipart_opts(
                &self,
                location: &object_store::path::Path,
                opts: object_store::PutMultipartOptions,
            ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
                self.0.put_multipart_opts(location, opts).await
            }
            async fn get_opts(
                &self,
                location: &object_store::path::Path,
                options: object_store::GetOptions,
            ) -> object_store::Result<object_store::GetResult> {
                // Sleep past the 200 ms stats thread tick so any late `set_upload_memory_on`
                // would fail with "the upload memory is set already".
                tokio::time::sleep(Duration::from_millis(350)).await;
                self.0.get_opts(location, options).await
            }
            fn delete_stream(
                &self,
                locations: futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                >,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
            {
                self.0.delete_stream(locations)
            }
            fn list(
                &self,
                prefix: Option<&object_store::path::Path>,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
            {
                self.0.list(prefix)
            }
            async fn list_with_delimiter(
                &self,
                prefix: Option<&object_store::path::Path>,
            ) -> object_store::Result<object_store::ListResult> {
                self.0.list_with_delimiter(prefix).await
            }
            async fn copy_opts(
                &self,
                from: &object_store::path::Path,
                to: &object_store::path::Path,
                options: object_store::CopyOptions,
            ) -> object_store::Result<()> {
                self.0.copy_opts(from, to, options).await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let disk_dir = dir.path().join("disk");
        std::fs::create_dir_all(&disk_dir).unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, [0x42u8; 32]).unwrap();

        let url = "memory:///boot-5390";
        let daemon = Daemon::new();
        let slow_bucket = Arc::new(
            ObjectBucket::new(Arc::new(SlowGetStore(object_store::memory::InMemory::new())), "")
                .unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&daemon.host, url, slow_bucket);

        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(url.to_owned());
        config.bucket.upload_memory = Some(cladefs_config::ByteSize(256 << 20));
        config.daemon.token = Some(1);
        config.memory.bytes = Some(cladefs_config::ByteSize(512 << 20));
        config.disk.part_cache = false;
        config.kms.master_key_file = Some(key_path);
        config.disks.push(cladefs_config::DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: disk_dir,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs_config::PlacementSpec::default(),
        });

        daemon
            .block_on(boot_embedded(&daemon, config))
            .expect("boot_embedded must configure upload_memory before stats thread ticks");
        assert_eq!(
            cladefs_core::bucket::upload_memory_on(&daemon.host).budget,
            256 << 20,
            "configured upload_memory budget must take effect"
        );
        daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();
    }

    /// Review 469 #2966: peer preparation runs before `serve_control` so a peer configuration
    /// failure aborts `boot_embedded` without leaving a control listener running, and releases
    /// the bound peer listener cleanly.
    #[cfg(not(madsim))]
    #[test]
    fn boot_fails_before_serving_control_when_peer_prepare_fails() {
        use bucket_cell::object_bucket::ObjectBucket;

        let dir = tempfile::tempdir().unwrap();
        let disk_dir = dir.path().join("disk");
        std::fs::create_dir_all(&disk_dir).unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, [0x42u8; 32]).unwrap();
        let control_sock = dir.path().join("control.sock");

        let url = "memory:///boot-5390-peer-fail";
        let daemon = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&daemon.host, url, bucket);

        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(url.to_owned());
        config.daemon.token = Some(1);
        config.daemon.control_socket = Some(control_sock.clone());
        config.memory.bytes = Some(cladefs_config::ByteSize(512 << 20));
        config.disk.part_cache = false;
        config.peers.address = Some("127.0.0.1:0".to_owned());
        config.kms.master_key_file = Some(key_path);
        config.disks.push(cladefs_config::DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: disk_dir,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs_config::PlacementSpec::default(),
        });

        let err = daemon
            .block_on(boot_embedded(&daemon, config))
            .expect_err("peers.address without part_cache/credentials must fail boot");
        assert!(format!("{err:#}").contains("serving peers"), "unexpected error: {err:#}");
        assert!(
            !control_sock.exists(),
            "control socket must not be bound before peer preparation succeeds"
        );
        daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();
    }

    /// Board 16544: booting a fresh daemon against an already-formatted home bucket reads
    /// `formats`, `identity`, and `buckets` once each (no redundant reads) and completes
    /// conditional-write probing + initial object-ID allocation before `boot_embedded` returns so
    /// the first RPC pays zero bucket setup requests.
    #[cfg(not(madsim))]
    #[test]
    fn boot_warms_formatted_home_bucket_with_no_redundant_metadata_reads() {
        use bucket_cell::object_bucket::ObjectBucket;

        #[derive(Debug)]
        struct CountingStore {
            inner: object_store::memory::InMemory,
            gets: std::sync::Mutex<Vec<String>>,
        }

        impl std::fmt::Display for CountingStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "CountingStore")
            }
        }

        impl object_store::ObjectStore for CountingStore {
            fn put_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                location: &'life1 object_store::path::Path,
                payload: object_store::PutPayload,
                opts: object_store::PutOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::PutResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.put_opts(location, payload, opts)
            }

            fn put_multipart_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                location: &'life1 object_store::path::Path,
                opts: object_store::PutMultipartOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<Box<dyn object_store::MultipartUpload>>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.put_multipart_opts(location, opts)
            }

            fn get_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                location: &'life1 object_store::path::Path,
                options: object_store::GetOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::GetResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                if !options.head {
                    self.gets.lock().unwrap().push(location.to_string());
                }
                self.inner.get_opts(location, options)
            }

            fn delete_stream(
                &self,
                locations: futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                >,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
            {
                self.inner.delete_stream(locations)
            }

            fn list(
                &self,
                prefix: Option<&object_store::path::Path>,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
            {
                self.inner.list(prefix)
            }

            fn list_with_delimiter<'life0, 'life1, 'async_trait>(
                &'life0 self,
                prefix: Option<&'life1 object_store::path::Path>,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::ListResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.list_with_delimiter(prefix)
            }

            fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                from: &'life1 object_store::path::Path,
                to: &'life2 object_store::path::Path,
                options: object_store::CopyOptions,
            ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.copy_opts(from, to, options)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let disk_dir = dir.path().join("disk");
        std::fs::create_dir_all(&disk_dir).unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, [0x42u8; 32]).unwrap();

        let store = Arc::new(CountingStore {
            inner: object_store::memory::InMemory::new(),
            gets: std::sync::Mutex::new(Vec::new()),
        });
        // Pre-format the bucket as a real cluster bucket before booting the fresh daemon.
        let formatter = ObjectBucket::new(store.clone(), "");
        futures::executor::block_on(bucket_cell::identity::format(
            &formatter,
            &bucket_cell::identity::Details::default(),
        ))
        .unwrap();
        store.gets.lock().unwrap().clear();

        let url = "memory:///boot-16544-warm";
        // 1. Verify `load_home_bucket_metadata` + `start_bucket_warm` read `formats`, `identity`,
        //    and `buckets` exactly once each (isolated from `events::start_on`'s background tick).
        let meta_daemon = Daemon::new();
        let meta_bucket = Arc::new(ObjectBucket::new(store.clone(), "").unrouted());
        cladefs_core::host_cell::use_bucket_on(&meta_daemon.host, url, meta_bucket.clone());
        let mut meta_cfg = cladefs_config::Config::default();
        meta_cfg.bucket.url = Some(url.to_owned());
        meta_cfg.daemon.token = Some(1);
        meta_daemon.host.configure(&meta_cfg).unwrap();
        let (entry, warm, identified) = meta_daemon
            .block_on(load_home_bucket_metadata(&meta_daemon))
            .expect("load_home_bucket_metadata succeeds");
        assert!(entry.is_some());
        // Its identity verified against its entry, which its bucket KMS is told (board 16958).
        assert_eq!(identified, entry.as_ref().map(|entry| entry.id));
        let warm = warm.expect("formatted home bucket must schedule startup warm-up");
        meta_daemon
            .block_on(start_bucket_warm(&meta_daemon, warm).finish())
            .expect("startup warm-up succeeds");
        assert!(meta_bucket.is_warm());
        let gets = store.gets.lock().unwrap().clone();
        assert_eq!(
            gets.iter().filter(|k| k.as_str() == bucket_cell::layout::FORMATS).count(),
            1,
            "boot metadata + warm-up must read formats once (got {gets:?})"
        );
        assert_eq!(
            gets.iter().filter(|k| k.as_str() == bucket_cell::layout::IDENTITY).count(),
            1,
            "boot metadata + warm-up must read identity once (got {gets:?})"
        );
        assert_eq!(
            gets.iter().filter(|k| k.as_str() == bucket_cell::layout::BUCKETS).count(),
            1,
            "boot metadata + warm-up must read buckets registry once (got {gets:?})"
        );
        // Subsequent first-RPC setup calls (`probed`, `new_objectid`) on the warmed handle must
        // issue zero bucket requests of any kind.
        let before_rpc = meta_bucket.stats();
        meta_daemon.block_on(async {
            meta_bucket.probed(42).await.unwrap();
            let id = meta_bucket.new_objectid().await.unwrap();
            assert_ne!(id, 0);
        });
        assert_eq!(
            meta_bucket.stats(),
            before_rpc,
            "first RPC after startup warm-up must pay zero bucket setup requests"
        );
        meta_daemon.block_on(meta_daemon.drain(Duration::from_secs(5))).unwrap();

        // 2. Verify full `boot_embedded` completes warm-up before returning so `fresh_bucket` is
        //    already probed and holds an allocated object-ID block before serving RPCs.
        let daemon = Daemon::new();
        let fresh_bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
        cladefs_core::host_cell::use_bucket_on(&daemon.host, url, fresh_bucket.clone());

        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(url.to_owned());
        config.daemon.token = Some(1);
        config.memory.bytes = Some(cladefs_config::ByteSize(512 << 20));
        config.disk.part_cache = false;
        config.kms.master_key_file = Some(key_path);
        config.disks.push(cladefs_config::DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: disk_dir,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs_config::PlacementSpec::default(),
        });

        daemon.block_on(boot_embedded(&daemon, config)).expect("boot_embedded succeeds");
        assert!(
            fresh_bucket.is_warm(),
            "home bucket must be probed and object-ID warmed before boot_embedded returns"
        );
        let before_boot_rpc = fresh_bucket.stats();
        daemon.block_on(async {
            fresh_bucket.probed(42).await.unwrap();
            let id = fresh_bucket.new_objectid().await.unwrap();
            assert_ne!(id, 0);
        });
        let after_boot_rpc = fresh_bucket.stats();
        // Background `events::start_on` may perform unrelated GET polls concurrently, so assert
        // zero setup mutations (PUT/DELETE/HEAD/LIST) on the first RPC.
        assert_eq!(
            after_boot_rpc.requests(bucket_cell::object_bucket::Request::Create),
            before_boot_rpc.requests(bucket_cell::object_bucket::Request::Create),
            "first RPC after boot_embedded must not run probe/objectid Create requests"
        );
        assert_eq!(
            after_boot_rpc.requests(bucket_cell::object_bucket::Request::Update),
            before_boot_rpc.requests(bucket_cell::object_bucket::Request::Update),
            "first RPC after boot_embedded must not run probe Update requests"
        );
        assert_eq!(
            after_boot_rpc.requests(bucket_cell::object_bucket::Request::Delete),
            before_boot_rpc.requests(bucket_cell::object_bucket::Request::Delete),
            "first RPC after boot_embedded must not run probe Delete requests"
        );
        daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();

        // 3. Verify `bucket.defer_warm = true` allows `boot_embedded` to return immediately while
        //    the detached warm task still warms the bucket in the background and drains cleanly.
        let defer_dir = tempfile::tempdir().unwrap();
        let defer_disk = defer_dir.path().join("disk0");
        std::fs::create_dir(&defer_disk).unwrap();
        let defer_key = defer_dir.path().join("master.key");
        std::fs::write(&defer_key, [0x42u8; 32]).unwrap();
        let defer_daemon = Daemon::new();
        let defer_store = Arc::new(object_store::memory::InMemory::new());
        let defer_fmt = ObjectBucket::new(defer_store.clone(), "");
        futures::executor::block_on(bucket_cell::identity::format(
            &defer_fmt,
            &bucket_cell::identity::Details::default(),
        ))
        .unwrap();
        let defer_bucket = Arc::new(ObjectBucket::new(defer_store, "").unrouted());
        let defer_url = "memory:///boot-defer-warm";
        cladefs_core::host_cell::use_bucket_on(&defer_daemon.host, defer_url, defer_bucket.clone());
        let mut defer_cfg = cladefs_config::Config::default();
        defer_cfg.bucket.url = Some(defer_url.to_owned());
        defer_cfg.bucket.defer_warm = true;
        defer_cfg.daemon.token = Some(1);
        defer_cfg.memory.bytes = Some(cladefs_config::ByteSize(512 << 20));
        defer_cfg.disk.part_cache = false;
        defer_cfg.kms.master_key_file = Some(defer_key);
        defer_cfg.disks.push(cladefs_config::DiskEntryConfig {
            id: Some("disk-0".to_owned()),
            path: defer_disk,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs_config::PlacementSpec::default(),
        });
        defer_daemon
            .block_on(boot_embedded(&defer_daemon, defer_cfg))
            .expect("boot_embedded with defer_warm succeeds");
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !defer_bucket.is_warm() && std::time::Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            defer_bucket.is_warm(),
            "detached startup warm task must still finish warming the home bucket in background"
        );
        defer_daemon.block_on(defer_daemon.drain(Duration::from_secs(5))).unwrap();
    }

    /// Review 826 #4881: `warm_home_bucket_if_formatted` must never lower an active host ratchet
    /// that was already initialized/advanced to a higher storage version.
    #[cfg(not(madsim))]
    #[test]
    fn warm_home_bucket_never_lowers_active_host_ratchet() {
        use bucket_cell::object_bucket::ObjectBucket;

        let store = Arc::new(object_store::memory::InMemory::new());
        let formatter = ObjectBucket::new(store.clone(), "");
        futures::executor::block_on(bucket_cell::identity::format(
            &formatter,
            &bucket_cell::identity::Details::default(),
        ))
        .unwrap();
        // Overwrite `formats` with the oldest storage version to simulate a stale read racing
        // against a host ratchet already advanced to `Gates::current()`.
        let stale = formats::Gates {
            storage: formats::gates::OLDEST_STORAGE,
            removed_fxfs: formats::gates::OLDEST_REMOVED_FXFS,
        };
        let current = formats::Gates::current();
        if current.storage == stale.storage {
            return;
        }
        futures::executor::block_on(object_store::ObjectStoreExt::put(
            &*store,
            &object_store::path::Path::from(bucket_cell::layout::FORMATS),
            stale.encode().into(),
        ))
        .unwrap();

        let url = "memory:///boot-16544-ratchet-monotonic";
        let daemon = Daemon::new();
        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(url.to_owned());
        config.daemon.token = Some(1);
        daemon.host.configure(&config).unwrap();
        let fresh_bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
        // Simulate an already-initialized host ratchet at `current`.
        let (installed, effective) = cladefs_core::host_cell::install_home_bucket_on(
            &daemon.host,
            url,
            fresh_bucket.clone(),
            current,
        )
        .unwrap();
        assert_eq!(effective, current);
        assert!(Arc::ptr_eq(&installed, &fresh_bucket));
        assert!(!fresh_bucket.is_warm());

        daemon.block_on(warm_home_bucket_if_formatted(&daemon));
        assert_eq!(
            daemon.host.bucket_host().ratchet().snapshot(),
            current,
            "warm-up must not lower an already-initialized host ratchet"
        );
        assert!(fresh_bucket.is_warm());
        daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();
    }

    /// Review 826 #4878: an unreachable home bucket must fail `load_home_bucket_metadata` fast
    /// instead of hanging forever in `bucket::get` retries.
    #[cfg(not(madsim))]
    #[test]
    fn load_home_bucket_metadata_fails_fast_when_unreachable() {
        use bucket_cell::object_bucket::ObjectBucket;

        #[derive(Debug)]
        struct AlwaysUnavailable;

        impl std::fmt::Display for AlwaysUnavailable {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "AlwaysUnavailable")
            }
        }

        impl object_store::ObjectStore for AlwaysUnavailable {
            fn put_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _location: &'life1 object_store::path::Path,
                _payload: object_store::PutPayload,
                _opts: object_store::PutOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::PutResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "AlwaysUnavailable",
                        source: "simulated 503 outage".into(),
                    })
                })
            }

            fn put_multipart_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _location: &'life1 object_store::path::Path,
                _opts: object_store::PutMultipartOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<Box<dyn object_store::MultipartUpload>>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "AlwaysUnavailable",
                        source: "simulated 503 outage".into(),
                    })
                })
            }

            fn get_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _location: &'life1 object_store::path::Path,
                _options: object_store::GetOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::GetResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "AlwaysUnavailable",
                        source: "simulated 503 outage".into(),
                    })
                })
            }

            fn delete_stream(
                &self,
                _locations: futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                >,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
            {
                futures::stream::empty().boxed()
            }

            fn list(
                &self,
                _prefix: Option<&object_store::path::Path>,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
            {
                futures::stream::empty().boxed()
            }

            fn list_with_delimiter<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _prefix: Option<&'life1 object_store::path::Path>,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::ListResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "AlwaysUnavailable",
                        source: "simulated 503 outage".into(),
                    })
                })
            }

            fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                _from: &'life1 object_store::path::Path,
                _to: &'life2 object_store::path::Path,
                _options: object_store::CopyOptions,
            ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(object_store::Error::Generic {
                        store: "AlwaysUnavailable",
                        source: "simulated 503 outage".into(),
                    })
                })
            }
        }

        use futures::StreamExt;

        let url = "memory:///boot-16544-unreachable";
        let daemon = Daemon::new();
        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(url.to_owned());
        config.daemon.token = Some(1);
        daemon.host.configure(&config).unwrap();
        let broken = Arc::new(ObjectBucket::new(Arc::new(AlwaysUnavailable), "").unrouted());
        cladefs_core::host_cell::use_bucket_on(&daemon.host, url, broken);

        let started = std::time::Instant::now();
        let res = daemon.block_on(load_home_bucket_metadata(&daemon));
        assert!(res.is_err(), "unreachable home bucket must fail startup metadata load");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "unreachable home bucket must fail fast, took {:?}",
            started.elapsed()
        );
        daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();
    }

    /// Board 16705: transient 503/Unavailable errors during startup metadata reads (`formats`,
    /// `identity`, `buckets`) must be retried instead of aborting daemon boot on the first glitch.
    #[cfg(not(madsim))]
    #[test]
    fn load_home_bucket_metadata_retries_transient_outages() {
        use bucket_cell::object_bucket::ObjectBucket;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct FlakyStartStore {
            inner: object_store::memory::InMemory,
            fail_first: AtomicUsize,
        }

        impl std::fmt::Display for FlakyStartStore {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "FlakyStartStore")
            }
        }

        impl object_store::ObjectStore for FlakyStartStore {
            fn put_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                location: &'life1 object_store::path::Path,
                payload: object_store::PutPayload,
                opts: object_store::PutOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::PutResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.put_opts(location, payload, opts)
            }

            fn put_multipart_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                location: &'life1 object_store::path::Path,
                opts: object_store::PutMultipartOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<Box<dyn object_store::MultipartUpload>>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.put_multipart_opts(location, opts)
            }

            fn get_opts<'life0, 'life1, 'async_trait>(
                &'life0 self,
                location: &'life1 object_store::path::Path,
                options: object_store::GetOptions,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::GetResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                if self
                    .fail_first
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Box::pin(async {
                        Err(object_store::Error::Generic {
                            store: "FlakyStartStore",
                            source: "HTTP status server error (503 Service Unavailable)".into(),
                        })
                    });
                }
                self.inner.get_opts(location, options)
            }

            fn delete_stream(
                &self,
                locations: futures::stream::BoxStream<
                    'static,
                    object_store::Result<object_store::path::Path>,
                >,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
            {
                self.inner.delete_stream(locations)
            }

            fn list(
                &self,
                prefix: Option<&object_store::path::Path>,
            ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
            {
                self.inner.list(prefix)
            }

            fn list_with_delimiter<'life0, 'life1, 'async_trait>(
                &'life0 self,
                prefix: Option<&'life1 object_store::path::Path>,
            ) -> futures::future::BoxFuture<
                'async_trait,
                object_store::Result<object_store::ListResult>,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.list_with_delimiter(prefix)
            }

            fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                from: &'life1 object_store::path::Path,
                to: &'life2 object_store::path::Path,
                options: object_store::CopyOptions,
            ) -> futures::future::BoxFuture<'async_trait, object_store::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.copy_opts(from, to, options)
            }
        }

        let store = Arc::new(FlakyStartStore {
            inner: object_store::memory::InMemory::new(),
            fail_first: AtomicUsize::new(0),
        });
        let formatter = ObjectBucket::new(store.clone(), "");
        futures::executor::block_on(bucket_cell::identity::format(
            &formatter,
            &bucket_cell::identity::Details::default(),
        ))
        .unwrap();
        // Inject 4 transient 503s across the startup metadata wave.
        store.fail_first.store(4, Ordering::Release);

        let url = "memory:///boot-16705-transient";
        let daemon = Daemon::new();
        let mut config = cladefs_config::Config::default();
        config.bucket.url = Some(url.to_owned());
        config.daemon.token = Some(1);
        daemon.host.configure(&config).unwrap();
        let bucket = Arc::new(ObjectBucket::new(store, "").unrouted());
        cladefs_core::host_cell::use_bucket_on(&daemon.host, url, bucket);

        let (entry, warm, identified) = daemon
            .block_on(load_home_bucket_metadata(&daemon))
            .expect("transient 503s during startup metadata load must be retried");
        assert!(entry.is_some());
        assert_eq!(identified, entry.as_ref().map(|entry| entry.id));
        assert!(warm.is_some());
        daemon.block_on(daemon.drain(Duration::from_secs(5))).unwrap();
    }

    /// Board 16725: `boot_embedded` must publish the VM socket before binding the control socket
    /// so any caller polling the control socket for readiness (e.g. test harnesses chowning the VM
    /// socket for a Firecracker jail) never races `ENOENT` on the VM socket.
    #[cfg(not(madsim))]
    #[test]
    fn boot_publishes_vm_socket_before_control_socket() {
        use bucket_cell::object_bucket::ObjectBucket;
        use std::os::unix::fs::FileTypeExt as _;

        let dir = tempfile::tempdir().unwrap();
        let disk_dir_fail = dir.path().join("disk-fail");
        let disk_dir_ok = dir.path().join("disk-ok");
        std::fs::create_dir_all(&disk_dir_fail).unwrap();
        std::fs::create_dir_all(&disk_dir_ok).unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, [0x42u8; 32]).unwrap();
        let blocked_vm_sock = dir.path().join("blocked.sock");
        std::fs::write(&blocked_vm_sock, b"not a socket").unwrap();
        let control_sock = dir.path().join("cladefsd.control");

        let url = "memory:///boot-16725-order";
        let make_config = |vm_sock: std::path::PathBuf, disk_dir: std::path::PathBuf| {
            let mut config = cladefs_config::Config::default();
            config.bucket.url = Some(url.to_owned());
            config.daemon.token = Some(1);
            config.daemon.vm_socket = Some(vm_sock);
            config.daemon.control_socket = Some(control_sock.clone());
            config.memory.bytes = Some(cladefs_config::ByteSize(512 << 20));
            config.disk.part_cache = false;
            config.kms.master_key_file = Some(key_path.clone());
            config.disks.push(cladefs_config::DiskEntryConfig {
                id: Some("disk-0".to_owned()),
                path: disk_dir,
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: cladefs_config::PlacementSpec::default(),
            });
            config
        };

        // 1. If publishing the VM socket fails, the control socket must never be bound.
        let failing = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&failing.host, url, bucket);
        let err = failing
            .block_on(boot_embedded(&failing, make_config(blocked_vm_sock, disk_dir_fail)))
            .expect_err("occupied VM socket path must fail boot");
        assert!(format!("{err:#}").contains("listening at"), "unexpected error: {err:#}");
        assert!(
            !control_sock.exists(),
            "control socket must not be bound when VM socket bind fails"
        );
        failing.block_on(failing.drain(Duration::from_secs(5))).unwrap();
        drop(failing);

        // 2. When boot succeeds, both VM socket and control socket are present as Unix sockets.
        let vm_sock = dir.path().join("cladefsd.sock");
        let ok = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&ok.host, url, bucket);
        ok.block_on(boot_embedded(&ok, make_config(vm_sock.clone(), disk_dir_ok)))
            .expect("boot_embedded with valid VM and control sockets must succeed");
        assert!(
            std::fs::symlink_metadata(&vm_sock).is_ok_and(|m| m.file_type().is_socket()),
            "VM socket must exist as a Unix socket once boot_embedded returns"
        );
        assert!(
            std::fs::symlink_metadata(&control_sock).is_ok_and(|m| m.file_type().is_socket()),
            "control socket must exist as a Unix socket once boot_embedded returns"
        );
        ok.block_on(ok.drain(Duration::from_secs(5))).unwrap();
        drop(ok);

        // 3. Review 880 #5126 & review 884 #5194/#5195: if control socket bind fails AFTER binding
        // the VM socket and HTTP listener, boot_embedded must unlink the VM socket under its lock,
        // close the prepared HTTP listener, and leave `serving()` false.
        let blocked_control = dir.path().join("blocked.control");
        std::fs::write(&blocked_control, b"not a socket").unwrap();
        let rolled_back_vm = dir.path().join("rolled-back.sock");
        let disk_dir_ctrl_fail = dir.path().join("disk-ctrl-fail");
        std::fs::create_dir_all(&disk_dir_ctrl_fail).unwrap();
        let metrics_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let metrics_addr = metrics_probe.local_addr().unwrap();
        drop(metrics_probe);
        let mut cfg_ctrl_fail = make_config(rolled_back_vm.clone(), disk_dir_ctrl_fail);
        cfg_ctrl_fail.daemon.control_socket = Some(blocked_control.clone());
        cfg_ctrl_fail.telemetry.metrics = Some(metrics_addr.to_string());
        let ctrl_failing = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&ctrl_failing.host, url, bucket);
        ctrl_failing
            .block_on(boot_embedded(&ctrl_failing, cfg_ctrl_fail))
            .expect_err("occupied control socket path must fail boot");
        assert!(
            !ctrl_failing.serving(),
            "daemon.serving() must be false after control bind rollback"
        );
        assert!(
            !rolled_back_vm.exists(),
            "published VM socket must be unlinked after control bind rollback"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&rolled_back_vm).is_err(),
            "VM socket must refuse connections after control bind rollback"
        );
        // Re-binding `metrics_addr` succeeds immediately only if HTTP was rolled back cleanly.
        drop(
            std::net::TcpListener::bind(metrics_addr)
                .expect("HTTP metrics port must be released when control bind fails"),
        );
        drop(ctrl_failing);

        // 4. Review 880 #5126: socketless boot with occupied control path must also leave
        // `serving()` false.
        let disk_dir_socketless_fail = dir.path().join("disk-socketless-fail");
        std::fs::create_dir_all(&disk_dir_socketless_fail).unwrap();
        let mut cfg_socketless = make_config(rolled_back_vm.clone(), disk_dir_socketless_fail);
        cfg_socketless.daemon.vm_socket = None;
        cfg_socketless.daemon.control_socket = Some(blocked_control);
        let socketless = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&socketless.host, url, bucket);
        socketless
            .block_on(boot_embedded(&socketless, cfg_socketless))
            .expect_err("socketless boot with occupied control socket must fail");
        assert!(
            !socketless.serving(),
            "socketless daemon.serving() must stay false when control bind fails"
        );
        drop(socketless);

        // 5. Review 884 #5195: failed tenants_dir creation must leave HTTP unbound and no sockets.
        let tenants_blocker = dir.path().join("tenants-file");
        std::fs::write(&tenants_blocker, b"not a directory").unwrap();
        let disk_dir_tenants_fail = dir.path().join("disk-tenants-fail");
        std::fs::create_dir_all(&disk_dir_tenants_fail).unwrap();
        let mut cfg_tenants_fail = make_config(rolled_back_vm.clone(), disk_dir_tenants_fail);
        cfg_tenants_fail.daemon.tenants_dir = Some(tenants_blocker.join("child"));
        cfg_tenants_fail.telemetry.metrics = Some(metrics_addr.to_string());
        let tenants_failing = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&tenants_failing.host, url, bucket);
        tenants_failing
            .block_on(boot_embedded(&tenants_failing, cfg_tenants_fail))
            .expect_err("tenants_dir under regular file must fail boot");
        assert!(!tenants_failing.serving());
        assert!(!rolled_back_vm.exists());
        drop(
            std::net::TcpListener::bind(metrics_addr)
                .expect("HTTP metrics port must remain unbound when tenants_dir creation fails"),
        );

        // 6. Review 895 #5250: BoundSocket::drop must verify the pinned (dev, ino) and preserve a
        // replacement entry at the same pathname.
        let replaced_sock = dir.path().join("replaced.sock");
        let guard = BoundSocket::bind(&replaced_sock).unwrap();
        std::fs::remove_file(&replaced_sock).unwrap();
        std::fs::write(&replaced_sock, b"replacement").unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read(&replaced_sock).unwrap(),
            b"replacement",
            "BoundSocket::drop must not unlink a replaced inode"
        );
    }

    /// Board 16741: corrupt or refused startup metadata must short-circuit on the very first
    /// attempt without entering the transient retry backoff.
    #[cfg(not(madsim))]
    #[test]
    fn startup_meta_read_short_circuits_on_corrupt_or_refused() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let corrupt_attempts = AtomicUsize::new(0);
        let err = rt.block_on(startup_meta_read::<(), _, _>(
            || {
                corrupt_attempts.fetch_add(1, Ordering::Relaxed);
                async { Err(bucket_cell::Error::Corrupt("bad formats".into())) }
            },
            "loading home bucket format gates",
        ));
        assert!(err.is_err());
        assert_eq!(corrupt_attempts.load(Ordering::Relaxed), 1);

        let refused_attempts = AtomicUsize::new(0);
        let err = rt.block_on(startup_meta_read::<(), _, _>(
            || {
                refused_attempts.fetch_add(1, Ordering::Relaxed);
                async {
                    Err(bucket_cell::Error::Refused(bucket_cell::bucket::Refused {
                        key: bucket_cell::layout::FORMATS.to_owned(),
                        refusal: bucket_cell::bucket::Refusal::Denied,
                    }))
                }
            },
            "loading home bucket format gates",
        ));
        assert!(err.is_err());
        assert_eq!(refused_attempts.load(Ordering::Relaxed), 1);
    }

    /// Board 16769: when spawning the second HTTP listener thread fails (with separate metrics and
    /// z-pages ports), rollback must stop the already-spawned first HTTP thread and release both
    /// TCP ports, the VM socket, and the control lock so a subsequent boot on the exact same
    /// addresses succeeds; and draining a booted daemon must also stop both HTTP threads and the
    /// published control listener so all addresses and locks are immediately re-bindable.
    #[cfg(not(madsim))]
    #[test]
    fn boot_rollback_stops_started_http_and_control_listeners() {
        use bucket_cell::object_bucket::ObjectBucket;

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, "00".repeat(32)).unwrap();
        let vm_sock = dir.path().join("vm.sock");
        let control_sock = dir.path().join("control.sock");
        let url = "memory://boot-http-rollback";

        let probe_metrics = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let metrics_addr = probe_metrics.local_addr().unwrap();
        let probe_zpages = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let zpages_addr = probe_zpages.local_addr().unwrap();
        drop(probe_metrics);
        drop(probe_zpages);

        let make_config = |disk_name: &str| {
            let disk_dir = dir.path().join(disk_name);
            std::fs::create_dir_all(&disk_dir).unwrap();
            let mut config = cladefs_config::Config::default();
            config.bucket.url = Some(url.to_owned());
            config.daemon.token = Some(1);
            config.daemon.vm_socket = Some(vm_sock.clone());
            config.daemon.control_socket = Some(control_sock.clone());
            config.telemetry.metrics = Some(metrics_addr.to_string());
            config.telemetry.zpages = Some(zpages_addr.to_string());
            config.memory.bytes = Some(cladefs_config::ByteSize(512 << 20));
            config.disk.part_cache = false;
            config.kms.master_key_file = Some(key_path.clone());
            config.disks.push(cladefs_config::DiskEntryConfig {
                id: Some("disk-0".to_owned()),
                path: disk_dir,
                cap: None,
                headroom: None,
                cache_cap: None,
                dirty_budget: None,
                placement: cladefs_config::PlacementSpec::default(),
            });
            config
        };

        // 1. Fail spawning the 2nd HTTP thread (z-pages) AFTER the 1st HTTP thread (metrics) and
        //    VM socket accept loop have already started.
        let failing = Daemon::new();
        let bucket = Arc::new(
            ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
        );
        cladefs_core::host_cell::use_bucket_on(&failing.host, url, bucket);
        let guard = fail::FailGuard::new("cladefsd::http_thread_spawn", "1*off->1*return").unwrap();
        let err = failing
            .block_on(boot_embedded(&failing, make_config("disk-fail")))
            .expect_err("second HTTP thread spawn failure must fail boot");
        drop(guard);
        assert!(format!("{err:#}").contains("http_thread_spawn"), "unexpected error: {err:#}");
        assert!(!failing.serving());

        // Both TCP ports MUST already be released (the 1st HTTP thread stopped and dropped its
        // TcpListener during rollback drain) and the control socket must be unlocked.
        drop(
            std::net::TcpListener::bind(metrics_addr).expect(
                "board 16769: first HTTP port must be released after partial HTTP rollback",
            ),
        );
        drop(
            std::net::TcpListener::bind(zpages_addr).expect(
                "board 16769: second HTTP port must be released after partial HTTP rollback",
            ),
        );
        drop(failing);

        // 2. Retrying boot on the exact same ports and sockets succeeds, and draining stops BOTH
        //    HTTP listeners (even when all 4 HTTP slots are saturated with a 5th queued client,
        //    review 928 #5383, with a 1s drain budget strictly below HTTP's 5s request deadline,
        //    review 931 #5394) AND the published control listener + its accepted connections (even
        //    with an open gRPC `Health/Watch` stream held on an independent runtime, verifying the
        //    watch hits EOF/transport error and the old `Arc<Daemon>` drops while the client stays
        //    open, review 928 #5385, review 931 #5392).
        let client_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for attempt in 0..2 {
            let daemon = Daemon::new();
            let bucket = Arc::new(
                ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "").unrouted(),
            );
            cladefs_core::host_cell::use_bucket_on(&daemon.host, url, bucket);
            daemon
                .block_on(boot_embedded(&daemon, make_config(&format!("disk-ok-{attempt}"))))
                .unwrap_or_else(|err| panic!("attempt {attempt} boot_embedded failed: {err:#}"));

            // Saturate all 4 HTTP handler slots and queue a 5th client so the accept thread blocks
            // inside `Slots::take()` before drain, and hold an open `Health/Watch` stream on an
            // independent runtime across drain.
            let held_http: Vec<_> = (0..5)
                .map(|_| std::net::TcpStream::connect(metrics_addr).expect("connect metrics HTTP"))
                .collect();
            let mut held_watch = client_rt.block_on(async {
                use tonic_health::pb::{HealthCheckRequest, health_client::HealthClient};
                let channel = crate::control::channel(&control_sock).await.unwrap();
                let mut stream = HealthClient::new(channel)
                    .watch(HealthCheckRequest { service: String::new() })
                    .await
                    .unwrap()
                    .into_inner();
                let _ = stream.message().await.unwrap();
                stream
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(
                daemon.control_listener_work.count() >= 2,
                "attempt {attempt}: control listener + active Health/Watch connection must both be tracked"
            );

            // Budget 1s (< HTTP's 5s exchange timeout) so removing `Slots::stop()` causes drain to
            // fail instead of waiting out the idle HTTP handlers (review 931 #5394).
            daemon
                .block_on(daemon.drain(Duration::from_secs(1)))
                .unwrap_or_else(|left| panic!("attempt {attempt} drain left: {left}"));
            assert_eq!(
                daemon.control_listener_work.count(),
                0,
                "attempt {attempt}: control listener and accepted connections must all finish on drain"
            );

            // Verify the open `Health/Watch` stream terminates (EOF or transport error) while the
            // client is still held open (review 931 #5392).
            client_rt.block_on(async {
                let ended = tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        match held_watch.message().await {
                            Ok(Some(_)) => continue,
                            Ok(None) | Err(_) => break,
                        }
                    }
                })
                .await;
                assert!(
                    ended.is_ok(),
                    "attempt {attempt}: open Health/Watch stream must close on control shutdown"
                );
            });

            drop(held_http);
            drop(held_watch);
            drop(daemon);
            drop(
                std::net::TcpListener::bind(metrics_addr)
                    .expect("metrics port must be free after drain"),
            );
            drop(
                std::net::TcpListener::bind(zpages_addr)
                    .expect("zpages port must be free after drain"),
            );
        }
    }
}
