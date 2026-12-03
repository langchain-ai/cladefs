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
    let _ = daemon.migration_idle.set(
        config.peers.migration_idle_secs.map(Duration::from_secs).unwrap_or(crate::migration::IDLE),
    );

    let socket = config.daemon.vm_socket.clone();
    let _ = cladefs_core::bucket::Host::from_host(&daemon.host).map_err(anyhow::Error::msg)?;

    // cladefs: load and validate the home bucket's storage-version ratchet (`formats`, doc-28)
    // and its bucket-registry KMS pin (board 15645) before opening disks, ephemeral state, peers,
    // or serving any cell so a host never writes a newer format than the bucket's gate or wraps
    // keys under a different KMS than the bucket recorded at format/add time.
    let home_entry = load_home_bucket_metadata(daemon).await?;
    cladefs_core::bucket::initialize_kms_on(&daemon.host, home_entry.as_ref())
        .map_err(anyhow::Error::msg)?;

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
        local_cell::upload::blocking(|| {
            crate::disks::DiskPool::open(
                daemon.host.bucket_host(),
                &disk_entries,
                &disk_defaults,
                enable_part_cache,
            )
        })
        .map_err(anyhow::Error::msg)?,
    );
    let (reaped, pending_owned) = local_cell::upload::blocking(|| pool.reap_staging_with_pending());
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
        local_cell::upload::blocking(|| {
            crate::storage::open_part_cache_with(daemon, &cache_dirs, cache_cap)
        })
        .map_err(anyhow::Error::msg)?;
    }
    crate::storage::open_fast_wal(daemon, &config.fast_wal).await.map_err(anyhow::Error::msg)?;

    crate::reads::configure_on(daemon, config.telemetry.read_traces_dir.as_deref())
        .map_err(anyhow::Error::msg)?;
    let disk_cfg = crate::disk::DiskConfig::from_toml(&config.disk);
    crate::disk::start_on(daemon, disk_cfg).map_err(anyhow::Error::msg)?;

    if let Some(dir) = &config.disk.ephemeral_journal {
        let ephemeral = local_cell::upload::blocking(|| {
            cladefs_core::ephemeral_host::open_on(&daemon.host, dir)
        })?;
        let let_go = crate::migration::let_go_handed_over_on(daemon, &ephemeral).await?;
        log::info!("cladefsd: let go of {let_go} ephemeral cells handed over");
        let retired = ephemeral.retire_stale().await?;
        log::info!("cladefsd: retired {retired} references of ephemeral cells held no more");
    }

    if let Some(address) = &config.peers.address {
        let listening = listen(address).with_context(|| format!("serving peers at {address}"))?;
        crate::peers::start_on(daemon, address, listening, &config.peers.peers)
            .await
            .map_err(anyhow::Error::msg)?;
    }

    crate::events::start_on(daemon, config.daemon.events_poll_ms.map(Duration::from_millis))?;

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

    if let Some(memory) = config.memory.bytes {
        cladefs_core::pages::configure_on(
            &daemon.host,
            cladefs_core::pages::Config::with_memory(memory.bytes()),
        )?;
    } else {
        anyhow::ensure!(!cfg!(madsim), "a simulated host is given its memory");
        let memory = crate::governor::memory_bytes().map_err(anyhow::Error::msg)?;
        cladefs_core::pages::configure_on(
            &daemon.host,
            cladefs_core::pages::Config::with_memory(memory),
        )?;
        let gov_cfg = crate::governor::MemoryGovernorConfig::from_toml(&config.memory);
        crate::governor::start_on(daemon, gov_cfg).map_err(anyhow::Error::msg)?;
    }

    if let Some(control) = &config.daemon.control_socket {
        let tenants = match &config.daemon.tenants_dir {
            Some(dir) => dir.clone(),
            None => control.with_file_name("tenants"),
        };
        local_cell::upload::blocking(|| host_fs::create_dir_all_durably(&tenants))
            .with_context(|| format!("making {}", tenants.display()))?;
        serve_control(daemon, control.as_os_str(), tenants)?;
    }

    #[cfg(not(madsim))]
    crate::http::start_on(daemon, &config.telemetry)?;

    // cladefs: under madsim, which has no Unix sockets, its guests connect in memory.
    #[cfg(madsim)]
    let socket: Option<std::path::PathBuf> = socket.and(None);
    match socket {
        #[cfg(not(madsim))]
        Some(socket) => daemon.serve_vm_socket(&socket)?,
        _ => {
            daemon.serving.send_replace(true);
        }
    }
    Ok(())
}

/// Loads and validates the home bucket's `formats` ratchet (doc-28) and returns its `buckets`
/// registry entry (if formatted and recorded) so boot can enforce its pinned KMS (board 15645).
async fn load_home_bucket_metadata(
    daemon: &Arc<Daemon>,
) -> anyhow::Result<Option<bucket_cell::identity::Entry>> {
    let home_bucket = crate::storage::daemon_bucket_on(daemon)
        .map_err(|errno| anyhow::anyhow!("opening home bucket for format gates: {errno}"))?;
    let has_formats = match bucket_cell::gates::load_for_host(
        &*home_bucket.own(),
        daemon.host.bucket_host().ratchet(),
    )
    .await
    {
        Ok(Some(gates)) => {
            // Sync `home_bucket.ratchet()` too if a test/simulation injected a handle carrying an
            // independent `Ratchet` via `use_bucket_on` (review 290 finding 1673).
            let bucket_ratchet = bucket_cell::Bucket::ratchet(&*home_bucket);
            if !std::ptr::eq(bucket_ratchet, daemon.host.bucket_host().ratchet().as_ref()) {
                bucket_ratchet.load(gates)?;
            }
            if let Some(url) = cladefs_core::host_cell::host_bucket_url_on(&daemon.host) {
                cladefs_core::host_cell::mark_home_gates_loaded_on(&daemon.host, &url);
            }
            log::info!(
                "cladefsd: loaded home bucket format gates (storage={}, fxfs={})",
                gates.storage,
                gates.removed_fxfs
            );
            true
        }
        Ok(None) => {
            let gates = daemon.host.bucket_host().ratchet().snapshot();
            let bucket_ratchet = bucket_cell::Bucket::ratchet(&*home_bucket);
            if !std::ptr::eq(bucket_ratchet, daemon.host.bucket_host().ratchet().as_ref()) {
                bucket_ratchet.load(gates)?;
            }
            if let Some(url) = cladefs_core::host_cell::host_bucket_url_on(&daemon.host) {
                cladefs_core::host_cell::mark_home_gates_loaded_on(&daemon.host, &url);
            }
            if gates.storage < formats::gates::CURRENT_STORAGE {
                log::warn!(
                    "cladefsd: home bucket has no `formats` object; pinning format gates to \
                     pre-ratchet defaults (storage={}, fxfs={}); run `cladefsctl ratchet URL` \
                     once all nodes are upgraded",
                    gates.storage,
                    gates.removed_fxfs
                );
            }
            false
        }
        Err(err) => anyhow::bail!("loading home bucket format gates: {err}"),
    };

    // Check the home bucket's identity and registry entry for pinned KMS metadata (board 15645,
    // review 424 #2634): once an identity object exists, require a matching registry entry (both
    // number and random ID) rather than silently treating incomplete metadata as unformatted.
    let identity = bucket_cell::identity::get(&*home_bucket.own())
        .await
        .map_err(|err| anyhow::anyhow!("reading home bucket identity: {err}"))?;
    let Some(identity) = identity else {
        return Ok(None);
    };
    let registry = bucket_cell::identity::registry(&*home_bucket.own())
        .await
        .map_err(|err| anyhow::anyhow!("reading home bucket registry: {err}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "home bucket {} has an identity object ({}) but no buckets registry (`buckets`): \
                 refusing to boot with incomplete cluster metadata",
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
    // Only pre-warm once the home bucket already carries validated `formats`, `identity`, and
    // `buckets` registry metadata so boot never writes `probes/` or `objectids/` into an
    // unformatted empty or pre-ratchet bucket (board 15702).
    if has_formats {
        #[cfg(not(madsim))]
        spawn_bucket_warm(daemon);
    }
    Ok(Some(entry.clone()))
}

/// Best-effort background warm-up of the home bucket's conditional-write probe and initial
/// object-ID allocator block at daemon boot so the first `ForkCell` / `CreateCell` does not pay
/// one-time bucket initialization RTTs on its critical path (board 15702). Both `probed()` and
/// `warm_objectid()` coalesce in flight with foreground callers.
#[cfg(not(madsim))]
fn spawn_bucket_warm(daemon: &Arc<Daemon>) {
    let Ok(bucket) = crate::storage::daemon_bucket_on(daemon) else {
        return;
    };
    let mut draining = daemon.draining.subscribe();
    if *draining.borrow() {
        return;
    }
    let work = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _work = work;
        let warm = async {
            let (probed, ids) =
                futures::future::join(bucket.probed(rand::random()), bucket.warm_objectid()).await;
            if let Err(err) = probed {
                log::debug!("cladefsd: background bucket probe deferred: {err}");
            }
            if let Err(err) = ids {
                log::debug!("cladefsd: background objectid warm deferred: {err}");
            }
        };
        tokio::select! {
            _ = warm => {}
            _ = draining.wait_for(|&d| d) => {}
        }
    }));
}

/// cladefs: what serves at `address`: a TCP listener bound there; under madsim, the address itself,
/// on the simulated network, which its server binds.
fn listen(address: &str) -> anyhow::Result<crate::peers::Listening> {
    #[cfg(not(madsim))]
    return Ok(std::net::TcpListener::bind(address)?);
    #[cfg(madsim)]
    return Ok(address.parse()?);
}

/// cladefs: serves `daemon`'s control API at `control`, its tenants' sockets in `tenants`: as a
/// supervised task on `daemon`'s consolidated runtime (outside madsim) or on the simulated node's
/// runtime (under madsim).
fn serve_control(
    daemon: &Arc<Daemon>,
    control: &std::ffi::OsStr,
    tenants: std::path::PathBuf,
) -> anyhow::Result<()> {
    #[cfg(not(madsim))]
    {
        // It can do everything: its user's alone, as the VM socket (TASK-159).
        let control = crate::bind_owner_only(control)
            .with_context(|| format!("listening at {}", control.display()))?;
        control.set_nonblocking(true)?;
        let serving = Arc::clone(daemon);
        crate::run::service(daemon, "cladefsd ctl", move || async move {
            if let Err(err) = crate::control::serve_control_async(serving, control, tenants).await {
                log::error!("cladefsd: serving the control API: {err}");
                std::process::exit(1);
            }
        })?;
    }
    #[cfg(madsim)]
    {
        let address = control
            .to_str()
            .context("daemon.control_socket must be an address under madsim")?
            .parse()?;
        let serving = Arc::clone(daemon);
        drop(tokio::spawn(async move {
            if let Err(err) = crate::control::serve_control_on(serving, address, tenants).await {
                log::error!("cladefsd: serving the control API: {err}");
                // As the process exits outside the simulation: its node dies, which the simulation
                // starts again as a host's supervisor does (board 14567). Logging alone left a
                // simulated daemon running on with no control API, every call to it refused.
                panic!("{}: serving the control API: {err}", crate::EXITS);
            }
        }));
    }
    Ok(())
}
