// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the host's disk a tenant takes (TASK-94), counted, and limited at runtime through the
//! control API, a tenant's and every tenant's together, as its memory is ([`super::memory`]).
//!
//! **What is counted.** A tenant takes what its cells' files do, the cells in its directory, the
//! one its VM processes name cells in: each cell's footprint (`local_cell::footprint`, backlog
//! doc-22): its files' lengths, each rounded up to 4 KiB and counted once however many names it
//! has, and its directories, counted as its cell writes them. One rule for what is shared: a
//! cell is the tenant's whose directory holds it, and one in no tenant's directory is no
//! tenant's. A fork's directory holds what the fork wrote; what it shares of its base is in the
//! bucket, and read through the host's part cache (`CLADEFSD_PART_CACHE`), which is no tenant's:
//! copies of the bucket's objects that any tenant's cells read, which the disk governor bounds. A
//! tenant's reads can't fill the disk through it, and no tenant's limit depends on what another
//! read. The default tenant, of the daemon's own socket, has no directory, and is not counted.
//!
//! **How.** Nothing walks a tenant's directory but once, as it is granted, counting what the
//! cells in it hold that this process hasn't counted yet (TASK-539.5): from then on, each cell
//! counts what it writes as it writes it, and what goes as it goes, a write as the cells' page
//! cache takes it, uploaded or not. What the control API asks (`GetTenantDisk`) is read, not
//! counted anew. Until TASK-539.5 each tenant's directory was walked every 10 s, each walk writing
//! back every tenant's dirty pages first (TASK-538, TASK-525).
//!
//! **Limits.** Past its limit a tenant's writes fail with `ENOSPC`, and so do its VM processes'
//! makings of cells (an `OPEN` making one, a `FORK`), which its guest sees as a full disk; the
//! daemon goes on, and so do other tenants' writes. Past the limit of every tenant's together, any
//! tenant's do. Commits go on: what was written commits, uploads, and leaves the disk, as do
//! frees, which commits make. There are no limits until set. Its metrics name tenants by their
//! IDs.
//!
//! **Not directory quotas.** A filesystem's quota of a tenant's directory (XFS project quotas,
//! ext4's) refuses whichever write of the directory's comes past it: a cell closing and framing a
//! segment, which fails the cell (`local_cell`'s `Phase::Failed`), or a flush appending a
//! commit's record, rather than the guest's next write, which the daemon refuses before the cell
//! takes any of it. And it is the host's setup, a filesystem's that has them, which the daemon
//! can't set as tenants are granted.

use crate::Daemon;
use crate::governor::DiskHeadroom;
use crate::quota::QuotaRegistry;
use bucket_cell::host_disk::{self, HostDisk};
use cladefs_core::Errno;
use local_cell::footprint::{self, Allotment};
use std::collections::HashMap;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

/// What a cell a tenant's VM process makes is admitted as ([`footprint::STORE_MADE`]).
pub const STORE_MADE: u64 = footprint::STORE_MADE;

/// Per-daemon disk registry and governor startup state, owned by [`Daemon`].
pub(super) struct State {
    registry: Mutex<QuotaRegistry<Disk>>,
    started: OnceLock<()>,
}

impl State {
    pub(super) fn new() -> Self {
        Self {
            registry: Mutex::new(QuotaRegistry::new(footprint::DEFAULT_WEIGHT)),
            started: OnceLock::new(),
        }
    }
}

/// A tenant's disk: one [`Allotment`] per granted directory (one per JBOD disk), plus an optional
/// aggregate [`footprint::Group`] when a tenant spans multiple directories so its byte limit
/// applies to the sum across all its directories.
pub struct Disk {
    /// Its tenant's ID.
    tenant: u64,
    allotments: Vec<Arc<Allotment>>,
    group: Option<Arc<footprint::Group>>,
}

impl Disk {
    /// The disk of the tenant of the ID `tenant` on `daemon`, whose directory is `dir`: its cells
    /// counted, those this process hasn't counted yet by one listing each, limited as its ID is.
    #[cfg(test)]
    pub(super) fn new_on(daemon: &Daemon, tenant: u64, dir: &Path) -> std::io::Result<Arc<Self>> {
        Self::new_many_on(daemon, tenant, &[dir.to_path_buf()])
    }

    /// The disk of the tenant of the ID `tenant` on `daemon`, spanning one or more JBOD
    /// directories `dirs`: each directory gets its own per-disk [`Allotment`] for weighted
    /// per-disk shares under pressure, and when `dirs.len() > 1` they share a single
    /// [`footprint::Group`] enforcing the tenant's aggregate byte limit.
    pub(super) fn new_many_on(
        daemon: &Daemon,
        tenant: u64,
        dirs: &[PathBuf],
    ) -> std::io::Result<Arc<Self>> {
        if dirs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a tenant disk needs at least one directory",
            ));
        }
        let mut allotments = Vec::with_capacity(dirs.len());
        for dir in dirs {
            allotments.push(footprint::allotment_on(daemon.host.local(), dir)?);
        }
        let group = if allotments.len() > 1 {
            Some(footprint::Group::for_allotments(allotments.clone()))
        } else {
            allotments[0].set_group(None);
            None
        };
        let mut registry = daemon.disk.registry.lock().unwrap();
        let limit = registry.limit(tenant);
        let weight = registry.weight(tenant);
        if let Some(group) = &group {
            group.set_limit(limit);
        } else {
            for allotment in &allotments {
                allotment.set_limit(limit);
            }
        }
        for allotment in &allotments {
            allotment.set_weight(weight);
        }
        let disk = Arc::new(Self { tenant, allotments, group });
        registry.register(&disk);
        Ok(disk)
    }

    /// What it takes, in bytes: what its cells' files take across all its directories, counted as
    /// they write.
    pub fn used(&self) -> u64 {
        self.allotments.iter().map(|allotment| allotment.bytes()).sum()
    }

    /// Its limit, if it has one.
    pub fn limit(&self) -> Option<u64> {
        match &self.group {
            Some(group) => group.limit(),
            None => self.allotments[0].limit(),
        }
    }

    /// Whether any of its allotments refused its last write, its limit or every tenant's reached.
    pub(super) fn is_full(&self) -> bool {
        self.allotments.iter().any(|allotment| allotment.is_full())
    }
}

/// Limits the disk of the tenant `tenant` on `daemon` to `bytes`, or every tenant's together,
/// without one; or lifts the limit, without `bytes`.
pub(super) fn set_limit_on(
    daemon: &Daemon,
    tenant: Option<u64>,
    bytes: Option<u64>,
) -> Result<(), Errno> {
    let Some(id) = tenant else {
        footprint::set_total_limit_on(daemon.host.local(), bytes);
        return Ok(());
    };
    crate::grants::check_tenant(id)?;
    let mut registry = daemon.disk.registry.lock().unwrap();
    registry.set_limit(id, bytes);
    for disk in registry.alive().filter(|disk| disk.tenant == id) {
        if let Some(group) = &disk.group {
            group.set_limit(bytes);
        } else {
            for allotment in &disk.allotments {
                allotment.set_limit(bytes);
            }
        }
    }
    Ok(())
}

/// Limits the disk of the tenant `tenant` on the process's default daemon.
#[cfg(not(madsim))]
pub fn set_limit(tenant: Option<u64>, bytes: Option<u64>) -> Result<(), Errno> {
    set_limit_on(Daemon::process(), tenant, bytes)
}

/// cladefs: weighs the disk of the tenant `tenant` on `daemon`, alive now or granted later, against
/// the others' as their disks come under pressure (doc-22, TASK-539.10).
pub(super) fn set_weight_on(daemon: &Daemon, tenant: u64, weight: u64) -> Result<(), Errno> {
    crate::grants::check_tenant(tenant)?;
    let mut registry = daemon.disk.registry.lock().unwrap();
    registry.set_weight(tenant, weight);
    for disk in registry.alive().filter(|disk| disk.tenant == tenant) {
        for allotment in &disk.allotments {
            allotment.set_weight(weight);
        }
    }
    Ok(())
}

/// Weighs the disk of the tenant `tenant` on the process's default daemon.
#[cfg(not(madsim))]
pub fn set_weight(tenant: u64, weight: u64) -> Result<(), Errno> {
    set_weight_on(Daemon::process(), tenant, weight)
}

/// The limit of every tenant's disk together on `daemon`, if it has one.
pub(super) fn total_limit_on(daemon: &Daemon) -> Option<u64> {
    footprint::total_limit_on(daemon.host.local())
}

/// The limit of every tenant's disk together, if it has one.
#[cfg(not(madsim))]
pub fn total_limit() -> Option<u64> {
    total_limit_on(Daemon::process())
}

/// What every tenant's disk takes together on `daemon`.
pub(super) fn total_on(daemon: &Daemon) -> u64 {
    footprint::total_on(daemon.host.local()).bytes()
}

/// What every tenant's disk takes together.
#[cfg(not(madsim))]
pub fn total() -> u64 {
    total_on(Daemon::process())
}

/// A tenant's disk, or every tenant's, as the control API reports it ([`count`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted {
    /// What its cells' files take.
    pub bytes: u64,
    /// Its limit, if it has one.
    pub limit: Option<u64>,
    /// What it holds past `bytes` against its limit: its cells' reserves, and its writes
    /// admitted ([`Allotment::reserved`]).
    pub reserved: u64,
}

/// What the disk of the tenant `tenant` on `daemon` takes, or every tenant's together, without one,
/// and its limit, if it has one: `ENOENT` if no tenant `tenant` is alive. Read, not counted anew.
pub(super) fn count_on(daemon: &Daemon, tenant: Option<u64>) -> Result<Counted, Errno> {
    let Some(id) = tenant else {
        let all = footprint::total_on(daemon.host.local());
        let reserved = all.reserved() + all.pledged();
        return Ok(Counted { bytes: all.bytes(), limit: total_limit_on(daemon), reserved });
    };
    let registry = daemon.disk.registry.lock().unwrap();
    let disks: Vec<_> = registry.alive().filter(|disk| disk.tenant == id).collect();
    if disks.is_empty() {
        return Err(Errno::ENOENT);
    }
    let allotments = allotments(&disks);
    Ok(Counted {
        bytes: allotments.iter().map(|allotment| allotment.bytes()).sum(),
        limit: registry.limit(id),
        reserved: allotments.iter().map(|allotment| allotment.reserved()).sum(),
    })
}

/// What the disk of the tenant `tenant` on the process's default daemon takes.
#[cfg(not(madsim))]
pub fn count(tenant: Option<u64>) -> Result<Counted, Errno> {
    count_on(Daemon::process(), tenant)
}

/// The allotments of `disks`, a tenant's, each once, as one tenant granted again with its
/// directory has two disks of it, and a JBOD tenant spans several directories.
fn allotments(disks: &[Arc<Disk>]) -> Vec<&Arc<Allotment>> {
    let mut allotments: Vec<&Arc<Allotment>> =
        disks.iter().flat_map(|disk| disk.allotments.iter()).collect();
    allotments.sort_by_key(|allotment| Arc::as_ptr(allotment));
    allotments.dedup_by(|one, other| Arc::ptr_eq(one, other));
    allotments
}

/// A tenant's disk, as the metrics show it.
pub struct TenantDisk {
    /// Its tenant's ID.
    pub tenant: u64,
    /// What it takes, in bytes, counted as its cells write.
    pub bytes: u64,
    /// Its limit, if it has one.
    pub limit: Option<u64>,
    /// What it holds past `bytes` against its limit ([`Allotment::reserved`]).
    pub reserved: u64,
    /// Its weight ([`set_weight`]).
    pub weight: u64,
    /// What it keeps while its disk is under pressure, if it is.
    pub share: Option<u64>,
}

/// The disk of each tenant alive on `daemon`, by ID: a tenant alive twice, revoked and granted
/// again with another directory, is counted once, with both its directories'.
pub(super) fn tenants_on(daemon: &Daemon) -> Vec<TenantDisk> {
    let registry = daemon.disk.registry.lock().unwrap();
    let mut by_tenant: HashMap<u64, Vec<Arc<Disk>>> = HashMap::new();
    for disk in registry.alive() {
        by_tenant.entry(disk.tenant).or_default().push(disk);
    }
    let mut disks: Vec<_> = by_tenant
        .into_iter()
        .map(|(tenant, disks)| {
            let allotments = allotments(&disks);
            let shares = allotments.iter().filter_map(|allotment| allotment.share());
            let share = shares.reduce(u64::saturating_add);
            TenantDisk {
                tenant,
                bytes: allotments.iter().map(|allotment| allotment.bytes()).sum(),
                limit: registry.limit(tenant),
                reserved: allotments.iter().map(|allotment| allotment.reserved()).sum(),
                weight: registry.weight(tenant),
                share,
            }
        })
        .collect();
    disks.sort_by_key(|disk| disk.tenant);
    disks
}

/// The disk of each tenant alive on the process's default daemon.
#[cfg(not(madsim))]
pub fn tenants() -> Vec<TenantDisk> {
    tenants_on(Daemon::process())
}

/// cladefs: how the disk governor governs (doc-22, TASK-539.9): the headroom it leaves of each
/// filesystem, and the most the daemon keeps on all of them together, if fixed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskConfig {
    /// `CLADEFSD_DISK_HEADROOM`'s, if set ([`super::governor::disk_headroom`]).
    pub headroom: Option<DiskHeadroom>,
    /// `CLADEFSD_DISK_BYTES`, if set: cells and part cache together, on every disk.
    pub fixed: Option<u64>,
}

impl DiskConfig {
    /// Builds a [`DiskConfig`] from the TOML `[disk]` section.
    pub fn from_toml(cfg: &cladefs_config::DiskDefaultsConfig) -> Self {
        Self { headroom: cfg.headroom.map(|h| h.0), fixed: cfg.cap.map(|c| c.bytes()) }
    }
}

/// cladefs: starts, once, `daemon`'s disk governor, on a thread of its own, looking at its disks
/// every [`super::governor::INTERVAL`], and at once when a write is refused or the part cache
/// passes what its cells leave it (`bucket_cell::host_disk::wake_governor`). Later starts change
/// nothing.
pub(super) fn start_on(daemon: &Arc<Daemon>, config: DiskConfig) -> Result<(), String> {
    if daemon.disk.started.set(()).is_err() {
        return Ok(());
    }
    let bucket_host = daemon.host.bucket_host().clone();
    let daemon = Arc::downgrade(daemon);
    let errors = Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new()));
    let governing = move || {
        let daemon = daemon.clone();
        let errors = Arc::clone(&errors);
        async move {
            let Some(daemon) = daemon.upgrade() else { return false };
            let mut errors = errors.lock().await;
            govern_once_on(&daemon, config, &mut errors).await;
            true
        }
    };
    let every = crate::governor::INTERVAL;
    let woken = move |within| host_disk::wait_for_governor_on(&bucket_host, within);
    // cladefs: a thread of its own, or under madsim a task (`super::run`, doc-24 step 12).
    crate::run::every_async("disk governor", every, woken, governing)
        .map_err(|err| format!("starting the disk governor: {err}"))
}

/// Starts the process's default daemon's disk governor.
#[cfg(not(madsim))]
pub fn start(config: DiskConfig) -> Result<(), String> {
    start_on(Daemon::process(), config)
}

/// cladefs: `daemon`'s disk governor's look at the host's disks, as `config` says.
pub(super) async fn govern_once_on(
    daemon: &Daemon,
    config: DiskConfig,
    errors: &mut std::collections::HashSet<u64>,
) {
    let disks = HostDisk::all_on(daemon.host.bucket_host());
    govern_disks(daemon, &disks, config, errors).await;
}

/// The process's default daemon's disk governor's look at the host's disks.
#[cfg(not(madsim))]
pub fn govern_once(config: DiskConfig, errors: &mut std::collections::HashSet<u64>) {
    // Synchronous process/test entrypoint outside the simulation (#[cfg(not(madsim))]).
    futures::executor::block_on(govern_once_on(Daemon::process(), config, errors));
}

/// Apportions a global fixed cap `total` across `weights` proportionally without overflow so no
/// single busy disk starves peer JBOD disks.
fn apportion_cap(total: u64, weights: &[u64]) -> Vec<u64> {
    let n = weights.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![total];
    }
    let sum: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if sum == 0 {
        let base = total / (n as u64);
        let rem = total % (n as u64);
        return (0..n).map(|i| base + u64::from((i as u64) < rem)).collect();
    }
    let mut shares = Vec::with_capacity(n);
    let mut assigned = 0u64;
    for &w in weights {
        let share = ((u128::from(total) * u128::from(w)) / sum) as u64;
        shares.push(share);
        assigned += share;
    }
    let mut rem = total.saturating_sub(assigned);
    for share in &mut shares {
        if rem == 0 {
            break;
        }
        *share += 1;
        rem -= 1;
    }
    shares
}

async fn govern_disks(
    daemon: &Daemon,
    disks: &[Arc<HostDisk>],
    config: DiskConfig,
    errors: &mut std::collections::HashSet<u64>,
) {
    let cache = crate::storage::opened_cache(daemon);
    // Refresh per-disk POSIX WAL byte accounting before computing disk allowances and spare space
    // so WAL segments living on a managed disk's filesystem count toward `held()` and caps
    // (board 16996).
    daemon.refresh_host_disk_wal_bytes();
    // Sample every disk first so global cap apportioning uses each disk's effective capacity
    // fairly without one busy disk starving its JBOD peers.
    let mut sampled: Vec<(&Arc<HostDisk>, u64, host_disk::Sample)> =
        Vec::with_capacity(disks.len());
    for disk in disks {
        let dev = disk.dev().unwrap_or_default();
        match disk.sample() {
            Ok(sample) => {
                errors.remove(&dev);
                disk.record_sample_ok();
                sampled.push((disk, dev, sample));
            }
            Err(err) => {
                let state = disk.record_sample_error();
                if errors.insert(dev) {
                    log::error!(
                        "cladefsd: reading the space of disk {dev:#x} (state={}): {err}",
                        state.as_str()
                    );
                }
            }
        }
    }
    let global_shares: Option<Vec<u64>> = config.fixed.map(|fixed| {
        let weights: Vec<u64> =
            sampled.iter().map(|(disk, _, sample)| disk.effective_capacity(sample.size)).collect();
        apportion_cap(fixed, &weights)
    });
    for (idx, (disk, dev, sample)) in sampled.into_iter().enumerate() {
        let headroom_spec = disk.policy_headroom().or(config.headroom);
        let fs_headroom = crate::governor::disk_headroom(sample.size, headroom_spec);
        // What it counts that its filesystem doesn't hold yet: this disk's cells' pages dirty in
        // the cell page cache (board 5995) and the part cache's fills in flight.
        let in_flight = disk.dirty.get().saturating_add(disk.cache_writing.get());
        let fs_allowance =
            crate::governor::disk_allowance(disk.held(), sample.free, in_flight, fs_headroom);
        // Per-disk cap applies independently on top of filesystem free space, and when a cap is
        // smaller than the underlying filesystem, pressure headroom scales to the capped size so a
        // capped shared OS disk is not perpetually under pressure.
        let mut allowance = match disk.cap() {
            Some(cap) => fs_allowance.min(cap),
            None => fs_allowance,
        };
        if let Some(shares) = &global_shares {
            allowance = allowance.min(shares[idx]);
        }
        let effective_size = disk.effective_capacity(sample.size);
        let cap_headroom = crate::governor::disk_headroom(effective_size, headroom_spec);
        let headroom = fs_headroom.min(cap_headroom);
        let wal_used = disk.wal.get();
        let spare = allowance.saturating_sub(disk.cells.charged()).saturating_sub(wal_used);
        // Derived first: each part cache shard on this disk keeps what the cells leave (capped by
        // any per-disk `cache_cap`), down a band below it once it must give back, so that it
        // doesn't evict at every look.
        if let Some(cache) = &cache
            && let Some(held) = cache.bytes_on(disk)
        {
            let limit = match held > spare {
                true => spare.saturating_sub(headroom / 4),
                false => spare,
            };
            if let Err(err) = cache.set_limit_on(disk, limit, sample.size).await {
                log::warn!(
                    "cladefsd: evicting the part cache on disk {dev:#x} to {limit} bytes: {err}"
                );
            }
        }
        let was = disk.under_pressure();
        let pressure = crate::governor::pressured(was, spare, headroom);
        // Shared before the pressure is published, so that no cell is weighed against shares
        // still to come: what `govern` wakes waits on them (board 17374).
        share(
            daemon,
            disk,
            (allowance, crate::governor::pressure_threshold(was, headroom)),
            pressure,
        );
        disk.govern(allowance, headroom, pressure);
        // Urged as it begins: each urging closes the cells' open segments, however little they
        // hold.
        if pressure && !was {
            log::warn!(
                "cladefsd: disk {dev:#x} under pressure: its cells take {} bytes and reserve \
                 {} more of {allowance}, its filesystem {} bytes free; urging their uploads",
                disk.cells.bytes(),
                disk.cells.reserved() + disk.cells.pledged(),
                sample.free
            );
            disk.urge();
        }
    }
    if let Some(cache) = &cache {
        cache.probe_unhealthy().await;
    }
    daemon.sample_wal_devices();
}

/// cladefs: each host's disk's gauges on `daemon`, by name.
pub(super) fn host_disks_on(
    daemon: &Daemon,
) -> Vec<(&'static str, &'static str, Vec<(String, u64)>)> {
    type Gauge =
        (&'static str, &'static str, fn(&HostDisk, Option<&host_disk::Sample>) -> Option<u64>);
    let gauges: [Gauge; 17] = [
        ("cladefsd_host_disk_size_bytes", "A disk's filesystem's size.", |_, sample| {
            sample.map(|s| s.size)
        }),
        ("cladefsd_host_disk_free_bytes", "What a disk's filesystem has free.", |_, sample| {
            sample.map(|s| s.free)
        }),
        (
            "cladefsd_host_disk_headroom_bytes",
            "What the disk governor leaves free of a disk.",
            |disk, _| Some(disk.headroom()),
        ),
        (
            "cladefsd_host_disk_allowance_bytes",
            "What the disk governor allows the daemon on a disk.",
            |disk, _| Some(disk.allowance()),
        ),
        (
            "cladefsd_host_disk_cap_bytes",
            "Configured per-disk hard byte cap (0 if uncapped).",
            |disk, _| Some(disk.cap().unwrap_or(0)),
        ),
        (
            "cladefsd_host_disk_cache_cap_bytes",
            "Configured per-disk part-cache byte cap (0 if uncapped).",
            |disk, _| Some(disk.cache_cap().unwrap_or(0)),
        ),
        ("cladefsd_host_disk_stores_bytes", "What the cells on a disk take.", |disk, _| {
            Some(disk.cells.bytes())
        }),
        (
            "cladefsd_host_disk_unframed_bytes",
            "Of that, their files whose framing is to come.",
            |disk, _| Some(disk.cells.unframed()),
        ),
        (
            "cladefsd_host_disk_reserved_bytes",
            "What the cells' own work on a disk may still add.",
            |disk, _| Some(disk.cells.reserved()),
        ),
        ("cladefsd_host_disk_pledged_bytes", "What writes admitted on a disk hold.", |disk, _| {
            Some(disk.cells.pledged())
        }),
        ("cladefsd_host_disk_cache_bytes", "What the part cache keeps on a disk.", |disk, _| {
            Some(disk.cache.get())
        }),
        ("cladefsd_host_disk_wal_bytes", "What POSIX WAL segments hold on a disk.", |disk, _| {
            Some(disk.wal.get())
        }),
        (
            "cladefsd_host_disk_spare_bytes",
            "What the cells and WAL on a disk leave of its allowance.",
            |disk, _| {
                Some(
                    disk.allowance()
                        .saturating_sub(disk.cells.charged())
                        .saturating_sub(disk.wal.get()),
                )
            },
        ),
        (
            "cladefsd_host_disk_other_bytes",
            "What a disk's filesystem holds that the daemon counts as none of its own.",
            |disk, sample| sample.map(|s| s.used.saturating_sub(disk.held())),
        ),
        ("cladefsd_host_disk_pressure", "Whether a disk is under pressure: 1 if so.", |disk, _| {
            Some(u64::from(disk.under_pressure()))
        }),
        (
            "cladefsd_host_disk_state",
            "Disk runtime health state (0=online, 1=suspect, 2=offline, 3=returning).",
            |disk, _| Some(u64::from(disk.health().as_u8())),
        ),
        (
            "cladefsd_host_disk_placement",
            "Disk placement policy (0=read_write, 1=drain, 2=read_only).",
            |disk, _| Some(u64::from(disk.placement().as_u8())),
        ),
    ];
    let sampled: Vec<_> = (HostDisk::all_on(daemon.host.bucket_host()).into_iter())
        .filter_map(|disk| {
            // Board 7416 (review 494 #3105): use only the governor-published cached sample so
            // `/metrics` scrapes never block on `statvfs`; unavailable space gauges are omitted
            // while atomic counter/health gauges stay visible.
            let sample = disk.cached_sample();
            let dev = disk.dev()?;
            let device =
                format!("{}:{}", libc::major(dev as libc::dev_t), libc::minor(dev as libc::dev_t));
            Some((device, disk, sample))
        })
        .collect();
    (gauges.into_iter())
        .map(|(name, help, of)| {
            let values = sampled
                .iter()
                .filter_map(|(device, disk, sample)| {
                    of(disk, sample.as_ref()).map(|v| (device.clone(), v))
                })
                .collect();
            (name, help, values)
        })
        .collect()
}

/// cladefs: each host's disk's gauges, by name: their help, and each disk's value, by its device as
/// `MAJOR:MINOR` (`super::metrics`, doc-22). What can't be sampled is left out.
#[cfg(not(madsim))]
pub fn host_disks() -> Vec<(&'static str, &'static str, Vec<(String, u64)>)> {
    host_disks_on(Daemon::process())
}

/// cladefs: `daemon`'s disks as the stats file says them.
pub(super) fn line_on(daemon: &Daemon) -> String {
    let mut by_device: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (name, _, values) in host_disks_on(daemon) {
        let short = name.trim_start_matches("cladefsd_host_disk_").trim_end_matches("_bytes");
        for (device, value) in values {
            by_device.entry(device).or_default().push(format!("{short}={value}"));
        }
    }
    let disks: Vec<_> = (by_device.into_iter())
        .map(|(device, values)| format!("{device} {}", values.join(" ")))
        .collect();
    match disks.is_empty() {
        true => "disks: none".to_owned(),
        false => format!("disks: {}", disks.join("; ")),
    }
}

/// cladefs: the host's disks as the stats file says them (doc-22, TASK-539.11).
#[cfg(not(madsim))]
pub fn line() -> String {
    line_on(Daemon::process())
}

/// cladefs: shares what `disk`'s allowance leaves the tenants by their allotments' weights while it
/// is under pressure, each allotment on it refused past its share; none otherwise (TASK-539.10).
/// What its cells in no allotment take, the default tenant's, comes off first. And so what it
/// keeps them below pressure, including the recovery margin: past its share of that, an allotment's
/// cells' commits wait for their uploads (board 17374).
fn share(daemon: &Daemon, disk: &Arc<HostDisk>, (allowance, headroom): (u64, u64), pressure: bool) {
    let unshare = |allotment: &footprint::Allotment| {
        allotment.set_share(None);
        allotment.set_lag_share(None);
    };
    // Fast O(N) clear when healthy (review 306 finding 1790).
    if !pressure {
        for allotment in footprint::allotments_on(daemon.host.local()) {
            if Arc::ptr_eq(allotment.disk(), disk) {
                unshare(&allotment);
            }
        }
        return;
    }
    // Only live tenants registered on `daemon` receive weighted shares under pressure; any
    // non-live allotment still kept alive by closed cells on disk has its share cleared in O(N)
    // and its bytes accounted for in `others` so revoked tenants never starve live tenants
    // (board 15125, review 306 finding 1790).
    let live_disks: Vec<_> = daemon.disk.registry.lock().unwrap().alive().collect();
    let on_disk: Vec<_> = allotments(&live_disks)
        .into_iter()
        .filter(|allotment| Arc::ptr_eq(allotment.disk(), disk))
        .collect();
    let live_ptrs: std::collections::HashSet<usize> =
        on_disk.iter().map(|allotment| Arc::as_ptr(allotment) as usize).collect();
    for allotment in footprint::allotments_on(daemon.host.local()) {
        if Arc::ptr_eq(allotment.disk(), disk)
            && !live_ptrs.contains(&(Arc::as_ptr(&allotment) as usize))
        {
            unshare(&allotment);
        }
    }
    let allotted: u64 = on_disk.iter().map(|allotment| allotment.charged()).sum();
    let others = disk.cells.charged().saturating_sub(allotted).saturating_add(disk.wal.get());
    let weighted: Vec<_> =
        on_disk.iter().enumerate().map(|(at, allotment)| (at as u64, allotment.weight())).collect();
    for (at, share) in crate::governor::shares(allowance.saturating_sub(others), &weighted) {
        on_disk[at as usize].set_share(Some(share));
    }
    let below_pressure = allowance.saturating_sub(headroom).saturating_sub(others);
    for (at, share) in crate::governor::shares(below_pressure, &weighted) {
        on_disk[at as usize].set_lag_share(Some(share));
    }
}

#[cfg(all(test, not(madsim)))]
#[tokio::test]
async fn lag_share_tracks_pressure_through_partial_recovery() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let tenant = host_fs::blocking(|| Disk::new_on(&daemon, 1, dir.path())).unwrap();
    let allotment = &tenant.allotments[0];
    let disk = allotment.disk();
    let config = DiskConfig { fixed: Some(100), headroom: Some(DiskHeadroom::Bytes(20)) };
    let mut errors = std::collections::HashSet::new();
    // Enter below 20 spare, recover through the band and leave at 25.
    // With 22 spare there is still no room for a tenant backlog.
    // What takes the disk here is no allotment's: writes pledged on the disk itself, as the
    // default tenant's cells' are, which `share` takes off first. Not its WAL bytes, which each
    // look counts anew from the WAL volumes on it (`refresh_host_disk_wal_bytes`).
    let mut pledged = 0;
    for (used, share) in [(78, None), (81, Some(0)), (78, Some(0)), (75, None)] {
        disk.cells.pledge(pledged, false);
        disk.cells.pledge(used, true);
        pledged = used;
        govern_disks(&daemon, std::slice::from_ref(disk), config, &mut errors).await;
        assert!(errors.is_empty());
        assert_eq!(disk.under_pressure(), share.is_some());
        assert_eq!(allotment.lag_share(), share, "used {used}");
    }
}

#[cfg(all(test, not(madsim)))]
mod proptests {
    use super::*;
    use local_cell::footprint::{DiskFull, Pledge};
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    fn edge_u64() -> impl Strategy<Value = u64> {
        prop_oneof![
            4 => prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(2u64),
                Just(4095u64),
                Just(4096u64),
                Just(4097u64),
                Just(u64::MAX - 2),
                Just(u64::MAX - 1),
                Just(u64::MAX),
            ],
            3 => 0u64..=1024,
            3 => any::<u64>(),
        ]
    }

    fn quota_bytes() -> impl Strategy<Value = u64> {
        prop_oneof![
            5 => prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(4095u64),
                Just(4096u64),
                Just(4097u64),
                Just(16 << 10),
                Just(64 << 10),
                Just(256 << 10),
                Just(u64::MAX - 1),
            ],
            5 => 0u64..=(512 << 10),
        ]
    }

    #[derive(Clone, Debug)]
    enum QuotaOp {
        Admit { cell: usize, len: u64, grows: u64 },
        DropPledge { idx: usize },
        SetTenantLimit { tenant: usize, limit: Option<u64> },
        SetTotalLimit { limit: Option<u64> },
        SetShare { cell: usize, share: Option<u64> },
        SetWeight { tenant: usize, weight: u64 },
    }

    fn quota_ops() -> impl Strategy<Value = Vec<QuotaOp>> {
        let write_size = prop_oneof![
            4 => prop_oneof![Just(0u64), Just(1u64), Just(4096u64), Just(32 << 10), Just(128 << 10)],
            6 => 0u64..=(128 << 10),
        ];
        let op = prop_oneof![
            6 => (0usize..4, write_size.clone(), write_size)
                .prop_map(|(cell, len, grows)| QuotaOp::Admit { cell, len, grows }),
            5 => any::<usize>().prop_map(|idx| QuotaOp::DropPledge { idx }),
            3 => (0usize..3, prop::option::of(quota_bytes()))
                .prop_map(|(tenant, limit)| QuotaOp::SetTenantLimit { tenant, limit }),
            3 => prop::option::of(quota_bytes())
                .prop_map(|limit| QuotaOp::SetTotalLimit { limit }),
            2 => (0usize..4, prop::option::of(quota_bytes()))
                .prop_map(|(cell, share)| QuotaOp::SetShare { cell, share }),
            1 => (0usize..3, prop_oneof![Just(0u64), Just(1u64), Just(10u64), 0u64..=100])
                .prop_map(|(tenant, weight)| QuotaOp::SetWeight { tenant, weight }),
        ];
        prop::collection::vec(op, 1..=48)
    }

    proptest! {
        #[test]
        fn apportion_cap_conserves_total_and_respects_weights(
            total in edge_u64(),
            weights in prop::collection::vec(edge_u64(), 0..=16),
        ) {
            let shares = apportion_cap(total, &weights);
            prop_assert_eq!(shares.len(), weights.len());
            if weights.is_empty() {
                return Ok(());
            }
            let sum_shares: u128 = shares.iter().map(|&s| u128::from(s)).sum();
            prop_assert_eq!(
                sum_shares,
                u128::from(total),
                "apportion_cap must conserve total bytes exactly",
            );
            let sum_weights: u128 = weights.iter().map(|&w| u128::from(w)).sum();
            let n = weights.len() as u64;
            for (i, (&w, &s)) in weights.iter().zip(shares.iter()).enumerate() {
                let floor = if sum_weights == 0 {
                    total / n
                } else {
                    ((u128::from(total) * u128::from(w)) / sum_weights) as u64
                };
                prop_assert!(
                    s == floor || s == floor.saturating_add(1),
                    "share[{i}]={s} outside [{floor}, {floor}+1] for weight={w} total={total}",
                );
            }
        }

        #[test]
        fn governor_shares_and_pressure_hysteresis_invariants(
            target in edge_u64(),
            weights in prop::collection::vec(edge_u64(), 0..=16),
            headroom in edge_u64(),
            spare_extra in edge_u64(),
        ) {
            let tenants: Vec<(u64, u64)> =
                weights.iter().enumerate().map(|(i, &w)| (i as u64 + 1, w)).collect();
            let result = crate::governor::shares(target, &tenants);
            prop_assert_eq!(result.len(), tenants.len());

            let total_weight: u128 = weights.iter().map(|&w| u128::from(w)).sum();
            let sum_shares: u128 = result.iter().map(|&(_, s)| u128::from(s)).sum();
            prop_assert!(sum_shares <= u128::from(target), "shares must never exceed target");
            if total_weight == 0 {
                prop_assert_eq!(sum_shares, 0);
            } else {
                prop_assert!(
                    u128::from(target) - sum_shares < tenants.len() as u128,
                    "rounding loss must be strictly less than tenant count",
                );
            }
            for ((tid, w), (got_tid, share)) in tenants.iter().zip(result.iter()) {
                prop_assert_eq!(got_tid, tid);
                if *w == 0 {
                    prop_assert_eq!(*share, 0, "zero-weight tenant must receive zero share");
                }
            }
            // Monotonicity in weight.
            for i in 0..result.len() {
                for j in 0..result.len() {
                    if weights[i] <= weights[j] {
                        prop_assert!(result[i].1 <= result[j].1);
                    }
                }
            }

            // Pressure hysteresis band: [headroom, headroom.saturating_add(headroom / 4)).
            let recover = headroom.saturating_add(headroom / 4);
            for spare in [
                0,
                1,
                headroom.saturating_sub(1),
                headroom,
                headroom.saturating_add(1),
                recover.saturating_sub(1),
                recover,
                recover.saturating_add(1),
                u64::MAX,
                spare_extra,
            ] {
                prop_assert_eq!(crate::governor::pressured(false, spare, headroom), spare < headroom);
                prop_assert_eq!(crate::governor::pressured(true, spare, headroom), spare < recover);
                if spare >= headroom && spare < recover {
                    prop_assert!(!crate::governor::pressured(false, spare, headroom));
                    prop_assert!(crate::governor::pressured(true, spare, headroom));
                }
            }
        }
    }

    #[test]
    fn multi_tenant_disk_quota_pledge_conservation_and_caps() {
        let daemon = Daemon::new();
        let root = tempfile::tempdir().unwrap();
        let dir1 = tempfile::tempdir_in(root.path()).unwrap();
        let dir2 = tempfile::tempdir_in(root.path()).unwrap();
        let dir3a = tempfile::tempdir_in(root.path()).unwrap();
        let dir3b = tempfile::tempdir_in(root.path()).unwrap();

        let (t1, t2, t3, _cells, fp0, fp1, fp2, fp3) = host_fs::blocking(|| {
            let t1 = Disk::new_on(&daemon, 1, dir1.path()).unwrap();
            let t2 = Disk::new_on(&daemon, 2, dir2.path()).unwrap();
            let t3 = Disk::new_many_on(
                &daemon,
                3,
                &[dir3a.path().to_path_buf(), dir3b.path().to_path_buf()],
            )
            .unwrap();
            let c0 = tempfile::tempdir_in(dir1.path()).unwrap();
            let c1 = tempfile::tempdir_in(dir2.path()).unwrap();
            let c2 = tempfile::tempdir_in(dir3a.path()).unwrap();
            let c3 = tempfile::tempdir_in(dir3b.path()).unwrap();
            let h0 = local_cell::HostDir::new_on(daemon.host.local(), c0.path()).unwrap();
            let h1 = local_cell::HostDir::new_on(daemon.host.local(), c1.path()).unwrap();
            let h2 = local_cell::HostDir::new_on(daemon.host.local(), c2.path()).unwrap();
            let h3 = local_cell::HostDir::new_on(daemon.host.local(), c3.path()).unwrap();
            (
                t1,
                t2,
                t3,
                (c0, c1, c2, c3),
                Arc::clone(h0.footprint()),
                Arc::clone(h1.footprint()),
                Arc::clone(h2.footprint()),
                Arc::clone(h3.footprint()),
            )
        });
        let disks = [t1, t2, t3];
        let tenant_ids = [1u64, 2, 3];
        // Map each cell footprint index to its owning tenant index (cells 2 & 3 share tenant 3's Group).
        let cell_owner = [0usize, 1, 2, 2];
        let footprints = [fp0, fp1, fp2, fp3];
        let allotments = [
            Arc::clone(&disks[0].allotments[0]),
            Arc::clone(&disks[1].allotments[0]),
            Arc::clone(&disks[2].allotments[0]),
            Arc::clone(&disks[2].allotments[1]),
        ];
        let base_charged: [u64; 4] = std::array::from_fn(|c| allotments[c].charged());
        let base_reserved: [u64; 4] = std::array::from_fn(|c| allotments[c].reserved());

        let mut runner = TestRunner::new(Config::default());
        runner
            .run(&quota_ops(), |ops| {
                // Reset all limits, shares, and weights before each test case.
                set_limit_on(&daemon, None, None).unwrap();
                for &tid in &tenant_ids {
                    set_limit_on(&daemon, Some(tid), None).unwrap();
                    set_weight_on(&daemon, tid, footprint::DEFAULT_WEIGHT).unwrap();
                }
                for a in &allotments {
                    a.set_share(None);
                }

                let mut tenant_limits: [Option<u64>; 3] = [None; 3];
                let mut tenant_weights: [u64; 3] = [footprint::DEFAULT_WEIGHT; 3];
                let mut total_limit: Option<u64> = None;
                let mut shares: [Option<u64>; 4] = [None; 4];
                let mut cell_pledged: [u64; 4] = [0; 4];
                let mut pledges: Vec<(usize, Pledge)> = Vec::new();

                for op in ops {
                    match op {
                        QuotaOp::Admit { cell, len, grows } => {
                            let owner = cell_owner[cell];
                            let need = footprints[cell].admitted(len, grows);
                            let cell_charged =
                                |c: usize, pledged: &[u64; 4]| base_charged[c] + pledged[c];
                            let tenant_charged: u64 = (0..4)
                                .filter(|&c| cell_owner[c] == owner)
                                .map(|c| cell_charged(c, &cell_pledged))
                                .sum();
                            let total_charged: u64 =
                                (0..4).map(|c| cell_charged(c, &cell_pledged)).sum();

                            let expected_err = if tenant_limits[owner]
                                .is_some_and(|lim| tenant_charged.saturating_add(need) > lim)
                            {
                                Some(DiskFull::Allotment)
                            } else if total_limit
                                .is_some_and(|lim| total_charged.saturating_add(need) > lim)
                            {
                                Some(DiskFull::Total)
                            } else if shares[cell].is_some_and(|sh| {
                                cell_charged(cell, &cell_pledged).saturating_add(need) > sh
                            }) {
                                Some(DiskFull::Share)
                            } else {
                                None
                            };

                            match footprints[cell].admit(len, grows) {
                                Ok(pledge) => {
                                    prop_assert_eq!(
                                        expected_err,
                                        None,
                                        "admit succeeded despite cap violation {:?}",
                                        expected_err,
                                    );
                                    prop_assert_eq!(pledge.bytes(), need);
                                    cell_pledged[cell] += need;
                                    // Caps must strictly hold after admission.
                                    let new_tenant_charged: u64 = (0..4)
                                        .filter(|&c| cell_owner[c] == owner)
                                        .map(|c| cell_charged(c, &cell_pledged))
                                        .sum();
                                    let new_total_charged: u64 =
                                        (0..4).map(|c| cell_charged(c, &cell_pledged)).sum();
                                    if let Some(lim) = tenant_limits[owner] {
                                        prop_assert!(new_tenant_charged <= lim);
                                    }
                                    if let Some(lim) = total_limit {
                                        prop_assert!(new_total_charged <= lim);
                                    }
                                    if let Some(sh) = shares[cell] {
                                        prop_assert!(cell_charged(cell, &cell_pledged) <= sh);
                                    }
                                    pledges.push((cell, pledge));
                                }
                                Err(err) => {
                                    prop_assert_eq!(Some(err), expected_err);
                                }
                            }
                        }
                        QuotaOp::DropPledge { idx } => {
                            if !pledges.is_empty() {
                                let i = idx % pledges.len();
                                let (cell, pledge) = pledges.swap_remove(i);
                                cell_pledged[cell] -= pledge.bytes();
                                drop(pledge);
                            }
                        }
                        QuotaOp::SetTenantLimit { tenant, limit } => {
                            set_limit_on(&daemon, Some(tenant_ids[tenant]), limit).unwrap();
                            tenant_limits[tenant] = limit;
                        }
                        QuotaOp::SetTotalLimit { limit } => {
                            set_limit_on(&daemon, None, limit).unwrap();
                            total_limit = limit;
                        }
                        QuotaOp::SetShare { cell, share } => {
                            allotments[cell].set_share(share);
                            shares[cell] = share;
                        }
                        QuotaOp::SetWeight { tenant, weight } => {
                            set_weight_on(&daemon, tenant_ids[tenant], weight).unwrap();
                            tenant_weights[tenant] = weight;
                        }
                    }

                    // Exact conservation across every allotment, tenant Disk/Group, and host total.
                    for c in 0..4 {
                        prop_assert_eq!(allotments[c].pledged(), cell_pledged[c]);
                        prop_assert_eq!(
                            allotments[c].reserved(),
                            base_reserved[c] + cell_pledged[c]
                        );
                    }
                    let expected_total_res: u64 =
                        (0..4).map(|c| base_reserved[c] + cell_pledged[c]).sum();
                    let counted_total = count_on(&daemon, None).unwrap();
                    prop_assert_eq!(counted_total.reserved, expected_total_res);
                    prop_assert_eq!(counted_total.limit, total_limit);

                    for t in 0..3 {
                        let expected_t: u64 = (0..4)
                            .filter(|&c| cell_owner[c] == t)
                            .map(|c| base_reserved[c] + cell_pledged[c])
                            .sum();
                        let counted = count_on(&daemon, Some(tenant_ids[t])).unwrap();
                        prop_assert_eq!(counted.reserved, expected_t);
                        prop_assert_eq!(counted.limit, tenant_limits[t]);
                        prop_assert_eq!(disks[t].limit(), tenant_limits[t]);
                    }

                    let reported = tenants_on(&daemon);
                    prop_assert_eq!(reported.len(), 3);
                    for (t, td) in reported.iter().enumerate() {
                        let expected_t: u64 = (0..4)
                            .filter(|&c| cell_owner[c] == t)
                            .map(|c| base_reserved[c] + cell_pledged[c])
                            .sum();
                        let expected_share = (0..4)
                            .filter(|&c| cell_owner[c] == t)
                            .filter_map(|c| shares[c])
                            .reduce(u64::saturating_add);
                        prop_assert_eq!(td.tenant, tenant_ids[t]);
                        prop_assert_eq!(td.reserved, expected_t);
                        prop_assert_eq!(td.limit, tenant_limits[t]);
                        prop_assert_eq!(td.weight, tenant_weights[t]);
                        prop_assert_eq!(td.share, expected_share);
                    }
                }

                // Drop all pledges -> exact 0 pledged conservation, and subsequent valid admission works.
                pledges.clear();
                let base_total_res: u64 = base_reserved.iter().sum();
                prop_assert_eq!(count_on(&daemon, None).unwrap().reserved, base_total_res);
                for (t, &tid) in tenant_ids.iter().enumerate() {
                    let base_t_res: u64 =
                        (0..4).filter(|&c| cell_owner[c] == t).map(|c| base_reserved[c]).sum();
                    prop_assert_eq!(count_on(&daemon, Some(tid)).unwrap().reserved, base_t_res);
                    set_limit_on(&daemon, Some(tid), None).unwrap();
                }
                set_limit_on(&daemon, None, None).unwrap();
                for a in &allotments {
                    a.set_share(None);
                }
                let base_t3_res = base_reserved[2] + base_reserved[3];
                let check_pledge = footprints[2].admit(4096, 4096).unwrap();
                prop_assert!(check_pledge.bytes() >= 4096);
                prop_assert_eq!(
                    count_on(&daemon, Some(3)).unwrap().reserved,
                    base_t3_res + check_pledge.bytes(),
                );
                drop(check_pledge);
                prop_assert_eq!(count_on(&daemon, None).unwrap().reserved, base_total_res);
                Ok(())
            })
            .unwrap();
    }
}
