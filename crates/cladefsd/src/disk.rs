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

    #[cfg(not(madsim))]
    #[cfg(test)]
    pub(super) fn new(tenant: u64, dir: &Path) -> std::io::Result<Arc<Self>> {
        Self::new_on(Daemon::process(), tenant, dir)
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
            let share = shares.reduce(|one, other| one + other);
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
    let mut errors = std::collections::HashSet::new();
    let governing = move || {
        let Some(daemon) = daemon.upgrade() else { return false };
        govern_once_on(&daemon, config, &mut errors);
        true
    };
    let every = crate::governor::INTERVAL;
    let woken = move |within| host_disk::wait_for_governor_on(&bucket_host, within);
    // cladefs: a thread of its own, or under madsim a task (`super::run`, doc-24 step 12).
    crate::run::every("disk governor", every, woken, governing)
        .map_err(|err| format!("starting the disk governor: {err}"))
}

/// Starts the process's default daemon's disk governor.
#[cfg(not(madsim))]
pub fn start(config: DiskConfig) -> Result<(), String> {
    start_on(Daemon::process(), config)
}

/// cladefs: `daemon`'s disk governor's look at the host's disks, as `config` says.
pub(super) fn govern_once_on(
    daemon: &Daemon,
    config: DiskConfig,
    errors: &mut std::collections::HashSet<u64>,
) {
    let disks = HostDisk::all_on(daemon.host.bucket_host());
    govern_disks(daemon, &disks, config, errors);
}

/// The process's default daemon's disk governor's look at the host's disks.
#[cfg(not(madsim))]
pub fn govern_once(config: DiskConfig, errors: &mut std::collections::HashSet<u64>) {
    govern_once_on(Daemon::process(), config, errors);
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

fn govern_disks(
    daemon: &Daemon,
    disks: &[Arc<HostDisk>],
    config: DiskConfig,
    errors: &mut std::collections::HashSet<u64>,
) {
    let cache = crate::storage::opened_cache(daemon);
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
        // the cell page cache (board 5995) and the part cache's fills in flight. Unwritten CAS
        // reservations live in `cas_pinned` (not `disk.held()`), so they are NOT subtracted here
        // to avoid double-deducting them from `allowance` (review 571 #3675).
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
        // Reserve non-evictable CAS space out of the shared disk allowance for pressure, and
        // subtract full live CAS usage (`max(cas, cas_pinned)`) when sizing the part cache so
        // evictable CAS packs + part cache never exceed the shared disk cap (board 15951, review
        // 570 #3661, review 571 #3674).
        let spare =
            allowance.saturating_sub(disk.cells.charged()).saturating_sub(disk.cas_pinned.get());
        let cas_used = disk.cas.get().max(disk.cas_pinned.get());
        let part_cache_spare =
            allowance.saturating_sub(disk.cells.charged()).saturating_sub(cas_used);
        // Derived first: each part cache shard on this disk keeps what the cells and CAS leave
        // (capped by any per-disk `cache_cap`), down a band below it once it must give back, so
        // that it doesn't evict at every look.
        if let Some(cache) = &cache
            && let Some(held) = cache.bytes_on(disk)
        {
            let limit = match held > part_cache_spare {
                true => part_cache_spare.saturating_sub(headroom / 4),
                false => part_cache_spare,
            };
            if let Err(err) = cache.set_limit_on(disk, limit, sample.size) {
                log::warn!(
                    "cladefsd: evicting the part cache on disk {dev:#x} to {limit} bytes: {err}"
                );
            }
        }
        let was = disk.under_pressure();
        let pressure = crate::governor::pressured(was, spare, headroom);
        disk.govern(allowance, headroom, pressure);
        share(daemon, disk, allowance, pressure);
        // Trim evictable CAS packs on this disk when a lowered cap/allowance or part-cache usage
        // leaves total CAS bytes above `spare_for_cas()` (review 571 #3674).
        if let Some(cas) = daemon.cas.get()
            && cas.uses_disk(disk)
            && disk.cas.get() > disk.spare_for_cas()
        {
            cas.trim_disk();
        }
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
        cache.probe_unhealthy();
    }
    daemon.sample_wal_device();
    crate::cells::drain_pending_version_discards(daemon);
}

/// cladefs: each host's disk's gauges on `daemon`, by name.
pub(super) fn host_disks_on(
    daemon: &Daemon,
) -> Vec<(&'static str, &'static str, Vec<(String, u64)>)> {
    type Gauge =
        (&'static str, &'static str, fn(&HostDisk, Option<&host_disk::Sample>) -> Option<u64>);
    let gauges: [Gauge; 16] = [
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
        (
            "cladefsd_host_disk_spare_bytes",
            "What the cells on a disk leave of its allowance.",
            |disk, _| Some(disk.allowance().saturating_sub(disk.cells.charged())),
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
/// What its cells in no allotment take, the default tenant's, comes off first.
fn share(daemon: &Daemon, disk: &Arc<HostDisk>, allowance: u64, pressure: bool) {
    // Fast O(N) clear when healthy (review 306 finding 1790).
    if !pressure {
        for allotment in footprint::allotments_on(daemon.host.local()) {
            if Arc::ptr_eq(allotment.disk(), disk) {
                allotment.set_share(None);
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
            allotment.set_share(None);
        }
    }
    let allotted: u64 = on_disk.iter().map(|allotment| allotment.charged()).sum();
    let others =
        disk.cells.charged().saturating_sub(allotted).saturating_add(disk.cas_pinned.get());
    let weighted: Vec<_> =
        on_disk.iter().enumerate().map(|(at, allotment)| (at as u64, allotment.weight())).collect();
    for (at, share) in crate::governor::shares(allowance.saturating_sub(others), &weighted) {
        on_disk[at as usize].set_share(Some(share));
    }
}

#[cfg(test)]
mod tests {
    use super::{Disk, set_limit};
    use crate::Daemon;
    use local_cell::{Dir as _, File as _, HostDir};
    use std::sync::Arc;

    const MIB: u64 = 1 << 20;

    /// A write admitted holds its bytes, and what its cell's own work may add for them, until it
    /// lands, and is counted as its cell's file grows, whether or not the cells' page cache wrote
    /// it back: nothing counts the tenant anew between (doc-22).
    #[test]
    fn writes_are_held_until_they_land_and_counted_as_they_do() {
        use local_cell::footprint::DiskFull;
        let dir = tempfile::tempdir().unwrap();
        let cell_dir = dir.path().join("store");
        std::fs::create_dir(&cell_dir).unwrap();
        let disk = Disk::new(0xace, dir.path()).unwrap();
        let opened = HostDir::new(&cell_dir).unwrap();
        let footprint = opened.footprint().clone();
        let empty = disk.used();
        // A MiB written to no file the cell frames is admitted as two: it, and its framing.
        let admitted = local_cell::footprint::Reserve::BUCKET.admitted(MIB, 0);
        assert_eq!(admitted, 2 * MIB);
        set_limit(Some(0xace), Some(empty + footprint.reserved() + 2 * admitted)).unwrap();
        let writing = footprint.admit(MIB, 0).unwrap();
        assert_eq!(footprint.admit(2 * MIB, 0).map(drop), Err(DiskFull::Allotment));
        opened.create("written", true).unwrap().write_at(&vec![1; MIB as usize], 0).unwrap();
        drop(writing);
        assert_eq!(disk.used(), empty + MIB);
        assert_eq!(footprint.admit(2 * MIB, 0).map(drop), Err(DiskFull::Allotment));
        assert_eq!(footprint.admit(MIB, 0).map(drop), Ok(()));
    }

    /// TASK-538: counting one tenant, every tenant, and rendering their metrics write back no
    /// cell's pages: another tenant's dirty ones stay dirty, counted as written.
    #[test]
    fn counting_tenants_writes_back_nothing() {
        use local_cell::pages::{Options, PageCache};
        let (one, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let _disk = Disk::new(0x538, one.path()).unwrap();
        let theirs = Disk::new(0x539, other.path()).unwrap();
        let cell_dir = other.path().join("store");
        std::fs::create_dir(&cell_dir).unwrap();
        let cache = PageCache::without_flusher(Options::default());
        let dir = HostDir::on(local_cell::DiskDir::new(&cell_dir).unwrap(), cache.clone()).unwrap();
        // Open, its pages held: its last opening's going writes them back.
        let file = dir.create("dirty", true).unwrap();
        file.write_at(&vec![1; 4 << 12], 0).unwrap();
        let dirty = cache.usage().dirty;
        assert_eq!(dirty, 4 << 12);
        super::count(Some(0x538)).unwrap();
        super::count(None).unwrap();
        super::tenants();
        crate::metrics::render();
        assert_eq!(cache.usage().dirty, dirty);
        assert_eq!(theirs.used(), 4 << 12);
        drop(file);
    }

    /// What urges it counts its urgings ([`super::host_disk::Urge`]).
    #[derive(Default)]
    struct Urged(std::sync::atomic::AtomicUsize);

    impl super::host_disk::Urge for Urged {
        fn urge(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A governor allowed `fixed` bytes in all, leaving a MiB of each disk.
    fn governing(fixed: u64) {
        let headroom = Some(super::DiskHeadroom::Bytes(MIB));
        super::govern_once(
            super::DiskConfig { headroom, fixed: Some(fixed) },
            &mut Default::default(),
        );
    }

    /// TASK-539.9: the governor sizes the part cache to what its disk's cells leave of what it
    /// allows; urges the cells' uploaders as the disk comes under pressure, its cells leaving it
    /// less than its headroom, and not again while it stays so; and lets it go a quarter of the
    /// headroom past it (doc-22).
    #[test]
    fn the_governor_sizes_the_cache_to_what_cells_leave_and_urges_under_pressure() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir(&cache_dir).unwrap();
        Daemon::process()
            .configure_part_cache(&[cache_dir], crate::storage::DEFAULT_PART_CACHE_BYTES)
            .unwrap();
        let cache = crate::storage::part_cache(Daemon::process()).unwrap().unwrap();
        let disk = cache.disk().clone();
        let cell_dir = dir.path().join("store");
        std::fs::create_dir(&cell_dir).unwrap();
        let opened = HostDir::new(&cell_dir).unwrap();
        opened.create("data", true).unwrap().write_at(&vec![1; MIB as usize], 0).unwrap();
        let urged = Arc::new(Urged::default());
        let weak: std::sync::Weak<dyn super::host_disk::Urge> = Arc::downgrade(&urged) as _;
        disk.on_pressure(weak);
        let urgings = || urged.0.load(std::sync::atomic::Ordering::Relaxed);
        let charged = disk.cells.charged();

        governing(charged + 10 * MIB);
        assert_eq!((cache.capacity(), disk.under_pressure(), urgings()), (10 * MIB, false, 0));
        assert_eq!(disk.allowance(), charged + 10 * MIB);
        governing(charged + MIB / 2);
        assert_eq!((cache.capacity(), disk.under_pressure(), urgings()), (MIB / 2, true, 1));
        governing(charged + MIB / 2);
        assert_eq!(urgings(), 1, "urged as pressure began alone");
        governing(charged + MIB + MIB / 8);
        assert!(disk.under_pressure(), "let go within a quarter past the headroom");
        governing(charged + 2 * MIB);
        assert!(!disk.under_pressure());
    }

    /// TASK-539.10: under pressure, the governor shares what the disk's allowance leaves by the
    /// tenants' weights, a tenant past its share refused while one within its own writes; out of
    /// it, no share holds any. The metrics show the disk, and the tenants' weights and shares.
    #[test]
    fn weights_share_a_disk_under_pressure() {
        use local_cell::footprint::DiskFull;
        let dir = tempfile::tempdir().unwrap();
        let (heavy, light) = (dir.path().join("heavy"), dir.path().join("light"));
        std::fs::create_dir_all(heavy.join("store")).unwrap();
        std::fs::create_dir_all(light.join("store")).unwrap();
        let (heavy_disk, light_disk) =
            (Disk::new(0x3, &heavy).unwrap(), Disk::new(0x1, &light).unwrap());
        super::set_weight(0x3, 3).unwrap();
        let (heavy_cell, light_cell) = (
            HostDir::new(&heavy.join("store")).unwrap(),
            HostDir::new(&light.join("store")).unwrap(),
        );
        let disk = heavy_cell.footprint().disk().unwrap().clone();
        let charged = disk.cells.charged();
        let others =
            charged - heavy_disk.allotments[0].charged() - light_disk.allotments[0].charged();

        governing(charged + MIB / 2);
        assert!(disk.under_pressure());
        let base = charged + MIB / 2 - others;
        assert_eq!(heavy_disk.allotments[0].share(), Some(base * 3 / 4));
        assert_eq!(light_disk.allotments[0].share(), Some(base / 4));
        let light_room = base / 4 - light_disk.allotments[0].charged();
        // Admitted as twice itself, it and its framing, a little past the room.
        let past = light_room / 2 + MIB / 64;
        let admitted = local_cell::footprint::Reserve::BUCKET.admitted(past, 0);
        assert!((light_room..light_room + MIB / 16).contains(&admitted), "{admitted}");
        let refused = light_cell.footprint().admit(past, 0).map(drop);
        assert_eq!(refused, Err(DiskFull::Share));
        assert!(heavy_cell.footprint().admit(4096, 0).is_ok());
        assert!(super::line().contains(" pressure=1"), "{}", super::line());
        // Each of its disk's gauges, as its counters say them.
        let dev = disk.dev().unwrap() as libc::dev_t;
        let device = format!("{}:{}", libc::major(dev), libc::minor(dev));
        let gauge = |name: &str| {
            let (_, _, values) = (super::host_disks().into_iter())
                .find(|(named, _, _)| *named == name)
                .unwrap_or_else(|| panic!("no {name}"));
            values.into_iter().find(|(of, _)| *of == device).unwrap().1
        };
        let sample = disk.sample().unwrap();
        assert_eq!(gauge("cladefsd_host_disk_size_bytes"), sample.size);
        assert_eq!(gauge("cladefsd_host_disk_allowance_bytes"), charged + MIB / 2);
        assert_eq!(gauge("cladefsd_host_disk_headroom_bytes"), MIB);
        assert_eq!(gauge("cladefsd_host_disk_stores_bytes"), disk.cells.bytes());
        assert_eq!(gauge("cladefsd_host_disk_unframed_bytes"), disk.cells.unframed());
        assert_eq!(gauge("cladefsd_host_disk_reserved_bytes"), disk.cells.reserved());
        assert_eq!(gauge("cladefsd_host_disk_pledged_bytes"), disk.cells.pledged());
        assert_eq!(gauge("cladefsd_host_disk_cache_bytes"), disk.cache.get());
        let spare = (charged + MIB / 2).saturating_sub(disk.cells.charged());
        assert_eq!(gauge("cladefsd_host_disk_spare_bytes"), spare);
        assert_eq!(gauge("cladefsd_host_disk_pressure"), 1);
        // What its filesystem holds of others': within what others wrote between the samples.
        let other = gauge("cladefsd_host_disk_other_bytes");
        let used = disk.sample().unwrap().used;
        assert!(other.abs_diff(used.saturating_sub(disk.held())) < 64 * MIB, "{other}");
        let rendered = crate::metrics::render();
        for line in
            ["cladefsd_tenant_disk_weight{tenant=\"3\"} 3", "cladefsd_host_disk_pressure{device="]
        {
            assert!(rendered.contains(line), "no {line} in\n{rendered}");
        }
        assert!(
            rendered.contains(&format!(
                "cladefsd_tenant_disk_share_bytes{{tenant=\"1\"}} {}",
                base / 4
            ))
        );

        governing(charged + 64 * MIB);
        assert_eq!(
            (heavy_disk.allotments[0].share(), light_disk.allotments[0].share()),
            (None, None)
        );
        assert!(light_cell.footprint().admit(past, 0).is_ok());
    }

    /// board 5995: dirty pages in the cell page cache on Disk A reduce Disk A's allowance alone,
    /// leaving an unrelated Disk B's allowance, spare, part cache limit, and pressure untouched.
    #[test]
    fn dirty_pages_on_one_disk_do_not_affect_another_host_disk() {
        use bucket_cell::host_disk::{HostDisk, Sample};
        use local_cell::pages::{Cached, Options, PageCache};

        let size = 100 * MIB;
        let free = 20 * MIB;
        let headroom = 10 * MIB;
        let disk_a = HostDisk::in_memory(move || Sample { size, free, used: size - free });
        let disk_b = HostDisk::in_memory(move || Sample { size, free, used: size - free });

        let dir = local_cell::MemDisk::new();
        let cache = PageCache::without_flusher(Options::default());
        let file_a =
            Cached::on_disk(dir.create("a", true).unwrap(), &cache, Some(disk_a.clone())).unwrap();
        // Dirty 12 MiB on Disk A — more than Disk B's spare headroom above `headroom`.
        let dirty_bytes = 12 * MIB;
        file_a.write_at(&vec![0x5a; dirty_bytes as usize], 0).unwrap();
        disk_a.cells.charge(dirty_bytes, true);
        assert_eq!(disk_a.dirty.get(), dirty_bytes);
        assert_eq!(disk_b.dirty.get(), 0);

        let config =
            super::DiskConfig { headroom: Some(super::DiskHeadroom::Bytes(headroom)), fixed: None };
        let mut errors = std::collections::HashSet::new();
        super::govern_disks(&Daemon::new(), &[disk_a.clone(), disk_b.clone()], config, &mut errors);

        // Disk B has 0 held, 20 MiB free, 0 dirty, 10 MiB headroom => allowance = 10 MiB,
        // spare = 10 MiB, not under pressure (spare == headroom).
        assert_eq!(disk_b.allowance(), free - headroom);
        assert!(!disk_b.under_pressure(), "Disk A's dirty pages must not pressure Disk B");

        // Disk A has 12 MiB held and 12 MiB dirty not yet on disk: free(20) - in_flight(12) +
        // held(12) - headroom(10) = 10 MiB < charged(12 MiB) => under pressure.
        assert_eq!(disk_a.allowance(), (free - dirty_bytes) + dirty_bytes - headroom);
        assert!(disk_a.under_pressure());

        // Syncing file_a clears Disk A's dirty count cleanly.
        file_a.sync().unwrap();
        assert_eq!(disk_a.dirty.get(), 0);
    }

    /// Per-disk caps bound each disk independently on top of free space, scale pressure headroom
    /// to the capped capacity on shared OS disks, and apportion global fixed caps fairly by each
    /// disk's effective capacity instead of letting one disk starve another.
    #[test]
    fn per_disk_caps_and_fair_global_cap_govern_independently() {
        use bucket_cell::host_disk::{
            DiskHealthState, DiskPlacement, DiskPolicy, HostDisk, Sample,
        };
        use std::sync::atomic::{AtomicU64, Ordering};

        // Shared 100 MiB OS disk (80 MiB free) capped at 40 MiB, plus dedicated 100 MiB scratch
        // disk (90 MiB free) capped at 80 MiB.
        let os_free = Arc::new(AtomicU64::new(80 * MIB));
        let os_free_sample = os_free.clone();
        let disk_os = HostDisk::in_memory(move || {
            let free = os_free_sample.load(Ordering::Relaxed);
            Sample { size: 100 * MIB, free, used: 100 * MIB - free }
        });
        disk_os.set_policy(DiskPolicy {
            id: Some("os".into()),
            cap: Some(40 * MIB),
            headroom: Some(super::DiskHeadroom::Percent(10)),
            cache_cap: Some(10 * MIB),
            dirty_budget: Some(4 * MIB),
            placement: DiskPlacement::ReadWrite,
        });
        let disk_scratch =
            HostDisk::in_memory(move || Sample { size: 100 * MIB, free: 90 * MIB, used: 10 * MIB });
        disk_scratch.set_policy(DiskPolicy {
            id: Some("scratch".into()),
            cap: Some(80 * MIB),
            headroom: Some(super::DiskHeadroom::Percent(10)),
            cache_cap: None,
            dirty_budget: None,
            placement: DiskPlacement::ReadWrite,
        });

        let daemon = Daemon::new();
        let mut errors = std::collections::HashSet::new();
        super::govern_disks(
            &daemon,
            &[disk_os.clone(), disk_scratch.clone()],
            super::DiskConfig::default(),
            &mut errors,
        );
        // OS disk capped at 40 MiB; pressure headroom is 10% of 40 MiB = 4 MiB (not 10 MiB).
        assert_eq!(disk_os.allowance(), 40 * MIB);
        assert_eq!(disk_os.headroom(), 4 * MIB);
        assert!(!disk_os.under_pressure());
        assert_eq!(disk_scratch.allowance(), 80 * MIB);
        assert_eq!(disk_scratch.headroom(), 8 * MIB);
        assert!(!disk_scratch.under_pressure());

        // If external processes fill the OS disk down to 25 MiB free (10 MiB fs headroom =>
        // 15 MiB fs_allowance < 40 MiB cap), cladefs yields below the cap to protect the OS!
        os_free.store(25 * MIB, Ordering::Relaxed);
        super::govern_disks(
            &daemon,
            &[disk_os.clone(), disk_scratch.clone()],
            super::DiskConfig::default(),
            &mut errors,
        );
        assert_eq!(disk_os.allowance(), 15 * MIB);
        assert_eq!(disk_scratch.allowance(), 80 * MIB);

        // Restore OS free space and apply a 60 MiB global cap: apportioned 1:2 across 40 MiB and
        // 80 MiB effective capacities => 20 MiB and 40 MiB.
        os_free.store(80 * MIB, Ordering::Relaxed);
        super::govern_disks(
            &daemon,
            &[disk_os.clone(), disk_scratch.clone()],
            super::DiskConfig { headroom: None, fixed: Some(60 * MIB) },
            &mut errors,
        );
        assert_eq!(disk_os.allowance(), 20 * MIB);
        assert_eq!(disk_scratch.allowance(), 40 * MIB);

        // Placement & health checks: Drain refuses new cells but allows writes; ReadOnly refuses
        // writes; repeated sample errors degrade to Suspect -> Offline and recover on ok.
        disk_os.set_placement(DiskPlacement::Drain);
        assert!(!disk_os.accepts_new_cells());
        assert!(disk_os.accepts_writes());
        disk_os.set_placement(DiskPlacement::ReadOnly);
        assert!(!disk_os.accepts_new_cells());
        assert!(!disk_os.accepts_writes());
        disk_os.set_placement(DiskPlacement::ReadWrite);

        assert_eq!(disk_os.record_sample_error(), DiskHealthState::Suspect);
        assert!(!disk_os.accepts_new_cells());
        assert_eq!(disk_os.record_sample_error(), DiskHealthState::Suspect);
        assert_eq!(disk_os.record_sample_error(), DiskHealthState::Offline);
        assert!(!disk_os.accepts_writes());
        disk_os.record_sample_ok();
        assert_eq!(disk_os.health(), DiskHealthState::Online);
        assert!(disk_os.accepts_new_cells());
    }

    /// Revoked tenants' `Allotment`s are never pruned from `host.footprints.allotments`, so
    /// `disk::share()` continues dividing a pressured disk's allowance across every dead tenant
    /// that ever ran on the host, starving the remaining live tenant with `DiskFull::Share`
    /// (`ENOSPC`) while growing `allotments` unboundedly.
    #[test]
    fn revoked_tenants_allotments_starve_live_tenant_under_disk_pressure() {
        let daemon = Daemon::new();
        let dir = tempfile::tempdir().unwrap();

        // Simulate 20 tenants that ran on this host and were revoked/dropped.
        for i in 1..=20u64 {
            let dead_dir = dir.path().join(format!("dead-{i}"));
            std::fs::create_dir(&dead_dir).unwrap();
            let dead = Disk::new_on(&daemon, 100 + i, &dead_dir).unwrap();
            drop(dead);
        }
        assert!(super::tenants_on(&daemon).is_empty(), "all 20 revoked tenants should be gone");

        // Now a single live tenant owns the disk and writes 1 MiB.
        let live_dir = dir.path().join("live");
        let cell_dir = live_dir.join("store");
        std::fs::create_dir_all(&cell_dir).unwrap();
        let live = Disk::new_on(&daemon, 200, &live_dir).unwrap();
        let opened = HostDir::new_on(daemon.host.local(), &cell_dir).unwrap();
        opened.create("data", true).unwrap().write_at(&vec![0x5a; MIB as usize], 0).unwrap();

        let disk = opened.footprint().disk().unwrap().clone();
        let charged = disk.cells.charged();
        // Put the disk under pressure with 10 MiB of spare room (< 16 MiB headroom).
        super::govern_once_on(
            &daemon,
            super::DiskConfig {
                headroom: Some(super::DiskHeadroom::Bytes(16 * MIB)),
                fixed: Some(charged + 10 * MIB),
            },
            &mut Default::default(),
        );
        assert!(disk.under_pressure());

        let live_tenants = super::tenants_on(&daemon);
        assert_eq!(live_tenants.len(), 1);
        let share = live_tenants[0].share.expect("live tenant should have a share under pressure");
        let admitted = opened.footprint().admit(2 * MIB, 0);
        drop(live);

        assert!(
            share >= charged + 8 * MIB && admitted.is_ok(),
            "sole live tenant starved under disk pressure by 20 dead allotments: \
             share={share} bytes (expected >= {}), admit(2 MiB)={:?}",
            charged + 8 * MIB,
            admitted.err()
        );
    }

    /// Every multi-disk JBOD tenant (`dirs.len() > 1`) creates a strong `Arc` reference cycle
    /// between `footprint::Group` (`members: Vec<Arc<Allotment>>`) and `footprint::Allotment`
    /// (`group: Option<Arc<Group>>`), permanently leaking the `Group`, all its `Allotment`s, and
    /// their `HostDisk` handles even after both `Disk` and `Daemon` are dropped.
    #[test]
    fn jbod_multi_disk_tenant_group_allotment_cycle_leaks_memory() {
        let daemon = Daemon::new();
        let dir = tempfile::tempdir().unwrap();
        let d0 = dir.path().join("d0");
        let d1 = dir.path().join("d1");
        std::fs::create_dir(&d0).unwrap();
        std::fs::create_dir(&d1).unwrap();

        let disk = Disk::new_many_on(&daemon, 300, &[d0, d1]).unwrap();
        let weak_allotment = Arc::downgrade(&disk.allotments[0]);
        let weak_group =
            Arc::downgrade(disk.group.as_ref().expect("multi-disk tenant creates a Group"));

        drop(disk);
        drop(daemon);

        assert!(
            weak_group.upgrade().is_none() && weak_allotment.upgrade().is_none(),
            "JBOD multi-disk Group <-> Allotment Arc cycle leaked after Disk and Daemon dropped \
             (group_alive={}, allotment_alive={})",
            weak_group.upgrade().is_some(),
            weak_allotment.upgrade().is_some()
        );
    }

    /// Review 571 #3674 & #3675: unwritten CAS reservations (`cas_pinned > cas`) must NOT be
    /// deducted inside `disk_allowance` (which would double-count them when cells/CAS/part-cache
    /// subtract `cas_pinned` from `allowance`), and live CAS footprint subtracts from
    /// `spare_for_part_cache()`.
    #[test]
    fn governor_does_not_double_deduct_unwritten_cas_reservations() {
        use bucket_cell::host_disk::{HostDisk, Sample};

        let daemon = Daemon::new();
        let free = 1024 * MIB;
        let headroom = 64 * MIB;
        let disk = HostDisk::in_memory(move || Sample { size: 2048 * MIB, free, used: 1024 * MIB });
        // 600 MiB unwritten CAS reservation (0 bytes written on disk yet).
        disk.cas_pinned.set(600 * MIB);
        disk.cas.set(0);

        super::govern_disks(
            &daemon,
            std::slice::from_ref(&disk),
            super::DiskConfig { headroom: Some(super::DiskHeadroom::Bytes(headroom)), fixed: None },
            &mut Default::default(),
        );
        // Allowance must remain `free - headroom` = 960 MiB (NOT 360 MiB!).
        assert_eq!(disk.allowance(), free - headroom);
        assert_eq!(disk.spare_for_part_cache(), (free - headroom) - 600 * MIB);
    }
}
