// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's memory, which its cached extents' pages are of (TASK-50.3): the memory a tenant
//! holds, its arena's, and every tenant's together, each limited at runtime through the control
//! API. Past a limit the daemon evicts the clean pages asked for longest ago, the tenant's own
//! past the tenant's, any tenant's past the total; with none left to evict, what would take more
//! fails with `ENOMEM` (the slabs' relief, with `crate::cache`'s evictor), and the daemon
//! goes on. cladefs: but for a page-in past the total, as the host's memory is full, which waits
//! for a page rather than fail its guest's fault, which killed its VM (`slabs::room_may_come`,
//! board 5662); the governor keeps a floor and refuses cells meanwhile (`super::governor`).
//! cladefs: the private pages of a window that copies on write are its VM process's
//! memory, not the daemon's, and count against none of this (backlog doc-13, TASK-501). Its
//! metrics name tenants by their IDs.

use crate::Daemon;
use crate::quota::QuotaRegistry;
use crate::server::{Parking, Tenant};
use cladefs_core::Errno;
use cladefs_core::slabs::{ArenaBudget, SLAB};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Per-daemon memory governance, tenant registry, held-parts cache, and in-flight byte budgets,
/// owned by [`Daemon`].
pub(super) struct State {
    /// The tenants alive, and their limits, under one lock, so that a tenant made as its limit is
    /// set is limited as it was set.
    registry: Mutex<Registry>,
    /// cladefs: what the governor allows every tenant's memory together, as the host's free memory
    /// goes ([`super::governor`], TASK-358): unlimited for a daemon not governed.
    governed: AtomicU64,
    /// cladefs: the parts of segments the daemon's cells pack as they fill, held until their
    /// framings (`local_cell::HeldParts`, TASK-400).
    held_parts: Arc<local_cell::HeldParts>,
    /// cladefs: the bytes in flight of every tenant whose own aren't set ([`set_in_flight`]).
    tenant_in_flight: Arc<AtomicU64>,
    /// cladefs: what every tenant's connections have the daemon hold together (board 8465).
    total_in_flight: Arc<InFlight>,
    /// Daemon-scoped heap buffer tracker and relief handle for open [`block_device::BlockDevice`]
    /// instances (`dirty_buf`, `plan_data`, `plan_owners`).
    pub(super) block_buffers: Arc<block_device::MemoryTracker>,
    /// Daemon-scoped memory budget and relief coordinator for Linux `F_DISK` commit queues,
    /// per-VM buffer pools, and shared copy/flush worker scratch buffers.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(super) disk_commits: Arc<crate::memory_backend::DiskCommitMemory>,
    /// Tracks a zero-yield `IdleOnly` eviction pass (`(recheck_after, idle_change_seq, bytes)`) so
    /// sustained `IdleOnly` pressure does not rescan every cached extent every 100 ms when no
    /// idle extents remain.
    idle_empty: Mutex<Option<(std::time::Instant, u64, u64)>>,
}

impl State {
    pub(super) fn new() -> Self {
        let block_buffers = Arc::new(block_device::MemoryTracker::new());
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        let disk_commits = crate::memory_backend::DiskCommitMemory::new(Arc::clone(&block_buffers));
        Self {
            registry: Mutex::new(Registry {
                quotas: QuotaRegistry::new(DEFAULT_WEIGHT),
                versions: Vec::new(),
                budgets: HashMap::new(),
                in_flight: None,
                total: None,
            }),
            governed: AtomicU64::new(u64::MAX),
            held_parts: local_cell::HeldParts::new(),
            tenant_in_flight: Arc::new(AtomicU64::new(DEFAULT_TENANT_IN_FLIGHT)),
            total_in_flight: Arc::new(InFlight::made(DefaultBudget::Fixed(
                DEFAULT_TOTAL_IN_FLIGHT,
            ))),
            block_buffers,
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            disk_commits,
            idle_empty: Mutex::new(None),
        }
    }

    pub(super) fn disk_commits_total(&self) -> u64 {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        {
            self.disk_commits.total_bytes()
        }
        #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
        {
            0
        }
    }

    pub(super) fn disk_commits_peak(&self) -> u64 {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        {
            self.disk_commits.peak_bytes()
        }
        #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
        {
            0
        }
    }

    pub(super) fn disk_commits_limit(&self) -> u64 {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        {
            self.disk_commits.limit()
        }
        #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
        {
            0
        }
    }

    pub(super) fn govern_disk_commits(
        &self,
        active_limit: u64,
        combined_limit: u64,
        idle_target: u64,
    ) {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        self.disk_commits.govern(active_limit, combined_limit, idle_target);
        #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
        let _ = (active_limit, combined_limit, idle_target);
    }
}

/// cladefs: a tenant's weight unless it is set: each tenant alike.
pub const DEFAULT_WEIGHT: u64 = 1;

struct Registry {
    /// Live tenants, their byte limits, and their weights (`super::quota`, board 11703).
    quotas: QuotaRegistry<Tenant>,
    // One per recovered reader, never per attachment. These are memory
    // accounts only and must never participate in tenant grant lookup.
    versions: Vec<(u64, cladefs_core::pages::ArenaId, std::sync::Weak<cladefs_core::pages::Arena>)>,
    budgets: HashMap<u64, Arc<ArenaBudget>>,
    /// cladefs: the tenants' bytes in flight ([`InFlight`]), by ID, as their limits are.
    in_flight: Option<HashMap<u64, u64>>,
    /// cladefs: the limit on every tenant's memory together the control API set, if it did, which
    /// the governor's allowance lowers further ([`govern`]).
    total: Option<u64>,
}

impl Registry {
    fn alive(&self) -> impl Iterator<Item = Arc<Tenant>> + '_ {
        self.quotas.alive()
    }

    fn arenas(&self) -> impl Iterator<Item = (u64, cladefs_core::pages::ArenaId)> + '_ {
        self.alive().map(|tenant| (tenant.id(), tenant.arena())).chain(
            self.versions
                .iter()
                .filter_map(|(id, key, arena)| (arena.strong_count() != 0).then_some((*id, *key))),
        )
    }

    fn limit(&self, tenant: u64) -> Option<u64> {
        self.quotas.limit(tenant)
    }

    fn weight(&self, tenant: u64) -> u64 {
        self.quotas.weight(tenant)
    }

    /// Limits every tenant's memory together to the least of the control API's limit and the
    /// governor's allowance, which is the host's memory if `hosts`.
    fn apply_total(&self, host: &cladefs_core::Host, governed: u64, hosts: bool) {
        let cap = self.total.unwrap_or(u64::MAX).min(governed);
        host.slabs().set_total_cap((cap != u64::MAX).then_some(cap));
        // cladefs: whose the cap is: the governor's of the host's memory, which page-ins finding no
        // page wait out, as the host's memory comes back; or the control API's, or a fixed
        // budget's, which never grows, which they fail past (board 5662, board 17698).
        host.cache().set_total_is_the_hosts(
            hosts && governed != u64::MAX && governed <= self.total.unwrap_or(u64::MAX),
        );
    }
}

/// cladefs: whether `daemon`'s governor allows its memory the host's, which comes back, rather than
/// a fixed budget's, which never grows (`crate::governor::FixedBudget`, board 17698).
fn hosts_memory(daemon: &Daemon) -> bool {
    crate::governor::fixed_on(daemon).is_none()
}

/// The tenant of the ID `id` on `daemon`, whose cells are in `dirs` (canonical, sorted), alive,
/// if one is: one revoked whose VM processes live on, which a grant of it again goes on with
/// (TASK-79.36).
pub(super) fn alive_on(
    daemon: &Daemon,
    id: u64,
    dirs: &[std::path::PathBuf],
) -> Option<Arc<Tenant>> {
    let registry = daemon.memory.registry.lock().unwrap();
    registry.alive().find(|tenant| tenant.id() == id && tenant.dirs() == Some(dirs))
}

/// cladefs: the tenant of the ID `id` alive on `daemon`, granted or still serving VM processes, if
/// there is one.
#[cfg(not(madsim))]
pub(super) fn tenant_on(daemon: &Daemon, id: u64) -> Option<Arc<Tenant>> {
    let registry = daemon.memory.registry.lock().unwrap();
    registry.alive().find(|tenant| tenant.id() == id)
}

pub(super) fn register_version(daemon: &Daemon, id: u64, arena: &Arc<cladefs_core::pages::Arena>) {
    let mut registry = daemon.memory.registry.lock().unwrap();
    if let Some(budget) = registry.budgets.get(&id) {
        daemon.host.slabs().set_arena_budget(arena.id(), Some(budget.clone()));
    }
    registry.versions.retain(|(_, _, arena)| arena.strong_count() != 0);
    registry.versions.push((id, arena.id(), Arc::downgrade(arena)));
}

/// Counts `tenant`, new, among those alive on `daemon`, limited as its ID is.
pub(super) fn register_on(daemon: &Daemon, tenant: &Arc<Tenant>) {
    let mut registry = daemon.memory.registry.lock().unwrap();
    if let Some(budget) = registry.budgets.get(&tenant.id()) {
        daemon.host.slabs().set_arena_budget(tenant.arena(), Some(budget.clone()));
    }
    let budget = registry.in_flight.as_ref().and_then(|set| set.get(&tenant.id()).copied());
    tenant.in_flight().set_budget(budget);
    registry.quotas.register(tenant);
}

/// Limits the memory of the tenant `tenant` on `daemon` to `bytes`, rounded down to pages, or
/// every tenant's together, without one; or lifts the limit, without `bytes`.
pub(super) fn set_limit_on(
    daemon: &Daemon,
    tenant: Option<u64>,
    bytes: Option<u64>,
) -> Result<(), Errno> {
    if bytes.is_some_and(|bytes| bytes < SLAB) {
        return Err(Errno::EINVAL);
    }
    let Some(id) = tenant else {
        let mut registry = daemon.memory.registry.lock().unwrap();
        registry.total = bytes;
        let governed = daemon.memory.governed.load(Ordering::Relaxed);
        registry.apply_total(&daemon.host, governed, hosts_memory(daemon));
        return Ok(());
    };
    crate::grants::check_tenant(id)?;
    let mut registry = daemon.memory.registry.lock().unwrap();
    registry.quotas.set_limit(id, bytes);
    let budget = bytes.map(ArenaBudget::new);
    if let Some(budget) = &budget {
        registry.budgets.insert(id, budget.clone());
    } else {
        registry.budgets.remove(&id);
    }
    for (_, arena) in registry.arenas().filter(|(owner, _)| *owner == id) {
        daemon.host.slabs().set_arena_budget(arena, budget.clone());
    }
    Ok(())
}

/// Limits the memory of `tenant` on the process's default daemon.
#[cfg(not(madsim))]
pub fn set_limit(tenant: Option<u64>, bytes: Option<u64>) -> Result<(), Errno> {
    set_limit_on(Daemon::process(), tenant, bytes)
}

/// cladefs: weighs the tenant `tenant`'s memory on `daemon`, alive now or granted later, against
/// the others' as the host's memory runs low (TASK-358).
pub(super) fn set_weight_on(daemon: &Daemon, tenant: u64, weight: u64) -> Result<(), Errno> {
    crate::grants::check_tenant(tenant)?;
    let mut registry = daemon.memory.registry.lock().unwrap();
    registry.quotas.set_weight(tenant, weight);
    Ok(())
}

/// Weighs the tenant `tenant`'s memory on the process's default daemon.
#[cfg(not(madsim))]
pub fn set_weight(tenant: u64, weight: u64) -> Result<(), Errno> {
    set_weight_on(Daemon::process(), tenant, weight)
}

/// cladefs: the parts of segments `daemon`'s cells pack as they fill, held until their framings,
/// which they share (`local_cell::HeldParts`, TASK-400).
pub(super) fn held_parts_on(daemon: &Daemon) -> &Arc<local_cell::HeldParts> {
    &daemon.memory.held_parts
}

/// cladefs: the parts held on the process's default daemon.
#[cfg(not(madsim))]
pub fn held_parts() -> &'static Arc<local_cell::HeldParts> {
    &Daemon::process().memory.held_parts
}

/// cladefs: what each of a daemon's holders of memory holds now, in bytes (board 17698): its caches,
/// which the governor holds within its allowance ([`Held::caches`]), and its work, which each holds
/// within a bound of its own. One list, which the governor counts and the stats line says
/// (`super::telemetry`), so that no holder is one's and not the other's.
#[derive(Clone, Copy, Default)]
pub(super) struct Held {
    /// The extent cache's arenas.
    pub slabs: u64,
    /// The cells' page cache's pages, and of them those dirty.
    pub pages: u64,
    pub pages_dirty: u64,
    /// The parts held for framings ([`held_parts_on`]).
    pub held_parts: u64,
    /// The framings' buffers, those of framings under way and those kept for the next.
    pub framing_in_use: u64,
    pub framing_kept: u64,
    /// The fetchers' recent parts and objects' tails.
    pub recent: u64,
    pub tails: u64,
    /// The decoded maps kept and the versions' memory.
    pub decoded_kept: u64,
    pub versions: u64,
    /// Linux `F_DISK` async commit queues (queued + in-flight copied guest pages), per-VM pooled
    /// snapshot buffers, and copy/flush worker scratch buffers.
    pub disk_commits: u64,
    /// `BlockDevice` dirty and planning heap buffers (`dirty_buf`, `plan_data`, `plan_owners`).
    pub block_buffers: u64,
    /// The uploads' objects, the tenants' bytes in flight and the cells' maps of their extents.
    pub uploads: u64,
    pub in_flight: u64,
    pub extents: u64,
}

impl Held {
    /// What `daemon`'s holders hold now.
    pub(super) fn on(daemon: &Daemon) -> Self {
        let pages = daemon.host.local().pages().usage();
        let fetch = cladefs_core::bucket::memory_on(&daemon.host);
        Self {
            slabs: daemon.host.slabs().arenas_bytes(),
            pages: pages.held,
            pages_dirty: pages.dirty,
            held_parts: held_parts_on(daemon).bytes(),
            framing_in_use: local_cell::framing_buffers_in_use_bytes(),
            framing_kept: local_cell::framing_buffers_bytes(),
            recent: fetch.recent_bytes(),
            tails: fetch.tails_bytes(),
            decoded_kept: cladefs_core::host_cell::decoded_kept_bytes_on(&daemon.host),
            versions: daemon.versions.bytes(daemon),
            disk_commits: daemon.memory.disk_commits_total(),
            block_buffers: daemon.memory.block_buffers.held(),
            uploads: cladefs_core::bucket::upload_memory_on(&daemon.host).held,
            in_flight: in_flight_held_on(daemon),
            extents: crate::process::extents_held_on(daemon),
        }
    }

    /// What its caches hold: what the governor governs, trimming each to what it allows
    /// ([`trim_derived_caches`]).
    pub(super) fn caches(&self) -> u64 {
        self.slabs
            + self.pages
            + self.held_parts
            + self.framing_kept
            + self.recent
            + self.tails
            + self.decoded_kept
            + self.versions
            + self.disk_commits
            + self.block_buffers
    }
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "slabs={} pages={} pages-dirty={} held-parts={} framing-in-use={} framing-kept={} \
             recent={} tails={} decoded-kept={} versions={} disk-commits={} block-buffers={} \
             uploads={} in-flight={} extents={}",
            self.slabs,
            self.pages,
            self.pages_dirty,
            self.held_parts,
            self.framing_in_use,
            self.framing_kept,
            self.recent,
            self.tails,
            self.decoded_kept,
            self.versions,
            self.disk_commits,
            self.block_buffers,
            self.uploads,
            self.in_flight,
            self.extents,
        )
    }
}

/// cladefs: the memory `daemon`'s governor governs ([`govern_on`]), in bytes: its caches'.
pub(super) fn governed_bytes_on(daemon: &Daemon) -> u64 {
    Held::on(daemon).caches()
}

/// cladefs: the memory the process's default daemon's governor governs.
#[cfg(not(madsim))]
pub fn governed_bytes() -> u64 {
    governed_bytes_on(Daemon::process())
}

/// cladefs: `daemon`'s governor's look at the host's memory (TASK-358), reclaiming all eligible
/// memory down to `allowance`.
#[cfg(not(madsim))]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn govern_on(daemon: &Arc<Daemon>, allowance: u64) {
    govern_with_on(
        daemon,
        allowance,
        crate::governor::ReclaimMode::Mapped { max_shrink_bytes: u64::MAX },
    )
    .await
}

/// Applies the initial fixed-budget bounds on `daemon` before the first periodic governor tick
/// runs so `in_flight`, `F_DISK` commit queues, and `BlockDevice` buffers are constrained from
/// startup.
pub(super) fn apply_initial_fixed_limits(daemon: &Daemon, allowance: u64) {
    trim_derived_caches(daemon, allowance);
    let registry = daemon.memory.registry.lock().unwrap();
    registry.apply_total(&daemon.host, allowance, hosts_memory(daemon));
}

/// Trims all derived (non-slab) caches on `daemon` to fit within `allowance`, and returns the
/// slab budget remaining after active `F_DISK` commit buffers and `BlockDevice` dirty/plan buffers
/// are accounted for.
fn trim_derived_caches(daemon: &Daemon, allowance: u64) -> u64 {
    daemon.memory.governed.store(allowance, Ordering::Relaxed);
    // cladefs: every tenant's bytes in flight within a share of what it allows (board 8465).
    let commit_limit = allowance / GOVERNED_IN_FLIGHT_SHARE;
    total_in_flight_on(daemon).govern(commit_limit);
    let room = allowance
        .saturating_sub(daemon.host.slabs().arenas_bytes())
        .saturating_sub(daemon.versions.bytes(daemon));
    // Shed idle F_DISK commit pools/scratch and BlockDevice reusable buffers before evicting
    // cached data pages, and bound active F_DISK commit queues + BlockDevice dirty buffers within
    // `commit_limit`. Give `disk_commits` half of `commit_limit` for in-flight snapshots and the
    // full `commit_limit` as the combined (`active + block_buffers`) admission ceiling, while
    // keeping idle retained `BlockDevice` buffers and FUSE dirty ceiling within the other half so
    // retained buffers never starve or serialize `F_DISK` admission.
    let disk_buf_target = room.min(commit_limit);
    let disk_commit_limit = (commit_limit / 2).max(1 << 20);
    let combined_limit = commit_limit.max(disk_commit_limit);
    let block_cap = disk_buf_target / 2;
    daemon.memory.block_buffers.set_dirty_limit((commit_limit / 2).max(SLAB));
    daemon.memory.govern_disk_commits(disk_commit_limit, combined_limit, disk_buf_target / 2);
    let block_target =
        block_cap.min(disk_buf_target.saturating_sub(daemon.memory.disk_commits_total()));
    daemon.memory.block_buffers.evict_to(block_target);
    let disk_and_block =
        daemon.memory.disk_commits_total().saturating_add(daemon.memory.block_buffers.held());
    let room = room.saturating_sub(disk_and_block);
    let parts = held_parts_on(daemon);
    if parts.bytes() > room {
        parts.evict_to(room);
    }
    let room = room.saturating_sub(parts.bytes());
    // cladefs: unified recent/unpacked parts (local framed + bucket fetch) and object tails
    // (TASK-603, board 6026). While FUSE cells are attached (`OpenCellDevice::read` bypasses
    // `ExtentCache`, board 8260), `PartMemory` is the only unpacked-part cache: scale it to half
    // the remaining room (at least `RECENT.min(room)`) so multi-file reads across hundreds of
    // files don't thrash a 64 MiB LRU while leaving room for `tails`, `pages`, and the kernel's
    // FUSE page cache (board 12313). Without FUSE cells, `ExtentCache` holds unpacked extents for
    // VMs, so keep `PartMemory` bounded to `RECENT.min(room)`.
    let fetch_mem = cladefs_core::bucket::memory_on(&daemon.host);
    let recent_limit = recent_limit_for(room, false);
    fetch_mem.size_recent_to(recent_limit);
    let room = room.saturating_sub(fetch_mem.recent_bytes());
    if fetch_mem.tails_bytes() > room {
        fetch_mem.evict_tails_to(room);
    }
    let room = room.saturating_sub(fetch_mem.tails_bytes());
    let pages = daemon.host.local().pages();
    // Sized to what it may hold, as Linux's page cache to the memory free (TASK-433.8, board 6001).
    pages.size_to(room);
    if pages.bytes() > room {
        pages.evict_to(room);
    }
    let room = room.saturating_sub(pages.bytes());
    if local_cell::framing_buffers_bytes() > room {
        local_cell::evict_framing_buffers_to(room);
    }
    let room = room.saturating_sub(local_cell::framing_buffers_bytes());
    if cladefs_core::host_cell::decoded_kept_bytes_on(&daemon.host) > room {
        cladefs_core::host_cell::evict_decoded_on(&daemon.host, room);
    }
    // Deduct un-evictable non-slab cache holders (active F_DISK commits, BlockDevice buffers,
    // pinned held-parts, versions, and any dirty-page overshoot past the page cache's dirty budget)
    // from the slab allowance so total sustained caches remain within `allowance + dirty`, while
    // keeping a floor of `allowance / 2` so transient `held-parts` spikes cannot crush
    // `ExtentCache` below active page-ins and trigger `ENOMEM`.
    let dirty_slack = (allowance / 5).max(8 << 20);
    let pinned_non_slab = disk_and_block
        .saturating_add(parts.bytes())
        .saturating_add(daemon.versions.bytes(daemon))
        .saturating_add(pages.usage().dirty.saturating_sub(dirty_slack));
    let slab_floor = (allowance / 2 / SLAB * SLAB).max(SLAB);
    (allowance.saturating_sub(pinned_non_slab) / SLAB * SLAB).max(slab_floor)
}

fn weighted_tenants(daemon: &Daemon) -> Vec<(u64, u64)> {
    let registry = daemon.memory.registry.lock().unwrap();
    let mut ids: Vec<u64> = registry.arenas().map(|(id, _)| id).collect();
    ids.sort();
    ids.dedup();
    ids.into_iter().map(|id| (id, registry.weight(id))).collect()
}

fn effective_cap_for(daemon: &Daemon, allowance: u64, mode: crate::governor::ReclaimMode) -> u64 {
    use crate::governor::ReclaimMode;
    match mode {
        ReclaimMode::None => allowance,
        ReclaimMode::IdleOnly => {
            // Stop growing past the mapped working set that remains, without setting `total_cap`
            // below resident mapped bytes (which would make eviction synchronously evict hot
            // mapped extents on the next page-in).
            let remaining = daemon.host.slabs().arenas_bytes();
            remaining.div_ceil(SLAB).saturating_mul(SLAB).max(allowance)
        }
        ReclaimMode::Mapped { max_shrink_bytes } => {
            let current = daemon.host.slabs().arenas_bytes();
            if current <= allowance {
                allowance
            } else {
                current.saturating_sub(max_shrink_bytes).max(allowance)
            }
        }
    }
}

fn skip_idle_scan(
    daemon: &Daemon,
    mode: crate::governor::ReclaimMode,
    now: std::time::Instant,
    seq_before: u64,
    before_idle: u64,
) -> bool {
    matches!(mode, crate::governor::ReclaimMode::IdleOnly)
        && daemon.memory.idle_empty.lock().unwrap().is_some_and(|(until, seq, bytes)| {
            now < until && seq == seq_before && bytes == before_idle
        })
}

fn record_idle_scan(
    daemon: &Daemon,
    now: std::time::Instant,
    seq_before: u64,
    before_idle: u64,
    allowance: u64,
) {
    let after_idle = daemon.host.slabs().arenas_bytes();
    let mut slot = daemon.memory.idle_empty.lock().unwrap();
    if after_idle >= before_idle && after_idle > allowance {
        *slot = Some((now + std::time::Duration::from_secs(2), seq_before, after_idle));
    } else {
        *slot = None;
    }
}

fn apply_governed_cap(daemon: &Daemon, effective_cap: u64) {
    let registry = daemon.memory.registry.lock().unwrap();
    daemon.memory.governed.store(effective_cap, Ordering::Relaxed);
    registry.apply_total(&daemon.host, effective_cap, hosts_memory(daemon));
}

/// cladefs: `daemon`'s governor's look at the host's memory under `mode`: always trims derived
/// caches, spare slabs, and idle (unmapped) DAX extents first; shrinks actively-mapped DAX extents
/// only under [`crate::governor::ReclaimMode::Mapped`] (rate-limited by `max_shrink_bytes`), while
/// [`crate::governor::ReclaimMode::IdleOnly`] caps growth at the remaining mapped working set
/// without triggering synchronous relief eviction of hot mapped extents.
///
/// Outside `madsim` and Shuttle, delegates directly to [`govern_with_sync_on_wait`] on a blocking
/// thread so tests and production execute the exact same synchronous eviction and `Parking::with_wake`
/// quarantine-wait path (hotbed review 139 finding 2).
#[cfg(not(madsim))]
pub(super) async fn govern_with_on(
    daemon: &Arc<Daemon>,
    allowance: u64,
    mode: crate::governor::ReclaimMode,
) {
    if tokio::runtime::Handle::try_current().is_ok() {
        let daemon = Arc::clone(daemon);
        // Run the production sync eviction path outside the simulation on a blocking thread so
        // async callers do not block a Tokio worker.
        tokio::task::spawn_blocking(move || {
            govern_with_sync_on_wait(&daemon, allowance, mode, &mut SyncWait::Standalone);
        })
        .await
        .expect("govern_with_sync_on blocking task panicked");
    } else {
        // Called from a non-Tokio executor (e.g. `futures::executor::block_on` in `cell-bench`).
        govern_with_sync_on_wait(daemon, allowance, mode, &mut SyncWait::Standalone);
    }
}

/// Async version of [`govern_with_on`] used under `madsim` where no OS eviction thread runs and
/// quarantine waits must yield cooperatively to the runtime.
#[cfg(madsim)]
pub(super) async fn govern_with_on(
    daemon: &Arc<Daemon>,
    allowance: u64,
    mode: crate::governor::ReclaimMode,
) {
    use crate::governor::ReclaimMode;
    use cladefs_core::cache::EvictScope;

    // cladefs: its shrinks wait for what they evict this long at most, together (board 8535,
    // board 14813).
    let mut budget = WaitBudget::new();
    let slab_allowance = trim_derived_caches(daemon, allowance);

    if matches!(mode, ReclaimMode::None) || daemon.host.slabs().arenas_bytes() <= slab_allowance {
        let registry = daemon.memory.registry.lock().unwrap();
        registry.apply_total(&daemon.host, slab_allowance, hosts_memory(daemon));
        return;
    }

    let weighted = weighted_tenants(daemon);

    daemon.host.slabs().release_spares(None);
    let before_idle = daemon.host.slabs().arenas_bytes();
    if before_idle > slab_allowance {
        let now = std::time::Instant::now();
        let seq_before = daemon.host.cache().idle_change_seq();
        if !skip_idle_scan(daemon, mode, now, seq_before, before_idle) {
            shrink_weighted(daemon, &weighted, slab_allowance, EvictScope::IdleOnly, &mut budget)
                .await;
            record_idle_scan(daemon, now, seq_before, before_idle, slab_allowance);
        }
    }

    let effective_cap = effective_cap_for(daemon, slab_allowance, mode);
    apply_governed_cap(daemon, effective_cap);

    if let ReclaimMode::Mapped { .. } = mode
        && daemon.host.slabs().arenas_bytes() > effective_cap
    {
        shrink_weighted(daemon, &weighted, effective_cap, EvictScope::GovernorMapped, &mut budget)
            .await;
    }
}

/// How [`evict_until_sync`] wakes and waits on quarantined VM unmaps.
#[cfg(not(madsim))]
enum SyncWait<'a> {
    /// Running on the unified `"cladefs-eviction"` OS thread: shares `slabs`'s wakeup signal with
    /// starved-arena relief and services relief between every step and during quarantine waits.
    EvictionThread(&'a mut dyn FnMut()),
    /// Running off the eviction thread (e.g. `memory::govern` tests): uses a local condvar via
    /// [`Parking::with_wake`] so it exercises the exact production sync path without consuming the
    /// eviction thread's `wanted` signal.
    Standalone,
}

#[cfg(not(madsim))]
impl SyncWait<'_> {
    fn service_relief(&mut self) {
        match self {
            Self::EvictionThread(service) => service(),
            Self::Standalone => {}
        }
    }
}

/// Synchronous equivalent of [`govern_with_on`] executed on the single unified OS eviction thread
/// (board 11703), servicing starved arena relief via `service_relief` between steps and while
/// waiting on quarantined VM unmaps.
#[cfg(not(madsim))]
pub(super) fn govern_with_sync_on(
    daemon: &Daemon,
    allowance: u64,
    mode: crate::governor::ReclaimMode,
    service_relief: &mut dyn FnMut(),
) {
    govern_with_sync_on_wait(
        daemon,
        allowance,
        mode,
        &mut SyncWait::EvictionThread(service_relief),
    );
}

#[cfg(not(madsim))]
fn govern_with_sync_on_wait(
    daemon: &Daemon,
    allowance: u64,
    mode: crate::governor::ReclaimMode,
    wait: &mut SyncWait<'_>,
) {
    use crate::governor::ReclaimMode;
    use cladefs_core::cache::EvictScope;

    let mut budget = WaitBudget::new();
    let slab_allowance = trim_derived_caches(daemon, allowance);
    wait.service_relief();

    if matches!(mode, ReclaimMode::None) || daemon.host.slabs().arenas_bytes() <= slab_allowance {
        let registry = daemon.memory.registry.lock().unwrap();
        registry.apply_total(&daemon.host, slab_allowance, hosts_memory(daemon));
        return;
    }

    let weighted = weighted_tenants(daemon);

    daemon.host.slabs().release_spares(None);
    let before_idle = daemon.host.slabs().arenas_bytes();
    if before_idle > slab_allowance {
        let now = std::time::Instant::now();
        let seq_before = daemon.host.cache().idle_change_seq();
        if !skip_idle_scan(daemon, mode, now, seq_before, before_idle) {
            shrink_weighted_sync(
                daemon,
                &weighted,
                slab_allowance,
                EvictScope::IdleOnly,
                &mut budget,
                wait,
            );
            record_idle_scan(daemon, now, seq_before, before_idle, slab_allowance);
        }
    }

    let effective_cap = effective_cap_for(daemon, slab_allowance, mode);
    apply_governed_cap(daemon, effective_cap);

    if let ReclaimMode::Mapped { .. } = mode
        && daemon.host.slabs().arenas_bytes() > effective_cap
    {
        shrink_weighted_sync(
            daemon,
            &weighted,
            effective_cap,
            EvictScope::GovernorMapped,
            &mut budget,
            wait,
        );
    }
}

/// Tenants currently over their weighted share of `target`, ordered most over-share first with a
/// deterministic tenant-ID tie-break.
fn weighted_over_share(daemon: &Daemon, weighted: &[(u64, u64)], target: u64) -> Vec<(u64, u64)> {
    let mut over: Vec<(u64, u64, u64)> = crate::governor::shares(target, weighted)
        .into_iter()
        .filter_map(|(id, share)| {
            let held = held_by(daemon, id);
            held.checked_sub(share).filter(|&over| over > 0).map(|over| (over, id, share))
        })
        .collect();
    // Most over-share tenant yields first; tie-break deterministically by tenant ID.
    over.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    over.into_iter().map(|(_, id, share)| (id, share)).collect()
}

/// Computes the capped shrink target for `id` (whose weighted share is `share`) given the remaining
/// global excess above `target`, returning `None` if `id` needs no shrink or global `target` is met.
fn tenant_shrink_target(daemon: &Daemon, id: u64, share: u64, target: u64) -> Option<u64> {
    let excess = daemon.host.slabs().arenas_bytes().saturating_sub(target);
    if excess == 0 {
        return None;
    }
    let held = held_by(daemon, id);
    (held > share).then(|| share.max(held.saturating_sub(excess)))
}

#[cfg(not(madsim))]
fn shrink_weighted_sync(
    daemon: &Daemon,
    weighted: &[(u64, u64)],
    target: u64,
    scope: cladefs_core::cache::EvictScope,
    budget: &mut WaitBudget,
    wait: &mut SyncWait<'_>,
) {
    for (id, share) in weighted_over_share(daemon, weighted, target) {
        if budget.is_exhausted() || daemon.host.slabs().arenas_bytes() <= target {
            break;
        }
        if let Some(tenant_target) = tenant_shrink_target(daemon, id, share, target)
            && let Err(err) =
                shrink_scoped_by_sync(daemon, Some(id), tenant_target, scope, budget, wait)
            && err != Errno::ENOENT
        {
            log::error!("cladefsd: shrinking a tenant's memory to its share: {err}");
        }
        wait.service_relief();
    }
    if !budget.is_exhausted()
        && daemon.host.slabs().arenas_bytes() > target
        && let Err(err) = shrink_scoped_by_sync(daemon, None, target, scope, budget, wait)
    {
        log::error!("cladefsd: shrinking the daemon's memory to the host's: {err}");
    }
}

#[cfg(not(madsim))]
fn shrink_scoped_by_sync(
    daemon: &Daemon,
    tenant: Option<u64>,
    target: u64,
    scope: cladefs_core::cache::EvictScope,
    budget: &mut WaitBudget,
    wait: &mut SyncWait<'_>,
) -> Result<u64, Errno> {
    let slabs = daemon.host.slabs();
    let Some(id) = tenant else {
        evict_until_sync(
            daemon,
            None,
            scope,
            || slabs.arenas_bytes_in_use().saturating_sub(target),
            budget,
            wait,
        );
        slabs.release_spares(None);
        return Ok(slabs.arenas_bytes());
    };
    let arenas: Vec<_> = daemon
        .memory
        .registry
        .lock()
        .unwrap()
        .arenas()
        .filter_map(|(owner, arena)| (owner == id).then_some(arena))
        .collect();
    if arenas.is_empty() {
        return Err(Errno::ENOENT);
    }
    let held = || arenas.iter().map(|arena| slabs.arena_bytes(*arena)).sum::<u64>();
    let in_use = || arenas.iter().map(|arena| slabs.arena_bytes_in_use(*arena)).sum::<u64>();
    for arena in &arenas {
        if budget.is_exhausted() {
            break;
        }
        evict_until_sync(
            daemon,
            Some(*arena),
            scope,
            || in_use().saturating_sub(target),
            budget,
            wait,
        );
        slabs.release_spares(Some(*arena));
    }
    Ok(held())
}

#[cfg(not(madsim))]
fn evict_until_sync(
    daemon: &Daemon,
    arena: Option<cladefs_core::slabs::ArenaId>,
    scope: cladefs_core::cache::EvictScope,
    deficit: impl Fn() -> u64,
    budget: &mut WaitBudget,
    wait: &mut SyncWait<'_>,
) {
    let slabs = daemon.host.slabs();
    loop {
        if budget.is_exhausted() {
            return;
        }
        let want = deficit().min(MAX_SHRINK_BATCH);
        if want == 0 {
            return;
        }
        let standalone = matches!(wait, SyncWait::Standalone)
            .then(|| Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())));
        let parking = match wait {
            SyncWait::EvictionThread(_) => {
                let wake_slabs = Arc::clone(slabs);
                Parking::with_wake(Arc::new(move || wake_slabs.signal_eviction()))
            }
            SyncWait::Standalone => {
                let sig = Arc::clone(standalone.as_ref().unwrap());
                Parking::with_wake(Arc::new(move || {
                    *sig.0.lock().unwrap() = true;
                    sig.1.notify_all();
                }))
            }
        };
        let stop = |evicted: u64| evicted >= want || deficit() == 0;
        let evicted =
            parking.counting(daemon, || daemon.host.cache().evict_with_scope(arena, scope, stop));
        // Service starved-arena relief after every eviction batch (not only when quarantined) so
        // non-parked governor shrinks cannot stall DAX page-ins (hotbed review 139 finding 1).
        wait.service_relief();
        if !parking.parked() {
            if evicted == 0 || deficit() == 0 {
                return;
            }
            continue;
        }
        let Some((batch_deadline, post_deadline, waited_from)) = budget.next_batch_deadline()
        else {
            return;
        };
        while parking.parked() {
            wait.service_relief();
            if !parking.parked() {
                break;
            }
            let left = batch_deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let slice = left.min(std::time::Duration::from_millis(50));
            match wait {
                SyncWait::EvictionThread(_) => slabs.wait_eviction(slice),
                SyncWait::Standalone => {
                    let sig = standalone.as_ref().unwrap();
                    let mut signaled = sig.0.lock().unwrap();
                    if !*signaled && parking.parked() {
                        let (guard, _) = sig.1.wait_timeout(signaled, slice).unwrap();
                        signaled = guard;
                    }
                    *signaled = false;
                }
            }
        }
        if budget.account_wait(post_deadline, waited_from, parking.parked()) {
            return;
        }
    }
}

/// Evicts each tenant down to its weighted share of `target`, then any arena down to `target`,
/// restricted to `scope`. Caps each tenant's eviction by the remaining global excess above
/// `target` so multi-tenant weighted passes still honor `Mapped { max_shrink_bytes }` rate limits.
#[cfg(madsim)]
async fn shrink_weighted(
    daemon: &Daemon,
    weighted: &[(u64, u64)],
    target: u64,
    scope: cladefs_core::cache::EvictScope,
    budget: &mut WaitBudget,
) {
    for (id, share) in weighted_over_share(daemon, weighted, target) {
        if budget.is_exhausted() || daemon.host.slabs().arenas_bytes() <= target {
            break;
        }
        if let Some(tenant_target) = tenant_shrink_target(daemon, id, share, target)
            && let Err(err) = shrink_scoped_by(daemon, Some(id), tenant_target, scope, budget).await
            && err != Errno::ENOENT
        {
            log::error!("cladefsd: shrinking a tenant's memory to its share: {err}");
        }
    }
    if !budget.is_exhausted()
        && daemon.host.slabs().arenas_bytes() > target
        && let Err(err) = shrink_scoped_by(daemon, None, target, scope, budget).await
    {
        log::error!("cladefsd: shrinking the daemon's memory to the host's: {err}");
    }
}

/// cladefs: target byte limit for `PartMemory` (`recent`) given the remaining governor `room` and
/// whether any FUSE cells are attached (board 12313). Never exceeds `room`.
pub(super) fn recent_limit_for(room: u64, fuse_attached: bool) -> u64 {
    let base = bucket_cell::fetch::RECENT.min(room);
    if fuse_attached { (room / 2).max(base) } else { base }
}

/// The process's default daemon's governor's look at the host's memory.
#[cfg(not(madsim))]
pub async fn govern(allowance: u64) {
    govern_on(Daemon::process(), allowance).await
}

/// cladefs: how long a shrink waits at most for the pages it evicted that are quarantined, a
/// governor's look's shrinks together (board 8535): twice [`super::server::UNRESPONSIVE`], by when
/// a VM process that stopped answering was let go, found within a look of the watchdog's, and
/// killed has exited, its pages back. Past it, what is quarantined still is held still, which the
/// shrink evicts other extents' pages for, rather than wait: one VM process that never exits, in
/// uninterruptible sleep or a frozen cgroup, ended every later look of the governor, every tenant's
/// memory ungoverned until the daemon restarted (hotbed question 484).
pub(super) const PARKED_WAIT: std::time::Duration = crate::server::UNRESPONSIVE.saturating_mul(2);

/// Per-batch acknowledgement wait granted to healthy VMs once a look's shared [`PARKED_WAIT`]
/// deadline has already been consumed by a wedged VM (board 14813). Prevents post-deadline rounds
/// from spinning with zero wait and over-evicting live VMs' working sets.
const POST_DEADLINE_BATCH_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// Cumulative cap on post-deadline waits across a single governor look or shrink call so many
/// consecutive wedged VMs cannot extend a look unboundedly (board 14813).
const POST_DEADLINE_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Shared quarantine acknowledgement budget across one governor look or shrink call (board 8535,
/// board 14813).
struct WaitBudget {
    deadline: std::time::Instant,
    post_deadline_left: std::time::Duration,
    exhausted: bool,
}

impl WaitBudget {
    fn new() -> Self {
        Self {
            deadline: std::time::Instant::now() + PARKED_WAIT,
            post_deadline_left: POST_DEADLINE_BUDGET,
            exhausted: false,
        }
    }

    /// Whether the shared wait budget has already been exhausted (review 417 #2593): once true,
    /// no further eviction batches may be dispatched in any arena or tenant for this pass.
    fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Returns `(batch_deadline, is_post_deadline, started)` for the current batch, or `None` if
    /// both `PARKED_WAIT` and `POST_DEADLINE_BUDGET` are exhausted.
    fn next_batch_deadline(&mut self) -> Option<(std::time::Instant, bool, std::time::Instant)> {
        let now = std::time::Instant::now();
        if let Some(left) = self.deadline.checked_duration_since(now)
            && !left.is_zero()
        {
            return Some((self.deadline, false, now));
        }
        if self.post_deadline_left.is_zero() {
            self.exhausted = true;
            return None;
        }
        let grant = self.post_deadline_left.min(POST_DEADLINE_BATCH_WAIT);
        Some((now + grant, true, now))
    }

    /// Deducts elapsed post-deadline wait time and returns `true` if the pass should stop because
    /// the post-deadline budget is now exhausted (review 417 #2593).
    fn account_wait(
        &mut self,
        post_deadline: bool,
        started: std::time::Instant,
        still_parked: bool,
    ) -> bool {
        if !post_deadline {
            return false;
        }
        self.post_deadline_left = self.post_deadline_left.saturating_sub(started.elapsed());
        if self.post_deadline_left.is_zero() {
            self.exhausted = true;
            return true;
        }
        let _ = still_parked;
        false
    }
}

/// What the tenants alive of the ID `id` on `daemon` hold.
fn held_by(daemon: &Daemon, id: u64) -> u64 {
    let registry = daemon.memory.registry.lock().unwrap();
    registry
        .arenas()
        .filter(|(owner, _)| *owner == id)
        .map(|(_, arena)| daemon.host.slabs().arena_bytes(arena))
        .sum()
}

/// Evicts clean pages on `daemon` until `tenant` (or the daemon) holds at most `target` bytes.
pub(super) async fn shrink_on(
    daemon: &Daemon,
    tenant: Option<u64>,
    target: u64,
) -> Result<u64, Errno> {
    let mut budget = WaitBudget::new();
    shrink_by(daemon, tenant, target, &mut budget).await
}

/// Evicts clean pages on the process's default daemon.
#[cfg(not(madsim))]
pub async fn shrink(tenant: Option<u64>, target: u64) -> Result<u64, Errno> {
    shrink_on(Daemon::process(), tenant, target).await
}

/// cladefs: [`shrink_on`], waiting for the pages it evicts within `budget` (board 8535, board
/// 14813).
async fn shrink_by(
    daemon: &Daemon,
    tenant: Option<u64>,
    target: u64,
    budget: &mut WaitBudget,
) -> Result<u64, Errno> {
    shrink_scoped_by(daemon, tenant, target, cladefs_core::cache::EvictScope::All, budget).await
}

/// cladefs: [`shrink_by`] restricted to `scope` (`IdleOnly` or `All`).
async fn shrink_scoped_by(
    daemon: &Daemon,
    tenant: Option<u64>,
    target: u64,
    scope: cladefs_core::cache::EvictScope,
    budget: &mut WaitBudget,
) -> Result<u64, Errno> {
    let slabs = daemon.host.slabs();
    let Some(id) = tenant else {
        evict_until(
            daemon,
            None,
            scope,
            || slabs.arenas_bytes_in_use().saturating_sub(target),
            budget,
        )
        .await;
        // Then the spare slabs, which its evictions' frees may have kept.
        slabs.release_spares(None);
        return Ok(slabs.arenas_bytes());
    };
    let arenas: Vec<_> = daemon
        .memory
        .registry
        .lock()
        .unwrap()
        .arenas()
        .filter_map(|(owner, arena)| (owner == id).then_some(arena))
        .collect();
    if arenas.is_empty() {
        return Err(Errno::ENOENT);
    }
    let held = || arenas.iter().map(|arena| slabs.arena_bytes(*arena)).sum::<u64>();
    let in_use = || arenas.iter().map(|arena| slabs.arena_bytes_in_use(*arena)).sum::<u64>();
    for arena in &arenas {
        if budget.is_exhausted() {
            break;
        }
        evict_until(daemon, Some(*arena), scope, || in_use().saturating_sub(target), budget).await;
        slabs.release_spares(Some(*arena));
    }
    Ok(held())
}

/// Maximum bytes [`evict_until`] evicts in one batch before waiting for quarantined unmaps to
/// acknowledge (board 12315): avoids 1-extent-per-RTT stalls under large governor shrinks while
/// keeping unmap bursts bounded.
const MAX_SHRINK_BATCH: u64 = 64 * SLAB;

/// cladefs: evicts the pages of `arena`'s cached extents on `daemon` within `scope`, until
/// `deficit` reaches 0 (or nothing remains to evict).
async fn evict_until(
    daemon: &Daemon,
    arena: Option<cladefs_core::slabs::ArenaId>,
    scope: cladefs_core::cache::EvictScope,
    deficit: impl Fn() -> u64,
    budget: &mut WaitBudget,
) {
    loop {
        if budget.is_exhausted() {
            return;
        }
        let want = deficit().min(MAX_SHRINK_BATCH);
        if want == 0 {
            return;
        }
        let parking = Parking::new();
        let stop = |evicted: u64| evicted >= want || deficit() == 0;
        let evicted =
            parking.counting(daemon, || daemon.host.cache().evict_with_scope(arena, scope, stop));
        if !parking.parked() {
            if evicted == 0 || deficit() == 0 {
                return;
            }
            continue;
        }
        let Some((batch_deadline, post_deadline, waited_from)) = budget.next_batch_deadline()
        else {
            return;
        };
        let left = batch_deadline.saturating_duration_since(std::time::Instant::now());
        drop(tokio::time::timeout(left, parking.wait()).await);
        if budget.account_wait(post_deadline, waited_from, parking.parked()) {
            return;
        }
    }
}

/// A tenant's memory, as the metrics show it.
pub struct TenantMemory {
    /// Its ID.
    pub tenant: u64,
    /// What its arena holds, in bytes.
    pub bytes: u64,
    /// Its limit, if it has one.
    pub limit: Option<u64>,
}

/// The memory of each tenant alive on `daemon`, by ID.
pub(super) fn tenants_on(daemon: &Daemon) -> Vec<TenantMemory> {
    let registry = daemon.memory.registry.lock().unwrap();
    let mut memory: HashMap<u64, TenantMemory> = HashMap::new();
    for (tenant, arena) in registry.arenas() {
        let entry = memory.entry(tenant).or_insert_with(|| TenantMemory {
            tenant,
            bytes: 0,
            limit: registry.limit(tenant),
        });
        entry.bytes += daemon.host.slabs().arena_bytes(arena);
    }
    let mut memory: Vec<_> = memory.into_values().collect();
    memory.sort_by_key(|memory| memory.tenant);
    memory
}

/// The memory of each tenant alive on the process's default daemon.
#[cfg(not(madsim))]
pub fn tenants() -> Vec<TenantMemory> {
    tenants_on(Daemon::process())
}

/// cladefs: what every tenant's connections on `daemon` have the daemon hold of their VM
/// processes' requests now, together ([`InFlight`]).
pub(super) fn in_flight_held_on(daemon: &Daemon) -> u64 {
    total_in_flight_on(daemon).held()
}

/// cladefs: of `reserved` connections each tenant alive on `daemon` keeps, those its VM processes
/// don't have, every tenant's together (`server::Counted`, board 8465).
pub(super) fn reserved_connections_left_on(daemon: &Daemon, reserved: usize) -> usize {
    let registry = daemon.memory.registry.lock().unwrap();
    let granted: usize =
        registry.alive().map(|tenant| reserved.saturating_sub(tenant.connections())).sum();
    let default = crate::server::default_tenant_connections(daemon)
        .map_or(0, |connections| reserved.saturating_sub(connections));
    granted + default
}

/// cladefs: the size from which the C library's allocator maps each allocation on its own, and
/// unmaps it as it is freed ([`return_large_allocations`], TASK-317).
pub const MMAP_THRESHOLD: usize = 1 << 20;

/// cladefs: mimalloc v3's `mi_option_t` indices used by [`return_large_allocations`] on musl
/// (from `libmimalloc-sys`'s bundled `v3/include/mimalloc.h`, which `libmimalloc-sys` does not
/// re-export as named constants). Verified by `tests::large_buffers_freed_go_back` on musl.
#[cfg(target_env = "musl")]
const MI_OPTION_PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;
#[cfg(target_env = "musl")]
const MI_OPTION_ARENA_MAX_OBJECT_SIZE: libmimalloc_sys::mi_option_t = 45;

/// cladefs: has the process's allocator give back what the daemon frees of its large buffers at
/// once, each allocation of [`MMAP_THRESHOLD`] or more mapped on its own (glibc's
/// `M_MMAP_THRESHOLD`; on musl, mimalloc's `mi_option_arena_max_object_size` and
/// `mi_option_purge_delay`), before any thread but the caller's is made: the segments it frames
/// and uploads, 32 MiB each, the parts it fetches, of a MiB. By default glibc raises that
/// threshold to the largest allocation freed, up to 32 MiB, and keeps buffers below it in its
/// arenas, one a thread at most eight times the CPUs: under an upload backlog on the test host,
/// 134 of them, 64 MiB each, held 2.6 GB of anonymous memory the daemon had freed, twice its heap
/// at its peak (TASK-317), what the host's OOM killer took it for. On musl, mimalloc v3's arenas
/// likewise hold objects up to 2 GiB for 1000 ms before purging; setting the arena cap just below
/// [`MMAP_THRESHOLD`] routes large buffers straight to OS `mmap`/`munmap` on free, and lowering
/// `purge_delay` to 10 ms returns freed sub-threshold arena slices promptly.
pub fn return_large_allocations() {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: mallopt changes the allocator's settings, which every allocation after reads.
        let set = unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, MMAP_THRESHOLD as libc::c_int) };
        if set != 1 {
            log::warn!("cladefsd: glibc refused M_MMAP_THRESHOLD {MMAP_THRESHOLD}");
        }
    }
    #[cfg(target_env = "musl")]
    {
        // mimalloc's arena slice granularity is 64 KiB and `arena.c` checks
        // `slice_count <= arena_max_object_size / 64 KiB`, so 960 KiB sends >= 1 MiB allocations
        // directly to OS mmap/munmap.
        const ARENA_SLICE_KIB: usize = 64;
        const MAX_ARENA_OBJECT_KIB: std::ffi::c_long =
            ((MMAP_THRESHOLD >> 10) - ARENA_SLICE_KIB) as std::ffi::c_long;
        // SAFETY: Called from `main` before worker threads start (and idempotently in tests);
        // `mi_option_set` writes mimalloc's process-wide option table for subsequent allocations.
        unsafe {
            libmimalloc_sys::mi_option_set(MI_OPTION_ARENA_MAX_OBJECT_SIZE, MAX_ARENA_OBJECT_KIB);
            libmimalloc_sys::mi_option_set(MI_OPTION_PURGE_DELAY, 10);
        }
    }
}

/// cladefs: the bytes in flight a tenant's connections share, unless they are set for it
/// ([`set_in_flight`]): what of its VM processes' requests the daemon holds at once, their stream
/// data and what it has queued for them, together (TASK-149.35). Each connection has a credit of
/// its own too (`server::Peer::credit`, 272 MiB without a window), and a tenant as many as
/// `server::MAX_CONNECTIONS` connections: some 1.1 TiB of one tenant's, held within the protocol;
/// every tenant's together within [`total_in_flight`]'s (board 8465). A VM process moves the data of its requests through its transfer area, up to 256 KiB each, 8
/// at once, which no room counts; past that, through the stream. 8 GiB is 30 VM processes at once
/// keeping their rooms full, which none does but writing 64 MiB extents back to back, where a
/// host's density case, 300 forks reading their base, held 16 MiB of the tenant's at most.
pub const DEFAULT_TENANT_IN_FLIGHT: u64 = 8 << 30;

/// cladefs: the bytes in flight every tenant's connections share together, unless set otherwise
/// ([`set_total_in_flight`]), and the governor allows fewer (board 8465): two tenants' at their
/// default's most (hotbed question 482).
pub const DEFAULT_TOTAL_IN_FLIGHT: u64 = 2 * DEFAULT_TENANT_IN_FLIGHT;

/// cladefs: what of the memory the governor allows the daemon every tenant's bytes in flight may
/// hold together, in parts of it (board 8465): a quarter, the rest the cache's.
const GOVERNED_IN_FLIGHT_SHARE: u64 = 4;

/// cladefs: what every tenant's connections on `daemon` have the daemon hold together (board 8465),
/// which each tenant's holds within ([`InFlight::of_a_tenant`]).
pub(super) fn total_in_flight_on(daemon: &Daemon) -> &Arc<InFlight> {
    &daemon.memory.total_in_flight
}

/// cladefs: sets the bytes in flight every tenant's connections on `daemon` share together.
#[cfg(not(madsim))]
pub(super) fn set_total_in_flight_on(daemon: &Daemon, bytes: Option<u64>) -> Result<(), Errno> {
    if bytes.is_some_and(|bytes| bytes < crate::wire::MAX_PAYLOAD) {
        return Err(Errno::EINVAL);
    }
    total_in_flight_on(daemon).set_budget(bytes);
    Ok(())
}

/// cladefs: sets the bytes in flight on the process's default daemon.
#[cfg(not(madsim))]
pub fn set_total_in_flight(bytes: Option<u64>) -> Result<(), Errno> {
    set_total_in_flight_on(Daemon::process(), bytes)
}

/// cladefs: sets the bytes in flight the connections of the tenant `tenant` on `daemon` share.
pub(super) fn set_in_flight_on(
    daemon: &Arc<Daemon>,
    tenant: Option<u64>,
    bytes: Option<u64>,
) -> Result<(), Errno> {
    if bytes.is_some_and(|bytes| bytes < crate::wire::MAX_PAYLOAD) {
        return Err(Errno::EINVAL);
    }
    let Some(id) = tenant else {
        daemon
            .memory
            .tenant_in_flight
            .store(bytes.unwrap_or(DEFAULT_TENANT_IN_FLIGHT), Ordering::Relaxed);
        // Larger, it lets those waiting go on.
        let registry = daemon.memory.registry.lock().unwrap();
        registry.alive().for_each(|tenant| tenant.in_flight().changed());
        if let Ok(tenant) = crate::server::default_tenant_on(daemon) {
            tenant.in_flight().changed();
        }
        return Ok(());
    };
    crate::grants::check_tenant(id)?;
    let mut registry = daemon.memory.registry.lock().unwrap();
    let in_flight = registry.in_flight.get_or_insert_with(HashMap::new);
    match bytes {
        Some(bytes) => in_flight.insert(id, bytes),
        None => in_flight.remove(&id),
    };
    for tenant in registry.alive().filter(|tenant| tenant.id() == id) {
        tenant.in_flight().set_budget(bytes);
    }
    Ok(())
}

/// cladefs: sets the bytes in flight on the process's default daemon.
#[cfg(not(madsim))]
pub fn set_in_flight(tenant: Option<u64>, bytes: Option<u64>) -> Result<(), Errno> {
    set_in_flight_on(Daemon::process(), tenant, bytes)
}

pub use crate::in_flight::{DefaultBudget, InFlight};

/// cladefs: how many bytes in flight each live tenant reserves within `total_in_flight` before
/// other tenants can borrow above their own reserved shares (mirrors `RESERVED_CONNECTIONS`,
/// board 17162): one full payload so a single request of any valid size is not starved by other
/// tenants saturating the shared pool.
pub const RESERVED_IN_FLIGHT: u64 = crate::wire::MAX_PAYLOAD;

/// cladefs: a tenant's [`InFlight`] on `daemon`, within every tenant's together (boards 8465,
/// 17162).
pub(super) fn in_flight_of_a_tenant(daemon: &Daemon) -> Arc<InFlight> {
    InFlight::within(
        &daemon.memory.total_in_flight,
        DefaultBudget::Shared(Arc::clone(&daemon.memory.tenant_in_flight)),
        RESERVED_IN_FLIGHT,
    )
}
