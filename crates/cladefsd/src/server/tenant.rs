// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tenant grants, arenas and connection limits.

use super::*;

/// A tenant of the daemon (TASK-43): its VM processes' cells' pages are of an arena of the
/// kernel's physical memory of its own, which they hold, with the default arena, read-only, whose
/// pages are those of the public bases its cells are forks of, and nothing of another tenant's;
/// and its cells are in a directory of its own, which its VM processes name no cell outside of.
/// This is defence in depth: a VM process escaped from its guest reaches its tenant's pages and
/// cells alone. Guest isolation is the security boundary, which nothing relies on tenants for.
/// What else its VM processes may do its [`Policy`] says: a granted tenant's, or the default
/// tenant's, of the daemon's own socket ([`default_tenant_on`]).
///
/// Its arena goes, and the extents cached in it, once it is gone, as its VM processes are, and the
/// cells opened in its arena, and what reads into the extent cache for them (`pages::Arena`).
pub struct Tenant {
    pub(super) daemon: Arc<Daemon>,
    /// cladefs: its ID in the bucket (TASK-364), whose cells its cells are, which names
    /// it in every call of the control API: a granted tenant's, its grant's; the default tenant's,
    /// [`DEFAULT_TENANT`](crate::host_cell::DEFAULT_TENANT).
    pub(super) id: u64,
    pub(super) policy: Policy,
    pub(super) memory: Arc<Memory>,
    /// cladefs: the host's disk its directory takes, a granted tenant's (TASK-94).
    pub(super) disk: Option<Arc<crate::disk::Disk>>,
    /// For cell-scoped views ([`Tenant::scoped_to_cells`]), holds the registered parent [`Tenant`]
    /// alive so `quota`'s weak registry keeps tracking this tenant and never allocates a duplicate
    /// arena while any scoped VM connection remains live.
    #[cfg(not(madsim))]
    pub(super) _owner: Option<Arc<Tenant>>,
}

/// cladefs: what a tenant's VM processes may do (TASK-160.10), which its connections hold them to.
pub(super) struct Policy {
    /// Where they name cells.
    pub(super) cell_dirs: CellDirs,
    /// When set, connections on this tenant view may only open managed cells listed here (`EACCES`
    /// for any other cell ID or cell creation). Maps each allowed cell ID to its `read_only` flag.
    pub(super) allowed_cells: Option<Arc<HashMap<cladefs_core::CellId, bool>>>,
    // Disjoint from live grants, so a version can never authorize a live open.
    pub(super) versions: HashMap<cladefs_core::CellId, u64>,
    /// When set, connections on this tenant view open an independent read-only view of this
    /// pinned immutable [`cladefs_core::read_only::VersionReader`] (for out-of-process `Serve9p` /
    /// `ServeNfs` exports of named versions).
    pub(super) pinned_version: Option<Arc<cladefs_core::read_only::VersionReader>>,
}

/// cladefs: where a tenant's VM processes name cells ([`Policy`]).
pub(super) enum CellDirs {
    /// In its directory (or JBOD directories) alone, canonical, sorted and deduplicated
    /// (TASK-43.4).
    Dirs(Arc<[PathBuf]>),
    /// In the daemon's roots, if it has any ([`roots`]); anywhere, if it has none: the default
    /// tenant's. A booted daemon has some, refusing to boot owning no disk (board 14305): none is
    /// a test's daemon serving without a boot (board 14318).
    Roots(Option<Arc<[PathBuf]>>),
}

impl Policy {
    /// A granted tenant's, whose cells are in `dirs`, canonical, sorted and deduplicated.
    pub(super) fn granted(dirs: Vec<PathBuf>) -> Self {
        Self {
            cell_dirs: CellDirs::Dirs(dirs.into()),
            allowed_cells: None,
            pinned_version: None,
            versions: HashMap::new(),
        }
    }

    /// The default tenant's ([`default_tenant_on`]).
    pub(super) fn default_tenant(daemon: &Daemon) -> Self {
        Self {
            cell_dirs: CellDirs::Roots(roots(daemon)),
            allowed_cells: None,
            pinned_version: None,
            versions: HashMap::new(),
        }
    }

    /// Scoped to an explicit set of managed cells `(cell, canonical_dir, read_only)`.
    #[cfg(not(madsim))]
    pub(super) fn cells(cells: Vec<(cladefs_core::CellId, PathBuf, bool)>) -> Self {
        let mut dirs: Vec<PathBuf> = cells.iter().map(|(_, dir, _)| dir.clone()).collect();
        dirs.sort();
        dirs.dedup();
        let allowed: HashMap<cladefs_core::CellId, bool> =
            cells.into_iter().map(|(cell, _, read_only)| (cell, read_only)).collect();
        Self {
            cell_dirs: CellDirs::Dirs(dirs.into()),
            allowed_cells: Some(Arc::new(allowed)),
            pinned_version: None,
            versions: HashMap::new(),
        }
    }

    /// Scoped exclusively to one pinned immutable version reader (read-only).
    pub(super) fn version(version: Arc<cladefs_core::read_only::VersionReader>) -> Self {
        let mut allowed = HashMap::with_capacity(1);
        allowed.insert(version.cell(), true);
        Self {
            cell_dirs: CellDirs::Dirs(Arc::from([])),
            allowed_cells: Some(Arc::new(allowed)),
            pinned_version: Some(version),
            versions: HashMap::new(),
        }
    }
}

/// The memory a tenant's VM processes hold (TASK-43): its arena of physical memory,
/// which its cells' own pages are of, and the default arena, read-only, whose pages are public
/// bases'. The default tenant's is as any other's ([`default_tenant_on`], TASK-79.17).
pub(crate) struct Memory {
    pub(super) arena: Arc<cladefs_core::pages::Arena>,
    /// Its arena's memory, reopened read-only: its VM processes copy their guests' writes into
    /// memory of their own (doc-26), and write no page of it.
    pub(super) memory: std::os::fd::OwnedFd,
    /// The default arena's memory, reopened read-only.
    pub(super) public: std::os::fd::OwnedFd,
    /// cladefs: how many connections the tenant's VM processes have ([`MAX_CONNECTIONS`]).
    pub(super) connections: Arc<std::sync::atomic::AtomicUsize>,
    /// cladefs: what its connections have the daemon hold of its VM processes' requests together,
    /// within the bytes in flight they share (TASK-149.35).
    pub(super) in_flight: Arc<crate::memory::InFlight>,
    /// cladefs: its VMs' DAX windows, by VM process, which their memory backends serve and their
    /// extent devices' streams change (board 14696).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(super) windows: Arc<crate::memory_backend::Windows>,
}

impl Memory {
    /// An arena of its own, and the default one, each read-only (board 13541).
    pub(super) fn new(daemon: &Daemon) -> std::io::Result<Self> {
        let arena = cladefs_core::pages::Arena::new_on(&daemon.host)?;
        Self::for_arena(daemon, arena)
    }

    pub(super) fn for_arena(
        daemon: &Daemon,
        arena: Arc<cladefs_core::pages::Arena>,
    ) -> std::io::Result<Self> {
        let public = cladefs_core::pages::physical_memory_read_only_on(&daemon.host)?;
        let memory = cladefs_core::pages::arena_memory_read_only_on(&daemon.host, arena.id())
            .expect("arena exists")?;
        let connections = Default::default();
        // cladefs: within every tenant's together (board 8465).
        let in_flight = crate::memory::in_flight_of_a_tenant(daemon);
        Ok(Self {
            arena,
            memory,
            public,
            connections,
            in_flight,
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            windows: Arc::default(),
        })
    }
}

/// cladefs: the most connections a tenant's VM processes, the default tenant's too, have at once
/// (TASK-79.16): a few times the VMs a host runs. Those past it are closed as they come, as each
/// holds the daemon's memory, as much as the protocol bounds, files and tasks. VMs restored from
/// a zygote, two connections each, their root's and their memory's, took 1024 at 512 VMs, ubu1's
/// 16 GiB holding 497 with 3.9 GiB to spare (board 7084).
pub(crate) const MAX_CONNECTIONS: usize = 4096;

/// cladefs: how many connections each tenant alive keeps, whatever the others have (board 8465): a
/// tenant with fewer is refused none while the daemon has room for any, however many the others
/// have taken; those past it take what all of them leave. A VM restored from a zygote has two
/// (hotbed question 483).
pub(crate) const RESERVED_CONNECTIONS: usize = 64;

/// cladefs: the most connections the daemon serves at once, every tenant's together (board 8465):
/// what its open files leave, each connection's at their most, a quarter of its limit kept for the
/// rest (its own, its part cache's, its control API's and the cells it opens for it, its peers').
/// A connection's files are its cell's, which it opens one of at most, at their most
/// (`super::cell_open_files`, board 9975): its segments' and extents', its open extents' raw files
/// (board 12555), its sockets and its VM process's pidfd. Before, 4 a connection, as if its cell's
/// were the rest's: one tenant's cells took every file the daemon had far below the cap, 18
/// connections of 56 at a limit of 300, and another tenant's VM processes, within their reserved
/// share, failed to connect (`EMFILE`), as their cells would have to open. Past it, an accept that
/// failed for files held every tenant's new VM processes, retried every [`ACCEPT_AGAIN`],
/// whichever tenant had taken them.
pub(crate) fn most_connections() -> usize {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: Reads the process's limit into `limit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        let err = std::io::Error::last_os_error();
        // A call with a valid resource and buffer, which never fails: none served if it does.
        log::error!("cladefsd: reading the limit of open files: {err}: serving no connection");
        return 0;
    }
    // Unlimited, RLIM_INFINITY, as many as a usize counts.
    let files = usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX);
    // A few hundred files: as many as a usize counts.
    let per_connection = usize::try_from(crate::cell_open_files()).unwrap_or(usize::MAX);
    (files - files / 4) / per_connection
}

/// cladefs: the connections the daemon serves at once, of the most ([`most_connections`]), and how
/// many each tenant keeps ([`RESERVED_CONNECTIONS`]): as a test gives them, if it does.
pub(super) fn connection_limits() -> (usize, usize) {
    #[cfg(test)]
    if let Some(&(most, reserved)) = CONNECTION_LIMITS_GIVEN.get() {
        return (most.unwrap_or_else(most_connections), reserved);
    }
    (most_connections(), RESERVED_CONNECTIONS)
}

/// cladefs: the limits of connections in a test, in place of the daemon's ([`connection_limits`]):
/// the most the daemon serves, or, if none, what the process's limit of open files leaves
/// ([`most_connections`]); and how many each tenant keeps. The process's, a test's, which runs in
/// a process of its own.
#[cfg(test)]
pub(crate) static CONNECTION_LIMITS_GIVEN: OnceLock<(Option<usize>, usize)> = OnceLock::new();

/// cladefs: the most connections a tenant's VM processes have at once: [`MAX_CONNECTIONS`], or as
/// a test gives it ([`TENANT_CONNECTIONS_GIVEN`]).
pub(super) fn tenant_connections() -> usize {
    #[cfg(test)]
    if let Some(&most) = TENANT_CONNECTIONS_GIVEN.get() {
        return most;
    }
    MAX_CONNECTIONS
}

/// cladefs: test override for [`STALL`] so tests that intentionally queue `MAX_STREAM_BYTES`
/// unread on heavily loaded debug CI runners do not trip the 5 s stall watchdog.
#[cfg(test)]
pub(crate) static STALL_GIVEN: OnceLock<std::time::Duration> = OnceLock::new();

pub(super) fn stall_bound() -> std::time::Duration {
    #[cfg(test)]
    if let Some(&stall) = STALL_GIVEN.get() {
        return stall;
    }
    STALL
}

/// cladefs: a tenant's most connections in a test, in place of [`MAX_CONNECTIONS`]: a process
/// holding both ends of 4096, three files each with the daemon's clone, passes the 10,240 files
/// macOS lets a process have by default (`kern.maxfilesperproc`, board 13850).
#[cfg(test)]
pub(crate) static TENANT_CONNECTIONS_GIVEN: OnceLock<usize> = OnceLock::new();

/// cladefs: a tenant's connection counted among its connections, and every tenant's on its daemon,
/// until dropped.
pub(super) struct Counted {
    pub(super) daemon: Arc<Daemon>,
    pub(super) connections: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(not(madsim))]
    pub(super) wire_opening: Option<crate::embedded::WireOpeningGuard>,
}

impl Counted {
    /// A connection of `tenant`, counted: none past its [`MAX_CONNECTIONS`], nor past the most the
    /// daemon serves at once ([`connection_limits`]) but for the share each tenant alive keeps of
    /// them ([`RESERVED_CONNECTIONS`]), so that tenants at their own limit, or together at the
    /// daemon's, refuse no other's VM processes (board 8465). Why not, if refused.
    pub(super) fn new(tenant: &Tenant) -> Result<Self, String> {
        let (most, reserved) = connection_limits();
        let mut total = tenant.daemon.connected.lock().unwrap();
        let connections = &tenant.memory.connections;
        let own = connections.load(Ordering::Acquire);
        let tenants_most = tenant_connections();
        if own >= tenants_most {
            return Err(format!("its tenant has {tenants_most}"));
        }
        // Of the others' shares, what their VM processes leave, which this one takes none of.
        let kept = crate::memory::reserved_connections_left_on(&tenant.daemon, reserved);
        let room = match own < reserved {
            // Its own share's, which the others leave it.
            true => *total < most,
            false => total.saturating_add(kept) < most,
        };
        if !room {
            return Err(format!(
                "the daemon serves {} of the {most} it serves at once, {kept} kept for tenants with \
                 fewer than {reserved}",
                *total
            ));
        }
        // Share the process's 75% RLIMIT_NOFILE headroom with embedded cells, in-flight embedded
        // openings, and other pending wire connections not yet past `OPEN` so neither side can
        // double-spend remaining live FD headroom (board 13871, review 487 #3069, review 488
        // #3081).
        #[cfg(not(madsim))]
        let wire_opening = {
            let (mut guard, pending_wire) = crate::embedded::WireOpeningGuard::begin();
            // Sample `EMBEDDED_OPENING` before `embedded_work.count()` and `recent_open_fds()` so
            // an embedded opening finishing concurrently is counted in at least one of
            // `embedded_opening`, `FDS_ADDED_SINCE_COUNT`, or `/proc/self/fd` (review 489 #3088,
            // review 1002 #5597).
            let embedded_opening = crate::embedded::opening_count();
            let embedded_now = tenant.daemon.embedded_work.count();
            if embedded_now > 0 || embedded_opening > 0 {
                let per_conn = usize::try_from(crate::cell_open_files()).unwrap_or(usize::MAX);
                let budget = crate::embedded::nofile_budget()
                    .map_err(|err| format!("reading RLIMIT_NOFILE: {err}"))?;
                if let Some((files, budget)) = budget {
                    let reserved = embedded_opening
                        .saturating_mul(crate::embedded::EMBEDDED_CELL_FDS)
                        .saturating_add(pending_wire.saturating_mul(per_conn));
                    let open = crate::embedded::recent_open_fds(budget.saturating_sub(reserved))
                        .map_err(|err| format!("counting open files: {err}"))?;
                    let static_used =
                        total.saturating_add(1).saturating_mul(per_conn).saturating_add(
                            (embedded_now.saturating_mul(crate::embedded::EMBEDDED_CELL_OPEN_FDS))
                                .saturating_add(
                                    embedded_opening
                                        .saturating_mul(crate::embedded::EMBEDDED_CELL_FDS),
                                ),
                        );
                    if open.saturating_add(reserved) > budget || static_used > budget {
                        return Err(format!(
                            "the daemon holds {open} open files ({embedded_now} embedded, {} \
                             wire, {pending_wire} wire opening), past the {budget} budget of \
                             {files} RLIMIT_NOFILE",
                            *total
                        ));
                    }
                }
            }
            guard.admitted();
            Some(guard)
        };
        *total += 1;
        connections.fetch_add(1, Ordering::AcqRel);
        Ok(Self {
            daemon: Arc::clone(&tenant.daemon),
            connections: connections.clone(),
            #[cfg(not(madsim))]
            wire_opening,
        })
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut total = self.daemon.connected.lock().unwrap();
        *total -= 1;
        self.connections.fetch_sub(1, Ordering::AcqRel);
    }
}

/// cladefs: connection count of `daemon`'s default tenant, if a VM process made it
/// ([`default_tenant_on`]).
pub(crate) fn default_tenant_connections(daemon: &Daemon) -> Option<usize> {
    daemon.default_tenant_memory.get().map(|memory| memory.connections.load(Ordering::Acquire))
}

/// cladefs: `daemon`'s default tenant, of the daemon's own socket, which its user's VM processes
/// connect to (TASK-155), made as the first does, for as long as the daemon runs: granted by no
/// one, and limited by every tenant's limits alone. Its policy is its own
/// ([`Policy::default_tenant`]); its memory is as a granted tenant's (TASK-79.17): an arena of its
/// own, so that the default arena holds public bases' pages, which every VM process holds
/// read-only, and nothing of a VM process's own. `EIO`, logged, if its memory can't be made.
pub(crate) fn default_tenant_on(daemon: &Arc<Daemon>) -> Result<Arc<Tenant>, Errno> {
    let memory = match daemon.default_tenant_memory.get() {
        Some(memory) => Arc::clone(memory),
        None => {
            let fresh = Arc::new(Memory::new(daemon).map_err(|err| {
                log::error!("cladefsd: the default tenant's memory: {err}");
                Errno::EIO
            })?);
            Arc::clone(daemon.default_tenant_memory.get_or_init(|| fresh))
        }
    };
    Ok(Arc::new(Tenant {
        daemon: Arc::clone(daemon),
        id: cladefs_core::host_cell::DEFAULT_TENANT,
        policy: Policy::default_tenant(daemon),
        memory,
        disk: None,
        #[cfg(not(madsim))]
        _owner: None,
    }))
}

#[cfg(all(test, not(madsim)))]
pub(crate) fn default_tenant() -> Result<Arc<Tenant>, Errno> {
    default_tenant_on(Daemon::process())
}

impl Tenant {
    /// Returns a view of this tenant sharing its arena, DAX windows, and disk accounting, while
    /// restricting VM connections to opening `cells` alone (with per-cell `read_only` enforcement).
    #[cfg(not(madsim))]
    pub(crate) fn scoped_to_cells(
        self: &Arc<Self>,
        cells: Vec<(cladefs_core::CellId, PathBuf, bool)>,
        versions: HashMap<cladefs_core::CellId, u64>,
    ) -> Arc<Self> {
        Arc::new(Self {
            daemon: Arc::clone(&self.daemon),
            id: self.id,
            policy: Policy { versions, ..Policy::cells(cells) },
            memory: Arc::clone(&self.memory),
            disk: self.disk.clone(),
            _owner: Some(Arc::clone(self)),
        })
    }

    /// Returns a read-only tenant view exposing one pinned immutable [`VersionReader`] and its
    /// private slab arena to an out-of-process export helper (`cladefs-unkernel-dax`).
    pub(crate) fn for_version(
        daemon: &Arc<Daemon>,
        version: Arc<cladefs_core::read_only::VersionReader>,
    ) -> Result<Arc<Self>, Errno> {
        let arena = version.arena().cloned().ok_or(Errno::EIO)?;
        let memory = Arc::new(Memory::for_arena(daemon, arena).map_err(|err| {
            log::error!("cladefsd: version memory for {}: {err}", version.cell());
            err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
        })?);
        let id = version.cell().tenant;
        Ok(Arc::new(Self {
            daemon: Arc::clone(daemon),
            id,
            policy: Policy::version(version),
            memory,
            disk: None,
            #[cfg(not(madsim))]
            _owner: None,
        }))
    }

    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(crate) fn pinned_version(&self) -> Option<&Arc<cladefs_core::read_only::VersionReader>> {
        self.policy.pinned_version.as_ref()
    }

    /// Whether this view names its cells alone ([`Self::check_allowed_cell`]): a VM socket's for a
    /// cell or a version.
    pub(super) fn is_cell_scoped(&self) -> bool {
        self.policy.allowed_cells.is_some()
    }

    /// Checks whether `cell` is authorized on a cell-scoped tenant view, returning `Some(read_only)`
    /// if this view is cell-scoped and authorizes `cell`, `Err(EACCES)` if cell-scoped and `cell`
    /// is not listed, or `Ok(None)` if this view is not cell-scoped.
    pub(super) fn check_allowed_cell(
        &self,
        cell: cladefs_core::CellId,
    ) -> Result<Option<bool>, Errno> {
        match self.policy.allowed_cells.as_deref() {
            Some(allowed) => allowed.get(&cell).copied().map(Some).ok_or(Errno::EACCES),
            None => Ok(None),
        }
    }

    /// A new tenant on the process's default daemon ([`Self::new_on`]).
    #[cfg(not(madsim))]
    pub fn new(id: u64, dir: impl AsRef<Path>) -> std::io::Result<Arc<Self>> {
        Self::new_on(Daemon::process(), id, dir)
    }

    /// cladefs: its ID in the bucket (TASK-364), which names it.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// cladefs: its ID, if it is granted (TASK-364): the default tenant's VM processes are the
    /// daemon's user's (TASK-155), which reach any tenant's cells, and make them of the default
    /// tenant's.
    pub(super) fn granted(&self) -> Option<u64> {
        self.dirs().map(|_| self.id)
    }

    /// cladefs: `EACCES` if it is granted and the cell at `path` is another tenant's cell, or
    /// cell (TASK-364), as its description says, read before it is opened, which would take its
    /// cell from its writer: the daemon makes its own cells alone in its directory, but
    /// for the versions of others' its VM manager gives it, which it restores from, as forks of its
    /// own; and a cell put there by other means is no more its than it was.
    pub(super) fn reaches(&self, path: &Path) -> Result<(), Errno> {
        let Some(id) = self.granted() else { return Ok(()) };
        match local_cell::upload::blocking(|| local_cell::host_cell(path)) {
            Ok(cell) if cell.tenant != id => Err(Errno::EACCES),
            // No cell yet, which it makes of its own cell; or one its opening fails, saying why.
            _ => Ok(()),
        }
    }

    /// Its cells' directories, canonical and sorted, if it is a granted tenant's: the default
    /// tenant has none ([`CellDirs::Roots`]).
    pub fn dirs(&self) -> Option<&[PathBuf]> {
        match &self.policy.cell_dirs {
            CellDirs::Dirs(dirs) => Some(dirs),
            CellDirs::Roots(_) => None,
        }
    }

    /// Its first cells' directory, if it is a granted tenant's: the default tenant has none
    /// ([`CellDirs::Roots`]).
    pub fn dir(&self) -> Option<&Path> {
        self.dirs().and_then(|dirs| dirs.first()).map(PathBuf::as_path)
    }

    /// Its arena of physical memory.
    pub fn arena(&self) -> cladefs_core::pages::ArenaId {
        self.memory.arena.id()
    }

    /// cladefs: the daemon it is a tenant of (the memory backend's, board 14630).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(crate) fn daemon(&self) -> &Arc<Daemon> {
        &self.daemon
    }

    /// cladefs: the read-only descriptor of arena `arena`'s memory, which a VM process of its may
    /// map: its own arena's, or the default's, which public bases' parts are of; none of another
    /// tenant's (the memory backend's lists, board 14630).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(crate) fn arena_memory(
        &self,
        arena: cladefs_core::pages::ArenaId,
    ) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        if arena == self.arena() {
            Some(self.memory.memory.as_fd())
        } else if arena == cladefs_core::pages::ArenaId::DEFAULT {
            Some(self.memory.public.as_fd())
        } else {
            None
        }
    }

    /// cladefs: its VMs' DAX windows, by VM process ([`crate::memory_backend::Windows::of`]): what
    /// an extent device's stream changes its VM's window through (board 14696).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub fn memory_windows(&self) -> &Arc<crate::memory_backend::Windows> {
        &self.memory.windows
    }

    /// cladefs: its arena itself, which its cells' own pages are of: an embedded cell's, outside
    /// the simulation as `embedded` is (board 14256).
    #[cfg(not(madsim))]
    pub(crate) fn memory_arena(&self) -> &Arc<cladefs_core::pages::Arena> {
        &self.memory.arena
    }

    /// cladefs: what its connections have the daemon hold of its VM processes' requests, within the
    /// bytes in flight they share (TASK-149.35).
    pub(crate) fn in_flight(&self) -> &Arc<crate::memory::InFlight> {
        &self.memory.in_flight
    }

    /// cladefs: how many connections its VM processes have ([`Counted`], board 8465).
    pub(crate) fn connections(&self) -> usize {
        self.memory.connections.load(Ordering::Acquire)
    }

    /// cladefs: the host's disk its directory takes, a granted tenant's (TASK-94): the default
    /// tenant has none.
    pub fn disk(&self) -> Option<&Arc<crate::disk::Disk>> {
        self.disk.as_ref()
    }

    /// Whether its VM processes may name the cell at `path`, whichever way `path` names it:
    /// `EACCES` unless it is where they name cells ([`CellDirs`]).
    pub(super) fn holds(&self, path: &Path) -> Result<(), Errno> {
        let held = match &self.policy.cell_dirs {
            CellDirs::Dirs(dirs) => dirs.iter().any(|dir| in_dir(path, dir)),
            CellDirs::Roots(Some(roots)) => {
                let key = cell_dir_key(path);
                roots.iter().any(|root| key_in_dir(&key, root))
            }
            CellDirs::Roots(None) => true,
        };
        if held { Ok(()) } else { Err(Errno::EACCES) }
    }
}
