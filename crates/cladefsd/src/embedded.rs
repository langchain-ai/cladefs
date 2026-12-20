// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: cells open in the daemon's own process, with no VM process (board 13909): what a
//! process embedding the daemon (libcladefs) uses a cell through when nothing in it is a guest, as
//! a SQLite database on its cell is not.
//!
//! A cell a VM process opens costs its process and the daemon a connection: a socket pair, the
//! daemon's memory and the VM process's transfer area as memfds, eventfds, a userfaultfd window,
//! a receiving thread and a fault thread, some 14 open files, two threads and a dozen mappings a
//! cell (sqlite_cladefs's density test), all to carry requests across a process boundary that an
//! embedding process doesn't have. An embedded cell is the open cell itself, read and written
//! through `OpenCellDevice` as the daemon's FUSE mount reads and writes its cells, with nothing
//! of its own beside.
//!
//! It is its cell's writer in the daemon's cell table ([`CellWriter`]), as a VM process's
//! connection is, so the control API syncs, stats, forks and resizes it as any cell a writer has
//! open, and no VM process opens it meanwhile (`EBUSY`). Its device holds it: once the device
//! goes, the last of it, the cell closes, awaited on the daemon's runtime, and its hold of the
//! cell's path goes after, as a connection's do (`server::Connection`'s drop).
//!
//! It is work a drain waits for, as a connection is (`drain`): its holder lets it go, closing its
//! database, for the daemon to drain; and a daemon draining opens none (`EBUSY`).
//!
//! One a VM process is served from, its memory backend's (`crate::memory_backend`), is going once
//! that process is gone ([`EmbeddedCell::serve_to`]), as a connection is once its VM process hangs
//! up: what asks for its cell then waits for the backend to let it go, rather than being refused
//! `EBUSY` for a writer whose VM process the daemon has yet to see gone (board 17483).
//!
//! Its ordered commits are made local in the background by [`crate::server::flush_behind`], as a
//! connection's are, and stopped before its cell closes on drop.

use crate::Daemon;
use crate::cells::{self, CellWriter, Hold};
/// What a cell holds, which an embedded cell's making names.
pub use bucket_cell::cell::Kind;
use cladefs_core::cell_table::Writer;
use cladefs_core::pages::Arena;
use cladefs_core::{CellId, Errno, OpenCell};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Conservative FD headroom required per embedded cell opening (board 13871): an embedded SQLite
/// cell uses ~5-8 FDs (directory handle, flock, open segment raw+log, framing), so reserving 16
/// FDs per in-flight opening protects the process's 25% `RLIMIT_NOFILE` headroom across concurrent
/// embedded and wire-connection admissions.
#[cfg(not(madsim))]
pub(crate) const EMBEDDED_CELL_FDS: usize = 16;

/// cladefs: the files an embedded cell, once open, is charged in the static share of the process's
/// `RLIMIT_NOFILE` budget: what an open SQLite cell holds, 2.0-2.6 measured at 10,000-50,000 cells
/// in one process (workerd's density benchmark, board 16889; logs opened lazily since main's
/// 600f83663), with room for a flush's. Charged [`EMBEDDED_CELL_FDS`], an opening's headroom, a
/// process of a million files admitted 49,152 cells holding 98,000 between them. A burst past it
/// meets the live count ([`recent_open_fds`]), and a flush's `EMFILE` is transient (board 15015).
#[cfg(not(madsim))]
pub(crate) const EMBEDDED_CELL_OPEN_FDS: usize = 4;

/// cladefs: the process's open files as last counted, and when ([`recent_open_fds`]): a count of
/// the whole process's, whose files are its own whatever daemon holds them, so a static.
#[cfg(not(madsim))]
static FDS_COUNTED: Mutex<Option<(std::time::Instant, usize)>> = Mutex::new(None);

/// cladefs: upper bound on file descriptors opened by embedded and wire openings that finished
/// after the last `/proc/self/fd` count ([`recent_open_fds`], review 1002 finding 5597): each
/// admitted [`OpeningGuard`] and [`WireOpeningGuard`] hands its reserved FD budget here in `Drop`
/// *before* decrementing its in-flight counter, so no opening can fall between `in_flight` and
/// `/proc/self/fd` across a recount. Process-wide, as [`FDS_COUNTED`] is.
#[cfg(not(madsim))]
static FDS_ADDED_SINCE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// cladefs: how long a count of the process's open files stands ([`recent_open_fds`]).
#[cfg(not(madsim))]
pub(crate) const FDS_RECOUNT: std::time::Duration = std::time::Duration::from_millis(250);

/// Concurrent in-flight embedded cell opens on this process, used so a parallel burst near
/// `RLIMIT_NOFILE` cannot overshoot the reserved 25% FD headroom (board 13871).
#[cfg(not(madsim))]
static EMBEDDED_OPENING: AtomicUsize = AtomicUsize::new(0);

/// Concurrent wire connections admitted by `Counted::new` that have not yet finished opening their
/// cells (so their cell FDs are not yet reflected in `/proc/self/fd`; review 488 #3081).
#[cfg(not(madsim))]
static WIRE_OPENING: AtomicUsize = AtomicUsize::new(0);

#[cfg(not(madsim))]
pub(crate) struct OpeningGuard {
    admitted: bool,
}

#[cfg(not(madsim))]
impl OpeningGuard {
    pub(crate) fn begin() -> (Self, usize) {
        let in_flight = EMBEDDED_OPENING.fetch_add(1, Ordering::SeqCst) + 1;
        (Self { admitted: false }, in_flight)
    }

    pub(crate) fn admitted(&mut self) {
        self.admitted = true;
    }
}

#[cfg(not(madsim))]
impl Drop for OpeningGuard {
    fn drop(&mut self) {
        if self.admitted {
            FDS_ADDED_SINCE_COUNT.fetch_add(EMBEDDED_CELL_FDS, Ordering::SeqCst);
        }
        EMBEDDED_OPENING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// RAII reservation held for a wire connection between admission (`Counted::new`) and successful
/// completion of `Connection::serve_open` (or connection teardown) so concurrent wire and embedded
/// openings never double-spend the remaining live FD headroom (review 488 #3081, review 489
/// #3087).
#[cfg(not(madsim))]
pub(crate) struct WireOpeningGuard {
    admitted: bool,
}

#[cfg(not(madsim))]
impl WireOpeningGuard {
    /// Reserves one pending wire connection and returns `(guard, total_pending)`.
    pub(crate) fn begin() -> (Self, usize) {
        let pending = WIRE_OPENING.fetch_add(1, Ordering::SeqCst) + 1;
        (Self { admitted: false }, pending)
    }

    /// Marks the wire connection admitted so dropping this guard hands its FD budget off to
    /// [`FDS_ADDED_SINCE_COUNT`] until the next `/proc/self/fd` recount.
    pub(crate) fn admitted(&mut self) {
        self.admitted = true;
    }
}

#[cfg(not(madsim))]
impl Drop for WireOpeningGuard {
    fn drop(&mut self) {
        if self.admitted {
            let per_conn = usize::try_from(crate::cell_open_files()).unwrap_or(usize::MAX);
            FDS_ADDED_SINCE_COUNT.fetch_add(per_conn, Ordering::SeqCst);
        }
        WIRE_OPENING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Maps a host `io::Error` from `getrlimit` or FD-directory enumeration to its Linux [`Errno`],
/// preserving raw Linux errnos verbatim and translating Darwin errnos to Linux equivalents (review
/// 487 #3071, review 488 #3082).
#[cfg(not(madsim))]
fn io_errno(err: &std::io::Error) -> Errno {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error().map(Errno::from_raw).unwrap_or(Errno::EIO)
    }
    #[cfg(not(target_os = "linux"))]
    {
        match err.raw_os_error() {
            Some(libc::EMFILE) => Errno::EMFILE,
            Some(libc::ENFILE) => Errno::from_raw(23),
            Some(libc::EACCES) => Errno::EACCES,
            Some(libc::EPERM) => Errno::EPERM,
            Some(libc::ENOENT) => Errno::ENOENT,
            Some(libc::ENOTDIR) => Errno::ENOTDIR,
            Some(libc::ENOMEM) => Errno::ENOMEM,
            Some(libc::EINVAL) => Errno::EINVAL,
            Some(libc::EBADF) => Errno::EBADF,
            _ => Errno::EIO,
        }
    }
}

/// Counts live open file descriptors in this process from `/proc/self/fd` (Linux) or `/dev/fd`
/// (macOS), propagating any directory-open or entry-enumeration error with its underlying errno
/// (review 487 #3071).
#[cfg(not(madsim))]
pub(crate) fn count_open_fds() -> Result<usize, Errno> {
    let dir = if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" };
    // cladefs: outside the simulation: procfs (devfs on macOS), and not built under madsim.
    let entries = std::fs::read_dir(dir).map_err(|err| {
        log::warn!("cladefsd: reading {dir} for FD admission: {err}");
        io_errno(&err)
    })?;
    let mut count = 0usize;
    for entry in entries {
        entry.map_err(|err| {
            log::warn!("cladefsd: enumerating {dir} for FD admission: {err}");
            io_errno(&err)
        })?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

#[cfg(not(madsim))]
fn recount_open_fds(counted: &mut Option<(std::time::Instant, usize)>) -> Result<usize, Errno> {
    // Reset before walking `/proc/self/fd`: any opening that dropped its guard before this store
    // already opened its files (so `count_open_fds` sees them); any still in flight will add its
    // charge to `FDS_ADDED_SINCE_COUNT` after this store when its guard drops (review 1002 #5597).
    FDS_ADDED_SINCE_COUNT.store(0, Ordering::SeqCst);
    let count = count_open_fds()?;
    *counted = Some((std::time::Instant::now(), count));
    Ok(count)
}

/// cladefs: upper bound on the process's open files (plus daemon openings finished since the last
/// count): its last count ([`count_open_fds`]), at most [`FDS_RECOUNT`] old, plus
/// [`FDS_ADDED_SINCE_COUNT`] handed off by every embedded and wire opening that completed since. A
/// count walks every open file (`/proc/self/fd`): one each opening took a process holding 50,000
/// cells to 10 openings a second (board 16889). Before refusing against a cached count or a
/// non-zero completion charge, recounts once so closed files and fast bursts do not hit a false
/// `EMFILE` (review 1002 #5598).
#[cfg(not(madsim))]
pub(crate) fn recent_open_fds(limit: usize) -> Result<usize, Errno> {
    let mut counted = FDS_COUNTED.lock().unwrap_or_else(PoisonError::into_inner);
    let now = std::time::Instant::now();
    let (count, fresh) = match *counted {
        Some((at, count)) if now.saturating_duration_since(at) < FDS_RECOUNT => (count, false),
        _ => (recount_open_fds(&mut counted)?, true),
    };
    let added = FDS_ADDED_SINCE_COUNT.load(Ordering::SeqCst);
    let estimate = count.saturating_add(added);
    if estimate > limit && (!fresh || added > 0) {
        let count = recount_open_fds(&mut counted)?;
        let added = FDS_ADDED_SINCE_COUNT.load(Ordering::SeqCst);
        return Ok(count.saturating_add(added));
    }
    Ok(estimate)
}

/// Current number of concurrent in-flight embedded cell openings (review 487 #3069).
#[cfg(not(madsim))]
pub(crate) fn opening_count() -> usize {
    EMBEDDED_OPENING.load(Ordering::SeqCst)
}

/// Reads the process's `RLIMIT_NOFILE` soft limit and returns `Some((files, budget))` where
/// `budget` is 75% of `files`, or `None` when `RLIM_INFINITY`.
#[cfg(not(madsim))]
pub(crate) fn nofile_budget() -> Result<Option<(usize, usize)>, Errno> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: Reads the process's open-file soft limit into `limit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        let err = std::io::Error::last_os_error();
        log::error!("cladefsd: reading RLIMIT_NOFILE for FD admission: {err}");
        return Err(io_errno(&err));
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return Ok(None);
    }
    let files = usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX);
    let budget = files.saturating_sub(files / 4);
    Ok(Some((files, budget)))
}

/// Admits one embedded cell opening if the process retains at least 25% of `RLIMIT_NOFILE`
/// headroom for daemon sockets, bucket clients, embedder descriptors, wire connections (including
/// pending wire openings), and already-open cells (board 13871, review 487 #3068-#3070, review 488
/// #3081).
#[cfg(not(madsim))]
fn admit_embedded_fds(daemon: &Daemon) -> Result<OpeningGuard, Errno> {
    let (mut guard, in_flight) = OpeningGuard::begin();
    let Some((files, budget)) = nofile_budget()? else {
        guard.admitted();
        return Ok(guard);
    };
    // Sample `WIRE_OPENING` before `recent_open_fds()` so a wire opening that acquires its cell FDs
    // and drops its reservation concurrently is counted in at least one of `wire_opening`,
    // `FDS_ADDED_SINCE_COUNT`, or `/proc/self/fd` (review 489 #3088, review 1002 #5597).
    let wire_opening = WIRE_OPENING.load(Ordering::SeqCst);
    let per_conn = usize::try_from(crate::cell_open_files()).unwrap_or(usize::MAX);
    let reserved = in_flight
        .saturating_mul(EMBEDDED_CELL_FDS)
        .saturating_add(wire_opening.saturating_mul(per_conn));
    let open = recent_open_fds(budget.saturating_sub(reserved))?;
    let needed = open.saturating_add(reserved);
    let wire_total = *daemon.connected.lock().unwrap();
    let embedded_now = daemon.embedded_work.count();
    let static_used = wire_total
        .saturating_mul(per_conn)
        .saturating_add(embedded_now.saturating_mul(EMBEDDED_CELL_OPEN_FDS))
        .saturating_add(in_flight.saturating_mul(EMBEDDED_CELL_FDS));
    if needed > budget || static_used > budget {
        log::warn!(
            "cladefsd: refusing embedded cell opening: {open} open FDs ({embedded_now} embedded, \
             {in_flight} opening, {wire_total} wire, {wire_opening} wire opening) would exceed \
             {budget} of {files} RLIMIT_NOFILE"
        );
        return Err(Errno::EMFILE);
    }
    guard.admitted();
    Ok(guard)
}

/// A cell open in the daemon's process. See the module docs.
pub struct EmbeddedCell {
    daemon: Arc<Daemon>,
    /// Its cell, once open.
    open_cell: OnceLock<Arc<OpenCell>>,
    /// Its background flusher (`flush_behind`), stopped and awaited before releasing `open_cell`.
    behind: Mutex<Option<(tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<()>)>>,
    /// Its hold of its cell's path, once it has one: let go after its cell closes.
    hold: Mutex<Option<Hold>>,
    /// Whether it is going, its cell to be let go to the next that asks: from its drop on.
    going: AtomicBool,
    /// cladefs: the process it is served to, if it is ([`EmbeddedCell::serve_to`]): going too
    /// once that is gone.
    served_to: OnceLock<Arc<dyn ServedTo>>,
    /// Whether a writer of its disk image holds its size, refusing the control API's resizes
    /// (`EBUSY`): a FUSE disk file's (`Daemon::open_embedded_image`), whose image a resize would
    /// leave behind.
    capacity_held: bool,
    /// It, as work the daemon's drain waits for, until its cell is closed (`drain::Work`).
    doing: Option<crate::drain::Doing>,
}

impl EmbeddedCell {
    /// Its cell's ID.
    pub fn id(&self) -> CellId {
        self.open_cell().cell()
    }

    /// Its cell.
    pub fn open_cell(&self) -> &Arc<OpenCell> {
        self.open_cell.get().expect("an embedded cell is open")
    }

    /// Its daemon.
    pub fn daemon(&self) -> &Arc<Daemon> {
        &self.daemon
    }

    /// A device over its cell, which holds it (see the module docs): its database's.
    pub fn device(self: &Arc<Self>) -> anyhow::Result<cladefs_fs::OpenCellDevice> {
        cladefs_fs::OpenCellDevice::holding(self.open_cell().clone(), self.clone())
    }

    /// An extent-cached device over its cell, which holds it: for in-process DAX `BlockDevice`
    /// cells.
    pub fn cached_device(self: &Arc<Self>) -> anyhow::Result<cladefs_fs::OpenCellDevice> {
        cladefs_fs::OpenCellDevice::holding_cached(self.open_cell().clone(), self.clone())
    }

    /// Makes an immutable, uploaded and epoch-fenced version of this embedded cell
    /// ([`OpenCell::make_version_uploaded`]), returning its [`cladefs_core::CellVersion`] for
    /// forking.
    pub async fn make_version(
        &self,
        keep_last: Option<u32>,
    ) -> Result<cladefs_core::CellVersion, Errno> {
        let open_cell = self.open_cell().clone();
        let id = open_cell.cell();
        let version = self
            .daemon
            .run(async move { open_cell.make_version_uploaded(keep_last).await })
            .await
            .map_err(|err| err.errno().unwrap_or(Errno::EIO))?;
        Ok(cladefs_core::CellVersion { tenant: id.tenant, cell: id.id, version })
    }
}

/// cladefs: a process an embedded cell is served to: a VM process its memory backend serves it
/// to (board 17483).
pub(crate) trait ServedTo: Send + Sync {
    /// Whether it is gone, though what serves it may not have seen so yet.
    fn gone(&self) -> bool;
}

impl EmbeddedCell {
    /// cladefs: serves it to `process`, once: it is going, its cell let go to the next that asks
    /// as its server drops it, as soon as `process` is gone, as a connection is as soon as its VM
    /// process hangs up (`server::Connection`'s `going`), not only once the daemon has seen so
    /// and dropped it (board 17483). It serves one process: a later call, for the same, does
    /// nothing.
    #[cfg_attr(
        not(all(any(target_os = "linux", target_os = "macos"), not(madsim))),
        allow(dead_code, reason = "memory backends serve cells: Linux's and macOS's, unsimulated")
    )]
    pub(crate) fn serve_to(&self, process: Arc<dyn ServedTo>) {
        self.served_to.get_or_init(|| process);
    }
}

impl Writer for EmbeddedCell {
    fn going(&self) -> bool {
        self.going.load(Ordering::Acquire) || self.served_to.get().is_some_and(|to| to.gone())
    }
}

impl CellWriter for EmbeddedCell {
    fn cell(&self) -> Option<&Arc<OpenCell>> {
        self.open_cell.get()
    }

    /// Its cell's capacity set, as the control API asks: what the cell holds it refuses to shrink
    /// below (`OpenCell::set_capacity`); its device reads its capacity as it opens. Refuses open
    /// embedded `Kind::Disk` cells with `EBUSY` rather than changing quota without resizing the
    /// live `BlockDevice` image (board 16159).
    fn resize(
        &self,
        capacity: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Errno>> + Send + '_>> {
        Box::pin(async move {
            if self.capacity_held {
                return Err(Errno::EBUSY);
            }
            let open_cell = self.open_cell.get().ok_or(Errno::EBADF)?;
            if open_cell.kind() == Some(Kind::Disk) {
                return Err(Errno::EBUSY);
            }
            open_cell.set_capacity(capacity).await
        })
    }

    fn connection(self: Arc<Self>) -> Option<Arc<crate::server::Connection>> {
        None
    }
}

impl Drop for EmbeddedCell {
    /// Its cell let go, closed if this was its last holder, in a task of its own on the daemon's
    /// runtime, then its hold of the cell's path, which those waiting to open it may then: as a
    /// connection's drop does, whatever drops it last closing no cell in its drop, which blocks.
    fn drop(&mut self) {
        self.going.store(true, Ordering::Release);
        let behind = self.behind.get_mut().unwrap_or_else(PoisonError::into_inner).take();
        let open_cell = self.open_cell.take();
        let hold = self.hold.get_mut().unwrap_or_else(PoisonError::into_inner).take();
        let doing = self.doing.take();
        drop(self.daemon.spawn(async move {
            if let Some((stop, task)) = behind {
                drop(stop);
                // Joining on shutdown. The task may already be cancelled.
                let _ = task.await;
            }
            // Its cell, opened under its hold, says as it closes, which the table waits for
            // (`cell_table::SaysClosed`, board 14748).
            if let Some(open_cell) = open_cell {
                cladefs_core::open_cell::release(open_cell).await;
            }
            drop(hold);
            drop(doing);
        }));
    }
}

impl Daemon {
    /// cladefs: a new cell of `kind`, `tenant`'s, of `capacity` bytes, on a disk of the daemon's
    /// the daemon picks, its ID the bucket's to give, open in this process (board 13909). Its
    /// pages are of its tenant's arena ([`arena_of`]).
    pub async fn create_embedded(
        self: &Arc<Self>,
        tenant: u64,
        capacity: u64,
        kind: Kind,
    ) -> Result<Arc<EmbeddedCell>, Errno> {
        let daemon = Arc::clone(self);
        self.run(async move {
            #[cfg(not(madsim))]
            let _fd_guard = admit_embedded_fds(&daemon)?;
            let pool = daemon.disk_pool().ok_or(Errno::EINVAL)?.clone();
            let disk = pool.pick_disk()?;
            let (path, id) = cells::new_managed_cell(&daemon, &disk, tenant).await?;
            let new = cells::New { capacity, kind, tenant, cell: Some(id), ephemeral: false };
            let embedded =
                embed(&daemon, &path, Some(new), arena_of(&daemon, tenant)?, false).await?;
            pool.register_cell(id, path);
            Ok(embedded)
        })
        .await
    }

    /// cladefs: the existing cell `cell`, kept on a disk of the daemon's, open in this process
    /// (board 13909): `ENOENT` if none of its disks keeps it, `EBUSY` if a writer has it open.
    pub async fn open_embedded(self: &Arc<Self>, cell: CellId) -> Result<Arc<EmbeddedCell>, Errno> {
        let daemon = Arc::clone(self);
        self.run(async move {
            #[cfg(not(madsim))]
            let _fd_guard = admit_embedded_fds(&daemon)?;
            let pool = daemon.disk_pool().ok_or(Errno::EINVAL)?.clone();
            let path = cells::managed_cell_dir(&pool, cell).await?;
            embed_adopting(&daemon, &path, cell.tenant, false, true).await
        })
        .await
    }

    /// cladefs: the existing disk cell `cell`, open in this process as [`Daemon::open_embedded`]
    /// opens it, for a writer of its disk image that sizes the image itself (a FUSE disk file,
    /// `crate::fuse`): the control API's resizes of it refused (`EBUSY`) from before it is the
    /// cell's writer, so that none slips in between and leaves the image's size behind its cell's.
    /// Read around the extent cache if `around_cache`, a device's this process mounts a filesystem
    /// on, as a FUSE disk file's; through it if not, an in-process DAX guest's (board 16958).
    pub(crate) async fn open_embedded_image(
        self: &Arc<Self>,
        cell: CellId,
        around_cache: bool,
    ) -> Result<Arc<EmbeddedCell>, Errno> {
        let daemon = Arc::clone(self);
        self.run(async move {
            #[cfg(not(madsim))]
            let _fd_guard = admit_embedded_fds(&daemon)?;
            let pool = daemon.disk_pool().ok_or(Errno::EINVAL)?.clone();
            let path = cells::managed_cell_dir(&pool, cell).await?;
            embed_adopting(&daemon, &path, cell.tenant, true, around_cache).await
        })
        .await
    }

    /// cladefs: a new managed cell of `tenant`'s, of `capacity` bytes, forked from `from` and
    /// opened in this process with no VM-process wire.
    pub async fn fork_embedded(
        self: &Arc<Self>,
        tenant: u64,
        from: cladefs_core::CellVersion,
        capacity: u64,
    ) -> Result<Arc<EmbeddedCell>, Errno> {
        let daemon = Arc::clone(self);
        self.run(async move {
            #[cfg(not(madsim))]
            let _fd_guard = admit_embedded_fds(&daemon)?;
            let pool = daemon.disk_pool().ok_or(Errno::EINVAL)?.clone();
            let disk = pool.pick_disk()?;
            let (path, id) = cells::new_managed_cell(&daemon, &disk, tenant).await?;
            let forked = (CellId { tenant: from.tenant, id: from.cell }, from.version);
            cells::fork_version(&daemon, forked, capacity, (&path, Some(tenant), Some(id))).await?;
            let embedded = embed(&daemon, &path, None, arena_of(&daemon, tenant)?, false).await?;
            pool.register_cell(id, path);
            Ok(embedded)
        })
        .await
    }
}

/// Returns the shared arena for `tenant` if one exists on `daemon` (the default tenant's arena or
/// a registered tenant arena), or `None` when `tenant` gets a per-cell private arena.
pub(crate) fn shared_arena_of(
    daemon: &Arc<Daemon>,
    tenant: u64,
) -> Result<Option<Arc<Arena>>, Errno> {
    if tenant == cladefs_core::host_cell::DEFAULT_TENANT {
        return Ok(Some(crate::server::default_tenant_on(daemon)?.memory_arena().clone()));
    }
    Ok(crate::memory::tenant_on(daemon, tenant).map(|tenant| tenant.memory_arena().clone()))
}

/// Returns `(arena, shared_arena)` for `tenant`: `arena` is the arena to attach to an `OpenCell`,
/// and `shared_arena` is `Some(arena)` when that arena is shared across cells of `tenant` or
/// `None` when it is a freshly created private arena (board 16873).
pub(crate) fn arena_pair_of(
    daemon: &Arc<Daemon>,
    tenant: u64,
) -> Result<(Arc<Arena>, Option<Arc<Arena>>), Errno> {
    if let Some(shared) = shared_arena_of(daemon, tenant)? {
        return Ok((Arc::clone(&shared), Some(shared)));
    }
    let private = Arena::new_on(&daemon.host).map_err(|err| {
        log::error!("cladefsd: an embedded cell's arena, tenant {tenant}'s: {err}");
        Errno::EIO
    })?;
    Ok((private, None))
}

/// The arena an embedded cell of `tenant` keeps its pages in, as a VM process of `tenant`'s would
/// (TASK-43): the tenant's own, alive on `daemon`, its limits counting them; the default tenant's
/// for the default tenant; otherwise, a tenant with no arena on the daemon, an arena of the
/// cell's own, which goes with it. Never another tenant's: the default tenant's arena is the
/// memory every VM process of the daemon's own socket maps, and a tenant's cell's pages there
/// were theirs to read (board 14449).
fn arena_of(daemon: &Arc<Daemon>, tenant: u64) -> Result<Arc<Arena>, Errno> {
    arena_pair_of(daemon, tenant).map(|(arena, _)| arena)
}

/// cladefs: the existing cell at `path`, its pages in `arena`, open in this process: a VM's memory
/// cell, which its memory backend serves (`crate::memory_backend`, board 14630). `EBUSY` if a
/// writer has it open, past a writer going.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
pub(crate) async fn embed_at(
    daemon: &Arc<Daemon>,
    path: &std::path::Path,
    arena: Arc<Arena>,
) -> Result<Arc<EmbeddedCell>, Errno> {
    let _fd_guard = admit_embedded_fds(daemon)?;
    embed(daemon, path, None, arena, false).await
}

impl EmbeddedCell {
    /// Releases this embedded cell's open handles and transfers its `CellTable` `Hold` in-place to
    /// an exclusive daemon hold without ever dropping the hold (review 541 #3502, review 550
    /// #3557). Waits for `flush_behind`, `OpenCell::drop`, and `local_cell::unclaimed_on` so the
    /// caller can perform cutover operations on `path` with zero window for competing openers. On
    /// error after taking `Hold`, returns the still-held `Hold` alongside the errno so the caller
    /// never drops the reservation before recovery.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(crate) async fn release_for_swap(
        self: Arc<Self>,
        path: &std::path::Path,
    ) -> Result<Hold, (Errno, Option<Hold>)> {
        let daemon = Arc::clone(&self.daemon);
        self.going.store(true, Ordering::Release);
        let behind = self.behind.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some((stop, task)) = behind {
            drop(stop);
            // Joining on shutdown. The task may already be cancelled.
            let _ = task.await;
        }
        let hold = self
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or((Errno::EIO, None))?;
        if let Err(errno) = hold.to_daemon() {
            return Err((errno, Some(hold)));
        }
        // Dropping `self` (without its `hold`, which we now own) lets `EmbeddedCell::drop` close
        // `open_cell` once the last reference goes. If we hold the sole `Arc`, close `open_cell`
        // directly before waiting on the table and local-cell claim.
        match Arc::try_unwrap(self) {
            Ok(mut owned) => {
                let open_cell = owned.open_cell.take();
                let doing = owned.doing.take();
                // Prevent `Drop` from spawning an extra empty task now that we took every field.
                drop(owned);
                if let Some(open_cell) = open_cell {
                    cladefs_core::open_cell::release(open_cell).await;
                }
                drop(doing);
            }
            Err(shared) => drop(shared),
        }
        if let Err(errno) = hold.wait_closed_async(cells::CLOSING_WAIT).await {
            return Err((errno, Some(hold)));
        }
        let unclaimed =
            cladefs_core::caller::until_gone(local_cell::unclaimed_on(daemon.host.local(), path))
                .await;
        match unclaimed {
            None => return Err((Errno::ECONNABORTED, Some(hold))),
            Some(Err(err)) => {
                let errno = match err.kind() {
                    std::io::ErrorKind::WouldBlock => Errno::EBUSY,
                    _ => {
                        log::warn!(
                            "cladefsd: waiting for {} to close for swap: {err}",
                            path.display()
                        );
                        Errno::EIO
                    }
                };
                return Err((errno, Some(hold)));
            }
            Some(Ok(())) => {}
        }
        Ok(hold)
    }
}

/// Reopens the existing cell at `path` into a new [`EmbeddedCell`] by transferring an already-held
/// exclusive daemon [`Hold`] back to a writer hold in-place (review 541 #3502), so no competing
/// opener can acquire `path` between cutover and reopen.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
pub(crate) async fn embed_with_hold(
    daemon: &Arc<Daemon>,
    path: &std::path::Path,
    hold: Hold,
    arena: Arc<Arena>,
) -> Result<Arc<EmbeddedCell>, Errno> {
    let _fd_guard = admit_embedded_fds(daemon)?;
    let doing = daemon.embedded_work.begin(daemon).ok_or(Errno::EBUSY)?;
    let embedded = Arc::new(EmbeddedCell {
        daemon: Arc::clone(daemon),
        open_cell: OnceLock::new(),
        behind: Mutex::new(None),
        hold: Mutex::new(None),
        going: AtomicBool::new(false),
        served_to: OnceLock::new(),
        capacity_held: false,
        doing: Some(doing),
    });
    let writer: std::sync::Weak<dyn CellWriter> = Arc::downgrade(&embedded) as _;
    hold.to_writer(writer)?;
    // Read by its device, around the extent cache, as a FUSE disk file's (board 16958).
    embed_into(daemon, path, None, arena, embedded, hold, true).await
}

/// The cell at `path` on `daemon`, made as `new` says if given, its pages in `arena`, open in this
/// process: held to write, as a connection's opening holds it (`server::Connection::open`),
/// opened, and the hold given it, or let go of, with the cell closed, if anything fails. Its
/// resizes are refused from the start if `capacity_held`.
/// Read around the extent cache, by its device ([`EmbeddedCell::device`]), as a process embedding the
/// daemon reads it (board 16958).
async fn embed(
    daemon: &Arc<Daemon>,
    path: &std::path::Path,
    new: Option<cells::New>,
    arena: Arc<Arena>,
    capacity_held: bool,
) -> Result<Arc<EmbeddedCell>, Errno> {
    // cladefs: none while the daemon drains, as no connection is taken then (board 13909).
    let doing = daemon.embedded_work.begin(daemon).ok_or(Errno::EBUSY)?;
    let embedded = Arc::new(EmbeddedCell {
        daemon: Arc::clone(daemon),
        open_cell: OnceLock::new(),
        behind: Mutex::new(None),
        hold: Mutex::new(None),
        going: AtomicBool::new(false),
        served_to: OnceLock::new(),
        capacity_held,
        doing: Some(doing),
    });
    let writer: std::sync::Weak<dyn CellWriter> = Arc::downgrade(&embedded) as _;
    let hold = cells::hold_to_write(daemon, &cells::cell_dir_key(path), writer).await?;
    embed_into(daemon, path, new, arena, embedded, hold, true).await
}

/// Like [`embed`] for an existing managed cell of `tenant`, adopting a freshly taken parked
/// [`cells::Kept`] `OpenCell` in-place when its arena matches so `take -> FUSE lookup -> FUSE open`
/// incurs zero extra R2 round trips (board 16873).
async fn embed_adopting(
    daemon: &Arc<Daemon>,
    path: &std::path::Path,
    tenant: u64,
    capacity_held: bool,
    around_cache: bool,
) -> Result<Arc<EmbeddedCell>, Errno> {
    let doing = daemon.embedded_work.begin(daemon).ok_or(Errno::EBUSY)?;
    let shared_arena = shared_arena_of(daemon, tenant)?;
    let embedded = Arc::new(EmbeddedCell {
        daemon: Arc::clone(daemon),
        open_cell: OnceLock::new(),
        behind: Mutex::new(None),
        hold: Mutex::new(None),
        going: AtomicBool::new(false),
        served_to: OnceLock::new(),
        capacity_held,
        doing: Some(doing),
    });
    let writer: std::sync::Weak<dyn CellWriter> = Arc::downgrade(&embedded) as _;
    let (hold, kept) =
        cells::hold_to_write_taking_kept(daemon, &cells::cell_dir_key(path), writer).await?;
    if let Some(kept) = kept {
        match kept.try_adopt(tenant, shared_arena.as_ref()) {
            Ok(open_cell) => {
                // Restore the daemon's foreground detach policy on embedded adoption too (M20).
                open_cell.set_wal_detach_idle(daemon.wal_detach_idle());
                return embed_with_open_cell(daemon, embedded, hold, open_cell).await;
            }
            Err(kept) => cells::close_kept(daemon, Some(kept)).await,
        }
    }
    let arena = match shared_arena {
        Some(shared) => shared,
        None => Arena::new_on(&daemon.host).map_err(|err| {
            log::error!("cladefsd: an embedded cell's arena, tenant {tenant}'s: {err}");
            Errno::EIO
        })?,
    };
    embed_into(daemon, path, None, arena, embedded, hold, around_cache).await
}

/// Opens the cell at `path` into `embedded`, read around the extent cache if `around_cache`
/// (`Opening::reading_around_cache`, board 16958).
async fn embed_into(
    daemon: &Arc<Daemon>,
    path: &std::path::Path,
    new: Option<cells::New>,
    arena: Arc<Arena>,
    embedded: Arc<EmbeddedCell>,
    hold: Hold,
    around_cache: bool,
) -> Result<Arc<EmbeddedCell>, Errno> {
    // Closed before its hold lets its path go, if it fails here.
    let opening = match around_cache {
        true => cells::open_cell_around_cache_at(daemon, path, new, &arena),
        false => cells::open_cell_at(daemon, path, new, &arena),
    };
    let open_cell = Arc::new(opening.await?);
    embed_with_open_cell(daemon, embedded, hold, open_cell).await
}

async fn embed_with_open_cell(
    daemon: &Arc<Daemon>,
    embedded: Arc<EmbeddedCell>,
    hold: Hold,
    open_cell: Arc<OpenCell>,
) -> Result<Arc<EmbeddedCell>, Errno> {
    if let Err(err) = open_cell.access().may_write().and_then(|()| hold.open(&open_cell)) {
        cladefs_core::open_cell::release(open_cell).await;
        return Err(err);
    }
    // cladefs: should a writer wait for it, its uploader stops at once rather than upload what it
    // holds first, as a connection's does (TASK-216).
    if let Some(hurry) = open_cell.hurry_close() {
        hold.when_wanted(hurry);
    }
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = daemon.spawn(crate::server::flush_behind(
        Arc::clone(daemon),
        Arc::clone(&open_cell),
        stopped,
    ));
    *embedded.behind.lock().unwrap_or_else(PoisonError::into_inner) = Some((stop, task));
    assert!(embedded.open_cell.set(open_cell).is_ok(), "an embedded cell opened twice");
    // Wake any `ForkCell` waiters sleeping on `Entry::Daemon` now that `embedded.open_cell` is
    // installed and ready to serve them (review 550 #3559).
    hold.wake_waiters();
    *embedded.hold.lock().unwrap_or_else(PoisonError::into_inner) = Some(hold);
    Ok(embedded)
}
