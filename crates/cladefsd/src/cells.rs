// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's cells, by the paths that name them: those VM processes' connections have open,
//! and what the daemon does to a cell by its path, for a connection or the control API
//! ([`super::control`]), holding it meanwhile, so that no connection opens it then.
//!
//! What the control API asks for is a future (TASK-43.6): its waits, for uploads, a guest's
//! answer, and a connection's letting a cell go, hold no thread, and its cells' I/O runs on the
//! runtime's blocking threads ([`blocking`]), as do opening and closing a cell, which waits for
//! another process's lock of it, and its cell's take from object storage.
//!
//! Who holds a cell, and what is open of it, is the daemon's one table's (`crate::cell_table`,
//! TASK-160.8), each hold a value that lets the cell go as it is dropped. cladefs: a cell open is
//! one instance ([`OpenCell`]): its writer's, if a connection writes it, which the daemon's work
//! through it shares; or the one the cells a base is attached to share (backlog doc-10). No writer
//! opens a cell others have open (`EBUSY`).

use crate::Daemon;
use crate::storage::{daemon_bucket_on, part_cache, upload_closed, upload_interval_on};
use bucket_cell::Bucket as _;
use bucket_cell::cell::Kind;
use cladefs_core::cell_table::{self, CellTable};
use cladefs_core::open_cell::{Opening, release};
use cladefs_core::pages::Arena;
use cladefs_core::read_only::VersionReader;
use cladefs_core::{CellId, CellOf, Errno, ExtentInfo, OpenCell};
use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

/// The daemon's cells, by their keys ([`cell_dir_key`]): who holds each, a writer (a VM process's
/// connection, or a cell embedded in the daemon's process) or the daemon working on it, and what
/// is open of it, the cell its writer has open or a kept cell kept open for forks.
pub(super) type Table = CellTable<dyn CellWriter, OpenCell, Kept>;

/// A cell held (`daemon.table`): by a writer, or by the daemon working on it, which no writer
/// opens meanwhile; until it is dropped.
pub(super) type Hold = cell_table::Hold<dyn CellWriter, OpenCell, Kept>;
pub(super) type AloneHold = cell_table::AloneHold<dyn CellWriter, OpenCell, Kept>;

/// cladefs: what writes a cell the daemon holds (board 13909): a VM process's connection
/// ([`crate::server::Connection`]), or a cell the daemon's own process has open, with no VM process
/// ([`crate::embedded::EmbeddedCell`]). What the daemon's work on a cell asks of its writer.
pub(super) trait CellWriter: cell_table::Writer {
    /// Its cell, once open.
    fn cell(&self) -> Option<&Arc<OpenCell>>;
    /// Sets its cell's capacity to `capacity` bytes (the control API's `ResizeCell`), as its user,
    /// a guest or the process, agrees.
    fn resize(
        &self,
        capacity: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Errno>> + Send + '_>>;
    /// It, if it is a VM process's connection.
    #[cfg_attr(not(all(target_os = "linux", not(madsim))), allow(dead_code))]
    fn connection(self: Arc<Self>) -> Option<Arc<crate::server::Connection>>;
}

/// cladefs: the VM process's connection writing the cell `key` names, if one does (tests).
#[cfg(test)]
pub(super) fn connection_writing(key: &Path) -> Option<Arc<crate::server::Connection>> {
    table().writer(key).and_then(CellWriter::connection)
}

/// Holds the cell `key` names on `daemon` for `connection` to write it, once a connection whose VM
/// process is gone lets it go, waiting at most [`CLOSING_WAIT`] (`EBUSY`), holding no thread
/// meanwhile: `EBUSY` while a connection not going writes it. cladefs: the cell kept open of it
/// for forks, which the hold takes, closed, once the forks of it under way are done.
#[cfg(not(madsim))]
pub(super) async fn hold_to_write(
    daemon: &Arc<Daemon>,
    key: &Path,
    connection: Weak<dyn CellWriter>,
) -> Result<Hold, Errno> {
    let (hold, kept) = hold_to_write_taking_kept(daemon, key, connection).await?;
    close_kept(daemon, kept).await;
    Ok(hold)
}

/// Like [`hold_to_write`], returning any displaced [`Kept`] cell to the caller so an embedded
/// opener can adopt a parked taken `OpenCell` in-place instead of closing and reopening it from
/// the bucket (board 16873).
pub(super) async fn hold_to_write_taking_kept(
    daemon: &Arc<Daemon>,
    key: &Path,
    connection: Weak<dyn CellWriter>,
) -> Result<(Hold, Option<Kept>), Errno> {
    daemon.table.hold_to_write(key, connection, CLOSING_WAIT).await
}

/// How long holding a cell waits for a connection whose VM process is gone to let it go: as a VM
/// restored from a snapshot at once opens the cell its VM had (TASK-39.1).
pub(super) const CLOSING_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// cladefs: how long control operations (`SyncCell`, `MakeVersion`, `DeleteCell`, `DropVersions`,
/// `ShareVersion`, `Versions`, `StatCell`, `LogicalCapacity`, `ForkCell`, `PlaceCell`,
/// `MakePublic`) wait for a going connection's close upload/checkpoint or another daemon operation
/// to release the cell (board 16200, board 16427): waiting only [`CLOSING_WAIT`] returned `EBUSY`
/// whenever a closing connection's segment upload / checkpoint PUT and head swap took more than
/// 10 s over a slow uplink, even though nobody else held the cell. Live non-going writers are
/// either used directly (where allowed) or refused `EBUSY` immediately (for exclusive ops like
/// `DeleteCell`), mounted cells fail `EBUSY` immediately, and caller disconnects still abort the
/// RPC promptly via `until_gone`.
const CLOSE_WAIT: std::time::Duration = std::time::Duration::MAX;

/// The path that names the cell at `path` in the daemon's [`table`]: whichever way a request
/// names it.
pub(super) fn cell_dir_key(path: &Path) -> PathBuf {
    local_cell::upload::blocking(|| {
        // sync host_fs: synchronous table/grant key canonicalization called from lock guards and sync APIs.
        if let Ok(path) = host_fs::canonicalize(&path) {
            return path;
        }
        // A cell not yet made: where it will be.
        // sync host_fs: synchronous table/grant key canonicalization called from lock guards and sync APIs.
        match (path.parent().map(host_fs::canonicalize), path.file_name()) {
            (Some(Ok(parent)), Some(name)) => parent.join(name),
            _ => path.to_owned(),
        }
    })
}

/// Holds the cell at `path` for `daemon`, which no connection opens meanwhile.
pub(super) async fn hold(daemon: &Arc<Daemon>, path: &Path) -> Result<Hold, Errno> {
    hold_within(daemon, path, CLOSING_WAIT).await
}

/// cladefs: holds the cell at `path` for `daemon`, as [`hold`] does, waiting at most `wait`.
async fn hold_within(
    daemon: &Arc<Daemon>,
    path: &Path,
    wait: std::time::Duration,
) -> Result<Hold, Errno> {
    let hold = daemon.table.hold_async(&cell_dir_key(path), wait).await?;
    close_kept_for_caller(daemon, hold).await
}

/// cladefs: holds the cell at `path` for `daemon`, as [`hold`] does, but for the cell kept open
/// of it, which it leaves open: for another fork or open.
pub(super) async fn hold_to_fork(daemon: &Daemon, path: &Path) -> Result<Hold, Errno> {
    hold_to_fork_within(daemon, path, CLOSING_WAIT).await
}

/// cladefs: holds the cell at `path` for `daemon` for at most `wait`, leaving any cell kept open
/// of it open (TASK-549, board 2494).
async fn hold_to_fork_within(
    daemon: &Daemon,
    path: &Path,
    wait: std::time::Duration,
) -> Result<Hold, Errno> {
    daemon.table.hold_async(&cell_dir_key(path), wait).await
}

/// cladefs: holds the cell at `path` on `daemon`, which nothing has open (`EBUSY` otherwise), and
/// waits for any in-flight async close/write-back to release its directory claim before scanning
/// files on disk (TASK-698.4, board 11530).
pub(super) async fn hold_cell_alone(daemon: &Arc<Daemon>, path: &Path) -> Result<AloneHold, Errno> {
    hold_cell_alone_within(daemon, path, CLOSE_WAIT).await
}

/// A background sweep or a paused memory swap has no caller to cancel a
/// blocked table claim. Give those operations their own waiting budget.
pub(super) async fn hold_cell_alone_within(
    daemon: &Arc<Daemon>,
    path: &Path,
    wait: std::time::Duration,
) -> Result<AloneHold, Errno> {
    let hold = hold_alone_within(daemon, path, wait).await?;
    cladefs_core::caller::until_gone(local_cell::unclaimed_on(daemon.host.local(), path))
        .await
        .ok_or(Errno::ECONNABORTED)?
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::WouldBlock => Errno::EBUSY,
            _ => {
                log::warn!("cladefsd: waiting for {} to close: {err}", path.display());
                Errno::EIO
            }
        })?;
    Ok(hold)
}

async fn hold_alone(daemon: &Arc<Daemon>, path: &Path) -> Result<AloneHold, Errno> {
    hold_alone_within(daemon, path, CLOSING_WAIT).await
}

/// Holds `path` exclusively for a control operation (`DeleteCell`, `DropCell`, `PlaceCell`,
/// `MakePublic`), waiting up to `wait` for a going connection's close or another daemon operation
/// to finish (and for any lingering `Open::Closing` directory claim to release) while still
/// failing `EBUSY` immediately when a live non-going writer holds the cell and aborting promptly
/// on caller disconnect via `until_gone` (board 16427).
async fn hold_alone_within(
    daemon: &Arc<Daemon>,
    path: &Path,
    wait: std::time::Duration,
) -> Result<AloneHold, Errno> {
    let hold = hold_within(daemon, path, wait).await?;
    hold.alone(wait).await
}

/// Runs `work`, which blocks, on one of the runtime's blocking threads, and returns what it
/// returns.
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Errno> + Send + 'static,
) -> Result<T, Errno> {
    // Its work unfinished, the runtime gone: said, and failed.
    crate::run::off_the_runtime(work).await.unwrap_or_else(|err| {
        log::error!("cladefsd: a cell's blocking work: {err}");
        Err(Errno::EIO)
    })
}

/// Like [`blocking`], preserving a detailed [`CellError`] reason for control API status messages
/// (board 14314, review 487 #3072).
async fn blocking_detailed<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, CellError> + Send + 'static,
) -> Result<T, CellError> {
    // Convert task failure into an error for the caller below.
    crate::run::off_the_runtime(work).await.unwrap_or_else(|err| {
        log::error!("cladefsd: a cell's blocking work: {err}");
        Err(CellError { errno: Errno::EIO, reason: Some(err.to_string()) })
    })
}

/// A cell the daemon works on, and what it lets go of once the cell is closed, if anything,
/// dropped in that order (TASK-79.34): the daemon's hold of its path is let go only once the
/// cell, one the daemon opened, is closed, whoever drops it last, a call or a blocking thread
/// whose work a cancelled call left going.
pub(super) struct HeldCell {
    open_cell: Arc<OpenCell>,
    _then: Option<Then>,
}

/// What a cell the daemon works on lets go of once it is closed ([`HeldCell`]).
enum Then {
    /// The daemon's hold of its path.
    LetGo { _hold: Hold },
    /// cladefs: what says a cell kept open is closed, to what closes it ([`Kept`]).
    SayClosed { _closing: futures::channel::oneshot::Sender<std::convert::Infallible> },
}

impl Borrow<OpenCell> for HeldCell {
    fn borrow(&self) -> &OpenCell {
        &self.open_cell
    }
}

/// A cell the daemon works on ([`HeldCell`]): one it opened, or one open for connections, which
/// it lets go of in a task of its own ([`release_held`]), so that a call cancelled as it lets it go
/// leaves it to close all the same.
struct Here {
    daemon: Arc<Daemon>,
    held: Option<Arc<HeldCell>>,
}

impl Here {
    /// The cell at `path`, opened on a blocking thread ([`open_here`]), which `hold` holds.
    ///
    /// Runs `open_here` in a daemon-owned task holding `hold` (while preserving the caller's
    /// cancellation scope via [`cladefs_core::caller::inherit`] and parent trace via
    /// [`bucket_cell::trace::Parent`]) so dropping this future mid-open never releases `hold`
    /// while `open_here` still claims the directory on a blocking thread, and closes any
    /// `OpenCell` asynchronously if the open completes after drop (board 15620, review 404 #2470).
    /// Like [`Here::open`], preserving the detailed [`CellError`] reason when opening fails
    /// (board 14314, review 487 #3072).
    async fn open_detailed(
        daemon: &Arc<Daemon>,
        path: &Path,
        hold: Hold,
    ) -> Result<Self, CellError> {
        let daemon_bg = Arc::clone(daemon);
        let path_bg = path.to_owned();
        let cleanup = daemon.cleanup_work.track();
        let parent = bucket_cell::trace::Parent::current();
        let opened = daemon.spawn(parent.around(cladefs_core::caller::inherit(async move {
            let _cleanup = cleanup;
            match open_here_detailed(&daemon_bg, &path_bg).await {
                Ok(open_cell) => Ok(Arc::new(HeldCell::new(Arc::new(open_cell), Some(hold)))),
                Err(err) => {
                    drop(hold);
                    Err(err)
                }
            }
        })));
        struct CloseIfDropped {
            daemon: Arc<Daemon>,
            task: Option<tokio::task::JoinHandle<Result<Arc<HeldCell>, CellError>>>,
        }
        impl Drop for CloseIfDropped {
            fn drop(&mut self) {
                if let Some(task) = self.task.take() {
                    let cleanup = self.daemon.cleanup_work.track();
                    drop(self.daemon.spawn(async move {
                        let _cleanup = cleanup;
                        if let Ok(Ok(held)) = task.await {
                            release_held(held).await;
                        }
                    }));
                }
            }
        }
        let mut guard = CloseIfDropped { daemon: Arc::clone(daemon), task: Some(opened) };
        // Convert task failure into an error for the caller below.
        let res = guard.task.as_mut().expect("open task present").await.unwrap_or_else(|err| {
            log::error!("cladefsd: opening cell task: {err}");
            Err(CellError { errno: Errno::EIO, reason: Some(err.to_string()) })
        });
        guard.task = None;
        Ok(Self { daemon: Arc::clone(daemon), held: Some(res?) })
    }

    async fn open(daemon: &Arc<Daemon>, path: &Path, hold: Hold) -> Result<Self, Errno> {
        Self::open_detailed(daemon, path, hold).await.map_err(|err| err.errno)
    }

    /// `open_cell`, which `hold` holds, if anything does: one open for connections, or opened here.
    fn of(daemon: &Arc<Daemon>, open_cell: Arc<OpenCell>, hold: Option<Hold>) -> Self {
        Self { daemon: Arc::clone(daemon), held: Some(Arc::new(HeldCell::new(open_cell, hold))) }
    }

    /// cladefs: `kept`, a cell kept open for forks ([`keep`]).
    fn kept(daemon: &Arc<Daemon>, kept: Arc<HeldCell>) -> Self {
        Self { daemon: Arc::clone(daemon), held: Some(kept) }
    }

    fn held(&self) -> &Arc<HeldCell> {
        self.held.as_ref().expect("an open cell")
    }
}

impl HeldCell {
    /// `open_cell`, which `hold` holds, if anything does.
    fn new(open_cell: Arc<OpenCell>, hold: Option<Hold>) -> Self {
        Self { open_cell, _then: hold.map(|_hold| Then::LetGo { _hold }) }
    }

    /// cladefs: lets it go: its cell, closed if this was its last reference ([`release`]), and then
    /// what it lets go of once that is closed, in the order its drop would (TASK-79.34), holding no
    /// thread (doc-24, step 9).
    async fn close(self) {
        let HeldCell { open_cell, _then } = self;
        release(open_cell).await;
        drop(_then);
    }
}

/// cladefs: lets `held` go, and closes it ([`HeldCell::close`]) if this was its last reference: as
/// every holder of one lets it go, so that whichever is last closes it, awaited.
async fn release_held(held: Arc<HeldCell>) {
    if let Some(held) = Arc::into_inner(held) {
        held.close().await;
    }
}

/// cladefs: lets `held` go in a task of its own, on `daemon`'s runtime: what lets one go where it
/// can't await its close, as a drop, or a call that may be cancelled. Marks the cell closing
/// synchronously when unwrapping the last `Arc<OpenCell>` so concurrent openers wait instead of
/// failing with `EBUSY` before the close task starts (board 11340).
fn release_held_behind(daemon: &Daemon, held: Arc<HeldCell>) -> tokio::task::JoinHandle<()> {
    if let Some(HeldCell { open_cell, _then }) = Arc::into_inner(held) {
        let closing = Arc::into_inner(open_cell).inspect(|cell| cell.mark_closing());
        let cleanup = daemon.cleanup_work.track();
        return daemon.spawn(async move {
            let _cleanup = cleanup;
            if let Some(cell) = closing {
                cell.close().await;
            }
            drop(_then);
        });
    }
    daemon.spawn(async {})
}

impl Drop for Here {
    fn drop(&mut self) {
        if let Some(open_cell) = self.held.take() {
            drop(release_held_behind(&self.daemon, open_cell));
        }
    }
}

impl Here {
    /// Closes this handle's cell on `daemon`'s runtime and awaits completion, returning `EIO` if
    /// the close task failed or panicked (board 14867, hotbed review 267 #1468).
    async fn close_checked(mut self) -> Result<(), Errno> {
        if let Some(open_cell) = self.held.take()
            && let Err(err) = release_held_behind(&self.daemon, open_cell).await
        {
            log::error!("cladefsd: closing a cell: {err}");
            return Err(Errno::EIO);
        }
        Ok(())
    }

    /// Closes this handle's cell on `daemon`'s runtime and awaits completion before returning.
    async fn close(self) {
        // Callers with a `-> ()` signature (e.g. `CellTable::resize_cell`); failure logged above.
        let _ = self.close_checked().await;
    }
}

/// cladefs: how long a kept cell the daemon opened to fork stays open with no fork of it
/// (TASK-92.5): a zygote's restores, which fork its snapshot's kept cell, come together, and the
/// kept cell's opening, attaching and closing, a second or more with object storage a region away,
/// is paid once for them, rather than by each in turn, the last of them waiting for all those
/// before it.
const LINGER: std::time::Duration = std::time::Duration::from_secs(60);

/// Identifies when a parked [`Kept`] `OpenCell` (freshly taken by `CreateCell(cell != 0)` or
/// opened by the startup POSIX WAL drainer) can be adopted in-place by an embedded or VM opener
/// without closing and reopening from the bucket (boards 16873, 17273).
pub(super) struct AdoptableFor {
    tenant: u64,
    shared_arena: Option<Arc<Arena>>,
}

/// cladefs: a kept cell the daemon opened to fork, kept open for the forks after it ([`keep`]): its
/// cell, which they fork at once, as it is; what says it is closed, to what closes it, once the
/// forks forking it are done; and when it was last forked. Kept in the daemon's [`table`], at the
/// key of the cell it is, of which no connection has anything open: what holds the cell's path
/// to work on it, but to fork it, closes the kept cell first ([`hold`], [`hold_to_write`]).
pub(super) struct Kept {
    pub(super) held: Arc<HeldCell>,
    pub(super) closed: futures::channel::oneshot::Receiver<std::convert::Infallible>,
    forked: std::time::Instant,
    /// Present when this kept cell may be adopted in-place by a foreground opener with a matching
    /// tenant and arena (boards 16873, 17273).
    adoptable: Option<AdoptableFor>,
    /// True when parked by `drain_recovered_wal_cells`: displacing this cell for a foreground
    /// opener or `DrainMode::Wal` shutdown cuts its background uploader short immediately instead
    /// of waiting for cold object storage (board 17273).
    cut_on_displace: bool,
    /// Dropped/signaled when this `Kept` is removed from `daemon.table` (adopted or displaced) so
    /// a waiting background WAL drainer wakes immediately.
    displaced: Option<futures::channel::oneshot::Sender<()>>,
}

impl Kept {
    /// Adopts this parked `OpenCell` in-place when it was taken for `tenant` with a matching
    /// shared arena (or private arena when `shared_arena` is `None`), is writable, and has no other active `HeldCell` clones (boards 16873, 17273).
    /// Otherwise returns `Err(self)` so the caller closes it and opens normally.
    pub(super) fn try_adopt(
        self,
        tenant: u64,
        shared_arena: Option<&Arc<Arena>>,
    ) -> Result<Arc<OpenCell>, Self> {
        let matches = self.adoptable.as_ref().is_some_and(|a| {
            a.tenant == tenant
                && match (&a.shared_arena, shared_arena) {
                    (Some(a1), Some(a2)) => Arc::ptr_eq(a1, a2),
                    (None, None) => true,
                    _ => false,
                }
        }) && self.held.open_cell.access().may_write().is_ok();
        if !matches {
            return Err(self);
        }
        match Arc::try_unwrap(self.held) {
            Ok(HeldCell { open_cell, _then }) => {
                // Nobody awaits `self.closed`: this `Kept` was already removed from `daemon.table`
                // and handed exclusively to us. Dropping `self.displaced` wakes any waiting
                // background WAL drainer immediately.
                drop(self.displaced);
                drop(_then);
                drop(self.closed);
                Ok(open_cell)
            }
            Err(held) => Err(Self { held, ..self }),
        }
    }
}

/// cladefs: the cell kept open at `key` on `daemon`, if one is, forked now.
fn kept(daemon: &Daemon, key: &Path) -> Option<Arc<HeldCell>> {
    daemon.table.kept(key, |kept| {
        kept.forked = std::time::Instant::now();
        kept.held.clone()
    })
}

/// Last use of this particular open cell at the path.
fn forked(daemon: &Daemon, key: &Path, open: &Weak<HeldCell>) -> Option<std::time::Instant> {
    let is_open = |kept: &mut Kept| std::ptr::eq(Arc::as_ptr(&kept.held), open.as_ptr());
    daemon.table.kept(key, |kept| is_open(kept).then_some(kept.forked)).flatten()
}

/// Park a live cell for subsequent forks.
fn keep(daemon: &Arc<Daemon>, hold: &Hold, open_cell: OpenCell) -> Arc<HeldCell> {
    keep_inner(daemon, hold, open_cell, None, false, None)
}

#[cfg(not(madsim))]
fn keep_with(
    daemon: &Arc<Daemon>,
    hold: &Hold,
    open_cell: OpenCell,
    adoptable: Option<AdoptableFor>,
) -> Arc<HeldCell> {
    keep_inner(daemon, hold, open_cell, adoptable, false, None)
}

/// Parks a recovered WAL cell in `daemon.table` for background cold uploading while allowing
/// immediate foreground adoption or non-blocking displacement (board 17273).
///
/// Returns `(weak_handle, displaced_rx)` without keeping a strong `Arc<HeldCell>` on the caller
/// so `Kept::try_adopt` can unwrap `Arc<HeldCell>` directly. Does not spawn `let_go_when_idle`
/// because the drainer task owns the upload lifecycle.
fn keep_draining(
    _daemon: &Arc<Daemon>,
    hold: &Hold,
    open_cell: OpenCell,
    adoptable: Option<AdoptableFor>,
) -> Result<(Weak<HeldCell>, futures::channel::oneshot::Receiver<()>), OpenCell> {
    let (displaced_tx, displaced_rx) = futures::channel::oneshot::channel();
    let (closing, closed) = futures::channel::oneshot::channel();
    let held = Arc::new(HeldCell {
        open_cell: Arc::new(open_cell),
        _then: Some(Then::SayClosed { _closing: closing }),
    });
    let weak = Arc::downgrade(&held);
    let kept = Kept {
        held,
        closed,
        forked: std::time::Instant::now(),
        adoptable,
        cut_on_displace: true,
        displaced: Some(displaced_tx),
    };
    match hold.keep(kept) {
        Ok(()) => Ok((weak, displaced_rx)),
        Err(kept) => {
            // `hold.keep` failed (something else open there): extract `OpenCell` back to caller.
            drop(kept.displaced);
            let HeldCell { open_cell, _then } = Arc::try_unwrap(kept.held)
                .unwrap_or_else(|_| unreachable!("sole ref to rejected kept cell"));
            drop(_then);
            drop(kept.closed);
            Err(Arc::try_unwrap(open_cell)
                .unwrap_or_else(|_| unreachable!("sole ref to rejected open_cell")))
        }
    }
}

fn keep_inner(
    daemon: &Arc<Daemon>,
    hold: &Hold,
    open_cell: OpenCell,
    adoptable: Option<AdoptableFor>,
    cut_on_displace: bool,
    displaced: Option<futures::channel::oneshot::Sender<()>>,
) -> Arc<HeldCell> {
    let (closing, closed) = futures::channel::oneshot::channel();
    // What says it is closed goes after the cell.
    let held = Arc::new(HeldCell {
        open_cell: Arc::new(open_cell),
        _then: Some(Then::SayClosed { _closing: closing }),
    });
    let kept = Kept {
        held: held.clone(),
        closed,
        forked: std::time::Instant::now(),
        adoptable,
        cut_on_displace,
        displaced,
    };
    match hold.keep(kept) {
        Ok(()) => {
            if !cut_on_displace {
                let idle = let_go_when_idle(
                    Arc::downgrade(daemon),
                    hold.key().to_owned(),
                    Arc::downgrade(&held),
                );
                // On the runtime that lives as long as the daemon, whatever its caller's.
                drop(daemon.spawn(idle));
            }
        }
        // Something open there already: this one closes after its fork, said here.
        Err(_) => log::error!(
            "cladefsd: {} has something open already: the kept opened isn't kept",
            hold.key().display()
        ),
    }
    held
}

/// Whether displacing `held`, kept open, should immediately cut its uploader short: true for cells
/// parked by `drain_recovered_wal_cells`, except during a daemon drain, which finishes uploading
/// before exit (`DrainMode::Bucket`), but for an `Fsync::Wal` cell in a `DrainMode::Wal` drain,
/// whose head's `Record::wal` fences what it leaves not uploaded (boards 17273, 17370).
fn should_cut_kept(daemon: &Daemon, held: &HeldCell, cut_on_displace: bool) -> bool {
    cut_on_displace && (!crate::drain::draining(daemon) || held.open_cell.wal_drains())
}

/// cladefs: closes `kept`, if given, a cell kept open its holder took, and returns once it is
/// closed, once the forks forking it are done, holding
/// no thread while it waits.
pub(super) async fn close_kept(daemon: &Daemon, kept: Option<Kept>) {
    let Some(Kept { held, closed, cut_on_displace, displaced, .. }) = kept else { return };
    drop(displaced);
    if should_cut_kept(daemon, &held, cut_on_displace)
        && let Some(cut) = held.open_cell.cut_short()
    {
        cut();
    }
    drop(release_held_behind(daemon, held));
    // Its sender dropped: closed, as said.
    let _ = closed.await;
}

/// Closes `kept` without cutting its uploader short (used by `drain_recovered_wal_cells` after
/// cold uploads have finished so clean close checkpoints and detaches `Record::wal = None`;
/// board 17273).
async fn close_kept_clean(daemon: &Daemon, kept: Option<Kept>) {
    let Some(Kept { held, closed, displaced, .. }) = kept else { return };
    drop(displaced);
    drop(release_held_behind(daemon, held));
    // Its sender dropped: closed, as said.
    let _ = closed.await;
}

/// cladefs: closes any kept cell held by `hold` on behalf of a control RPC: awaits teardown while
/// the caller is connected, or hands teardown (preserving `hold` until `closed` resolves) to a background daemon task and returns `ECONNABORTED` if the
/// caller disconnected (board 14867, hotbed review 261).
async fn close_kept_for_caller(daemon: &Arc<Daemon>, hold: Hold) -> Result<Hold, Errno> {
    let Some(Kept { held, mut closed, cut_on_displace, displaced, .. }) = hold.take_kept() else {
        return Ok(hold);
    };
    drop(displaced);
    if should_cut_kept(daemon, &held, cut_on_displace)
        && let Some(cut) = held.open_cell.cut_short()
    {
        cut();
    }
    drop(release_held_behind(daemon, held));
    match cladefs_core::caller::until_gone(&mut closed).await {
        Some(_) => Ok(hold),
        None => {
            let cleanup = daemon.cleanup_work.track();
            drop(daemon.spawn(async move {
                let _cleanup = cleanup;
                // Its sender dropped: closed, as said. Keep `hold` alive until teardown finishes so no concurrent opener races with the closing cell.
                let _ = closed.await;
                drop(hold);
            }));
            Err(Errno::ECONNABORTED)
        }
    }
}

/// Lets `open_cell` go: if this was the last reference, marks it closing synchronously and awaits
/// graceful close (including uploading durable local commits) while the RPC caller is connected,
/// or detaches the background close task if the caller disconnected (board 14867, hotbed review
/// 261).
async fn release_or_behind(daemon: &Daemon, open_cell: Arc<OpenCell>) -> Result<(), Errno> {
    let Some(cell) = Arc::into_inner(open_cell) else { return Ok(()) };
    cell.mark_closing();
    let cleanup = daemon.cleanup_work.track();
    let closing = daemon.spawn(async move {
        let _cleanup = cleanup;
        cell.close().await;
    });
    match cladefs_core::caller::until_gone(closing).await {
        Some(Ok(())) => Ok(()),
        Some(Err(err)) => {
            log::error!("cladefsd: closing a cell: {err}");
            Err(Errno::EIO)
        }
        // Detaching `closing` leaves graceful close to finish on the daemon runtime without
        // holding `calls_work`.
        None => Err(Errno::ECONNABORTED),
    }
}

/// Finishes `here` after an operation: awaits close while the caller is connected, or hands
/// graceful close (and its path `Hold`, preserving remote durability per `cladefsd.proto`) to
/// `Here::drop`'s background task if the caller disconnected (board 14867, hotbed review 261).
async fn finish_here_detailed<T>(here: Here, done: Result<T, CellError>) -> Result<T, CellError> {
    if done.as_ref().is_err_and(|err| err.errno == Errno::ECONNABORTED) {
        drop(here);
        return done;
    }
    match cladefs_core::caller::until_gone(here.close_checked()).await {
        Some(Ok(())) => done,
        Some(Err(close_err)) => match done {
            Ok(_) => Err(close_err.into()),
            Err(err) => Err(err),
        },
        None => Err(Errno::ECONNABORTED.into()),
    }
}

async fn finish_here<T>(here: Here, done: Result<T, Errno>) -> Result<T, Errno> {
    finish_here_detailed(here, done.map_err(CellError::from)).await.map_err(|err| err.errno)
}

/// cladefs: closes every cell kept open for forks on `daemon`, as the daemon drains (TASK-141.4).
pub(super) async fn close_all_kept(daemon: &Arc<Daemon>) {
    for key in daemon.table.kept_keys() {
        if let Err(errno) = hold(daemon, &key).await {
            log::warn!("cladefsd: closing the kept at {}: {errno}", key.display());
        }
    }
}

/// cladefs: closes `kept`, kept open at `key`, once none has forked it for [`LINGER`], under the
/// daemon's hold of its path, so that no fork opens it anew as it closes; unless something closed
/// it before, as a connection's opening it does, which this then leaves to it.
async fn let_go_when_idle(daemon: Weak<Daemon>, key: PathBuf, kept: Weak<HeldCell>) {
    loop {
        let Some(daemon) = daemon.upgrade() else { return };
        let Some(last) = forked(&daemon, &key, &kept) else { return };
        match LINGER.checked_sub(last.elapsed()).filter(|left| !left.is_zero()) {
            Some(left) => tokio::time::sleep(left).await,
            None => {
                let Ok(hold) = hold_to_fork(&daemon, &key).await else { return };
                // Register cleanup before removing the entry so the drain waits for close.
                let cleanup = daemon.cleanup_work.track();
                let idle = take_matching(&hold, &kept, |kept| kept.forked.elapsed() >= LINGER);
                if idle.is_some() {
                    let _cleanup = cleanup;
                    return close_kept(&daemon, idle).await;
                }
            }
        }
    }
}

/// Close only the handle whose fork failed.
async fn let_go_failed(daemon: &Daemon, key: &Path, kept: Weak<HeldCell>) {
    if forked(daemon, key, &kept).is_none() {
        return;
    }
    let Ok(hold) = hold_to_fork(daemon, key).await else { return };
    let _cleanup = daemon.cleanup_work.track();
    close_kept(daemon, take_matching(&hold, &kept, |_| true)).await;
}

/// Match the handle and test idleness under the table lock.
fn take_matching(
    hold: &Hold,
    open: &Weak<HeldCell>,
    idle: impl FnOnce(&Kept) -> bool,
) -> Option<Kept> {
    hold.take_kept_if(|kept| std::ptr::eq(Arc::as_ptr(&kept.held), open.as_ptr()) && idle(kept))
}

/// `open_cell`'s capacity, and the bytes it holds.
pub(super) fn capacity(open_cell: &OpenCell) -> Result<(u64, u64), Errno> {
    let info = open_cell.info()?;
    Ok((info.capacity, info.capacity - info.available))
}

/// Sets `held`'s capacity to `capacity` bytes (disk-aware via [`set_open_capacity`]).
async fn set_capacity(held: &Arc<HeldCell>, capacity: u64) -> Result<(), Errno> {
    set_open_capacity(&held.open_cell, capacity).await
}

/// Reads the persisted `BlockDevice` size of an open `Kind::Disk` cell read-only, returning `0`
/// if its root is empty (uninitialized image) or holds a non-`CLADEBLK` raw extent-store root.
async fn read_disk_image_size(open_cell: &Arc<OpenCell>) -> Result<u64, Errno> {
    let root = open_cell.root().map_err(|err| {
        log::error!("cladefsd: reading disk cell {}'s root: {err}", open_cell.cell());
        err
    })?;
    if !root.starts_with(b"CLADEBLK") {
        return Ok(0);
    }
    let cell = Arc::clone(open_cell);
    blocking(move || {
        let device = cladefs_fs::OpenCellDevice::new(cell.clone(), None).map_err(|err| {
            log::error!("cladefsd: opening disk cell {} for resize: {err:#}", cell.cell());
            Errno::EIO
        })?;
        let blocks = block_device::BlockDevice::open_read_only(
            extent_device::DeviceHolder::new(device),
            block_device::Options { max_extent_blocks: 512 },
        )
        .map_err(|err| {
            log::error!(
                "cladefsd: opening disk cell {}'s image read-only for resize: {err:#}",
                cell.cell()
            );
            Errno::EIO
        })?;
        blocks.size().map_err(|err| {
            log::error!("cladefsd: reading disk cell {}'s size: {err:#}", cell.cell());
            Errno::EIO
        })
    })
    .await
}

/// Ensures an opened/restored cell honors a nonzero requested `capacity` relative to its source
/// version's `source_capacity` (board 14805, review 417 #2589/#2590, review 421 #2618):
/// - refuses shrinks (`capacity < source_capacity` or `capacity < cell_cap`) with `EINVAL`,
/// - preserves a `Kind::Disk` `BlockDevice` image's existing size on same-capacity restores
///   (`capacity == source_capacity`, so a disk initialized to a smaller window never outgrows its
///   saved window), and
/// - grows both cell capacity and any initialized `CLADEBLK` `BlockDevice` image when `capacity`
///   exceeds `source_capacity`.
pub(super) async fn ensure_capacity(
    open_cell: &Arc<OpenCell>,
    capacity: u64,
    source_capacity: u64,
) -> Result<(), Errno> {
    fail::fail_point!("cladefsd::sizing_fork_err", |_| Err(Errno::ENOSPC));
    let cell_cap = open_cell.info()?.capacity;
    if open_cell.kind() == Some(Kind::Disk) {
        let disk_size = read_disk_image_size(open_cell).await?;
        if disk_size > 0 {
            if capacity < disk_size {
                return Err(Errno::EINVAL);
            }
            // Same-capacity restore (`capacity == source_capacity`, legacy callers preserving a
            // smaller window-sized image) or exact logical-size restore (`capacity == disk_size`):
            // preserve the persisted `BlockDevice` size while ensuring CoW headroom on cell quota
            // (board 15833, review 473 #2979).
            if capacity == disk_size || capacity == source_capacity {
                let target_cap = cladefs_core::memory::disk_cell_capacity(disk_size).max(cell_cap);
                if cell_cap < target_cap {
                    open_cell.set_capacity(target_cap).await?;
                }
                return Ok(());
            }
            let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
            if !capacity.is_multiple_of(align) {
                return Err(Errno::EINVAL);
            }
            return set_open_capacity(open_cell, capacity).await;
        }
    }
    if capacity < source_capacity || capacity < cell_cap {
        return Err(Errno::EINVAL);
    }
    let explicit_grow = capacity > source_capacity;
    if open_cell.kind() == Some(Kind::Disk) {
        if !explicit_grow {
            if cell_cap == capacity {
                return Ok(());
            }
            return open_cell.set_capacity(capacity).await;
        }
        let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
        if !capacity.is_multiple_of(align) {
            return Err(Errno::EINVAL);
        }
        if cell_cap == capacity {
            return Ok(());
        }
        return set_open_capacity(open_cell, capacity).await;
    }
    if capacity > cell_cap {
        open_cell.set_capacity(capacity).await?;
    }
    Ok(())
}

/// Read-only analogue of [`ensure_capacity`]: rejects shrinking (`EINVAL`) and any requested
/// growth past the persisted logical disk size (or quota for uninitialized/non-disk cells) with
/// `EROFS` without mutating cell metadata or `BlockDevice` headers (review 593 #3776, review 601
/// #3806).
async fn check_capacity_readonly(
    open_cell: &Arc<OpenCell>,
    capacity: u64,
    source_capacity: u64,
) -> Result<(), Errno> {
    let cell_cap = open_cell.info()?.capacity;
    if open_cell.kind() == Some(Kind::Disk) {
        let disk_size = read_disk_image_size(open_cell).await?;
        if disk_size > 0 {
            if capacity < disk_size {
                return Err(Errno::EINVAL);
            }
            if capacity == disk_size || capacity == source_capacity {
                return Ok(());
            }
            return Err(Errno::EROFS);
        }
    }
    if capacity < source_capacity || capacity < cell_cap {
        return Err(Errno::EINVAL);
    }
    if capacity > source_capacity || capacity > cell_cap {
        return Err(Errno::EROFS);
    }
    Ok(())
}

/// Holder-bound bucket + local deletion for a freshly forked cell whose post-fork setup (such as
/// `OPEN_FORK` capacity growth) failed while the caller already holds `path` (review 421 #2620,
/// review 423 #2630, review 425 #2631, review 446 #2817).
///
/// Never renames `store -> store.deleted` and never uses token-only `OpenCell::delete_on_outcome`
/// (which could delete a later writer's bucket head after a transient error or restart). Instead,
/// ensures `UNMADE` records `expected` (`owned-holder:<holder>`) and delegates to
/// [`remove_unmade_bucket_cell`], which retires the bucket head strictly via holder-bound
/// `delete_unmade_child` before descriptor-bound local directory removal. If the local filesystem
/// became read-only after `UNMADE` had already been settled, still attempts holder-bound
/// `delete_unmade_child` directly using `daemon.host`'s token.
///
/// Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360):
/// `Connection::open_held` awaits it at several places.
pub(super) fn delete_held_bucket_cell<'a>(
    daemon: &'a Arc<Daemon>,
    path: &'a Path,
    expected: bucket_cell::lifecycle::UnmadeHead,
) -> futures::future::BoxFuture<'a, ()> {
    Box::pin(cladefs_core::caller::finish_to_end(held_deleted(daemon, path, expected)))
}

/// [`delete_held_bucket_cell`]'s deletion, unboxed.
async fn held_deleted(
    daemon: &Arc<Daemon>,
    path: &Path,
    expected: bucket_cell::lifecycle::UnmadeHead,
) {
    let mark_path = path.to_owned();
    let mark_res = blocking(move || {
        local_cell::mark_unmade_owned_head_on(&mark_path, expected).map_err(|io| {
            log::warn!("cladefsd: recording owned unmade head at {}: {io:#}", mark_path.display());
            Errno::EIO
        })
    })
    .await;
    if mark_res.is_ok() {
        if let Err(err) = remove_unmade_bucket_cell(daemon, path).await {
            log::warn!(
                "cladefsd: deleting failed fork at {} (preserving unmade state for retry): {err}",
                path.display()
            );
        }
        return;
    }
    // `mark_unmade_owned_head_on` failed (e.g. `EROFS`). If `UNMADE` is still on disk (the usual
    // case since `open_with_head_on` persisted `owned-holder:<holder>` before `head::take` and the
    // caller abandoned deferral), `remove_unmade_bucket_cell` still performs holder-bound bucket
    // retirement before attempting local removal. If `UNMADE` was already settled before `EROFS`,
    // retire our holder's bucket head directly while reachable.
    let check_host = daemon.host.clone();
    let check_path = path.to_owned();
    match blocking(move || unmade_on(&check_host, &check_path)).await {
        Ok(true) => {
            if let Err(err) = remove_unmade_bucket_cell(daemon, path).await {
                log::warn!(
                    "cladefsd: deleting failed fork at {} after marker failure (preserving unmade \
                     state for retry): {err}",
                    path.display()
                );
            }
            return;
        }
        Ok(false) => {}
        // A read failure authorizes no local removal. The in-memory expected head and the
        // holder token still fence bucket retirement, even if no marker remains for a retry.
        Err(err) => log::warn!(
            "cladefsd: cannot verify failed fork marker at {}: {err}. Retiring only the expected head",
            path.display()
        ),
    }
    let bucket_res = bucket_of(daemon, path).await;
    let info_path = path.to_owned();
    let cell_meta = blocking(move || {
        let cell = local_cell::host_cell(&info_path).map_err(|err| {
            log::warn!("cladefsd: reading failed fork cell id at {}: {err:#}", info_path.display());
            Errno::EIO
        })?;
        let token = local_cell::host_token(&info_path).map_err(|err| {
            log::warn!("cladefsd: reading failed fork token at {}: {err:#}", info_path.display());
            Errno::EIO
        })?;
        Ok((cell, token))
    })
    .await;
    if let (Ok(bucket), Ok((cell, placed_token))) = (&bucket_res, cell_meta) {
        let token = match placed_token {
            Some(token) => Ok(token),
            None => cladefs_core::bucket::host_token_on(&daemon.host),
        };
        match token {
            Ok(token) => {
                if let Err(del_err) = bucket_cell::lifecycle::delete_unmade_child(
                    &**bucket,
                    cell,
                    bucket.random_u64(),
                    token,
                    expected,
                )
                .await
                {
                    log::warn!(
                        "cladefsd: retiring failed fork {cell} at {} after marker failure: \
                         {del_err:#}",
                        path.display()
                    );
                }
            }
            Err(tok_err) => {
                log::warn!(
                    "cladefsd: resolving host token for failed fork {cell} at {}: {tok_err:#}",
                    path.display()
                );
            }
        }
    }
    log::warn!("cladefsd: leaving failed fork at {} intact after marker failure", path.display());
}

/// Removes an `unmade` directory at `path`, first retiring any published owned bucket child
/// described by its `store` metadata (review 425 #2631, board 15718).
///
/// If a prior failed fork could neither rename `store -> store.deleted` nor unlink `unmade` (for
/// example because the local filesystem went read-only), `store` and `unmade` (carrying
/// `UNMADE_OWNED_MARKER`) both remain on disk. Retiring any live bucket head via
/// `delete_unmade_child` (with the placement's fencing token, refusing promoting heads) before
/// removing the local directory ensures restarts and retries never orphan a published bucket child
/// or its inherited references, while unmarked `unmade` directories from interrupted `Taken`
/// attaches are removed locally without touching the existing bucket cell.
///
/// Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360):
/// `Connection::open_held` awaits it at several places.
pub(super) fn remove_unmade_bucket_cell<'a>(
    daemon: &'a Arc<Daemon>,
    path: &'a Path,
) -> futures::future::BoxFuture<'a, Result<(), Errno>> {
    Box::pin(unmade_removed(daemon, path))
}

/// [`remove_unmade_bucket_cell`]'s removal, unboxed.
async fn unmade_removed(daemon: &Arc<Daemon>, path: &Path) -> Result<(), Errno> {
    enum UnmadeBucket {
        Skip,
        LocalOnly {
            dir_inode: Option<(u64, u64)>,
        },
        Retire {
            cell: CellId,
            token: Option<u64>,
            bucket_url: Option<String>,
            expected: bucket_cell::lifecycle::UnmadeHead,
            dir_inode: Option<(u64, u64)>,
        },
    }
    let host = daemon.host.clone();
    let inspected_path = path.to_owned();
    let plan = blocking(move || {
        let dir_inode = local_cell::host_dir_inode(&inspected_path)
            .map_err(|err| stat_failed(&inspected_path, err))?;
        #[cfg(all(unix, not(madsim)))]
        if dir_inode.is_none() {
            return Ok(UnmadeBucket::Skip);
        }
        if local_cell::deleting_host(&inspected_path)
            .map_err(|err| stat_failed(&inspected_path, err))?
        {
            return Ok(UnmadeBucket::Skip);
        }
        if !unmade_on(&host, &inspected_path)? {
            return Ok(UnmadeBucket::Skip);
        }
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        // Only retire a bucket head if `unmade` explicitly carries an owned-child marker written
        // for newly created/forked children. An interrupted `Taken`/`Named` attach (or an
        // ambiguous pre-upgrade 0-byte `unmade` file) is cleaned up strictly locally without
        // touching the existing bucket cell or creating `store.deleted`, avoiding both `ESTALE`
        // wedges and live production cell deletion; non-`NotFound` errors reading `store` are
        // propagated so transient I/O errors never silently drop reconciliation identity (board
        // 15718, review 437 #2763/#2764/#2772, review 439 #2793/#2798).
        let expected = match local_cell::unmade_ownership_host(&inspected_path) {
            Ok(ownership) => match ownership.unmade_head() {
                Some(expected) => expected,
                None if ownership == local_cell::UnmadeOwnership::Absent => {
                    return Ok(UnmadeBucket::LocalOnly { dir_inode });
                }
                None => {
                    match local_cell::host_cell(&inspected_path) {
                        Ok(cell) => {
                            log::warn!(
                                "cladefsd: cleaning unmarked unmade directory at {} locally \
                                 without retiring bucket cell {cell} (interrupted Taken attach or \
                                 legacy unmade)",
                                inspected_path.display()
                            );
                        }
                        Err(err) if not_found(&err) => {}
                        Err(err) => {
                            log::warn!(
                                "cladefsd: reading unmarked unmade cell id at {}: {err:#}",
                                inspected_path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    }
                    return Ok(UnmadeBucket::LocalOnly { dir_inode });
                }
            },
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade marker at {}: {err}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        let ephemeral = match local_cell::host_ephemeral(&inspected_path) {
            Ok(ephemeral) => ephemeral,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell description at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        if ephemeral {
            return Ok(UnmadeBucket::LocalOnly { dir_inode });
        }
        let version = match local_cell::host_version(&inspected_path) {
            Ok(version) => version,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell version at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        if version.is_some() {
            return Ok(UnmadeBucket::LocalOnly { dir_inode });
        }
        let cell = match local_cell::host_cell(&inspected_path) {
            Ok(cell) => cell,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell id at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        let token = match local_cell::host_token(&inspected_path) {
            Ok(token) => token,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell token at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        let bucket_url = match local_cell::host_bucket(&inspected_path) {
            Ok(url) => url,
            Err(err) if not_found(&err) => return Ok(UnmadeBucket::LocalOnly { dir_inode }),
            Err(err) => {
                log::warn!(
                    "cladefsd: reading unmade cell bucket at {}: {err:#}",
                    inspected_path.display()
                );
                return Err(Errno::EIO);
            }
        };
        Ok(UnmadeBucket::Retire { cell, token, bucket_url, expected, dir_inode })
    })
    .await?;

    let (expected_cell, dir_inode) = match plan {
        UnmadeBucket::Skip => return Ok(()),
        UnmadeBucket::LocalOnly { dir_inode } => {
            // Remove local-only unmade directories via descriptor-bound cleanup without renaming
            // `store -> store.deleted` so an interruption mid-cleanup can never leave a deletion
            // tombstone and a concurrent replacement is never touched (board 15718, review 437
            // #2763, review 446 #2818).
            let host = daemon.host.clone();
            let remove_path = path.to_owned();
            return blocking(move || {
                local_cell::remove_verified_unmade_dir_on(
                    host.local(),
                    &remove_path,
                    dir_inode,
                    None,
                )
                .map_err(|err| {
                    log::warn!(
                        "cladefsd: removing local-only unmade cell at {}: {err:#}",
                        remove_path.display()
                    );
                    Errno::EIO
                })
            })
            .await;
        }
        UnmadeBucket::Retire { cell, token: placed_token, bucket_url, expected, dir_inode } => {
            let bucket = match bucket_url {
                Some(_) => Some(bucket_of(daemon, path).await?),
                None => match daemon_bucket_on(daemon) {
                    Ok(bucket) => Some(bucket),
                    Err(Errno::ENOENT) => None,
                    Err(err) => return Err(err),
                },
            };
            if let Some(bucket) = bucket {
                if bucket_cell::buggify_fault!("cells::remove_unmade_retire", 0.10) {
                    return Err(Errno::EIO);
                }
                let token = match placed_token {
                    Some(token) => token,
                    None => cladefs_core::bucket::host_token_on(&daemon.host).map_err(|err| {
                        log::warn!(
                            "cladefsd: resolving host token for unmade cell {cell} at {}: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })?,
                };
                match bucket_cell::lifecycle::delete_unmade_child(
                    &*bucket,
                    cell,
                    bucket.random_u64(),
                    token,
                    expected,
                )
                .await
                {
                    Ok(_) => {}
                    Err(bucket_cell::Error::Stale) => {
                        // Another writer already took or promoted this cell in the bucket: leave
                        // the live bucket head untouched and clean up only the abandoned local
                        // directory (without writing `store.deleted`; review 444 #2812/#2815).
                        log::warn!(
                            "cladefsd: unmade bucket child {cell} at {} already owned by another \
                             writer; removing local directory without retiring bucket head",
                            path.display()
                        );
                    }
                    Err(err) => {
                        log::warn!(
                            "cladefsd: retiring unmade bucket child {cell} at {}: {err:#}",
                            path.display()
                        );
                        return Err(cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO));
                    }
                }
            }
            (Some(cell), dir_inode)
        }
    };

    let host = daemon.host.clone();
    let remove_path = path.to_owned();
    blocking(move || {
        // Descriptor-bound local removal after bucket await so a concurrent process replacing
        // `remove_path` while we awaited the bucket is never deleted, and `store.deleted` is never
        // written (review 444 #2815, review 446 #2818).
        local_cell::remove_verified_unmade_dir_on(
            host.local(),
            &remove_path,
            dir_inode,
            expected_cell,
        )
        .map_err(|err| {
            log::warn!(
                "cladefsd: removing retired unmade cell at {}: {err:#}",
                remove_path.display()
            );
            Errno::EIO
        })
    })
    .await
}

/// Sets `open_cell`'s capacity to `capacity` bytes. For a `Kind::Disk` cell whose `BlockDevice`
/// image is already initialized (`size > 0`), also grows and flushes the `BlockDevice` root so the
/// next VM (or fork/version) sees the grown disk size.
pub(super) async fn set_open_capacity(
    open_cell: &Arc<OpenCell>,
    capacity: u64,
) -> Result<(), Errno> {
    if open_cell.kind() == Some(Kind::Disk) {
        let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
        if capacity == 0 || !capacity.is_multiple_of(align) {
            return Err(Errno::EINVAL);
        }
        // Inspect existing `BlockDevice` size read-only first so resizing an uninitialized
        // (`root.is_empty()`) `Kind::Disk` cell never commits a `CLADEBLK` root and rejected
        // shrinks (`ENOTSUP`) / public-cell grows (`EPERM`) never trigger recovery, orphan frees,
        // or flushes (board 15626).
        let current = read_disk_image_size(open_cell).await?;
        if current > capacity {
            return Err(Errno::ENOTSUP);
        }
        if open_cell.is_public() && current > 0 && current < capacity {
            return Err(Errno::EPERM);
        }
        if current > 0 {
            let cell_cap = open_cell.info()?.capacity;
            let target_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(cell_cap);
            if current < capacity {
                // Open the writable `BlockDevice` (running any pending recovery) BEFORE committing
                // `OpenCell`'s new capacity, so a recovery failure never leaves `OpenCell` capacity
                // ahead of the `BlockDevice` image size (hotbed review 404 #2463).
                let cell = Arc::clone(open_cell);
                let blocks = blocking(move || {
                    let device =
                        cladefs_fs::OpenCellDevice::new(cell.clone(), None).map_err(|err| {
                            log::error!(
                                "cladefsd: opening disk cell {} for resize: {err:#}",
                                cell.cell()
                            );
                            Errno::EIO
                        })?;
                    block_device::BlockDevice::open(
                        extent_device::DeviceHolder::new(device),
                        block_device::Options { max_extent_blocks: 512 },
                    )
                    .map_err(|err| {
                        log::error!(
                            "cladefsd: opening disk cell {}'s image for resize: {err:#}",
                            cell.cell()
                        );
                        Errno::EIO
                    })
                })
                .await?;
                // Stage purely in-memory quota headroom up to `target_cap` (including CoW/B-tree
                // headroom above `capacity`, board 15833) and move the guard into the blocking
                // worker so caller cancellation cannot drop it before `blocks.flush_with_capacity`
                // finishes, while the `BlockDevice` root commit atomically persists both the new
                // disk size and new cell capacity together (board 15661, hotbed review 428 #2676,
                // review 429 #2689/#2690).
                let growth = open_cell.stage_capacity_growth(target_cap)?;
                let cell = Arc::clone(open_cell);
                blocking(move || {
                    let _growth = growth;
                    blocks
                        .resize(capacity)
                        .and_then(|()| blocks.flush_with_capacity(target_cap))
                        .map_err(|err| {
                            log::error!(
                                "cladefsd: resizing closed disk cell {} from {current} to \
                                 {capacity}: {err:#}",
                                cell.cell()
                            );
                            Errno::EIO
                        })
                })
                .await?;
                if open_cell.info()?.capacity < target_cap {
                    open_cell.set_capacity(target_cap).await?;
                } else {
                    open_cell.flush().await?;
                }
            } else if cell_cap < target_cap {
                open_cell.set_capacity(target_cap).await?;
            }
        } else {
            open_cell.set_capacity(capacity).await?;
        }
        return Ok(());
    }
    open_cell.set_capacity(capacity).await
}

/// The cell a fork forks ([`Here`]), and whether it is open elsewhere: its writer's, live, or
/// others', rather than opened here.
struct Forked {
    here: Here,
    live: bool,
}

/// Returns once every commit of `open_cell` ordered so far is uploaded: its flush to local cell
/// segments, then the wait for its uploads, holding no thread.
pub(super) async fn uploaded<S>(open_cell: &Arc<S>) -> Result<(), Errno>
where
    S: Borrow<OpenCell> + Send + Sync + 'static,
{
    let cell = (**open_cell).borrow();
    let epoch = cell.make_local().await?;
    cell.uploaded(epoch).await
}

/// A new cell of `tenant`'s, its ID given by `daemon`'s bucket: `EIO` if the bucket fails, which
/// a VM process's errno can't say, so logged.
pub(super) async fn new_cell(daemon: &Arc<Daemon>, tenant: u64) -> Result<CellId, Errno> {
    let bucket = daemon_bucket_on(daemon)?;
    cladefs_core::host_cell::new_cell(&*bucket, tenant).await.map_err(|err| {
        log::error!("cladefsd: allocating a new cell of tenant {tenant}: {err:#}");
        Errno::EIO
    })
}

/// cladefs: a new cell of `tenant`'s, its ID given by `daemon`'s bucket up front, and its canonical
/// directory on `disk`, `<disk>/cells/<TENANT>/<CELL>`, its tenant's directory made (hotbed
/// question 547): so that its opening creates and takes it there in a single taking (epoch 1),
/// with no staging rename.
pub(super) async fn new_managed_cell(
    daemon: &Arc<Daemon>,
    disk: &Arc<crate::disks::ManagedDisk>,
    tenant: u64,
) -> Result<(PathBuf, CellId), Errno> {
    let cell = new_cell(daemon, tenant).await?;
    let disk = Arc::clone(disk);
    let path = blocking(move || {
        drop(crate::disks::DiskPool::ensure_tenant_dir(&disk, cell.tenant)?);
        Ok(crate::disks::DiskPool::cell_path(&disk, cell))
    })
    .await?;
    Ok((path, cell))
}

/// cladefs: like [`new_managed_cell`], allocating the child ID from `bucket` (e.g. a live source
/// cell's own routed bucket, TASK-165.6) and preserving typed [`CellError`] errnos such as
/// `EACCES`/`ENOTSUP` instead of collapsing them to `EIO` (board 16541, review 897 #5265, #5266).
async fn new_managed_cell_in(
    bucket: &Arc<bucket_cell::object_bucket::RoutedBucket>,
    disk: &Arc<crate::disks::ManagedDisk>,
    tenant: u64,
) -> Result<(PathBuf, CellId), CellError> {
    let cell = cladefs_core::host_cell::new_cell(&**bucket, tenant).await.map_err(|err| {
        error_of(format_args!("allocating a new cell of tenant {tenant}"), err.into())
    })?;
    let disk = Arc::clone(disk);
    let path = blocking_detailed(move || {
        drop(crate::disks::DiskPool::ensure_tenant_dir(&disk, cell.tenant)?);
        Ok(crate::disks::DiskPool::cell_path(&disk, cell))
    })
    .await?;
    Ok((path, cell))
}

/// cladefs: the directory of `cell`, a cell kept on one of `pool`'s disks (`ENOENT` if none).
pub(super) async fn managed_cell_dir(
    pool: &Arc<crate::disks::DiskPool>,
    cell: CellId,
) -> Result<PathBuf, Errno> {
    let pool = Arc::clone(pool);
    blocking(move || pool.find_cell(cell)?.ok_or(Errno::ENOENT)).await
}

#[cfg(madsim)]
impl Daemon {
    /// The simulated guest's live opening, for exercising the memory backend's listing
    /// paths on the same extents its wire requests write. Drop before closing the guest.
    pub async fn simulated_open_cell(&self, cell: CellId) -> Result<Arc<OpenCell>, Errno> {
        let path = managed_cell_dir(self.disk_pool().ok_or(Errno::ENOENT)?, cell).await?;
        open_by_connection(self, &path).ok_or(Errno::ENOENT)
    }
}

/// The cell a connection has open at `path` on `daemon`, if one has, whose VM process isn't gone.
fn open_by_connection(daemon: &Daemon, path: &Path) -> Option<Arc<OpenCell>> {
    let key = cell_dir_key(path);
    match daemon.table.writer(&key) {
        Some(writer) if writer.going() => None,
        Some(writer) => writer.cell().cloned(),
        None => daemon.table.instance(&key),
    }
}

/// A cell a VM process's opening makes, if there is none ([`open_cell_at`]).
#[derive(Clone, Copy)]
pub(super) struct New {
    /// Its bytes.
    pub capacity: u64,
    /// What it holds.
    pub kind: Kind,
    /// The tenant whose new cell it is the one cell of (TASK-364): the connection's.
    pub tenant: u64,
    /// Pre-allocated cell ID (for direct `DiskPool` placement without double-taking).
    pub cell: Option<CellId>,
    /// Whether the new cell is a standalone host-local ephemeral cell (doc-25).
    pub ephemeral: bool,
}

/// The cell at `path` on `daemon`, made as `new` says if given and it doesn't exist, keeping it in
/// the daemon's bucket, and its own extents' pages in `arena`, which it holds.
///
/// Its future boxed, made in a frame of its own (board 16360): an opening's future holds a cell's
/// whole take and recovery, and each place awaiting it inline held it in its poll's frame too, in
/// a debug build, `Connection::open_held` at six places, 746 KB in all, past a madsim test thread's
/// stack. Awaited, it costs its callers a pointer.
pub(super) fn open_cell_at<'a>(
    daemon: &'a Arc<Daemon>,
    path: &'a Path,
    new: Option<New>,
    arena: &Arc<Arena>,
) -> futures::future::BoxFuture<'a, Result<OpenCell, Errno>> {
    let arena = arena.clone();
    Box::pin(opened_at(daemon, path, new, arena, false))
}

/// [`open_cell_at`], for reads that go around the extent cache: an embedded cell's, whose device
/// this process mounts a filesystem on (`crate::embedded`, a FUSE disk file's), its version's
/// prediction fetched into the part cache alone (`Opening::reading_around_cache`, board 16958).
/// Under madsim, which opens no embedded cell, unused.
#[cfg_attr(madsim, allow(dead_code))]
pub(super) fn open_cell_around_cache_at<'a>(
    daemon: &'a Arc<Daemon>,
    path: &'a Path,
    new: Option<New>,
    arena: &Arc<Arena>,
) -> futures::future::BoxFuture<'a, Result<OpenCell, Errno>> {
    let arena = arena.clone();
    Box::pin(opened_at(daemon, path, new, arena, true))
}

/// [`open_cell_at`]'s opening, unboxed: around the extent cache if `around_cache`.
async fn opened_at(
    daemon: &Arc<Daemon>,
    path: &Path,
    new: Option<New>,
    arena: Arc<Arena>,
    around_cache: bool,
) -> Result<OpenCell, Errno> {
    attached(daemon, path, async |keeping| {
        let opening = Opening::keeping_on(
            daemon.host.clone(),
            keeping,
            cladefs_core::ArenaChoice::Tenant(arena),
        );
        let opening = match around_cache {
            true => opening.reading_around_cache(),
            false => opening,
        };
        // A stat that fails is no answer: nothing made over what may be there (board 14795).
        let there = match new {
            Some(_) => host_fs::aio::exists(path)
                .await
                .map_err(|err| cladefs_core::Error::new(err).context("a stat of the cell"))?,
            None => true,
        };
        bucket_cell::buggify::maybe_yield("cells::open_cell_at").await;
        opening_at(path, new.filter(|_| !there), opening).await
    })
    .await
}

/// The cell at `path` opened by `opening`, made as `new` says if given: its future boxed, made in a
/// frame of its own (board 16360), so that [`attached`]'s and its closure's, which await it, hold a
/// pointer rather than a cell's whole opening each, copied into each of their polls' frames in a
/// debug build.
fn opening_at(
    path: &Path,
    new: Option<New>,
    opening: Opening,
) -> futures::future::BoxFuture<'_, Result<OpenCell, cladefs_core::Error>> {
    match new {
        Some(New { capacity, kind, tenant, ephemeral: true, .. }) => {
            Box::pin(OpenCell::create_ephemeral_kind_with(path, capacity, (tenant, kind), opening))
        }
        Some(New { capacity, kind, tenant, cell, ephemeral: false }) => {
            // cladefs: a cell named here is one its bucket's allocator just gave
            // ([`new_managed_cell`]): no head of it anywhere (board 16305).
            let of = match cell {
                Some(minted) => CellOf::Minted(minted),
                None => CellOf::New(tenant),
            };
            Box::pin(OpenCell::create_kind_with(path, capacity, (of, kind), opening))
        }
        None => Box::pin(OpenCell::open_with(path, opening)),
    }
}

/// Maximum per-cell uploader interval accepted by control APIs (24 hours, hotbed question 534).
const MAX_UPLOAD_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;

/// Validates an optional `upload_interval_ms` from a control RPC at the trust boundary.
pub(crate) fn parse_upload_interval_ms(
    ms: Option<u64>,
) -> Result<Option<std::time::Duration>, Errno> {
    match ms {
        None => Ok(None),
        Some(0) => Err(Errno::EINVAL),
        Some(ms) if ms > MAX_UPLOAD_INTERVAL_MS => Err(Errno::EINVAL),
        Some(ms) => Ok(Some(std::time::Duration::from_millis(ms))),
    }
}

/// Error returned by control-facing cell operations, preserving both the POSIX [`Errno`] and the
/// human-readable reason so the gRPC control API does not drop error text into daemon logs alone
/// (board 14314).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CellError {
    pub(super) errno: Errno,
    pub(super) reason: Option<String>,
}

impl From<Errno> for CellError {
    fn from(errno: Errno) -> Self {
        Self { errno, reason: None }
    }
}

impl std::fmt::Display for CellError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.reason {
            Some(reason) => write!(f, "{reason} ({:?})", self.errno),
            None => write!(f, "{:?}", self.errno),
        }
    }
}

/// Like [`attached`], preserving the full error chain in [`CellError`] for control API callers
/// (board 14314).
async fn attached_detailed<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    open: impl AsyncFnOnce(local_cell::upload::Options) -> Result<T, cladefs_core::Error>,
) -> Result<T, CellError> {
    // The daemon's own first, which the cells naming it share (`host_cell::bucket`).
    daemon_bucket_on(daemon)?;
    let mut keeping = keeping_for(daemon, path)?;
    #[cfg(test)]
    if let Some(&limit) = daemon.max_lag_bytes.get() {
        keeping.max_lag_bytes = limit;
    }
    if let Some(interval) = daemon
        .upload_intervals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&cell_dir_key(path))
        .copied()
    {
        keeping.interval = interval;
    }
    open(keeping).await.map_err(|err| error_of(format_args!("opening {}", path.display()), err))
}

/// The cell at `path`, as `open` opens it with `daemon`'s uploader's options ([`keeping`]),
/// applying any per-cell `upload_interval` configured on `daemon` for `path`.
async fn attached<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    open: impl AsyncFnOnce(local_cell::upload::Options) -> Result<T, cladefs_core::Error>,
) -> Result<T, Errno> {
    attached_detailed(daemon, path, open).await.map_err(|err| err.errno)
}

/// How `daemon`'s cell at `path` keeps itself in its bucket for a brand-new import/staging path.
fn keeping_for(daemon: &Daemon, path: &Path) -> Result<local_cell::upload::Options, Errno> {
    let token = daemon_token_on(daemon)?;
    let (cache, interval) = (part_cache(daemon)?, upload_interval_on(daemon));
    let held = Some(crate::memory::held_parts_on(daemon).clone());
    let volume = daemon.wal_for_path(path).cloned();
    Ok(local_cell::upload::Options {
        cache,
        held,
        fetching: Some(cladefs_core::bucket::fetching_on(&daemon.host)),
        token,
        interval,
        upload_closed: upload_closed(),
        volume,
        wal_detach_idle: daemon.wal_detach_idle(),
        ..Default::default()
    })
}

/// Like [`open_here`], preserving detailed [`CellError`] reasons for control API status messages
/// (board 14314, review 487 #3072).
async fn open_here_detailed(daemon: &Arc<Daemon>, path: &Path) -> Result<OpenCell, CellError> {
    attached_detailed(daemon, path, async |keeping| {
        let opening = Opening::keeping_on(
            daemon.host.clone(),
            keeping,
            cladefs_core::ArenaChoice::BypassCache,
        )
        .guest(false);
        OpenCell::open_with(path, opening).await
    })
    .await
}

/// Inspects a closed cell's metadata strictly read-only without taking its bucket head, mutating
/// local disk, fencing an active writer/Fast WAL, or constructing an [`OpenCell`] (board 16190,
/// review 724 #4453–#4461). Runs in a daemon-owned task holding `hold` + `cleanup_work` while
/// inheriting caller cancellation so dropping the outer future never releases `hold` prematurely.
async fn inspect_closed(
    daemon: &Arc<Daemon>,
    path: &Path,
    hold: Hold,
) -> Result<cladefs_core::InspectedCell, Errno> {
    let daemon_bg = Arc::clone(daemon);
    let path_bg = path.to_owned();
    let cleanup = daemon.cleanup_work.track();
    let parent = bucket_cell::trace::Parent::current();
    let task = daemon.spawn(parent.around(cladefs_core::caller::inherit(async move {
        let _cleanup = cleanup;
        let _hold = hold;
        attached_detailed(&daemon_bg, &path_bg, async |keeping| {
            let opening = Opening::keeping_on(
                daemon_bg.host.clone(),
                keeping,
                cladefs_core::ArenaChoice::BypassCache,
            )
            .guest(false);
            opening.inspect(&path_bg).await
        })
        .await
        .map_err(|err| err.errno)
    })));
    // Convert task failure into an error for the caller below.
    task.await.unwrap_or_else(|err| {
        log::error!("cladefsd: inspecting closed cell task: {err}");
        Err(Errno::EIO)
    })
}

/// The cell at `path` as `daemon` opens it to work on it, not a VM.
pub(super) async fn open_here(daemon: &Arc<Daemon>, path: &Path) -> Result<OpenCell, Errno> {
    open_here_detailed(daemon, path).await.map_err(|err| err.errno)
}

/// Like [`errno_of`], preserving the formatted error reason in [`CellError`] for control API
/// status messages (board 14314).
pub(super) fn error_of(what: std::fmt::Arguments<'_>, err: cladefs_core::Error) -> CellError {
    let reason = format!("{err:#}");
    let errno = errno_of(what, err);
    CellError { errno, reason: (!reason.is_empty()).then_some(reason) }
}

/// The errno of `err`, which doing `what` failed with: its own; `EBUSY` if it gave up waiting for
/// another process's lock of the cell; or `EIO`, logged.
pub(super) fn errno_of(what: std::fmt::Arguments<'_>, err: cladefs_core::Error) -> Errno {
    // Another process's lock of the cell, waited for: `EBUSY`, as for a connection's.
    if err.is_busy() {
        log::debug!("cladefsd: {what}: {err:#}");
        return Errno::EBUSY;
    }
    if err.format_gated().is_some() {
        log::warn!("cladefsd: {what}: {err:#}");
        return Errno::ENOTSUP;
    }
    err.errno().unwrap_or_else(|| {
        log::warn!("cladefsd: {what}: {err:#}");
        Errno::EIO
    })
}

/// Makes an empty cell at `path`, which must not exist (`EEXIST`), of `capacity` bytes, and
/// returns its cell: a new one, or `cell`, if given, kept in the daemon's bucket, which the
/// daemon takes once it opens it (`cladefsctl take`); placed at `token` if given ([`place`]).
/// cladefs: made as [`OpenCell::create_placed_on`] makes it, its head taken with `token`, not the
/// daemon's, so that a kept cell placed later than the one on another host that took the cell last
/// takes it over (TASK-266: `ESTALE`, its head taken with the daemon's token before it was
/// placed). Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360).
pub(super) fn create(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    capacity: u64,
    cell: CellId,
    making: Making,
) -> futures::future::BoxFuture<'_, Result<CellId, CellError>> {
    create_with_wal(
        daemon,
        path,
        capacity,
        cell,
        making,
        bucket_cell::layout::Fsync::Ordered,
        false,
    )
}

/// Like [`create`], forwarding an explicit `fsync` level and `force_drop_wal` override (board
/// 16717).
pub(super) fn create_with_wal(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    capacity: u64,
    cell: CellId,
    making: Making,
    fsync: bucket_cell::layout::Fsync,
    force_drop_wal: bool,
) -> futures::future::BoxFuture<'_, Result<CellId, CellError>> {
    Box::pin(made_cell(daemon, path, capacity, cell, making, fsync, force_drop_wal))
}

/// How [`create`] makes a cell: placed at a token, of a kind, with its uploader interval,
/// ephemeral or not.
type Making = (Option<u64>, Kind, Option<std::time::Duration>, bool);

/// [`create`]'s making, unboxed.
async fn made_cell(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    capacity: u64,
    cell: CellId,
    (token, kind, upload_interval, ephemeral): Making,
    fsync: bucket_cell::layout::Fsync,
    force_drop_wal: bool,
) -> Result<CellId, CellError> {
    // Let go of once the work is done.
    let _held = hold(daemon, &path).await?;
    // cladefs: what a making its host died in left, unmade, is no cell: made anew (TASK-196).
    // Retire any published bucket child before removing an unmade directory when creating a new
    // cell (review 425 #2631). For an explicit-ID `Taken` attach (`cell.id != 0`), if an existing
    // unmade directory at `path` holds a DIFFERENT cell with an owned marker, retire that old
    // abandoned cell first; if it holds the SAME cell (attach retry) or is unmarked, clear it
    // locally WITHOUT writing `store.deleted` so a live writer is never tombstoned (review 444
    // #2815).
    if cell.id == 0 {
        remove_unmade_bucket_cell(daemon, &path).await?;
    } else {
        let checked = path.clone();
        let host = daemon.host.clone();
        let retire_other = blocking(move || -> Result<bool, Errno> {
            if !unmade_on(&host, &checked)? {
                return Ok(false);
            }
            if local_cell::deleting_host(&checked).map_err(|err| stat_failed(&checked, err))? {
                return Ok(false);
            }
            let owned = local_cell::unmade_ownership_host(&checked)
                .map_err(|err| stat_failed(&checked, err))?
                .is_owned();
            if owned {
                match local_cell::host_cell(&checked) {
                    Ok(existing_cell) if existing_cell != cell => return Ok(true),
                    Ok(_) => {}
                    Err(err)
                        if err.chain().any(|c| {
                            c.downcast_ref::<std::io::Error>()
                                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                        }) => {}
                    Err(err) => {
                        log::warn!(
                            "cladefsd: reading unmade cell id at {}: {err:#}",
                            checked.display()
                        );
                        return Err(Errno::EIO);
                    }
                }
            }
            local_cell::remove_unmade_local_only_force_on(host.local(), &checked).map_err(
                |err| {
                    log::warn!(
                        "cladefsd: removing local-only unmade cell at {}: {err:#}",
                        checked.display()
                    );
                    Errno::EIO
                },
            )?;
            Ok(false)
        })
        .await?;
        if retire_other {
            remove_unmade_bucket_cell(daemon, &path).await?;
        }
    }
    if exists(&path).await? {
        return Err(Errno::EEXIST.into());
    }
    if ephemeral {
        if cell.id != 0 || token.is_some() || upload_interval.is_some() {
            return Err(Errno::EINVAL.into());
        }
        return attached_detailed(daemon, &path, async |keeping| {
            OpenCell::create_ephemeral_closed_on(
                &daemon.host,
                &path,
                capacity,
                cell.tenant,
                kind,
                &keeping,
            )
            .await
        })
        .await;
    }
    // cladefs: a cell of 0 is a new one, its ID, its cell's too, the bucket's to give: no
    // caller names a new cell; a cell named, one the bucket has, of a cell named (TASK-364).
    let of = match (cell.id, cell.id) {
        (0, 0) => CellOf::New(cell.tenant),
        (_, 0) | (0, _) => return Err(Errno::EINVAL.into()),
        (_, _) => CellOf::Taken(cell),
    };
    // cladefs: apply any per-cell uploader interval override (hotbed question 534). For a newly
    // minted cell created in a `.staging-*` directory, keep `UNMADE` (`owned-holder:<hex>`) on
    // disk until `commit_staged` publishes the canonical directory (review 446 #2820).
    let staged_new = cell.id == 0
        && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(".staging-"));
    let made = attached_detailed(daemon, &path, async |keeping| {
        let interval = upload_interval.unwrap_or(keeping.interval);
        let keeping = local_cell::upload::Options { interval, fsync, force_drop_wal, ..keeping };
        if staged_new {
            OpenCell::create_placed_staged_on(
                &daemon.host,
                &path,
                (capacity, of, token),
                kind,
                keeping,
            )
            .await
        } else {
            OpenCell::create_placed_on(&daemon.host, &path, (capacity, of, token), kind, keeping)
                .await
        }
    })
    .await?;
    if let Some(interval) = upload_interval {
        daemon
            .upload_intervals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cell_dir_key(&path), interval);
    }
    Ok(made)
}

/// cladefs: takes an existing bucket-backed `Kind::Disk` cell (`cell != 0`), staging its initial
/// `UNMADE`-marked directory at `staging` and atomically publishing it to `final_path` before
/// opening, then parks the live `OpenCell` in `daemon.table` (`Kept`) so the immediate
/// `FUSE_LOOKUP` (`logical_capacity`) and `FUSE_OPEN` (`open_embedded_image`) reuse it with zero
/// extra R2 round trips (board 16873).
#[cfg(not(madsim))]
#[allow(clippy::too_many_arguments)]
pub(super) async fn take_disk_cell_open(
    daemon: &Arc<Daemon>,
    hold: &Hold,
    staging: &Path,
    final_path: &Path,
    capacity: u64,
    cell: CellId,
    (token, upload_interval): (Option<u64>, Option<std::time::Duration>),
    fsync: bucket_cell::layout::Fsync,
    force_drop_wal: bool,
    arena: Arc<Arena>,
    shared_arena: Option<Arc<Arena>>,
) -> Result<CellId, CellError> {
    if exists(final_path).await? {
        return Err(Errno::EEXIST.into());
    }
    let open_cell = attached_detailed(daemon, final_path, async |keeping| {
        let interval = upload_interval.unwrap_or(keeping.interval);
        let keeping = local_cell::upload::Options { interval, fsync, force_drop_wal, ..keeping };
        let opening = Opening::keeping_on(
            daemon.host.clone(),
            keeping,
            cladefs_core::ArenaChoice::Tenant(arena),
        );
        OpenCell::create_placed_open_staged_on(
            staging,
            final_path,
            (capacity, CellOf::Taken(cell), token),
            Kind::Disk,
            opening,
        )
        .await
    })
    .await?;
    let made = open_cell.cell();
    if let Some(interval) = upload_interval {
        daemon
            .upload_intervals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cell_dir_key(final_path), interval);
    }
    let adoptable = AdoptableFor { tenant: made.tenant, shared_arena };
    let held = keep_with(daemon, hold, open_cell, Some(adoptable));
    // Kick off a bounded background warm of newest small segments (<= 64 KiB) and start loading
    // this cell's persistent boot read-evidence prediction while `cladefsctl take` returns and the
    // caller sets up FUSE/loop/mount (board 16874). Holds only a `Weak<OpenCell>` / `HostEvidence`
    // entry, so it never blocks `Kept::try_adopt` or close.
    held.open_cell.spawn_warm_small_segments();
    held.open_cell.start_disk_evidence_prediction();
    release_held(held).await;
    Ok(made)
}

/// cladefs: makes `minted`, a new cell whose ID its bucket's allocator just gave
/// ([`new_managed_cell`]), in its canonical directory `path` on `daemon`, which must not exist
/// (`EEXIST`), of `capacity` bytes, placed at `token` if given, of `kind`, with the upload
/// interval and `fsync` level asked for (board 16305, doc-33 "Cells made off the bucket path",
/// board 16717): made on the host, its head created by its opening, in the background at the
/// Ordered level, and closed behind, the daemon's drain waiting for it, so that making it waits
/// for no bucket. Its next opening here waits for that close, and goes on from its taking with no
/// take.
pub(super) async fn create_minted_with_fsync(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    capacity: u64,
    minted: CellId,
    (token, kind, upload_interval): (Option<u64>, Kind, Option<std::time::Duration>),
    fsync: bucket_cell::layout::Fsync,
) -> Result<CellId, CellError> {
    let _held = hold(daemon, &path).await?;
    if exists(&path).await? {
        return Err(Errno::EEXIST.into());
    }
    let (made, closing) = attached_detailed(daemon, &path, async |keeping| {
        let interval = upload_interval.unwrap_or(keeping.interval);
        let keeping = local_cell::upload::Options { interval, fsync, ..keeping };
        let of = CellOf::Minted(minted);
        OpenCell::create_placed_closing_on(
            &daemon.host,
            &path,
            (capacity, of, token),
            kind,
            keeping,
        )
        .await
    })
    .await?;
    if let Some(interval) = upload_interval {
        daemon
            .upload_intervals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cell_dir_key(&path), interval);
    }
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        closing.await;
    }));
    Ok(made)
}

/// Makes an `F_DISK` `block_device::BlockDevice` cell at `path` on `daemon`, which must not exist
/// (`EEXIST`), of `capacity` bytes, holding an XFS, ext4, or raw disk image built from `image`
/// (an OCI image layout, a single tar layer, a host directory, or a raw disk image file).
pub(super) async fn import_disk(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    capacity: u64,
    image: PathBuf,
    reference: Option<String>,
    tenant: u64,
    options: cladefs_fs::import::DiskImportOptions,
) -> Result<(CellId, Option<u64>), CellError> {
    if options.ephemeral && options.make_version {
        return Err(Errno::EINVAL.into());
    }
    let _held = hold(daemon, &path).await?;
    remove_unmade_bucket_cell(daemon, &path).await?;
    if exists(&path).await? {
        return Err(Errno::EEXIST.into());
    }
    blocking(|| {
        fail::fail_point!("cladefsd::import");
        Ok(())
    })
    .await?;
    let keeping = keeping_for(daemon, &path)?;
    cladefs_core::caller::finish_to_end(cladefs_fs::import::import_disk_keeping_on(
        &daemon.host,
        &path,
        (capacity, tenant),
        (image.as_path(), reference.as_deref()),
        options,
        keeping,
    ))
    .await
    .map_err(|err| error_of(format_args!("importing disk {}", image.display()), err))
}

/// Makes a memory cell at `path` on `daemon`, which must not exist (`EEXIST`), holding the
/// snapshot memory file at `file`, optionally making an initial version (board 11222).
pub(super) async fn import_memory(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    file: PathBuf,
    tenant: u64,
    make_version: bool,
    ephemeral: bool,
) -> Result<(CellId, Option<u64>), CellError> {
    if ephemeral && make_version {
        return Err(Errno::EINVAL.into());
    }
    let _held = hold(daemon, &path).await?;
    remove_unmade_bucket_cell(daemon, &path).await?;
    if exists(&path).await? {
        return Err(Errno::EEXIST.into());
    }
    let keeping = keeping_for(daemon, &path)?;
    cladefs_core::caller::finish_to_end(cladefs_fs::import::import_memory_keeping_on(
        &daemon.host,
        &path,
        &file,
        tenant,
        make_version,
        ephemeral,
        keeping,
    ))
    .await
    .map_err(|err| error_of(format_args!("importing memory {}", file.display()), err))
}

/// Removes `staged`, what a failed making or fork staged, if anything is there: best effort, its
/// failure said, the caller failing with its own error. A `stat` of it that fails leaves it, for
/// the disk pool's reaping of stagings at the daemon's start.
/// Cleans up a failed managed `.staging-*` directory while preserving any pending bucket
/// retirement if the bucket is transiently unreachable (review 444 #2816): attempts
/// [`remove_unmade_bucket_cell`] first; if that fails while an owned `unmade` marker + `store`
/// still exist, leaves `.staging-*` intact so daemon startup (`reap_owned_staging`) retries
/// retirement instead of erasing the sole local record.
pub(super) async fn cleanup_staged_cell(daemon: &Arc<Daemon>, staged: &Path) {
    if let Err(err) =
        cladefs_core::caller::finish_to_end(remove_unmade_bucket_cell(daemon, staged)).await
    {
        log::warn!(
            "cladefsd: preserving staged cell {} for later bucket retirement after {err}",
            staged.display()
        );
        return;
    }
    discard_staged(daemon.host.local(), staged).await;
}

/// Retires and removes any owned `.staging-*` directories left behind by a prior failed create or
/// crash at daemon startup (review 444 #2816), keeping any whose bucket is still transiently
/// unreachable for the next restart.
pub(super) async fn reap_owned_staging(daemon: &Arc<Daemon>, pending: Vec<PathBuf>) -> usize {
    let mut retired = 0;
    for staged in pending {
        match remove_unmade_bucket_cell(daemon, &staged).await {
            Ok(()) => retired += 1,
            Err(err) => {
                log::warn!(
                    "cladefsd: keeping leftover owned staging {} for retry after startup \
                     retirement failure: {err}",
                    staged.display()
                );
            }
        }
    }
    retired
}

/// Removes a non-owned failed staging directory without erasing pending owned bucket retirement
/// records (`store` + owned `UNMADE`; review 444 #2816).
pub(super) async fn discard_staged(local: &Arc<local_cell::Host>, staged: &Path) {
    match host_fs::aio::exists(staged).await {
        Ok(false) => {}
        Ok(true) => {
            if let Err(err) =
                host_fs::blocking_async(|| local_cell::remove_unmade_local_only_on(local, staged))
                    .await
            {
                log::warn!("cladefsd: removing {}, staged: {err:#}", staged.display());
            }
        }
        Err(err) => log::warn!("cladefsd: a stat of {}, staged: {err}", staged.display()),
    }
}

/// Whether something is at `path` on the host's disk: a `stat` that fails, said, is `EIO`, never
/// taken for nothing there (boards 14722, 14795).
pub(super) async fn exists(path: &Path) -> Result<bool, Errno> {
    host_fs::aio::exists(path).await.map_err(|err| stat_failed(path, err))
}

/// Whether any directory entry exists at `path` (including a dangling symlink), checked via
/// `lstat` (`symlink_metadata`) so broken symlinks at cell paths are not mistaken for absent
/// directories (board 15682, hotbed review 264 #1448).
pub(super) async fn entry_exists(path: &Path) -> Result<bool, Errno> {
    match host_fs::aio::symlink_metadata(path).await {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(stat_failed(path, err)),
    }
}

/// The errno of a `stat` of `path` that failed with `err`, said: `EIO`, the host's disk's.
pub(super) fn stat_failed(path: &Path, err: std::io::Error) -> Errno {
    log::warn!("cladefsd: a stat of {}: {err}", path.display());
    Errno::EIO
}

/// Whether `path` is a directory a cell's making, or a fork's, left unmade on `host`: an error
/// reading it is `EIO`, neither (board 14795).
pub(super) fn unmade_on(host: &cladefs_core::Host, path: &Path) -> Result<bool, Errno> {
    cladefs_core::host_cell::unmade_on(host, path).map_err(|err| stat_failed(path, err))
}

/// Removes `path` on `host` only when it is explicitly marked as an unfinished creation
/// (`unmade` marker file or `left_unmade`, never `store.deleted` or an empty unmarked directory
/// left by a failed final `rmdir` during `DropCell`, review 339 #2022/#2023). Callers must hold
/// `hold_cell_alone(daemon, path)` to serialize against concurrent deletion. Always removes
/// locally without writing `store.deleted` so explicit-ID attach retries never tombstone a live
/// bucket writer (review 439 #2795, review 444 #2815).
pub(super) fn removed_if_unmade_marked_on(
    host: &cladefs_core::Host,
    path: &Path,
) -> Result<(), Errno> {
    if !local_cell::unmade_marked_host_on(host.local(), path)
        .map_err(|err| stat_failed(path, err))?
    {
        return Ok(());
    }
    local_cell::remove_unmade_local_only_force_on(host.local(), path).map_err(|err| {
        log::warn!("cladefsd: removing {}, a cell unmade: {err:#}", path.display());
        Errno::EIO
    })
}

/// Authorizes a cross-tenant restore/fork against the immutable bucket head BEFORE touching any
/// kept cache entry, syncing victim writers, waiting for victim closes, allocating a child ID, or
/// mutating host directories (TASK-664, board 2770, review 417 #2594). Returns `Ok(None)` for
/// same-tenant requests, which read nothing; `Ok(Some(read))`, the head read trusted
/// ([`read_trusted`]), for a version into another tenant's cell that its cell's head names, the
/// cell live and not shredded, the default tenant's (which fork into any tenant's cells) or one
/// shared; and `Err(Errno::EACCES)` for any missing, deleted or shredded cell's version into
/// another tenant's cell, un-uploaded local version, or unshared version. Like
/// [`authorize_cross_tenant_version`], preserving storage error reasons in [`CellError`] (review
/// 488 #3083).
async fn authorize_cross_tenant_version_detailed(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    tenant: Option<u64>,
) -> Result<Option<bucket_cell::head::Read>, CellError> {
    let Some(tenant) = tenant.filter(|&tenant| tenant != cell.tenant) else {
        return Ok(None);
    };
    let crosses = bucket_cell::layout::crosses(cell, tenant);
    // Read trusted (doc-33, Trusting a state: sharing a version with another tenant): a late state
    // of a writer taken over, never counted, may name a version or a share its cell never kept.
    let read = read_trusted(daemon, cell).await?;
    let found = read_head(&read)?;
    // A cell gone (no head, or its head ended) or shredded has no versions another tenant may
    // fork, shared or not, the default tenant's too: a shredded cell's versions stay named in its
    // head, its KEKs gone, and a deleted one's head may be collected since. A local fork opens its
    // child on this host's copy of the version, its keys perhaps not forgotten here yet, before
    // its protocol checks the head again (board 16305), so the refusal is here, before anything of
    // the version reaches another tenant (hotbed review 701 #4343, review 704 #4367, review 707
    // #4398; one head GET for a default-tenant version: hotbed question 692).
    let Some(object) = found.filter(|head| !head.shredded && !head.deleted()) else {
        return Err(Errno::EACCES.into());
    };
    // A version its head names no more is no other tenant's to fork, the default tenant's too:
    // this host may hold it open still (hotbed review 710 #4410).
    let Some(named) = object.version(version) else {
        return Err(Errno::EACCES.into());
    };
    // The default tenant's versions fork into any tenant's cells unshared.
    if crosses && !named.shared {
        return Err(Errno::EACCES.into());
    }
    Ok(Some(read))
}

/// cladefs: `cell`'s head on `daemon`'s bucket, read trusted ([`bucket_cell::states::read_trusted`]):
/// what a version's fork decides by, and its opening is handed (board 16615).
pub(super) async fn read_trusted(
    daemon: &Arc<Daemon>,
    cell: CellId,
) -> Result<bucket_cell::head::Read, CellError> {
    let bucket = daemon_bucket_on(daemon)?;
    let read = bucket_cell::states::read_trusted(&*bucket, cell);
    let read = cladefs_core::caller::until_gone(read).await.ok_or(Errno::ECONNABORTED)?;
    read.map_err(|err| {
        log::warn!("cladefsd: reading head of {cell}: {err}");
        let failure = local_cell::upload::Failure::Bucket(err);
        let errno = cladefs_core::bucket::errno(&failure).unwrap_or(Errno::EIO);
        CellError { errno, reason: Some(failure.to_string()) }
    })
}

/// cladefs: the head `read` found, if any: `EIO` if it is of a format this build reads none of.
pub(super) fn read_head(
    read: &bucket_cell::head::Read,
) -> Result<Option<bucket_cell::layout::Head>, CellError> {
    read.head().map_err(|err| CellError { errno: Errno::EIO, reason: Some(err.to_string()) })
}

pub(super) async fn authorize_cross_tenant_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    tenant: Option<u64>,
) -> Result<(), Errno> {
    authorize_cross_tenant_version_detailed(daemon, cell, version, tenant)
        .await
        .map(drop)
        .map_err(|err| err.errno)
}

/// Only a local caller may wait for an unpublished version. A foreign
/// caller cannot cause a sync or learn about pending versions.
pub(super) async fn upload_pending(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
) -> Result<(), CellError> {
    // Their paths alone: a reference to a cell kept across its sync would keep it from
    // closing (TASK-648).
    let writers: Vec<PathBuf> = (daemon.table.instances().into_iter())
        .filter_map(|(path, open_cell)| {
            inspect(daemon, open_cell, |open| (open.cell() == cell).then_some(path))
        })
        .collect();
    for path in writers {
        match sync(daemon, path.clone()).await {
            // Fenced: a later placement took the cell, on another host, recovering from
            // what this copy uploaded, the rest lost with it. What it uploaded is in the
            // bucket, which the version is read from, or found not named there (`ENOENT`):
            // a version the cell's head names forks on any host, its stale copy here or
            // not.
            Err(Errno::EROFS) => log::info!(
                "cladefsd: {} fenced, a later placement's: version {version:x} read from \
                         the bucket",
                path.display()
            ),
            synced => synced?,
        }
    }
    // A cell its connection let go of is none of those, while it closes on a blocking
    // thread, uploading its last commits, the version's among them: its close waited for,
    // if the version was made here, before the bucket is read for it (TASK-644).
    if let Some(of) = cladefs_core::host_cell::version_made_of_on(&daemon.host, cell, version) {
        cladefs_core::caller::until_gone(local_cell::closed_on(daemon.host.local(), &of))
            .await
            .ok_or(Errno::ECONNABORTED)?
            .map_err(|err| {
                let reason = format!("waiting for {} to close: {err}", of.display());
                log::warn!("cladefsd: {reason}");
                CellError { errno: Errno::EBUSY, reason: Some(reason) }
            })?;
    }

    Ok(())
}

pub(super) async fn pin_version(
    daemon: &Arc<Daemon>,
    key: (CellId, u64),
) -> Result<Arc<VersionReader>, CellError> {
    daemon.versions.open(daemon, key, None).await
}

/// A capacity refers to the logical disk size, which can be smaller
/// than the capacity of the cell containing the disk.
async fn logical_size(reader: &Arc<VersionReader>) -> Result<u64, Errno> {
    let capacity = reader.info()?.capacity;
    if reader.kind() != Kind::Disk || !reader.root()?.starts_with(b"CLADEBLK") {
        return Ok(capacity);
    }
    let reader = reader.clone();
    blocking(move || {
        let image = || -> anyhow::Result<u64> {
            let device = cladefs_fs::VersionDevice::new(reader, false)?;
            let blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(device),
                block_device::Options { max_extent_blocks: 512 },
            )?;
            Ok(blocks.size()?)
        };
        image().map(|size| if size == 0 { capacity } else { size }).map_err(|err| {
            log::warn!("cladefsd: reading version image size: {err:#}");
            Errno::EIO
        })
    })
    .await
}

async fn validate_size(reader: &Arc<VersionReader>, capacity: u64) -> Result<(), Errno> {
    if capacity == 0 {
        return Ok(());
    }
    let logical = logical_size(reader).await?;
    let growing =
        reader.kind() == Kind::Disk && capacity > logical && capacity != reader.info()?.capacity;
    let align = cladefs_core::pages::page_size().max(u64::from(OpenCell::BLOCK_SIZE));
    if capacity < logical || (growing && !capacity.is_multiple_of(align)) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Forks the version `version` of `cell` on `daemon`, a VM snapshot's, to a new cell at `path`,
/// preserving detailed [`CellError`] reasons (review 487 #3072).
async fn fork_version_detailed(
    daemon: &Arc<Daemon>,
    (cell, version): (CellId, u64),
    capacity: u64,
    (path, tenant, named): (&Path, Option<u64>, Option<CellId>),
) -> Result<(), CellError> {
    if matches!((named, tenant), (Some(child), Some(t)) if t != child.tenant) {
        return Err(Errno::EACCES.into());
    }
    let child_tenant = named.map(|named| named.tenant).or(tenant);
    let reader = daemon.versions.open(daemon, (cell, version), child_tenant).await?;
    validate_size(&reader, capacity).await?;
    let tenant = child_tenant.unwrap_or(cell.tenant);
    fail::fail_point!("cladefsd::fork_kept", |_| Err(Errno::ENOSPC.into()));
    match named {
        Some(child) => reader.fork_into(path, child).await,
        None => reader.fork(path, tenant).await.map(drop),
    }
    .map_err(|err| {
        error_of(format_args!("forking {cell} version {version:x} to {}", path.display()), err)
    })
}

/// Forks the version `version` of `cell` on `daemon`, a VM snapshot's, to a new cell at `path`.
/// Its future boxed, made in a frame of its own, as [`open_cell_at`]'s (board 16360).
pub(super) fn fork_version<'a>(
    daemon: &'a Arc<Daemon>,
    (cell, version): (CellId, u64),
    capacity: u64,
    (path, tenant, named): (&'a Path, Option<u64>, Option<CellId>),
) -> futures::future::BoxFuture<'a, Result<(), Errno>> {
    Box::pin(async move {
        fork_version_detailed(daemon, (cell, version), capacity, (path, tenant, named))
            .await
            .map_err(|err| err.errno)
    })
}

/// cladefs: forks the version `version` of `cell` on `daemon` to a new cell at `to`, through the
/// bucket, as ForkCell did before forks were made on their hosts ([`fork_local`], board 16305).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn fork_of_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    to: PathBuf,
    tenant: Option<u64>,
) -> Result<CellId, CellError> {
    let _child = hold_to_fork(daemon, &to).await?;
    fork_version_detailed(daemon, (cell, version), 0, (&to, tenant, None)).await?;
    host_fs::blocking_async(|| local_cell::host_cell(&to)).await.map_err(|err| {
        error_of(
            format_args!("reading forked cell {}", to.display()),
            cladefs_core::Error::new(err),
        )
    })
}

/// A local fork opens the protected cut while its own bucket protocol runs.
#[cfg(test)]
pub(super) async fn fork_local(
    daemon: &Arc<Daemon>,
    of_version: (CellId, u64, Option<u64>),
    into: (&Arc<crate::disks::ManagedDisk>, u64),
    asked: (Option<u64>, u64),
) -> Result<(CellId, PathBuf), CellError> {
    fork_local_with_fsync(daemon, of_version, into, asked, bucket_cell::layout::Fsync::Ordered)
        .await
}

/// Like [`fork_local`], setting the forked child's `fsync` durability level (board 16717).
pub(super) async fn fork_local_with_fsync(
    daemon: &Arc<Daemon>,
    (cell, version, tenant): (CellId, u64, Option<u64>),
    (disk, child_tenant): (&Arc<crate::disks::ManagedDisk>, u64),
    (token, capacity): (Option<u64>, u64),
    fsync: bucket_cell::layout::Fsync,
) -> Result<(CellId, PathBuf), CellError> {
    if tenant.unwrap_or(cell.tenant) != child_tenant {
        return Err(Errno::EACCES.into());
    }
    // The version first: refused, nothing is minted (a version of a bucket no root records,
    // `NotFound`, board 15163).
    let reader = daemon.versions.open(daemon, (cell, version), Some(child_tenant)).await?;
    validate_size(&reader, capacity).await?;
    let source_capacity = reader.info()?.capacity;
    let (path, child) = new_managed_cell(daemon, disk, child_tenant).await?;
    let held = hold_to_fork(daemon, &path).await?;
    let fresh = !exists(&path).await?;
    let forked = async {
        // What its child's guest will read, fetched as the fork is made, once its asking is found
        // sound (board 16958, review 1012).
        reader.prefetch_forks_prediction(child_tenant);
        // A fork failing by its cell, its host's disk full (hotbed review 500 #3138).
        fail::fail_point!("cladefsd::fork_kept", |_| Err(Errno::ENOSPC.into()));
        let opened = attached_detailed(daemon, &path, async |keeping| {
            let keeping = local_cell::upload::Options { fsync, ..keeping };
            let opening = Opening::keeping_on(
                daemon.host.clone(),
                keeping,
                cladefs_core::ArenaChoice::BypassCache,
            )
            .guest(false);
            reader.fork_local(&path, (child, token), opening).await
        })
        .await?;
        Ok::<_, CellError>((Arc::new(opened), source_capacity))
    }
    .await;
    drop(reader);
    let (forked, source_capacity) = match forked {
        Ok(forked) => forked,
        Err(err) => {
            // Its child, whose making may have begun as it opened (its opening failing after),
            // retired: no ID answered, none of it left to pin the version (hotbed review 701
            // #4352). Only one this call made: a directory there before it is another's.
            drop(held);
            if fresh {
                retire_failed_fork(daemon, child, path, &err).await;
            }
            return Err(err);
        }
    };
    // Sized as asked: a local commit, uploaded once its head is made (ForkCell's capacity, board
    // 16305: fork, resize and place one call).
    let sized = match capacity {
        0 => Ok(()),
        capacity => ensure_capacity(&forked, capacity, source_capacity).await,
    };
    if let Err(errno) = sized {
        release(forked).await;
        drop(held);
        log::warn!("cladefsd: sizing the fork {child} of version {version:x} of {cell}: {errno}");
        let err = CellError::from(errno);
        retire_failed_fork(daemon, child, path, &err).await;
        return Err(err);
    }
    // Closed behind, as a cell CreateCell makes is ([`create_minted`]): its head's making is left
    // to its next opening here (`local_cell` takings), which waits for the close. At the Fast WAL
    // level the close waits for its fork's protocol, its first state and its WAL's first append,
    // which ForkCell does not (board 16393: one zonal append).
    close_behind(daemon, forked);
    drop(held);
    Ok((child, path))
}

/// cladefs: lets `open_cell` go, and, if this was its last reference, closes it in a task of its
/// own, the daemon's drain waiting for it, the cell marked closing now, so that an opening of it
/// after waits for the close: for a call that answers before a cell it made is closed (board
/// 16393).
fn close_behind(daemon: &Daemon, open_cell: Arc<OpenCell>) {
    let Some(cell) = Arc::into_inner(open_cell) else { return };
    cell.mark_closing();
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        cell.close().await;
    }));
}

/// cladefs: deletes `child`, at `path`, the new cell of a ForkCell that failed after making it,
/// `failed` (board 16305; hotbed review 701 #4352, #4354): its directory here, and its head in the
/// bucket, as DeleteCell would, so that a call answered with no ID leaves no cell behind to pin the
/// version it forked. A child never made (the call failing before its directory was) is none to
/// delete.
pub(super) async fn retire_failed_fork(
    daemon: &Arc<Daemon>,
    child: CellId,
    path: PathBuf,
    failed: &CellError,
) {
    fail::fail_point!("cladefsd::retiring_fork");
    match cladefs_core::caller::finish_to_end(delete_result(daemon, path)).await.outcome {
        Ok(_) => {}
        Err(err) if err.errno == Errno::ENOENT => {}
        Err(err) => {
            log::warn!(
                "cladefsd: deleting the fork {child}, as its making failed ({failed}): {err}"
            );
        }
    }
}

/// Hydration owns the protection until its worker stops.
pub(super) async fn warm_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    tenant: Option<u64>,
) -> Result<bool, CellError> {
    let reader = daemon.versions.open(daemon, (cell, version), tenant).await?;
    bucket_cell::buggify::maybe_yield("cells::warm_version").await;
    Ok(reader.warm_base())
}

/// Moves a per-cell upload-interval override from `from` to `to` after a staged cell directory is
/// renamed into its canonical `DiskPool` path.
pub(super) fn move_upload_interval(daemon: &Daemon, from: &Path, to: &Path) {
    let mut intervals =
        daemon.upload_intervals.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(interval) = intervals.remove(&cell_dir_key(from)) {
        intervals.insert(cell_dir_key(to), interval);
    }
}

/// Removes any per-cell upload interval override recorded under `path` (e.g. when a staged cell
/// creation is discarded on error, review 342 #2049).
pub(super) fn remove_upload_interval(daemon: &Daemon, path: &Path) {
    daemon
        .upload_intervals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&cell_dir_key(path));
}

/// cladefs: forks the version `version` of `cell` on `daemon` directly into
/// `parent_dir/<CHILD_PADDED>`, returning the new ephemeral cell ID and its final path.
pub(super) async fn fork_ephemeral_of_version_in(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    parent_dir: PathBuf,
    tenant: Option<u64>,
) -> Result<(CellId, PathBuf), CellError> {
    let reader = daemon.versions.open(daemon, (cell, version), tenant).await?;
    let tenant = tenant.unwrap_or(cell.tenant);
    reader.prefetch_forks_prediction(tenant);
    reader.fork_ephemeral_in(&parent_dir, tenant).await.map_err(|err| {
        error_of(format_args!("forking {cell} ephemerally in {}", parent_dir.display()), err)
    })
}

/// cladefs: forks the version `version` of `cell` on `daemon` to `to`, an ephemeral cell kept on
/// this host alone (doc-25, TASK-698.3; `ForkCell`'s `ephemeral`).
#[cfg(test)]
pub(super) async fn fork_ephemeral_of_version(
    daemon: &Arc<Daemon>,
    cell: CellId,
    version: u64,
    to: PathBuf,
    tenant: Option<u64>,
) -> Result<CellId, Errno> {
    let _child = hold_to_fork(daemon, &to).await?;
    let reader =
        daemon.versions.open(daemon, (cell, version), tenant).await.map_err(|e| e.errno)?;
    let tenant = tenant.unwrap_or(cell.tenant);
    reader.prefetch_forks_prediction(tenant);
    reader.fork_ephemeral(&to, tenant).await.map_err(|err| {
        errno_of(format_args!("forking {cell} ephemerally to {}", to.display()), err)
    })
}

/// cladefs: `Ok` if `open_cell`, at a restore's `path` already on `daemon`, holds what the version
/// `version` of `cell` does ([`OpenCell::holds_what`], or its exact pure-grown `Kind::Disk` image
/// for a retried growing restore, review 421 #2619) and satisfies any nonzero requested `capacity`.
/// Authorizes cross-tenant restores via `tenant` before opening or recovering the version
/// (TASK-664, board 2770, review 417 #2590). Its future boxed, made in a frame of its own, as
/// [`open_cell_at`]'s (board 16360).
pub(super) fn at_version<'a>(
    daemon: &'a Arc<Daemon>,
    version: (CellId, u64),
    capacity: u64,
    tenant: Option<u64>,
    path: &'a Path,
    open_cell: &'a Arc<OpenCell>,
    read_only: bool,
) -> futures::future::BoxFuture<'a, Result<(), Errno>> {
    Box::pin(held_at_version(daemon, version, capacity, tenant, path, open_cell, read_only))
}

/// [`at_version`]'s check, unboxed.
async fn held_at_version(
    daemon: &Arc<Daemon>,
    (cell, version): (CellId, u64),
    capacity: u64,
    tenant: Option<u64>,
    path: &Path,
    open_cell: &Arc<OpenCell>,
    read_only: bool,
) -> Result<(), Errno> {
    // The snapshotted cell itself: its commits uploaded first, the version's among them, as a
    // version is local as it is made and uploaded behind.
    if open_cell.cell() == cell {
        cladefs_core::caller::until_gone(uploaded(open_cell))
            .await
            .ok_or(Errno::ECONNABORTED)??;
    }
    let reader =
        daemon.versions.open(daemon, (cell, version), tenant).await.map_err(|e| e.errno)?;
    let source_capacity = reader.info()?.capacity;
    let source_logical = logical_size(&reader).await?;
    let mut matches = open_cell.matches_version(&reader, true)?;
    // Review 421 #2619: retrying an identical growing restore after `blocks.resize(capacity)` +
    // `blocks.flush()` changed the `CLADEBLK` root must succeed when the destination's committed
    // `BlockDevice` image is an exact zero-extended growth of the snapshot's image (no guest
    // writes), while still rejecting any real write with `EEXIST`.
    let max_expected_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(source_capacity);
    if !matches
        && capacity > source_logical
        && capacity != source_capacity
        && open_cell.kind() == Some(Kind::Disk)
        && reader.kind() == Kind::Disk
        && open_cell.info().is_ok_and(|info| info.capacity <= max_expected_cap)
        && open_cell.root().is_ok_and(|root| root.starts_with(b"CLADEBLK"))
        && reader.root().is_ok_and(|root| root.starts_with(b"CLADEBLK"))
    {
        // Only allow the O(1) equal-`Ref` subtree shortcut if `open_cell` still holds every
        // extent in the version at the same length; otherwise force full leaf verification
        // so a raw `FREE` of an inherited extent is always caught (review 423 #2629).
        let prune_equal_refs = open_cell.matches_version(&reader, false)?;
        let src_cell = reader.clone();
        let dst_cell = Arc::clone(open_cell);
        let grown = blocking(move || {
            let src_dev = cladefs_fs::VersionDevice::new(src_cell, false).map_err(|err| {
                log::warn!("cladefsd: opening snapshot disk read-only for retry check: {err:#}");
                Errno::EIO
            })?;
            let src_blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(src_dev),
                block_device::Options { max_extent_blocks: 512 },
            )
            .map_err(|err| {
                log::warn!("cladefsd: reading snapshot block device for retry check: {err:#}");
                Errno::EIO
            })?;
            let dst_dev = cladefs_fs::OpenCellDevice::new(dst_cell, None).map_err(|err| {
                log::warn!("cladefsd: opening restored disk read-only for retry check: {err:#}");
                Errno::EIO
            })?;
            let dst_blocks = block_device::BlockDevice::open_read_only(
                extent_device::DeviceHolder::new(dst_dev),
                block_device::Options { max_extent_blocks: 512 },
            )
            .map_err(|err| {
                log::warn!("cladefsd: reading restored block device for retry check: {err:#}");
                Errno::EIO
            })?;
            let dst_size = dst_blocks.size().map_err(|err| {
                log::warn!("cladefsd: reading restored disk size for retry check: {err:#}");
                Errno::EIO
            })?;
            if dst_size > capacity {
                return Ok(false);
            }
            dst_blocks.is_grown_from(&src_blocks, prune_equal_refs).map_err(|err| {
                log::warn!("cladefsd: comparing grown disk image for retry check: {err:#}");
                Errno::EIO
            })
        })
        .await;
        matches = grown?;
    }
    drop(reader);
    if !matches {
        log::warn!(
            "cladefsd: refusing a restore of version {version} of {cell} into {}: written since, \
             it holds another state than the snapshot's",
            path.display()
        );
        return Err(Errno::EEXIST);
    }
    if capacity > 0 {
        if read_only {
            check_capacity_readonly(open_cell, capacity, source_capacity).await?;
        } else {
            ensure_capacity(open_cell, capacity, source_capacity).await?;
        }
    }
    Ok(())
}

/// cladefs: whether a fork that failed with `errno` may have failed by the cell it forks.
fn cell_at_fault(errno: Errno) -> bool {
    !matches!(errno, Errno::EEXIST | Errno::EACCES | Errno::EINVAL | Errno::ECONNABORTED)
}

/// Forks the cell at `from` to a new cell at `to` on `daemon`, and returns its cell.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn fork(
    daemon: &Arc<Daemon>,
    from: PathBuf,
    to: PathBuf,
    tenant: Option<u64>,
) -> Result<CellId, CellError> {
    fork_from_cell(daemon, &from, &to, tenant).await
}

/// cladefs: forks the cell at `from` to `to` on `daemon` as [`fork`] does.
#[cfg_attr(not(test), allow(dead_code))]
async fn fork_from_cell(
    daemon: &Arc<Daemon>,
    from: &Path,
    to: &Path,
    tenant: Option<u64>,
) -> Result<CellId, CellError> {
    let _child = hold_to_fork(daemon, to).await?;
    let key = cell_dir_key(from);
    // A new cell of `tenant`'s, or of the cell's tenant's (TASK-364).
    let from_cell =
        host_fs::blocking_async(|| local_cell::host_cell(from)).await.map_err(|_| Errno::ENOENT)?;
    let tenant = tenant.unwrap_or(from_cell.tenant);
    let was_kept = kept(daemon, &key).is_some();
    match fork_held(daemon, from, to, tenant, &key).await {
        Err(err) if was_kept && cell_at_fault(err.errno) => {
            fork_held(daemon, from, to, tenant, &key).await
        }
        forked => forked,
    }
}

/// cladefs: acquires the source cell at `from` (whose canonical key is `key`) for a live fork,
/// preferring a kept handle, then an active VM writer or open instance, else opening and keeping
/// it (shared by [`fork_held`] and [`fork_live_local_held`]).
async fn acquire_for_fork(
    daemon: &Arc<Daemon>,
    from: &Path,
    key: &Path,
) -> Result<Forked, CellError> {
    match kept(daemon, key) {
        Some(kept) => Ok(Forked { here: Here::kept(daemon, kept), live: false }),
        None => Ok(daemon
            .table
            .fork_cell(
                key,
                CLOSE_WAIT,
                |connection| async move {
                    let open_cell = connection.cell().ok_or(Errno::EBUSY)?.clone();
                    Ok(Ok(Forked { here: Here::of(daemon, open_cell, None), live: true }))
                },
                |hold| async move {
                    if let Some(open_cell) = daemon.table.instance(key) {
                        Ok(Ok(Forked { here: Here::of(daemon, open_cell, hold), live: true }))
                    } else if let Some(kept) = kept(daemon, key) {
                        // Opened by a restore that held it before.
                        Ok(Ok(Forked { here: Here::kept(daemon, kept), live: false }))
                    } else {
                        if let Some(hold) = &hold {
                            hold.wait_closed_async(CLOSE_WAIT).await?;
                        }
                        // Map actual source absence (missing directory or tombstoned `store`) to
                        // `ENOENT` under `hold` while preserving disk I/O and corrupt-description
                        // errors from `open_here_detailed` (review 897 #5268, review 902 #5310).
                        let desc_path = from.join("store");
                        let present = entry_exists(&desc_path).await?;
                        if !present {
                            return Ok(Err(Errno::ENOENT.into()));
                        }
                        let open_cell = match open_here_detailed(daemon, from).await {
                            Ok(open_cell) => open_cell,
                            Err(err) => return Ok(Err(err)),
                        };
                        // Hold let go of once kept.
                        let here = match hold {
                            Some(hold) => Here::kept(daemon, keep(daemon, &hold, open_cell)),
                            None => Here::of(daemon, Arc::new(open_cell), None),
                        };
                        Ok(Ok(Forked { here, live: false }))
                    }
                },
            )
            .await??),
    }
}

pub(super) async fn fork_live_local_with_fsync(
    daemon: &Arc<Daemon>,
    from: PathBuf,
    (disk, child_tenant): (&Arc<crate::disks::ManagedDisk>, u64),
    token: Option<u64>,
    fsync: bucket_cell::layout::Fsync,
) -> Result<(CellId, PathBuf), CellError> {
    let key = cell_dir_key(&from);
    let was_kept = kept(daemon, &key).is_some();
    match fork_live_local_held(daemon, &from, &key, (disk, child_tenant), token, fsync).await {
        Err(err) if was_kept && cell_at_fault(err.errno) => {
            fork_live_local_held(daemon, &from, &key, (disk, child_tenant), token, fsync).await
        }
        forked => forked,
    }
}

/// cladefs: [`fork_live_local`]'s attempt on one acquired parent handle.
async fn fork_live_local_held(
    daemon: &Arc<Daemon>,
    from: &Path,
    key: &Path,
    (disk, child_tenant): (&Arc<crate::disks::ManagedDisk>, u64),
    token: Option<u64>,
    fsync: bucket_cell::layout::Fsync,
) -> Result<(CellId, PathBuf), CellError> {
    let forking = acquire_for_fork(daemon, from, key).await?;
    let (held, live) = (forking.here.held().clone(), forking.live);
    let weak = Arc::downgrade(&held);
    let forked = async {
        cladefs_core::caller::until_gone(uploaded(&held)).await.ok_or(Errno::ECONNABORTED)??;
        fail::fail_point!("cladefsd::fork_uploaded", |_| Err(Errno::EIO.into()));
        if bucket_cell::buggify_fault!("cells::fork_uploaded_err", 0.10) {
            return Err(Errno::EIO.into());
        }
        held.open_cell.may_fork_into(child_tenant).map_err(|err| {
            error_of(format_args!("forking {} to tenant {child_tenant}", from.display()), err)
        })?;
        let (path, child) =
            new_managed_cell_in(held.open_cell.bucket(), disk, child_tenant).await?;
        let child_held = hold_to_fork(daemon, &path).await?;
        let fresh = !exists(&path).await?;
        let opened = attached_detailed(daemon, &path, async |keeping| {
            let keeping = local_cell::upload::Options { fsync, ..keeping };
            let opening = Opening::keeping_on(
                daemon.host.clone(),
                keeping,
                cladefs_core::ArenaChoice::BypassCache,
            )
            .guest(false);
            held.open_cell.fork_live_local(&path, (child, token), live, opening).await
        })
        .await;
        match opened {
            Ok(cladefs_core::open_cell::LiveForked::Local(opened)) => {
                close_behind(daemon, Arc::new(opened));
                drop(child_held);
                Ok::<_, CellError>((child, path))
            }
            Ok(cladefs_core::open_cell::LiveForked::Synced) => {
                drop(child_held);
                if let Some(token) = token
                    && let Err(err) = place(daemon, path.clone(), token).await
                {
                    if fresh {
                        retire_failed_fork(daemon, child, path, &err).await;
                    }
                    return Err(err);
                }
                if fsync == bucket_cell::layout::Fsync::Wal
                    && let Err(err) = set_fsync_wal(daemon, path.clone()).await
                {
                    if fresh {
                        retire_failed_fork(daemon, child, path, &err).await;
                    }
                    return Err(err);
                }
                Ok((child, path))
            }
            Err(err) => {
                drop(child_held);
                if fresh {
                    retire_failed_fork(daemon, child, path, &err).await;
                }
                Err(err)
            }
        }
    }
    .await;
    drop(held);
    // Drop `forking.here` instead of awaiting `finish_here_detailed`:
    // 1. If this fork was the last owner of the parent (e.g. a closed source cell opened on
    //    demand), awaiting parent close would stall `ForkCell` behind the child's background fork
    //    protocol + scratch drop via `pending_drops.held` (review 897 #5264).
    // 2. If the RPC caller disconnects right after `LiveForked::Local` succeeded, awaiting
    //    `finish_here_detailed` would turn `Ok((child, path))` into `Err(ECONNABORTED)` without
    //    retiring `child` (review 897 #5263).
    // `Here::drop` delegates any last-owner close (marking closing synchronously and retaining the
    // path `Hold` and `cleanup_work` until close finishes) to `release_held_behind`.
    drop(forking.here);
    if forked.as_ref().is_err_and(|err| cell_at_fault(err.errno)) {
        let_go_failed(daemon, key, weak).await;
    }
    forked
}

/// cladefs: forks the cell at `from` on `daemon`, whose key is `key`, to `to`.
#[cfg_attr(not(test), allow(dead_code))]
async fn fork_held(
    daemon: &Arc<Daemon>,
    from: &Path,
    to: &Path,
    tenant: u64,
    key: &Path,
) -> Result<CellId, CellError> {
    let forking = acquire_for_fork(daemon, from, key).await?;
    let (held, live) = (forking.here.held().clone(), forking.live);
    let weak = Arc::downgrade(&held);
    let to = to.to_owned();
    let forked = async {
        cladefs_core::caller::until_gone(uploaded(&held)).await.ok_or(Errno::ECONNABORTED)??;
        fail::fail_point!("cladefsd::fork_uploaded", |_| Err(Errno::EIO.into()));
        if bucket_cell::buggify_fault!("cells::fork_uploaded_err", 0.10) {
            return Err(Errno::EIO.into());
        }
        let forked = match live {
            true => held.open_cell.fork_quiescent(&to, tenant).await,
            false => held.open_cell.fork(&to, tenant).await,
        };
        let cell =
            forked.map_err(|err| error_of(format_args!("forking to {}", to.display()), err))?;
        // cladefs: the fork made, its reply lost: its caller takes it to have failed.
        fail::fail_point!("cladefsd::forked", |_| Err(Errno::EIO.into()));
        Ok::<_, CellError>(cell)
    }
    .await;
    // `forking.here` still holds a clone of `Arc<HeldCell>`, so dropping `held` never closes it;
    // `finish_here` then awaits close while connected or hands last-reference graceful close to a
    // tracked daemon task if the caller disconnected (board 14867, hotbed review 264 #1446).
    drop(held);
    let forked = finish_here_detailed(forking.here, forked).await;
    if forked.as_ref().is_err_and(|err| cell_at_fault(err.errno)) {
        let_go_failed(daemon, key, weak).await;
    }
    forked
}

/// Like [`with_cell`], preserving detailed [`CellError`] reasons for control API calls (board
/// 14314). Waits for a going connection's close upload/checkpoint via [`CLOSE_WAIT`] (aborting
/// promptly on caller disconnect via `until_gone`, board 16427) and uses any live non-going writer
/// directly.
async fn with_cell_detailed<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    work: impl AsyncFnOnce(&OpenCell) -> Result<T, CellError>,
) -> Result<T, CellError> {
    if let Some(open_cell) = open_by_connection(daemon, path) {
        let done = work(&open_cell).await;
        if let Err(aborted) = release_or_behind(daemon, open_cell).await {
            return Err(aborted.into());
        }
        return done;
    }
    let held = match daemon.table.writer_or_hold_async(&cell_dir_key(path), CLOSE_WAIT).await? {
        cladefs_core::cell_table::Holding::Writer(writer) => {
            let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
            let done = work(&open_cell).await;
            if let Err(aborted) = release_or_behind(daemon, open_cell).await {
                return Err(aborted.into());
            }
            return done;
        }
        cladefs_core::cell_table::Holding::Held(hold) => {
            close_kept_for_caller(daemon, hold).await?
        }
    };
    if let Some(open_cell) = held.instance() {
        let here = Here::of(daemon, open_cell, Some(held));
        let done = work(&here.held().open_cell).await;
        return finish_here_detailed(here, done).await;
    }
    held.wait_closed_async(CLOSE_WAIT).await?;
    let here = Here::open_detailed(daemon, path, held).await?;
    let done = work(&here.held().open_cell).await;
    finish_here_detailed(here, done).await
}

/// cladefs: awaits `work` with the cell at `path` on `daemon`.
async fn with_cell<T>(
    daemon: &Arc<Daemon>,
    path: &Path,
    work: impl AsyncFnOnce(&OpenCell) -> Result<T, Errno>,
) -> Result<T, Errno> {
    with_cell_detailed(daemon, path, async |open_cell| {
        work(open_cell).await.map_err(CellError::from)
    })
    .await
    .map_err(|err| err.errno)
}

/// cladefs: makes a version of the cell at `path` on `daemon` ([`OpenCell::make_version`]).
pub(super) async fn make_version(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    keep_last: Option<u32>,
) -> Result<u64, CellError> {
    with_cell_detailed(daemon, &path, async |open_cell| {
        let made = open_cell.make_version(keep_last).await;
        made.map_err(|err| error_of(format_args!("making a version of {}", path.display()), err))
    })
    .await
}

/// cladefs: the versions of the cell at `path` on `daemon` ([`OpenCell::versions`]).
pub(super) async fn versions(
    daemon: &Arc<Daemon>,
    path: PathBuf,
) -> Result<Vec<cladefs_core::VersionInfo>, Errno> {
    with_cell(daemon, &path, async |open_cell| Ok(open_cell.versions())).await
}

/// cladefs: the uploaded versions of `cell` read directly from its head in `daemon`'s bucket when
/// this host holds no local copy (board 17336): strictly read-only — takes no placement, fences no
/// writer, and creates no local directory. Returns `ENOENT` if the cell has no live branch in the
/// bucket (missing, deleted, or an unfinished fork) and `EACCES` if the cell or its tenant is
/// shredded/forgotten.
pub(super) async fn bucket_versions(
    daemon: &Arc<Daemon>,
    cell: CellId,
) -> Result<Vec<cladefs_core::VersionInfo>, CellError> {
    if cladefs_core::bucket::is_forgotten_on(&daemon.host, cell) {
        return Err(Errno::EACCES.into());
    }
    let read = read_trusted(daemon, cell).await?;
    let found = read_head(&read)?;
    let Some(head) = found.filter(|head| !head.deleted() && head.forking().is_none()) else {
        return Err(Errno::ENOENT.into());
    };
    if head.shredded {
        return Err(Errno::EACCES.into());
    }
    Ok(head
        .versions
        .into_iter()
        .map(|version| cladefs_core::VersionInfo {
            id: version.id,
            uploaded: true,
            shared: version.shared,
        })
        .collect())
}

/// cladefs: drops the versions `ids` of the cell at `path` on `daemon`.
pub(super) async fn drop_versions(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    ids: BTreeSet<u64>,
) -> Result<(), CellError> {
    with_cell_detailed(daemon, &path, async |open_cell| {
        let dropped = open_cell.drop_versions(&ids).await;
        dropped
            .map_err(|err| error_of(format_args!("dropping versions of {}", path.display()), err))
    })
    .await
}

/// cladefs: shares the version `id` of the cell at `path` on `daemon`, or no longer.
pub(super) async fn share_version(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    id: u64,
    shared: bool,
) -> Result<(), CellError> {
    with_cell_detailed(daemon, &path, async |open_cell| {
        let shared = open_cell.share_version(id, shared).await;
        shared.map_err(|err| {
            error_of(format_args!("sharing version {id} of {}", path.display()), err)
        })
    })
    .await
}

async fn uploaded_and_detach<S>(open_cell: &Arc<S>) -> Result<(), Errno>
where
    S: Borrow<OpenCell> + Send + Sync + 'static,
{
    uploaded(open_cell).await?;
    (**open_cell).borrow().detach_wal_if_caught_up().await
}

/// Waits until every commit of the cell at `path` on `daemon` is in the daemon's bucket.
pub(super) async fn sync(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    if let Some(open_cell) = open_by_connection(daemon, &path) {
        let synced = cladefs_core::caller::until_gone(uploaded_and_detach(&open_cell))
            .await
            // Channel loss is returned as a connection failure.
            .unwrap_or(Err(Errno::ECONNABORTED));
        if let Err(err) = release_or_behind(daemon, open_cell).await {
            return Err(err);
        }
        return synced;
    }
    // `cladefsd.proto` lines 50–52 promises that an abandoned `SyncCell` continues uploading
    // durable local commits to object storage. Move path-hold acquisition, held-instance sync, and
    // closed-cell open+upload+close into one drain-tracked daemon task under `finish_to_end`, while
    // the RPC awaits `until_gone(syncing)` so disconnecting at any stage (including while waiting
    // on `hold`) frees `calls_work` without abandoning the WAL (board 14867, hotbed review 264
    // #1444/#1447, review 266 #1451).
    let daemon_bg = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    let syncing = daemon.spawn(cladefs_core::caller::finish_to_end(async move {
        let _cleanup = cleanup;
        let held =
            match daemon_bg.table.writer_or_hold_async(&cell_dir_key(&path), CLOSE_WAIT).await? {
                cladefs_core::cell_table::Holding::Writer(writer) => {
                    let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
                    let synced = uploaded_and_detach(&open_cell).await;
                    if let Err(err) = release_or_behind(&daemon_bg, open_cell).await {
                        return Err(err);
                    }
                    return synced;
                }
                cladefs_core::cell_table::Holding::Held(hold) => {
                    close_kept_for_caller(&daemon_bg, hold).await?
                }
            };
        // A cell its connection let go of may live on a while, its last reference dropped on a
        // blocking thread: synced as it is, under the hold, never opened a second time beside it,
        // which this process's claim on its directory refuses (TASK-648).
        if let Some(open_cell) = held.instance() {
            let here = Here::of(&daemon_bg, open_cell, Some(held));
            let synced = uploaded(here.held()).await;
            let closed = here.close_checked().await;
            return synced.and(closed);
        }
        // If a prior writer dropped its hold while its last `Arc<OpenCell>` was already finishing
        // `OpenCell::close` in the background (`Open::Closing`), wait until `on_close` releases
        // the directory claim rather than racing `local_cell::closed_on`'s 10 s `CLOSING_WAIT`
        // (board 16200).
        held.wait_closed_async(CLOSE_WAIT).await?;
        let here = Here::open(&daemon_bg, &path, held).await?;
        let synced = uploaded(here.held()).await;
        let closed = here.close_checked().await;
        synced.and(closed)
    }));
    match cladefs_core::caller::until_gone(syncing).await {
        Some(Ok(synced)) => synced,
        Some(Err(err)) => {
            log::error!("cladefsd: syncing a cell: {err}");
            Err(Errno::EIO)
        }
        None => Err(Errno::ECONNABORTED),
    }
}

/// cladefs: uploads, in the background, the commits of `cell`, made on `daemon`'s host, which its
/// last opening here left as it closed before its head was made, made since with no opening of it
/// (board 16305, `local_cell`'s takings): as [`sync`] does, the drain waiting for it. Tried again
/// on any failure that may pass, the drain waiting still, so that a drain that ends well leaves no
/// commit of the cell here alone (hotbed review 701 #4348, review 704 #4368): not once its
/// directory is gone here (deleted), nor once the bucket refuses for good what this host may upload
/// no more ([`unuploadable`]: review 707 #4401, #4402).
pub(super) fn sync_unuploaded(daemon: &Arc<Daemon>, cell: CellId) {
    let Some(pool) = daemon.disk_pool().cloned() else {
        log::warn!("cladefsd: cell {cell}'s commits left not uploaded: no disks to find it on");
        return;
    };
    let syncing = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        let mut pause = UNUPLOADED_RETRY_FIRST;
        loop {
            let errno = match managed_cell_dir(&pool, cell).await {
                Ok(path) => match sync(&syncing, path).await {
                    Ok(()) => return,
                    Err(errno) if unuploadable(&syncing, cell, errno).await => {
                        log::warn!("cladefsd: cell {cell}'s commits left here: {errno}");
                        return;
                    }
                    Err(errno) => errno,
                },
                // Deleted here since: its commits with it.
                Err(Errno::ENOENT) => return,
                Err(errno) => errno,
            };
            log::warn!(
                "cladefsd: uploading cell {cell}'s commits, its head made: {errno}; again in \
                 {pause:?}"
            );
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
        }
    }));
}

/// Whether `errno`, what a sync of `cell` on `daemon` failed with, says its commits are this host's
/// to upload no more, whatever passes: its head another writer's or ended (`EROFS`: fenced or
/// deleted, a fork given up; `ESTALE`); or, of `EACCES`, which a KMS out of reach answers too, its
/// head shredded or ended, as the bucket says. Not no head of it (`ENOENT`): a cell whose making
/// failed before its head was created holds commits told done here alone, which the drain must not
/// say are safe (hotbed review 710 #4409; their making tried again: review 707 #4401's task).
async fn unuploadable(daemon: &Arc<Daemon>, cell: CellId, errno: Errno) -> bool {
    match errno {
        Errno::EROFS | Errno::ESTALE => true,
        Errno::EACCES => {
            // No bucket, or a head not read, is no answer: tried again.
            let Ok(bucket) = daemon_bucket_on(daemon) else { return false };
            match bucket_cell::head::get(&*bucket, cell).await {
                Ok(head) => head.is_some_and(|head| head.shredded || head.deleted()),
                // An inconclusive check keeps the work pending for retry.
                Err(_) => false,
            }
        }
        _ => false,
    }
}

/// How long [`sync_unuploaded`] waits before trying a failed upload again, at first, and at most.
const UNUPLOADED_RETRY_FIRST: std::time::Duration = std::time::Duration::from_millis(100);
const UNUPLOADED_RETRY_MOST: std::time::Duration = std::time::Duration::from_secs(10);

/// Result of deleting or dropping a cell on the daemon, preserving whether the local cell
/// directory was already unlinked even when a subsequent parent-directory sync failed (hotbed
/// review 405 #2474, review 406 #2483).
pub(super) struct DeleteResult {
    pub(super) outcome: Result<cladefs_core::host_cell::DeleteOutcome, CellError>,
    pub(super) local_removed: bool,
}

/// Deletes the cell at `path` on `daemon`, or the fork whose handle it is, and its branch in its
/// bucket ([`OpenCell::delete`], [`bucket_of`]): `EBUSY` while a connection has it open.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn delete(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    match delete_result(daemon, path).await.outcome.map_err(|err| err.errno)? {
        cladefs_core::host_cell::DeleteOutcome::Deleted => Ok(()),
        cladefs_core::host_cell::DeleteOutcome::LocalRemovedMissingMetadata => Err(Errno::ENOENT),
    }
}

/// Like [`delete`], returning [`DeleteResult`] so callers can clear managed disk-pool indices
/// whenever the local directory was actually removed, including when a trailing parent sync
/// failed after `rmdir` (hotbed review 405 #2474, review 406 #2483). Bucket resolution runs AFTER
/// `hold_alone` / locking the cell directory so concurrent path replacement cannot target the
/// wrong bucket (review 862 finding 5056).
pub(super) async fn delete_result(daemon: &Arc<Daemon>, path: PathBuf) -> DeleteResult {
    delete_alone(daemon, path, true).await
}

/// The bucket the cell at `path`, or the fork whose handle it is, keeps its branch in (loading
/// the target bucket's `formats` gate asynchronously so simulated deletes never write above the
/// bucket gate; review 290 finding 1672).
pub(super) async fn bucket_of(
    daemon: &Arc<Daemon>,
    path: &Path,
) -> Result<Arc<bucket_cell::object_bucket::RoutedBucket>, Errno> {
    match cladefs_core::host_cell::bucket_at_loaded_on(&daemon.host, path).await {
        Ok(Some(bucket)) => Ok(bucket),
        Ok(None) => daemon_bucket_on(daemon),
        Err(err) => {
            log::warn!("cladefsd: the bucket of {}: {err:#}", path.display());
            Err(cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO))
        }
    }
}

/// cladefs: deletes this host's kept cell at `path` on `daemon`, leaving its branch in the bucket.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn drop_here(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    drop_here_result(daemon, path).await.outcome.map(|_| ()).map_err(|err| err.errno)
}

/// Like [`drop_here`], returning [`DeleteResult`] so callers can clear managed disk-pool indices
/// whenever the local directory was actually removed, including when a trailing parent sync
/// failed after `rmdir` (hotbed review 406 #2483).
pub(super) async fn drop_here_result(daemon: &Arc<Daemon>, path: PathBuf) -> DeleteResult {
    delete_alone(daemon, path, false).await
}

/// Peeks the ephemeral `CellId` of `path` (from `store`, or from `store.deleted` when resuming an
/// interrupted ephemeral deletion), returning `Ok(None)` if absent or non-ephemeral. Used to
/// acquire `migration::target::taking(child)` before `hold_alone(path)` without inverting lock
/// order (review 331 #1953/#1957, review 337 #2005/#2006).
pub(super) async fn peek_ephemeral_child(path: &Path) -> Result<Option<CellId>, Errno> {
    let peek = path.to_owned();
    blocking(move || {
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        match local_cell::host_ephemeral(&peek) {
            Ok(true) => match local_cell::host_cell(&peek) {
                Ok(cell) => Ok(Some(cell)),
                Err(err) if not_found(&err) => match local_cell::host_deleted_ephemeral_cell(&peek)
                {
                    Ok(found) => Ok(found.map(|(cell, _)| cell)),
                    Err(err) => {
                        log::warn!(
                            "cladefsd: reading {} deleted description: {err:#}",
                            peek.display()
                        );
                        Err(Errno::EIO)
                    }
                },
                Err(err) => {
                    log::warn!("cladefsd: reading {} cell id: {err:#}", peek.display());
                    Err(Errno::EIO)
                }
            },
            Ok(false) => Ok(None),
            Err(err) if not_found(&err) => match local_cell::host_deleted_ephemeral_cell(&peek) {
                Ok(found) => Ok(found.map(|(cell, _)| cell)),
                Err(err) => {
                    log::warn!("cladefsd: reading {} deleted description: {err:#}", peek.display());
                    Err(Errno::EIO)
                }
            },
            Err(err) => {
                log::warn!("cladefsd: reading {} description: {err:#}", peek.display());
                Err(Errno::EIO)
            }
        }
    })
    .await
}

/// Durability state of an in-flight background unborn deletion tracked in
/// `Daemon::pending_unborn_deletes` (review 862 finding 5053).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PendingDeleteDurability {
    /// `store -> store.deleted` may have succeeded, but the post-rename directory sync has not yet
    /// succeeded; a repeated `DeleteCell` must NOT return `Ok(Deleted)` yet.
    Syncing,
    /// `delete.bucket` and `store -> store.deleted` are durably synced on disk; a repeated
    /// `DeleteCell` may safely return `Ok(Deleted)`.
    Durable,
}

/// Entry tracked in `Daemon::pending_unborn_deletes`, bound to the original directory's
/// `(dev, ino)` so a delayed cleanup worker can never fast-acknowledge or clobber a replacement
/// directory created at the same canonical path (review 866 finding 5095).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingUnbornDelete {
    pub(super) orig_inode: (u64, u64),
    pub(super) durability: PendingDeleteDurability,
}

struct PendingDeleteGuard {
    daemon: Arc<Daemon>,
    key: PathBuf,
    orig_inode: (u64, u64),
    /// Keeps the original tombstoned directory's `(dev, ino)` pinned in the kernel against OS
    /// inode reuse for the entire lifetime of this map entry (review 869 finding 5101).
    _pinned: Option<local_cell::PinnedDir>,
}

impl PendingDeleteGuard {
    fn register_syncing(
        daemon: &Arc<Daemon>,
        key: &Path,
        orig_inode: (u64, u64),
        pinned: Option<local_cell::PinnedDir>,
    ) -> Self {
        daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key.to_owned(),
                PendingUnbornDelete { orig_inode, durability: PendingDeleteDurability::Syncing },
            );
        Self { daemon: Arc::clone(daemon), key: key.to_owned(), orig_inode, _pinned: pinned }
    }

    fn register_durable(
        daemon: &Arc<Daemon>,
        key: &Path,
        orig_inode: (u64, u64),
        pinned: local_cell::PinnedDir,
    ) -> Self {
        daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key.to_owned(),
                PendingUnbornDelete { orig_inode, durability: PendingDeleteDurability::Durable },
            );
        Self { daemon: Arc::clone(daemon), key: key.to_owned(), orig_inode, _pinned: Some(pinned) }
    }

    fn attach_pinned(&mut self, pinned: local_cell::PinnedDir) {
        self._pinned = Some(pinned);
    }

    fn mark_durable(&self) {
        let mut pending = self
            .daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = pending.get_mut(&self.key)
            && entry.orig_inode == self.orig_inode
        {
            entry.durability = PendingDeleteDurability::Durable;
        }
    }
}

impl Drop for PendingDeleteGuard {
    fn drop(&mut self) {
        let mut pending = self
            .daemon
            .pending_unborn_deletes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.get(&self.key).is_some_and(|entry| entry.orig_inode == self.orig_inode) {
            pending.remove(&self.key);
        }
    }
}

enum UnbornDelete<G> {
    Handled,
    NotUnborn(G),
}

enum CleanupStep {
    Removed,
    GoneOrReplaced,
    Retry,
}

fn finish_removed_cell_bookkeeping(daemon: &Daemon, path: &Path, cell: CellId) {
    if let Some(pool) = daemon.disk_pool() {
        pool.forget_cell(cell);
    }
    daemon
        .upload_intervals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&cell_dir_key(path));
}

/// Removes an already-locked `TombstonedDir` and, if that first attempt encounters a retryable
/// local error, retries via [`remove_tombstoned_dir_with_retry`]. Clears pool and upload-interval
/// bookkeeping ONLY when our original `(orig_inode)` directory was actually removed, NEVER on
/// inode mismatch (review 862 finding 5064).
async fn remove_locked_or_retry(
    daemon: &Arc<Daemon>,
    tombstoned: local_cell::TombstonedDir,
    path: &Path,
    orig_inode: (u64, u64),
    cell: CellId,
) {
    let host = daemon.host.clone();
    let p = path.to_owned();
    let first = blocking(move || {
        if tombstoned.dir_id() != orig_inode {
            return Ok(CleanupStep::GoneOrReplaced);
        }
        let removed =
            tombstoned.remove(host.local(), local_cell::ExpectedTombstone::BucketCell(cell));
        let local_removed =
            removed.is_ok() || removed.as_ref().is_err_and(local_cell::local_removed_despite_error);
        if local_removed {
            cladefs_core::host_cell::forget_removed_cell_on(&host, &p, cell);
            return Ok(CleanupStep::Removed);
        }
        if let Err(err) = removed {
            log::warn!(
                "cladefsd: removing tombstoned dir {} for cell {cell}: {err:#}",
                p.display()
            );
        }
        Ok(CleanupStep::Retry)
    })
    .await;
    match first {
        Ok(CleanupStep::Removed) => finish_removed_cell_bookkeeping(daemon, path, cell),
        Ok(CleanupStep::GoneOrReplaced) => {}
        // An inconclusive check keeps the work pending for retry.
        Ok(CleanupStep::Retry) | Err(_) => {
            remove_tombstoned_dir_with_retry(daemon, path, orig_inode, cell).await;
        }
    }
}

/// Retries inode-verified local removal of a tombstoned directory carrying
/// `ExpectedTombstone::BucketCell(cell)` until removal succeeds or the original `(orig_inode)`
/// directory is confirmed gone/replaced (review 859 findings 5025, 5031, review 862 finding 5064).
/// Clears `pool` and `upload_intervals` ONLY when our directory was actually removed, never when
/// an inode mismatch shows a replacement cell already occupies `path`.
async fn remove_tombstoned_dir_with_retry(
    daemon: &Arc<Daemon>,
    path: &Path,
    orig_inode: (u64, u64),
    cell: CellId,
) {
    let mut pause = UNUPLOADED_RETRY_FIRST;
    loop {
        let host = daemon.host.clone();
        let p = path.to_owned();
        let step = blocking(move || {
            let tombstoned = match local_cell::TombstonedDir::lock_on(host.local(), &p) {
                Ok(Some(t)) => t,
                Ok(None) => return Ok(CleanupStep::GoneOrReplaced),
                Err(err) => {
                    // Stop cleanly if the original directory was already removed or replaced by a
                    // fresh directory with a different inode (review 859 finding 5025).
                    match local_cell::host_dir_inode(&p) {
                        Ok(None) => return Ok(CleanupStep::GoneOrReplaced),
                        Ok(Some(cur)) if cur != orig_inode => {
                            return Ok(CleanupStep::GoneOrReplaced);
                        }
                        _ => {}
                    }
                    log::warn!(
                        "cladefsd: locking tombstoned dir {} for cell {cell}: {err:#}",
                        p.display()
                    );
                    return Ok(CleanupStep::Retry);
                }
            };
            if tombstoned.dir_id() != orig_inode {
                return Ok(CleanupStep::GoneOrReplaced);
            }
            let removed =
                tombstoned.remove(host.local(), local_cell::ExpectedTombstone::BucketCell(cell));
            let local_removed = removed.is_ok()
                || removed.as_ref().is_err_and(local_cell::local_removed_despite_error);
            if local_removed {
                cladefs_core::host_cell::forget_removed_cell_on(&host, &p, cell);
                return Ok(CleanupStep::Removed);
            }
            if let Err(err) = removed {
                log::warn!(
                    "cladefsd: removing tombstoned dir {} for cell {cell}: {err:#}",
                    p.display()
                );
            }
            Ok(CleanupStep::Retry)
        })
        .await;
        match step {
            Ok(CleanupStep::Removed) => {
                finish_removed_cell_bookkeeping(daemon, path, cell);
                return;
            }
            Ok(CleanupStep::GoneOrReplaced) => return,
            // An inconclusive check keeps the work pending for retry.
            Ok(CleanupStep::Retry) | Err(_) => {}
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
    }
}

/// Validates that `intent` matches a bucket-backed `store.deleted` description's
/// `(cell, token, bucket)` (review 862 finding 5054, review 866 finding 5093). When
/// `store.deleted` has no explicit token or bucket (`None`), `intent` preserves the effective
/// host token and default bucket URL captured at `DeleteCell` time (findings 5021, 5056).
fn intent_matches_deleted(
    intent: &local_cell::DeleteBucketIntent,
    cell: CellId,
    deleted_token: Option<u64>,
    deleted_bucket: Option<&str>,
) -> bool {
    intent.cell == cell
        && deleted_token.is_none_or(|t| intent.token == t)
        && deleted_bucket.is_none_or(|b| intent.bucket.as_deref() == Some(b))
}

enum LockedTombstoneCheck {
    /// Directory matches `orig_inode`, holds matching `store.deleted` + `delete.bucket`, and is
    /// exclusively locked for syncing or remote bucket deletion.
    LiveTombstone(local_cell::TombstonedDir),
    /// Directory matches `orig_inode` and holds matching `delete.bucket` after `store.deleted` was
    /// already unlinked (post-`FINAL` cleanup state; review 862 finding 5058).
    PostFinalCleanup(local_cell::TombstonedDir),
    /// Directory is gone or replaced by a different inode.
    GoneOrReplaced,
    /// Directory exists on `orig_inode` but `store.deleted` / `delete.bucket` disagree.
    Mismatched,
    /// Transient lock contention or local I/O error; caller must sleep and retry without mutating
    /// remote bucket state.
    RetryableError,
}

/// Exclusively locks `path` as a [`local_cell::TombstonedDir`] and validates `(orig_inode,
/// deleted_kind, delete.bucket)` coherently before syncing or issuing any remote bucket deletion
/// (review 862 findings 5054, 5066).
async fn lock_and_verify_tombstoned_intent(
    host: &Arc<cladefs_core::Host>,
    path: &Path,
    orig_inode: (u64, u64),
    intent: &local_cell::DeleteBucketIntent,
) -> LockedTombstoneCheck {
    let host = Arc::clone(host);
    let p = path.to_owned();
    let expected = intent.clone();
    blocking(move || {
        let tomb = match local_cell::TombstonedDir::lock_on(host.local(), &p) {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(LockedTombstoneCheck::GoneOrReplaced),
            Err(err) => {
                match local_cell::host_dir_inode(&p) {
                    Ok(None) => return Ok(LockedTombstoneCheck::GoneOrReplaced),
                    Ok(Some(cur)) if cur != orig_inode => {
                        return Ok(LockedTombstoneCheck::GoneOrReplaced);
                    }
                    _ => {}
                }
                log::warn!(
                    "cladefsd: locking tombstoned dir {} for cell {}: {err:#}",
                    p.display(),
                    expected.cell
                );
                return Ok(LockedTombstoneCheck::RetryableError);
            }
        };
        if tomb.dir_id() != orig_inode {
            return Ok(LockedTombstoneCheck::GoneOrReplaced);
        }
        let kind = match tomb.deleted_kind() {
            Ok(kind) => kind,
            Err(err) => {
                log::warn!(
                    "cladefsd: reading store.deleted in {} for cell {}: {err:#}",
                    p.display(),
                    expected.cell
                );
                return Ok(LockedTombstoneCheck::RetryableError);
            }
        };
        let on_disk_intent = match tomb.delete_bucket_intent() {
            Ok(intent) => intent,
            Err(err) => {
                log::warn!(
                    "cladefsd: reading delete.bucket in {} for cell {}: {err:#}",
                    p.display(),
                    expected.cell
                );
                return Ok(LockedTombstoneCheck::RetryableError);
            }
        };
        match (kind, on_disk_intent) {
            (
                local_cell::DeletedKind::Bucket { cell, token, version: None, bucket },
                Some(found),
            ) if found == expected
                && intent_matches_deleted(&found, cell, token, bucket.as_deref()) =>
            {
                Ok(LockedTombstoneCheck::LiveTombstone(tomb))
            }
            (local_cell::DeletedKind::None, Some(found)) if found == expected => {
                Ok(LockedTombstoneCheck::PostFinalCleanup(tomb))
            }
            (kind, found) => {
                log::error!(
                    "cladefsd: refusing bucket deletion for {} (expected intent {expected:?}, \
                     found deleted_kind={kind:?}, delete.bucket={found:?})",
                    p.display()
                );
                Ok(LockedTombstoneCheck::Mismatched)
            }
        }
    })
    .await
    // Blocking pool failure treated as retryable so no remote bucket mutation proceeds.
    .unwrap_or(LockedTombstoneCheck::RetryableError)
}

/// cladefs: of the cell at `path` on `daemon`, deleted in its bucket if `delete_bucket` and the
/// cell is one made here whose head's making was not done as its last opening here closed (board
/// 16305, doc-33: DeleteCell of a cell with no head yet is local):
/// 1. Transfers `guards` (`Hold`, migration/promotion guards) into a `cleanup_work`-tracked
///    non-cancellable task BEFORE any cancellable await so dropping the RPC future cannot strand
///    `GivenUpUnborn`, `PendingDeleteGuard`, or an in-flight rename (review 859 finding 5023).
/// 2. Acquires an exclusive descriptor-bound [`local_cell::LockedLiveDir`] lock (`flock` +
///    `Host::dirs` + descriptor `store` read; review 862 finding 5055), propagating non-`NotFound`
///    errors rather than falling through to ordinary deletion (review 859 finding 5022).
/// 3. Atomically validates `delete_token` against unborn/raising tokens (`ESTALE` before mutating
///    disk; board 16431), resolves the effective target bucket + URL under the lock (review 862
///    finding 5056), registers `PendingDeleteGuard` in `Syncing` state (finding 5053), and commits
///    `delete.bucket` + `store -> store.deleted` + `fsync` on the locked descriptor (findings
///    5052, 5055, 5067).
/// 4. On `FailedBeforeRename`: restores `GivenUpUnborn` and returns `EIO`. On
///    `SyncFailedAfterRename`: keeps `PendingDeleteGuard` in `Syncing` (so repeated `DeleteCell`
///    gets `EIO`, never premature `Ok`; finding 5053), retries `TombstonedDir::sync_dir` + bucket
///    delete + cleanup in the background, and aborts immediately if the original inode disappears
///    (finding 5066). On `Committed`: marks `PendingDeleteGuard` `Durable`, returns `Handled`, and
///    finishes validated locked `delete_as_made` + local cleanup with retries (findings 5054,
///    5058, 5064, 5066).
async fn unborn_ended_behind<G: Send + 'static>(
    daemon: &Arc<Daemon>,
    path: &Path,
    key: &Path,
    delete_bucket: bool,
    guards: G,
) -> Result<UnbornDelete<G>, CellError> {
    if !delete_bucket {
        return Ok(UnbornDelete::NotUnborn(guards));
    }
    let daemon_bg = Arc::clone(daemon);
    let path_bg = path.to_owned();
    let key_bg = key.to_owned();
    let cleanup = daemon.cleanup_work.track();
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<UnbornDelete<G>, CellError>>();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        let host_lock = daemon_bg.host.clone();
        let path_lock = path_bg.clone();
        let locked_res = blocking(move || {
            local_cell::LockedLiveDir::lock_on(host_lock.local(), &path_lock).map_err(|err| {
                if err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock)
                }) {
                    Errno::EBUSY
                } else {
                    log::warn!(
                        "cladefsd: locking live metadata of {}: {err:#}",
                        path_lock.display()
                    );
                    Errno::EIO
                }
            })
        })
        .await;
        let locked = match locked_res {
            Ok(Some(locked)) => locked,
            Ok(None) => {
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(UnbornDelete::NotUnborn(guards)));
                return;
            }
            Err(errno) => {
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(errno)));
                return;
            }
        };
        let meta = locked.meta().clone();
        let orig_inode = locked.dir_id();
        if meta.version.is_some() {
            drop(locked);
            // A closed channel means the receiver has gone.
            let _ = tx.send(Ok(UnbornDelete::NotUnborn(guards)));
            return;
        }
        let delete_token = match meta.token {
            Some(token) => token,
            None => match cladefs_core::host_cell::keeping_on(&daemon_bg.host) {
                Ok(keeping) => keeping.token,
                Err(err) => {
                    drop(locked);
                    // A closed channel means the receiver has gone.
                    let _ = tx.send(Err(error_of(
                        format_args!("deleting {}", path_bg.display()),
                        err.into(),
                    )));
                    return;
                }
            },
        };
        let cell = meta.cell;
        // Board 16431: atomically check `delete_token` against any unborn or raising token and
        // claim the unborn entry BEFORE writing `delete.bucket` or `store.deleted`.
        let given_up = match daemon_bg.host.local().take_unborn_for_delete(
            cell,
            meta.bucket.as_deref(),
            delete_token,
        ) {
            Ok(Some(given_up)) => given_up,
            Ok(None) => {
                drop(locked);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(UnbornDelete::NotUnborn(guards)));
                return;
            }
            Err(()) => {
                drop(locked);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(Errno::ESTALE.into()));
                return;
            }
        };

        // Resolve the effective bucket and its URL AFTER acquiring the exclusive directory lock so
        // concurrent path replacement or default-bucket reconfiguration on restart can never aim
        // deletion at the wrong bucket (review 862 finding 5056).
        let resolved_bucket: Result<
            (Arc<bucket_cell::object_bucket::RoutedBucket>, Option<String>),
            CellError,
        > = match meta.bucket.as_deref() {
            Some(url) => cladefs_core::host_cell::bucket_loaded_on(&daemon_bg.host, url)
                .await
                .map(|b| (b, Some(url.to_owned())))
                .map_err(|err| {
                    log::warn!("cladefsd: the bucket of {}: {err:#}", path_bg.display());
                    CellError::from(cladefs_core::Error::new(err).errno().unwrap_or(Errno::EIO))
                }),
            None => daemon_bucket_on(&daemon_bg)
                .map(|b| (b, cladefs_core::host_cell::host_bucket_url_on(&daemon_bg.host)))
                .map_err(CellError::from),
        };
        let (bucket, effective_bucket_url) = match resolved_bucket {
            Ok(pair) => pair,
            Err(err) => {
                given_up.restore(daemon_bg.host.local());
                drop(locked);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(err));
                return;
            }
        };

        let mut pending_guard =
            PendingDeleteGuard::register_syncing(&daemon_bg, &key_bg, orig_inode, None);
        let intent = local_cell::DeleteBucketIntent {
            cell,
            token: delete_token,
            bucket: effective_bucket_url,
        };
        let intent_commit = intent.clone();
        let commit_outcome =
            blocking(move || Ok(locked.commit_delete_bucket_intent(&intent_commit))).await;
        let need_sync_retry = match commit_outcome {
            Ok(local_cell::CommitDeleteOutcome::Committed(pinned)) => {
                pending_guard.attach_pinned(pinned);
                pending_guard.mark_durable();
                daemon_bg
                    .upload_intervals
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key_bg);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Ok(UnbornDelete::Handled));
                false
            }
            Ok(local_cell::CommitDeleteOutcome::FailedBeforeRename(err)) => {
                given_up.restore(daemon_bg.host.local());
                log::warn!("cladefsd: committing tombstone for unborn cell {cell}: {err}");
                let errno = if err.kind() == std::io::ErrorKind::WouldBlock {
                    Errno::EBUSY
                } else {
                    Errno::EIO
                };
                drop(pending_guard);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(errno)));
                return;
            }
            Ok(local_cell::CommitDeleteOutcome::SyncFailedAfterRename(err, pinned)) => {
                // `store -> store.deleted` already happened on disk: NEVER restore `given_up`
                // (which would split disk tombstone vs live taking; review 859 finding 5024).
                // Keep `pending_guard` pinned in `Syncing` so repeated `DeleteCell` gets `EIO`
                // until `sync_dir` actually succeeds (review 862 finding 5053, review 869
                // finding 5101).
                pending_guard.attach_pinned(pinned);
                log::warn!(
                    "cladefsd: sync_dir failed after tombstoning unborn cell {cell}: {err}; \
                     continuing background deletion"
                );
                daemon_bg
                    .upload_intervals
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key_bg);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(Errno::EIO)));
                true
            }
            Err(errno) => {
                given_up.restore(daemon_bg.host.local());
                drop(pending_guard);
                drop(guards);
                // A closed channel means the receiver has gone.
                let _ = tx.send(Err(CellError::from(errno)));
                return;
            }
        };

        let _pending_guard = pending_guard;
        if need_sync_retry {
            let mut sync_pause = UNUPLOADED_RETRY_FIRST;
            loop {
                match lock_and_verify_tombstoned_intent(
                    &daemon_bg.host,
                    &path_bg,
                    orig_inode,
                    &intent,
                )
                .await
                {
                    LockedTombstoneCheck::LiveTombstone(tomb) => {
                        let synced = blocking(move || Ok(tomb.sync_dir().is_ok())).await;
                        if matches!(synced, Ok(true)) {
                            _pending_guard.mark_durable();
                            break;
                        }
                    }
                    LockedTombstoneCheck::PostFinalCleanup(tomb) => {
                        _pending_guard.mark_durable();
                        remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                        return;
                    }
                    // Original directory vanished, was replaced, or disagreed with our intent:
                    // abort immediately without issuing remote deletion (review 862 finding 5066).
                    LockedTombstoneCheck::GoneOrReplaced | LockedTombstoneCheck::Mismatched => {
                        return;
                    }
                    LockedTombstoneCheck::RetryableError => {}
                }
                tokio::time::sleep(sync_pause).await;
                sync_pause = (sync_pause * 2).min(UNUPLOADED_RETRY_MOST);
            }
        }

        let making = given_up.into_making();
        let (_maker_token, _planned) = making.await;
        let mut pause = UNUPLOADED_RETRY_FIRST;
        loop {
            let tomb = match lock_and_verify_tombstoned_intent(
                &daemon_bg.host,
                &path_bg,
                orig_inode,
                &intent,
            )
            .await
            {
                LockedTombstoneCheck::LiveTombstone(tomb) => tomb,
                LockedTombstoneCheck::PostFinalCleanup(tomb) => {
                    remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                    return;
                }
                LockedTombstoneCheck::GoneOrReplaced | LockedTombstoneCheck::Mismatched => return,
                LockedTombstoneCheck::RetryableError => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
                    continue;
                }
            };
            let holder = bucket.random_u64();
            let deleted = bucket_cell::lifecycle::delete(&*bucket, cell, holder, delete_token);
            match deleted.await {
                Ok(()) | Err(bucket_cell::Error::Deleted | bucket_cell::Error::NoCell) => {
                    remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                    return;
                }
                Err(bucket_cell::Error::Stale) => {
                    log::warn!(
                        "cladefsd: ending the head of unborn cell {cell} refused as stale at \
                         token {delete_token}"
                    );
                    remove_locked_or_retry(&daemon_bg, tomb, &path_bg, orig_inode, cell).await;
                    return;
                }
                Err(err) => {
                    drop(tomb);
                    log::warn!(
                        "cladefsd: ending the head of cell {cell}, deleted as it was made: {err}; \
                         retrying in {pause:?}"
                    );
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
                }
            }
        }
    }));

    match rx.await {
        Ok(res) => res,
        Err(_) => Err(CellError::from(Errno::EIO)),
    }
}

enum BootTombstoneAction {
    ResumeBucketDelete {
        path: PathBuf,
        orig_inode: (u64, u64),
        intent: local_cell::DeleteBucketIntent,
        pinned: local_cell::PinnedDir,
    },
    CleanPostFinal {
        path: PathBuf,
        orig_inode: (u64, u64),
        cell: CellId,
        pinned: local_cell::PinnedDir,
    },
}

/// A transfer can outlive its journal entry if refusal or supersession was
/// interrupted. Reuse the boot walk, before any peers can prepare a migration.
/// Read the reconciled journal only if there is staging to recover (board 18093).
#[derive(Default)]
struct BootStaging {
    receiving: Option<BTreeSet<PathBuf>>,
}

impl BootStaging {
    async fn reap(&mut self, daemon: &Daemon, path: &Path) -> anyhow::Result<()> {
        let journal = match cladefs_core::ephemeral_host::host_on(&daemon.host) {
            Ok(host) => host,
            // Without a configured journal we cannot tell what is still in use.
            Err(Errno::ENOTSUP) => return Ok(()),
            Err(err) => anyhow::bail!("opening migration journal: {err}"),
        };
        let receiving = match &mut self.receiving {
            Some(paths) => paths,
            empty @ None => empty.insert(journal.receiving_staging().await?),
        };
        if !receiving.contains(path) {
            host_fs::blocking_async(|| local_cell::remove_dir_all_on(daemon.host.local(), path))
                .await?;
            cladefs_core::ephemeral_host::sync_removed_parent(path).await?;
        }
        Ok(())
    }
}

/// Scans managed disks on daemon boot for tombstoned bucket-backed cell deletions and leftover
/// crash states (board 16430, review 859 findings 5020–5031, review 862 findings 5052, 5054, 5058):
/// - Live `store` + stray `delete.bucket` (pre-rename crash): durably unlinks `delete.bucket` so a
///   subsequent `DropCell` crash can never activate it (`#5052`).
/// - `store.deleted` WITHOUT `delete.bucket` (interrupted `DropCell`): left untouched (`#5020`).
/// - `store.deleted` + `delete.bucket`: validated under [`local_cell::TombstonedDir`] lock
///   (`DeletedKind::Bucket { version: None }` matching `intent`'s cell and bucket) before resuming
///   remote deletion (`#5054`).
/// - `delete.bucket` WITHOUT `store` or `store.deleted` (post-`FINAL` cleanup crash) or empty
///   canonical cell directories (post-intent-unlink cleanup crash): removed locally without
///   touching the bucket so recreation never hits `EEXIST` (`#5058`).
/// Propagates non-`NotFound` scan or metadata read errors so boot never silently abandons intent.
pub(crate) async fn resume_tombstoned_deletions(daemon: &Arc<Daemon>) -> anyhow::Result<()> {
    let Some(pool) = daemon.disk_pool().cloned() else {
        return Ok(());
    };
    let mut staging = BootStaging::default();
    let mut actions: Vec<BootTombstoneAction> = Vec::new();
    for disk in pool.disks() {
        let mut tenants = match host_fs::aio::read_dir(&disk.cells_dir).await {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                log::error!("cladefsd: boot scan reading {}: {err}", disk.cells_dir.display());
                anyhow::bail!("scanning disks for tombstoned deletions failed: {}", Errno::EIO);
            }
        };
        while let Some(tenant_entry) = tenants.next_entry().await.map_err(|err| {
            log::error!("cladefsd: boot scan iterating {}: {err}", disk.cells_dir.display());
            anyhow::anyhow!("scanning disks for tombstoned deletions failed: {}", Errno::EIO)
        })? {
            let tenant_name = tenant_entry.file_name();
            if tenant_name == "cladefs-versions" {
                continue;
            }
            let parsed_tenant = tenant_name.to_str().and_then(base32_id::parse_padded);
            let tenant_dir = tenant_entry.path();
            match host_fs::aio::symlink_metadata(&tenant_dir).await {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    log::error!("cladefsd: boot scan stating {}: {err}", tenant_dir.display());
                    anyhow::bail!("scanning disks for tombstoned deletions failed: {}", Errno::EIO);
                }
            }
            // Explicit migration targets live directly under the disk's cells root.
            if tenant_name
                .to_str()
                .and_then(cladefs_core::ephemeral_host::staged_target)
                .is_some_and(crate::migration::target::valid_target_name)
            {
                staging.reap(daemon, &tenant_dir).await?;
                continue;
            }
            let mut cells = match host_fs::aio::read_dir(&tenant_dir).await {
                Ok(rd) => rd,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    log::error!("cladefsd: boot scan reading {}: {err}", tenant_dir.display());
                    anyhow::bail!("scanning disks for tombstoned deletions failed: {}", Errno::EIO);
                }
            };
            while let Some(cell_entry) = cells.next_entry().await.map_err(|err| {
                log::error!("cladefsd: boot scan iterating {}: {err}", tenant_dir.display());
                anyhow::anyhow!("scanning disks for tombstoned deletions failed: {}", Errno::EIO)
            })? {
                let cell_name = cell_entry.file_name();
                if cell_name.to_str().is_some_and(|n| n.starts_with(".staging-")) {
                    continue;
                }
                let parsed_cell = cell_name.to_str().and_then(base32_id::parse_padded);
                let path = cell_entry.path();
                match host_fs::aio::symlink_metadata(&path).await {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        log::error!("cladefsd: boot scan stating {}: {err}", path.display());
                        anyhow::bail!(
                            "scanning disks for tombstoned deletions failed: {}",
                            Errno::EIO
                        );
                    }
                }
                // Partial migration descriptions are not tombstones (board 18053).
                // Only managed names in a canonical tenant directory are ours.
                if let Some(target) =
                    cell_name.to_str().and_then(cladefs_core::ephemeral_host::staged_target)
                    && base32_id::parse_padded(target).is_some()
                {
                    if parsed_tenant.is_some() {
                        staging.reap(daemon, &path).await?;
                    }
                    continue;
                }
                // Skip healthy live cell directories (and any crash-zeroed newly created
                // `store` lacking both markers) before locking `LockedLiveDir` so a host crash
                // mid-creation cannot abort daemon boot with `EIO` (board 16775).
                let has_store = entry_exists(&path.join("store")).await.map_err(|errno| {
                    anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                })?;
                let has_delete_intent = entry_exists(&path.join(local_cell::DELETE_BUCKET_INTENT))
                    .await
                    .map_err(|errno| {
                        anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                    })?;
                let has_deleted_desc =
                    entry_exists(&path.join("store.deleted")).await.map_err(|errno| {
                        anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                    })?;
                if has_store && !has_delete_intent && !has_deleted_desc {
                    continue;
                }
                let pool_scan = Arc::clone(&pool);
                let host_scan = daemon.host.clone();
                let maybe_action = blocking(move || -> Result<Option<BootTombstoneAction>, Errno> {
                    // Case 1: live `store` exists alongside a stray `delete.bucket` -> durably
                    // clean `delete.bucket` left by an uncommitted pre-rename crash so a later
                    // `DropCell` crash can never activate it (review 862 finding 5052).
                    match local_cell::LockedLiveDir::lock_on(host_scan.local(), &path) {
                        Ok(Some(live)) => {
                            live.remove_stray_delete_bucket_intent().map_err(|err| {
                                log::error!(
                                    "cladefsd: boot scan cleaning stray delete.bucket in {}: \
                                     {err}",
                                    path.display()
                                );
                                Errno::EIO
                            })?;
                            return Ok(None);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            log::error!(
                                "cladefsd: boot scan locking live dir {}: {err:#}",
                                path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    }
                    // Case 2: no live `store` -> lock `TombstonedDir` and inspect coherently
                    // under the descriptor lock (review 862 findings 5054, 5058).
                    let tomb = match local_cell::TombstonedDir::lock_on(host_scan.local(), &path) {
                        Ok(Some(tomb)) => tomb,
                        Ok(None) => return Ok(None),
                        Err(err) => {
                            log::error!(
                                "cladefsd: boot scan locking tombstoned dir {}: {err:#}",
                                path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    };
                    let orig_inode = tomb.dir_id();
                    let kind = tomb.deleted_kind().map_err(|err| {
                        log::error!(
                            "cladefsd: boot scan reading store.deleted in {}: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })?;
                    let intent = tomb.delete_bucket_intent().map_err(|err| {
                        log::error!(
                            "cladefsd: boot scan reading delete.bucket in {}: {err:#}",
                            path.display()
                        );
                        Errno::EIO
                    })?;
                    match (kind, intent) {
                        (
                            local_cell::DeletedKind::Bucket { cell, token, version: None, bucket },
                            Some(intent),
                        ) => {
                            if intent_matches_deleted(&intent, cell, token, bucket.as_deref()) {
                                // Durably fsync the locked directory before marking the recovered
                                // tombstone durable or issuing remote deletion so a process restart
                                // cannot acknowledge an unflushed rename (review 866 finding 5091).
                                tomb.sync_dir().map_err(|err| {
                                    log::error!(
                                        "cladefsd: boot scan syncing tombstoned dir {}: {err}",
                                        path.display()
                                    );
                                    Errno::EIO
                                })?;
                                let pinned = tomb.into_pinned();
                                return Ok(Some(BootTombstoneAction::ResumeBucketDelete {
                                    path,
                                    orig_inode,
                                    intent,
                                    pinned,
                                }));
                            }
                            log::error!(
                                "cladefsd: boot scan ignoring mismatched tombstone in {} \
                                 (store.deleted cell={cell} token={token:?} \
                                 bucket={bucket:?}, delete.bucket={intent:?})",
                                path.display()
                            );
                        }
                        (local_cell::DeletedKind::None, Some(intent)) => {
                            tomb.sync_dir().map_err(|err| {
                                log::error!(
                                    "cladefsd: boot scan syncing post-final dir {}: {err}",
                                    path.display()
                                );
                                Errno::EIO
                            })?;
                            let pinned = tomb.into_pinned();
                            return Ok(Some(BootTombstoneAction::CleanPostFinal {
                                path,
                                orig_inode,
                                cell: intent.cell,
                                pinned,
                            }));
                        }
                        (local_cell::DeletedKind::None, None) => {
                            drop(tomb);
                            if let (Some(tenant), Some(id)) = (parsed_tenant, parsed_cell) {
                                match local_cell::remove_empty_cell_dir_on(host_scan.local(), &path)
                                {
                                    Ok(local_cell::EmptyDirRemoval::Removed) => {
                                        pool_scan.forget_cell(CellId { tenant, id });
                                    }
                                    Ok(
                                        local_cell::EmptyDirRemoval::Gone
                                        | local_cell::EmptyDirRemoval::NotEmpty,
                                    ) => {}
                                    Err(err) => {
                                        log::warn!(
                                            "cladefsd: boot scan cleaning empty dir {}: {err:#}",
                                            path.display()
                                        );
                                    }
                                }
                            }
                        }
                        (_, None) => {
                            // Crashed local-only `DropCell` (`store.deleted` without
                            // `delete.bucket`): leave bucket head untouched (finding 5020).
                        }
                        (other, Some(intent)) => {
                            log::error!(
                                "cladefsd: boot scan ignoring mismatched delete.bucket in {} \
                                 (store.deleted={other:?}, delete.bucket={intent:?})",
                                path.display()
                            );
                        }
                    }
                    Ok(None)
                })
                .await
                .map_err(|errno| {
                    anyhow::anyhow!("scanning disks for tombstoned deletions failed: {errno}")
                })?;
                if let Some(action) = maybe_action {
                    actions.push(action);
                }
            }
        }
    }

    for action in actions {
        match action {
            BootTombstoneAction::ResumeBucketDelete { path, orig_inode, intent, pinned } => {
                let key = cell_dir_key(&path);
                let guard = PendingDeleteGuard::register_durable(daemon, &key, orig_inode, pinned);
                let daemon_bg = Arc::clone(daemon);
                let cleanup = daemon.cleanup_work.track();
                drop(daemon.spawn(async move {
                    let _cleanup = cleanup;
                    let _guard = guard;
                    let cell = intent.cell;
                    let mut pause = UNUPLOADED_RETRY_FIRST;
                    loop {
                        let tomb = match lock_and_verify_tombstoned_intent(
                            &daemon_bg.host,
                            &path,
                            orig_inode,
                            &intent,
                        )
                        .await
                        {
                            LockedTombstoneCheck::LiveTombstone(tomb) => tomb,
                            LockedTombstoneCheck::PostFinalCleanup(tomb) => {
                                remove_locked_or_retry(&daemon_bg, tomb, &path, orig_inode, cell)
                                    .await;
                                return;
                            }
                            LockedTombstoneCheck::GoneOrReplaced
                            | LockedTombstoneCheck::Mismatched => return,
                            LockedTombstoneCheck::RetryableError => {
                                tokio::time::sleep(pause).await;
                                pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
                                continue;
                            }
                        };
                        let target_bucket = match intent.bucket.as_deref() {
                            Some(url) => {
                                cladefs_core::host_cell::bucket_loaded_on(&daemon_bg.host, url)
                                    .await
                            }
                            None => daemon_bucket_on(&daemon_bg)
                                .map_err(|errno| anyhow::anyhow!("daemon default bucket: {errno}")),
                        };
                        let bucket = match target_bucket {
                            Ok(bucket) => bucket,
                            Err(err) => {
                                drop(tomb);
                                log::warn!(
                                    "cladefsd: resolving bucket to resume tombstoned deletion of \
                                     cell {cell} at {}: {err:#}; retrying in {pause:?}",
                                    path.display()
                                );
                                tokio::time::sleep(pause).await;
                                pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
                                continue;
                            }
                        };
                        match local_cell::upload::delete_cell(&*bucket, cell, intent.token).await {
                            Ok(())
                            | Err(local_cell::upload::Failure::Bucket(
                                bucket_cell::Error::Deleted | bucket_cell::Error::NoCell,
                            )) => {
                                remove_locked_or_retry(&daemon_bg, tomb, &path, orig_inode, cell)
                                    .await;
                                return;
                            }
                            Err(local_cell::upload::Failure::Bucket(bucket_cell::Error::Stale)) => {
                                log::warn!(
                                    "cladefsd: resuming tombstoned deletion of cell {cell} \
                                     refused as stale at persisted token {}; leaving live head \
                                     intact",
                                    intent.token
                                );
                                remove_locked_or_retry(&daemon_bg, tomb, &path, orig_inode, cell)
                                    .await;
                                return;
                            }
                            Err(err) => {
                                drop(tomb);
                                log::warn!(
                                    "cladefsd: resuming tombstoned deletion of cell {cell} at {}: \
                                     {err}; retrying in {pause:?}",
                                    path.display()
                                );
                                tokio::time::sleep(pause).await;
                                pause = (pause * 2).min(UNUPLOADED_RETRY_MOST);
                            }
                        }
                    }
                }));
            }
            BootTombstoneAction::CleanPostFinal { path, orig_inode, cell, pinned } => {
                let key = cell_dir_key(&path);
                let guard = PendingDeleteGuard::register_durable(daemon, &key, orig_inode, pinned);
                let daemon_bg = Arc::clone(daemon);
                let cleanup = daemon.cleanup_work.track();
                drop(daemon.spawn(async move {
                    let _cleanup = cleanup;
                    let _guard = guard;
                    remove_tombstoned_dir_with_retry(&daemon_bg, &path, orig_inode, cell).await;
                }));
            }
        }
    }
    Ok(())
}

/// Deletes the cell at `path` on `daemon`, and its branch in its bucket when `delete_bucket` is
/// `true`.
async fn delete_alone(daemon: &Arc<Daemon>, path: PathBuf, delete_bucket: bool) -> DeleteResult {
    // Acquire `taking(child)` BEFORE `hold_alone(path)` (matching `target::take_over`,
    // `target::give_up`, and `target::reap_idle`) so ephemeral deletion and retirement are
    // serialized by child ID against `target::prepare` without lock-order inversion (review 331
    // #1953/#1957).
    let (taking, held) = loop {
        let child = match peek_ephemeral_child(&path).await {
            Ok(child) => child,
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        };
        let taking = match child {
            Some(c) => match crate::migration::target::taking_cancelable(daemon, c).await {
                Ok(taking) => Some(taking),
                Err(errno) => {
                    return DeleteResult { outcome: Err(errno.into()), local_removed: false };
                }
            },
            None => None,
        };
        let held = match hold_alone_within(daemon, &path, CLOSE_WAIT).await {
            Ok(held) => held,
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        };
        match peek_ephemeral_child(&path).await {
            Ok(now) if now == child => break (taking, held),
            Ok(_) => {}
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        }
    };
    let key = cell_dir_key(&path);
    // Refuse deleting a cell with an active outgoing migration (preparing, moving, or handing
    // over) or active promotion and prevent any new migration/promotion until removal completes
    // (board 5376, board 14975).
    let deleting = match crate::migration::guard_delete(daemon, &key) {
        Ok(guard) => guard,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    let deleting_promote = match crate::promote::guard_delete(daemon, &key) {
        Ok(guard) => guard,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    // Refuse deleting a cell given up to a live migration, an unaccepted incoming migration
    // (`Migrating::Receiving`), or a cell that already flipped to bucket-backed while
    // `PROMOTING_MARKER` is still on disk (board 11530, board 14975, board 15089, review 323
    // #1893). An ephemeral cell still carrying `PROMOTING_MARKER` after a failed promotion proceeds
    // into `OpenCell::delete_on`, which ends any unpromoted `Head` (`end == 0`) or refuses with
    // `EBUSY` if the bucket `Head` was already promoted (`end > 0`) (board 15065).
    if let Err(errno) = check_ephemeral_owned(&daemon.host, &path, false).await {
        return DeleteResult { outcome: Err(errno.into()), local_removed: false };
    }
    let our_wal = daemon.wal_for_path(&path).map(|w| w.id());
    let wal_attached_check = match async {
        let promoting_blocks = if exists(&path.join(local_cell::PROMOTING_MARKER)).await? {
            if exists(&path.join(local_cell::DESCRIPTION)).await? {
                let check = path.clone();
                blocking(move || match local_cell::host_ephemeral(&check) {
                    Ok(ephemeral) => Ok(!ephemeral),
                    Err(err) => {
                        log::warn!("cladefsd: reading {} description: {err:#}", check.display());
                        Err(Errno::EIO)
                    }
                })
                .await?
            } else {
                // Once `delete_on` has passed `delete_unpromoted` and renamed `store` to
                // `store.deleted`, a leftover `PROMOTING_MARKER` must not block retries from
                // finishing removal (review 337 #2009).
                let check = path.clone();
                blocking(move || {
                    Ok(!local_cell::deleting_host(&check)
                        .map_err(|err| stat_failed(&check, err))?)
                })
                .await?
            }
        } else {
            false
        };
        let blocked = exists(&path.join(crate::migration::MARKER)).await? || promoting_blocks;
        // `mark_wal_attached` + `sync_dir` always precedes `set_wal(Some)` and `clear_wal_attached`
        // is serialized under `LocalCell::opened` after `set_wal(None)`, so `WAL_ATTACHED` is both
        // necessary and sufficient to guard durable WAL commits without falsely blocking `DropCell`
        // on non-WAL (`Ordered`/`Uploaded`) cells during bucket outages (C3).
        let wal_attached = if !blocked
            && !delete_bucket
            && bucket_cell::rules().wal_drop_refuses_attached
            && exists(&path.join(local_cell::wal_volume::WAL_ATTACHED)).await?
        {
            let check = path.clone();
            // Reading `store` best-effort here: if unreadable, `Some(None)` fails closed below.
            Some(blocking(move || Ok(local_cell::host_cell(&check).ok())).await?)
        } else {
            None
        };
        Ok::<_, Errno>((blocked, wal_attached))
    }
    .await
    {
        Ok((true, _)) => {
            return DeleteResult { outcome: Err(Errno::EBUSY.into()), local_removed: false };
        }
        Ok((false, wal_attached)) => wal_attached,
        Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
    };
    if let Some(maybe_cell_id) = wal_attached_check {
        // Verify against `<C>head.wal` in the cell's AUTHORITATIVE bucket (`bucket_of`, not the
        // home bucket alone; High #14) before refusing: if another host force-dropped or detached
        // this volume's WAL (`head.wal != Some(our_wal)` or cell deleted), the local `wal-attached`
        // marker is proven stale and `DropCell` may remove the obsolete directory. If the bucket is
        // unreachable or still names our volume, fail closed with `EBUSY` (board 17308).
        let authoritative_bucket = bucket_of(daemon, &path).await;
        let proven_stale =
            if let (Some(cell_id), Ok(bucket)) = (maybe_cell_id, authoritative_bucket) {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    bucket_cell::head::read(&*bucket, cell_id),
                )
                .await
                {
                    Ok(Ok(read)) => match read.head() {
                        Ok(Some(head)) => match head.wal {
                            None => true,
                            Some(w) => our_wal.is_some_and(|ours| w != ours),
                        },
                        Ok(None)
                        | Err(bucket_cell::Error::NoCell | bucket_cell::Error::Deleted) => true,
                        // Any unreadable/corrupt head fails closed (`EBUSY`) to protect local WAL data.
                        Err(_) => false,
                    },
                    // Bucket unreachable or timed out: fail closed (`EBUSY`) rather than dropping WAL.
                    Ok(Err(_)) | Err(_) => false,
                }
            } else {
                false
            };
        if !proven_stale {
            log::warn!(
                "cladefsd: refusing DropCell on {}: durable WAL commits still attached \
                 (wal-attached); sync cell first",
                path.display()
            );
            return DeleteResult { outcome: Err(Errno::EBUSY.into()), local_removed: false };
        }
    }
    bucket_cell::buggify::maybe_yield("cells::delete_alone").await;
    let pending = daemon
        .pending_unborn_deletes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied();
    if let Some(pending) = pending {
        // Scope fast-acknowledgement / `EBUSY` strictly to the original tombstoned directory's
        // kernel-pinned `(dev, ino)` (never a live replacement directory carrying `store`; review
        // 866 finding 5095, review 869 finding 5101).
        let check_path = path.clone();
        let still_original_tombstone = match async {
            let inode = blocking(move || {
                local_cell::host_dir_inode(&check_path).map_err(|err| stat_failed(&check_path, err))
            })
            .await?;
            if inode != Some(pending.orig_inode) {
                return Ok::<_, Errno>(false);
            }
            let has_live_store = exists(&path.join(local_cell::DESCRIPTION)).await?;
            Ok(!has_live_store)
        }
        .await
        {
            Ok(same) => same,
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        };
        if still_original_tombstone {
            return if delete_bucket {
                match pending.durability {
                    // Only acknowledge repeated `DeleteCell` once the tombstone is durably synced
                    // on disk; while post-rename `sync_dir` is still retrying, return `EIO`
                    // (review 862 finding 5053).
                    PendingDeleteDurability::Durable => DeleteResult {
                        outcome: Ok(cladefs_core::host_cell::DeleteOutcome::Deleted),
                        local_removed: false,
                    },
                    PendingDeleteDurability::Syncing => {
                        DeleteResult { outcome: Err(Errno::EIO.into()), local_removed: false }
                    }
                }
            } else {
                DeleteResult { outcome: Err(Errno::EBUSY.into()), local_removed: false }
            };
        }
    }
    let _guards = match unborn_ended_behind(
        daemon,
        &path,
        &key,
        delete_bucket,
        (taking, held, deleting, deleting_promote),
    )
    .await
    {
        Ok(UnbornDelete::Handled) => {
            return DeleteResult {
                outcome: Ok(cladefs_core::host_cell::DeleteOutcome::Deleted),
                local_removed: false,
            };
        }
        Ok(UnbornDelete::NotUnborn(guards)) => guards,
        Err(err) => return DeleteResult { outcome: Err(err), local_removed: false },
    };
    let bucket = if delete_bucket {
        match bucket_of(daemon, &path).await {
            Ok(bucket) => Some(bucket),
            Err(errno) => return DeleteResult { outcome: Err(errno.into()), local_removed: false },
        }
    } else {
        None
    };
    let deleted = OpenCell::delete_on_outcome(&daemon.host, &path, bucket.as_deref()).await;
    // Clear path-local upload interval ONLY when local directory removal succeeded (including
    // `LocalRemovedMissingMetadata` or when parent-directory sync failed after `rmdir`), NEVER
    // when a bucket-side error (such as `NoBucket` -> `ENOENT`) failed before removing the local
    // cell (hotbed review 404 #2466, review 405 #2474, review 406 #2483).
    let local_removed = deleted.is_ok()
        || deleted.as_ref().is_err_and(cladefs_core::Error::local_removed_despite_error);
    if local_removed {
        daemon
            .upload_intervals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }
    let outcome = deleted.map_err(|err| error_of(format_args!("deleting {}", path.display()), err));
    DeleteResult { outcome, local_removed }
}

/// Sets the capacity of the cell at `path` on `daemon` to `capacity` bytes.
pub(super) async fn resize(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    new_capacity: u64,
) -> Result<(), Errno> {
    let key = cell_dir_key(&path);
    daemon
        .table
        .resize_cell(
            &key,
            new_capacity,
            |writer, cap| async move { writer.resize(cap).await },
            |mut hold| {
                let key = key.clone();
                async move {
                    let open_cell = match daemon.table.instance(&key) {
                        Some(open_cell) => open_cell,
                        None => {
                            if let Some(held) = hold.take() {
                                hold = Some(close_kept_for_caller(daemon, held).await?);
                            }
                            if !exists(&key).await? {
                                return Err(Errno::ENOENT);
                            }
                            Arc::new(open_here(daemon, &key).await?)
                        }
                    };
                    let here = Here::of(daemon, open_cell, hold);
                    // For initialized `Kind::Disk` cells, compare resize requests against the
                    // persisted `BlockDevice` size rather than the CoW-padded `OpenCell` quota
                    // (board 15833).
                    let logical_cap = if here.held().open_cell.kind() == Some(Kind::Disk) {
                        match read_disk_image_size(&here.held().open_cell).await {
                            Ok(size) if size > 0 => Some(size),
                            Ok(_) => None,
                            Err(errno) => {
                                here.close().await;
                                return Err(errno);
                            }
                        }
                    } else {
                        None
                    };
                    Ok((here, logical_cap))
                }
            },
            |(here, logical_cap)| {
                let (cell_cap, used) = capacity(&here.held().open_cell)?;
                Ok((logical_cap.unwrap_or(cell_cap), used))
            },
            async |(here, _), cap| set_capacity(here.held(), cap).await,
            // Closed before those waiting to open it may (it once let them wait out CLOSING_WAIT:
            // found by the cell table's Shuttle tests, TASK-44.6).
            |(here, _)| here.close(),
        )
        .await
}

/// Verifies that every live private page in the attached `F_DISK` DAX window of the open cell at
/// `path` matches its committed `BlockDevice` state byte-for-byte.
#[cfg(all(target_os = "linux", not(madsim)))]
pub(super) async fn verify_disk_dax(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    allow_mismatch: bool,
) -> Result<crate::memory_backend::DaxVerifyReport, Errno> {
    let key = cell_dir_key(&path);
    let writer = daemon.table.writer(&key).ok_or(Errno::ENOENT)?;
    if writer.going() {
        return Err(Errno::ENOENT);
    }
    let connection = writer.connection().ok_or(Errno::EINVAL)?;
    connection.verify_disk_dax(allow_mismatch).await
}

/// Whether `a` and `b` refer to the same directory, propagating non-`NotFound` stat errors
/// (review 331 #1960, review 337 #2008).
pub(crate) async fn same_dir_checked(a: &Path, b: &Path) -> Result<bool, Errno> {
    if a == b {
        return Ok(true);
    }
    use host_fs::MetadataExt as _;
    let ma = match host_fs::aio::metadata(a).await {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(stat_failed(a, err)),
    };
    let mb = match host_fs::aio::metadata(b).await {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(stat_failed(b, err)),
    };
    Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
}

/// Refuses mutating or deleting an ephemeral cell directory whose host journal entry is still
/// migrating (`Receiving` or `HandedOver`), owned at another path, or absent for an intact forked
/// cell (board 15089, review 323 #1893, review 326 #1920/#1922/#1923, review 331 #1954/#1960,
/// review 337 #2006/#2007). Returns `Ok(true)` when `path` is an owned ephemeral cell directory
/// and `Ok(false)` otherwise. Interrupted deletions commit `store -> store.deleted` before retiring
/// the journal entry so retries resume without an active `store`, while `unmade` directories
/// (`require_journal == false`) remain removable without touching another path's journal entry.
async fn check_ephemeral_owned(
    host: &cladefs_core::Host,
    path: &Path,
    require_journal: bool,
) -> Result<bool, Errno> {
    enum Probe {
        Done(bool),
        DeletedEphemeral(CellId),
        LiveEphemeral { cell: CellId, unmade: bool },
    }
    let probe = host_fs::blocking_async(|| -> Result<Probe, Errno> {
        let not_found = |err: &anyhow::Error| {
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            })
        };
        let unmade = if require_journal {
            false
        } else {
            match local_cell::unmade_host_on(host.local(), path) {
                Ok(unmade) => unmade,
                Err(err) => return Err(stat_failed(path, err)),
            }
        };
        let ephemeral = match local_cell::host_ephemeral(path) {
            Ok(ephemeral) => ephemeral,
            Err(err) if not_found(&err) => {
                if !require_journal {
                    match local_cell::host_deleted_ephemeral_cell(path) {
                        Ok(Some((cell, _))) => return Ok(Probe::DeletedEphemeral(cell)),
                        Ok(None) => {}
                        Err(err) => {
                            log::warn!(
                                "cladefsd: reading {} deleted description: {err:#}",
                                path.display()
                            );
                            return Err(Errno::EIO);
                        }
                    }
                }
                return Ok(Probe::Done(false));
            }
            Err(err) => {
                log::warn!("cladefsd: reading {} description: {err:#}", path.display());
                return Err(Errno::EIO);
            }
        };
        if !ephemeral {
            return Ok(Probe::Done(false));
        }
        let cell = match local_cell::host_cell(path) {
            Ok(cell) => cell,
            Err(err) if not_found(&err) => return Ok(Probe::Done(false)),
            Err(err) => {
                log::warn!("cladefsd: reading {} cell id: {err:#}", path.display());
                return Err(Errno::EIO);
            }
        };
        Ok(Probe::LiveEphemeral { cell, unmade })
    })
    .await?;

    let (cell, unmade) = match probe {
        Probe::Done(v) => return Ok(v),
        Probe::DeletedEphemeral(cell) => {
            if let Ok(eph) = cladefs_core::ephemeral_host::host_on(host) {
                match eph.entry(cell).await {
                    Ok(Some(entry)) if same_dir_checked(&entry.path, path).await? => {
                        if entry.migrating.is_some() {
                            return Err(Errno::EBUSY);
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log::warn!("cladefsd: reading ephemeral journal for {cell}: {err:#}");
                        return Err(Errno::EIO);
                    }
                }
            }
            return Ok(false);
        }
        Probe::LiveEphemeral { cell, unmade } => (cell, unmade),
    };

    let is_forked = || async {
        host_fs::blocking_async(|| -> Result<bool, Errno> {
            let not_found = |err: &anyhow::Error| {
                err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                })
            };
            let dir = local_cell::HostDir::new_on(host.local(), path).map_err(|err| {
                log::warn!("cladefsd: opening {} for ownership check: {err:#}", path.display());
                Errno::EIO
            })?;
            match local_cell::LocalCheckpoint::read(&dir) {
                Ok(checkpoint) => Ok(checkpoint.parent().is_some()),
                Err(err) if not_found(&err) => {
                    log::warn!("cladefsd: {} missing local-checkpoint: {err:#}", path.display());
                    Err(Errno::ENOENT)
                }
                Err(err) => {
                    log::warn!("cladefsd: reading {} local-checkpoint: {err:#}", path.display());
                    Err(Errno::EIO)
                }
            }
        })
        .await
    };
    match cladefs_core::ephemeral_host::host_on(host) {
        Ok(eph) => match eph.entry(cell).await {
            Ok(Some(entry)) if same_dir_checked(&entry.path, path).await? => {
                if entry.migrating.is_some() { Err(Errno::EBUSY) } else { Ok(true) }
            }
            Ok(Some(_)) if unmade => Ok(true),
            Ok(Some(_)) => Err(Errno::EBUSY),
            Ok(None) if unmade => Ok(true),
            Ok(None) => {
                if is_forked().await? {
                    Err(Errno::EBUSY)
                } else {
                    Ok(true)
                }
            }
            Err(err) => {
                log::warn!("cladefsd: reading ephemeral journal for {cell}: {err:#}");
                Err(Errno::EIO)
            }
        },
        // host_on returns ENOTSUP only when no ephemeral journal is configured.
        Err(_) if unmade => Ok(true),
        // host_on returns ENOTSUP only when no ephemeral journal is configured.
        Err(_) => {
            if is_forked().await? {
                Err(Errno::EBUSY)
            } else {
                Ok(true)
            }
        }
    }
}

/// Places the cell at `path` on `daemon` at the placement whose fencing token is `token`,
/// synchronously fencing the bucket head before returning `Ok(())` when the cell is a closed
/// live bucket-backed cell whose record carries a lower token (doc-33, boards 16432, 16433,
/// review 859 findings 5027, 5028).
pub(super) async fn place(
    daemon: &Arc<Daemon>,
    path: PathBuf,
    token: u64,
) -> Result<(), CellError> {
    let held = hold_alone_within(daemon, &path, CLOSE_WAIT).await?;
    let key = cell_dir_key(&path);
    // Serialize against outgoing migrations and promotions in the same lock order as
    // `delete_alone` (`hold_alone` -> `migration::guard_delete` -> `promote::guard_delete`,
    // board 15726).
    let migration_guard = crate::migration::guard_delete(daemon, &key)?;
    let promote_guard = crate::promote::guard_delete(daemon, &key)?;
    let _guards = (held, migration_guard, promote_guard);
    let host = daemon.host.clone();
    if exists(&path.join(crate::migration::MARKER)).await?
        || exists(&path.join(local_cell::PROMOTING_MARKER)).await?
    {
        return Err(Errno::EBUSY.into());
    }
    if !exists(&path).await? {
        return Err(Errno::ENOENT.into());
    }
    let place_path = path.clone();
    blocking(move || {
        if unmade_on(&host, &place_path)?
            || local_cell::deleting_host(&place_path)
                .map_err(|err| stat_failed(&place_path, err))?
        {
            return Err(Errno::ENOENT);
        }
        Ok(())
    })
    .await?;
    if check_ephemeral_owned(&daemon.host, &path, true).await? {
        return Err(Errno::ENOTSUP.into());
    }
    let host = daemon.host.clone();
    let place_path = path.clone();
    let meta = blocking(move || {
        if bucket_cell::buggify_fault!("cells::place_io", 0.10) {
            return Err(Errno::EIO);
        }
        Ok(local_cell::place_host_local_on(host.local(), &place_path, token, false)
            .map_err(cladefs_core::Error::new)
            .map_err(|err| error_of(format_args!("placing {}", place_path.display()), err)))
    })
    .await??;
    if meta.version.is_none() {
        let bucket = match meta.bucket.as_deref() {
            Some(url) => cladefs_core::host_cell::bucket_loaded_on(&daemon.host, url)
                .await
                .map_err(|err| {
                    error_of(
                        format_args!("placing {}", path.display()),
                        cladefs_core::Error::new(err),
                    )
                })?,
            // Always resolve the daemon's default bucket for implicit-bucket cells (propagating
            // misconfiguration errors rather than silently skipping bucket fencing; review 862
            // finding 5063).
            None => daemon_bucket_on(daemon).map_err(CellError::from)?,
        };
        local_cell::upload::place_cell_on(
            daemon.host.local(),
            &bucket,
            meta.cell,
            meta.bucket.as_deref(),
            token,
        )
        .await
        .map_err(|failure| {
            let err = match cladefs_core::bucket::errno(&failure) {
                Some(errno) => {
                    cladefs_core::Error::new(anyhow::Error::from(failure).context(errno))
                }
                None => cladefs_core::Error::from(failure),
            };
            error_of(format_args!("placing {}", path.display()), err)
        })?;
    }
    Ok(())
}

/// Makes the cell at `path` on `daemon` a public base.
pub(super) async fn make_public(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), Errno> {
    let held = hold_alone_within(daemon, &path, CLOSE_WAIT).await?;
    let here = Here::open(daemon, &path, held.into_hold()).await?;
    let making = Arc::clone(here.held());
    let daemon_bg = Arc::clone(daemon);
    // Track the blocking worker in `cleanup_work` BEFORE handing off to the blocking pool so
    // direct future cancellation cannot observe `cleanup_work.done()` while `make_public` still
    // holds the path and mutates the cell, and hand off seamlessly to `release_held_behind`'s
    // close-task token before dropping this one (board 15620, hotbed review 404 #2465).
    let cleanup = daemon.cleanup_work.track();
    let made = blocking(move || {
        // Keep `Hold` alive across both `make_public` and asynchronous `OpenCell::close` even if
        // the caller cancels mid-blocking call, and never drop the last `Arc<OpenCell>`
        // synchronously on this blocking thread (board 15620, TASK-79.34).
        struct ReleaseOnDrop {
            daemon: Arc<Daemon>,
            held: Option<Arc<HeldCell>>,
            _cleanup: crate::drain::Doing,
        }
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                // Hand `held` to `release_held_behind` (which acquires its own `cleanup_work`
                // token when unwrapping the last reference) BEFORE `_cleanup` drops.
                if let Some(held) = self.held.take() {
                    drop(release_held_behind(&self.daemon, held));
                }
            }
        }
        let guard = ReleaseOnDrop { daemon: daemon_bg, held: Some(making), _cleanup: cleanup };
        guard.held.as_ref().expect("held until drop").open_cell.make_public()
    })
    .await;
    finish_here(here, made).await
}

/// What the cell at `path` is, and holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CellState {
    pub cell: CellId,
    pub info: ExtentInfo,
    /// What its cell holds, bytes and extents, and whose (TASK-49, TASK-454).
    pub holding: cladefs_core::CellHolding,
    /// Whether it is a public base.
    pub public: bool,
    /// Whether a connection has it open.
    pub open: bool,
    /// The epoch of its latest commit.
    pub committed: u64,
    /// What its uploader has done and has left to do, if its commits upload now.
    pub upload: Option<local_cell::upload::UploadStatus>,
    /// Cold/Fast-WAL durability metadata observed during read-only closed-cell inspection when no
    /// live uploader is running on this host (board 16190, review 719 #4430).
    pub durable: Option<local_cell::upload::InspectedDurability>,
    /// Whether this cell is a host-local ephemeral cell (doc-25).
    pub ephemeral: bool,
    /// The fencing token of this host's placement of it, open or not ([`placement_token`]): none
    /// for an ephemeral cell, which no bucket keeps.
    pub placement: Option<u64>,
    /// The bytes its files take of its host disk, and what it is charged there (doc-22).
    pub disk: Charged,
    /// Logical capacity (in bytes): for initialized `Kind::Disk` cells, the persisted
    /// `BlockDevice` image size rather than the CoW-padded `OpenCell` quota (`info.capacity`).
    pub logical_capacity: u64,
}

/// What a cell takes of its host disk, and what it is charged there: what it takes, its reserve
/// and its writes admitted (doc-22, board 14868).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Charged {
    pub bytes: u64,
    pub charged: u64,
    pub granted: u64,
}

impl Charged {
    /// `open_cell`'s.
    pub fn of(open_cell: &OpenCell) -> Self {
        Self {
            bytes: open_cell.disk_bytes(),
            charged: open_cell.disk_charged(),
            // Telemetry only. Missing samples do not authorize allocations.
            granted: open_cell.granted().ok().flatten().unwrap_or(0),
        }
    }
}

/// What `open_cell`, the cell at `path`, is, and holds; `open` if a connection has it open.
fn state_of(
    daemon: &Daemon,
    open_cell: &OpenCell,
    path: &Path,
    open: bool,
) -> Result<CellState, Errno> {
    let ephemeral = open_cell.is_ephemeral();
    let info = open_cell.info()?;
    let logical_capacity = persisted_disk_size(open_cell)?.unwrap_or(info.capacity);
    Ok(CellState {
        cell: open_cell.cell(),
        info,
        holding: open_cell.holding()?,
        public: open_cell.is_public(),
        open,
        committed: open_cell.committed()?,
        upload: open_cell.upload_status()?,
        durable: None,
        ephemeral,
        placement: (!ephemeral).then(|| placement_token_on(daemon, path)).transpose()?,
        disk: Charged::of(open_cell),
        logical_capacity,
    })
}

/// The fencing token of this host's placement of the bucket-backed cell at `path`, whether a
/// connection has it open or not (board 13879): the one it was placed at, as its description
/// says ([`place`]); or, never placed, the daemon's own, which its uploader takes it with
/// ([`keeping`]).
fn placement_token_on(daemon: &Daemon, path: &Path) -> Result<u64, Errno> {
    let placed = local_cell::upload::blocking(|| local_cell::host_token(path)).map_err(|err| {
        log::warn!("cladefsd: reading the placement of {}: {err:#}", path.display());
        Errno::EIO
    })?;
    placed.map_or_else(|| daemon_token_on(daemon), Ok)
}

/// The fencing token of `daemon`'s placement: `EINVAL` if it names none, logged.
fn daemon_token_on(daemon: &Daemon) -> Result<u64, Errno> {
    cladefs_core::bucket::host_token_on(&daemon.host).map_err(|err| {
        log::error!("cladefsd: {err}");
        Errno::EINVAL
    })
}

/// Reads an open cell's metadata. If its owner let it go meanwhile, close it in a task of its
/// own, like a connection's teardown does (board 10569).
pub(super) fn inspect<T>(
    daemon: &Daemon,
    cell: Arc<OpenCell>,
    read: impl FnOnce(&OpenCell) -> T,
) -> T {
    let result = read(&cell);
    if let Some(cell) = Arc::into_inner(cell) {
        cell.mark_closing();
        let cleanup = daemon.cleanup_work.track();
        drop(daemon.spawn(async move {
            let _cleanup = cleanup;
            cell.close().await;
        }));
    }
    result
}

/// The cells open on `daemon`, writers' and others', by their paths (TASK-50.5).
pub(super) fn list(daemon: &Daemon) -> Result<Vec<(PathBuf, CellState)>, Errno> {
    let mut listed = Ok(Vec::new());
    for (path, cell) in daemon.table.instances() {
        // Even after an error, release every cell through inspect.
        inspect(daemon, cell, |cell| {
            if let Ok(cells) = &mut listed {
                match state_of(daemon, cell, &path, true) {
                    Ok(state) => cells.push((path, state)),
                    Err(err) => listed = Err(err),
                }
            }
        });
    }
    listed
}

/// Decodes the persisted logical `BlockDevice` image size (in bytes) from `open_cell`'s committed
/// `CLADEBLK` root if `open_cell` is a `Kind::Disk` or legacy untyped (`None`) cell whose image
/// has been initialized (board 15947, board 15963, review 534 #3424).
pub(super) fn persisted_disk_size(open_cell: &OpenCell) -> Result<Option<u64>, Errno> {
    if !matches!(open_cell.kind(), None | Some(Kind::Disk)) {
        return Ok(None);
    }
    let root = open_cell.root().inspect_err(|&err| {
        log::error!("cladefsd: reading disk cell {}'s root: {err}", open_cell.cell());
    })?;
    let disk_size = block_device::root_image_size(&root).map_err(|err| {
        log::error!("cladefsd: decoding disk cell {}'s root size: {err:#}", open_cell.cell());
        Errno::EIO
    })?;
    Ok(disk_size.filter(|&size| size > 0))
}

/// Returns the logical capacity (in bytes) of an already-open cell synchronously: for initialized
/// `Kind::Disk` cells, decodes the persisted `BlockDevice` size directly from the committed
/// `CLADEBLK` root rather than returning the CoW-padded `OpenCell` quota (`disk_cell_capacity`,
/// board 15833 / board 15947). Reads `info().capacity` before `root()` so a concurrent first-attach
/// `flush_with_capacity` (which commits the `CLADEBLK` root and padded quota atomically together)
/// can never leave this lookup observing an empty root paired with the padded quota (review 510
/// #3238), and avoids spawning blocking work that outlives a cancelled `Hold` (review 510 #3239).
fn logical_capacity_of(open_cell: &OpenCell) -> Result<u64, Errno> {
    let quota_cap = open_cell.info()?.capacity;
    if let Some(disk_size) = persisted_disk_size(open_cell)? {
        return Ok(disk_size);
    }
    Ok(quota_cap)
}

/// Returns the logical capacity (in bytes) of the cell at `path` on `daemon`: for initialized
/// `Kind::Disk` cells, the persisted `BlockDevice` image size rather than the CoW-padded
/// `OpenCell` quota (board 15947).
pub(super) async fn logical_capacity(daemon: &Arc<Daemon>, path: PathBuf) -> Result<u64, Errno> {
    if let Some(open_cell) = open_by_connection(daemon, &path) {
        return inspect(daemon, open_cell, logical_capacity_of);
    }
    if let Some(kept) = kept(daemon, &cell_dir_key(&path)) {
        let cap = logical_capacity_of(&kept.open_cell);
        release_held(kept).await;
        return cap;
    }
    let held = match daemon.table.writer_or_hold_async(&cell_dir_key(&path), CLOSE_WAIT).await? {
        cladefs_core::cell_table::Holding::Writer(writer) => {
            let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
            return inspect(daemon, open_cell, logical_capacity_of);
        }
        cladefs_core::cell_table::Holding::Held(hold) => {
            close_kept_for_caller(daemon, hold).await?
        }
    };
    if let Some(open_cell) = held.instance() {
        let here = Here::of(daemon, open_cell, Some(held));
        let cap = logical_capacity_of(&here.held().open_cell);
        return finish_here(here, cap).await;
    }
    held.wait_closed_async(CLOSE_WAIT).await?;
    if !exists(&path).await?
        || host_fs::blocking_async(|| {
            local_cell::deleting_host(&path).map_err(|err| stat_failed(&path, err))
        })
        .await?
    {
        return Err(Errno::ENOENT);
    }
    let inspected = inspect_closed(daemon, &path, held).await?;
    if matches!(inspected.kind, None | Some(Kind::Disk)) {
        let disk_size = block_device::root_image_size(&inspected.root).map_err(|err| {
            log::error!("cladefsd: decoding disk cell {}'s root size: {err:#}", inspected.cell);
            Errno::EIO
        })?;
        if let Some(size) = disk_size.filter(|&size| size > 0) {
            return Ok(size);
        }
    }
    Ok(inspected.info.capacity)
}

/// What the cell at `path` on `daemon` is, and holds.
pub(super) async fn stat(daemon: &Arc<Daemon>, path: PathBuf) -> Result<CellState, Errno> {
    if let Some(open_cell) = open_by_connection(daemon, &path) {
        return inspect(daemon, open_cell, |cell| state_of(daemon, cell, &path, true));
    }
    let held = match daemon.table.writer_or_hold_async(&cell_dir_key(&path), CLOSE_WAIT).await? {
        cladefs_core::cell_table::Holding::Writer(writer) => {
            let open_cell = writer.cell().cloned().ok_or(Errno::EBUSY)?;
            return inspect(daemon, open_cell, |cell| state_of(daemon, cell, &path, true));
        }
        cladefs_core::cell_table::Holding::Held(hold) => {
            close_kept_for_caller(daemon, hold).await?
        }
    };
    // Reuse a lingering `OpenCell` whose connection just released it instead of double-opening
    // the same directory, and close through `Here` + `finish_here` so cancellation never drops
    // `OpenCell` synchronously (board 15620, board 2730, board 2922).
    if let Some(open_cell) = held.instance() {
        let here = Here::of(daemon, open_cell, Some(held));
        let state = state_of(daemon, &here.held().open_cell, &path, false);
        return finish_here(here, state).await;
    }
    held.wait_closed_async(CLOSE_WAIT).await?;
    if !exists(&path).await?
        || host_fs::blocking_async(|| {
            local_cell::deleting_host(&path).map_err(|err| stat_failed(&path, err))
        })
        .await?
    {
        return Err(Errno::ENOENT);
    }
    let inspected = inspect_closed(daemon, &path, held).await?;
    let logical_capacity = if matches!(inspected.kind, None | Some(Kind::Disk)) {
        let disk_size = block_device::root_image_size(&inspected.root).map_err(|err| {
            log::error!("cladefsd: decoding disk cell {}'s root size: {err:#}", inspected.cell);
            Errno::EIO
        })?;
        disk_size.filter(|&size| size > 0).unwrap_or(inspected.info.capacity)
    } else {
        inspected.info.capacity
    };
    let placement =
        (!inspected.ephemeral).then(|| placement_token_on(daemon, &path)).transpose()?;
    Ok(CellState {
        cell: inspected.cell,
        info: inspected.info,
        holding: inspected.holding,
        public: inspected.public,
        open: false,
        committed: inspected.committed,
        upload: None,
        durable: inspected.durable,
        ephemeral: inspected.ephemeral,
        placement,
        disk: Charged {
            bytes: inspected.disk_bytes,
            charged: inspected.disk_charged,
            granted: inspected.granted,
        },
        logical_capacity,
    })
}

/// How many cells connections have open on `daemon`, to write (`metrics`).
pub(super) fn open_count(daemon: &Daemon) -> usize {
    daemon.table.writers()
}

/// The cells open for connections on `daemon` whose commits upload now, and what their uploaders
/// have left to do (`metrics`, TASK-91.3).
pub(super) fn upload_statuses(daemon: &Daemon) -> Vec<(CellId, local_cell::upload::UploadStatus)> {
    (daemon.table.instances().into_iter())
        .filter_map(|(_, cell)| {
            inspect(daemon, cell, |cell| {
                // An uploader that stopped on error has no live status to show.
                Some((cell.cell(), cell.upload_status().ok()??))
            })
        })
        .collect()
}

/// cladefs: what each open cell on `daemon` takes of its host disk and is charged there.
pub(super) fn disk_charges(daemon: &Daemon) -> Vec<(CellId, Charged)> {
    (daemon.table.instances().into_iter())
        .filter_map(|(_, cell)| {
            inspect(daemon, cell, |cell| Some((cell.cell(), Charged::of(cell))))
        })
        .collect()
}

/// Convenience wrappers for non-madsim unit tests operating on `Daemon::process()`.
#[cfg(all(test, not(madsim)))]
pub(super) fn table() -> &'static Table {
    &Daemon::process().table
}

#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub fn daemon_bucket() -> Result<Arc<bucket_cell::object_bucket::RoutedBucket>, Errno> {
    daemon_bucket_on(Daemon::process())
}

#[cfg(all(test, not(madsim)))]
pub(super) fn use_bucket(bucket: impl Into<Arc<bucket_cell::object_bucket::RoutedBucket>>) {
    crate::storage::use_bucket_on(Daemon::process(), bucket);
}

/// Sets a newly forked cell's bucket head `level` to `Fsync::Wal` by opening and cleanly closing
/// it with `fsync: Fsync::Wal` (board 16717).
pub(super) async fn set_fsync_wal(daemon: &Arc<Daemon>, path: PathBuf) -> Result<(), CellError> {
    let _hold = hold_alone(daemon, &path).await?;
    let open_cell = attached_detailed(daemon, &path, async |keeping| {
        let keeping = local_cell::upload::Options {
            fsync: bucket_cell::layout::Fsync::Wal,
            // Opening solely to stamp `Head::level = Fsync::Wal` and immediately closing: avoid
            // an eager attach + close detach round trip (board 17272).
            wal_detach_idle: Some(local_cell::upload::WAL_DETACH_IDLE),
            ..keeping
        };
        let opening = Opening::keeping_on(
            daemon.host.clone(),
            keeping,
            cladefs_core::ArenaChoice::BypassCache,
        )
        .guest(false);
        OpenCell::open_with(&path, opening).await
    })
    .await?;
    open_cell.close().await;
    Ok(())
}

/// Spawns the background durable-volume startup/reattach drainer task tracked under `cleanup_work`
/// (boards 16717, 16996, 17273, 17308).
pub(super) fn spawn_wal_drainer(
    daemon: &Arc<Daemon>,
    volume: Arc<local_cell::wal_volume::WalVolume>,
    disk_id: Option<String>,
    discovered: Vec<local_cell::wal_volume::DiscoveredCell>,
) {
    if discovered.is_empty() {
        return;
    }
    let daemon_bg = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        drain_recovered_wal_cells(&daemon_bg, &volume, disk_id.as_deref(), discovered).await;
    }));
}

/// Drains every cell discovered with un-uploaded local files under `<disk>/cells/` in O(cells)
/// (boards 17273, 17308):
/// - Opens the cell in-place using the tenant's shared arena and parks it via [`keep_draining`]
///   (`cut_on_displace = true`, `adoptable`), dropping the path `Hold` immediately so a foreground
///   VM open adopts it in place or displaces it without `EBUSY` or waiting for cold uploads.
/// - On clean upload completion, closes cleanly (detaching `<C>head.wal = None` via CAS).
/// - On `SIGTERM` (`daemon.draining`) or `WalDrainerCoord::cancel_all`, stops immediately without
///   blocking shutdown.
async fn drain_recovered_wal_cells(
    daemon: &Arc<Daemon>,
    volume: &Arc<local_cell::wal_volume::WalVolume>,
    _disk_id: Option<&str>,
    discovered: Vec<local_cell::wal_volume::DiscoveredCell>,
) {
    let mut pending = discovered;
    let mut backoff = std::time::Duration::from_millis(200);
    while !pending.is_empty() {
        if *daemon.draining.borrow() {
            log::info!("cladefsd: stopping durable-volume drainer early due to daemon drain");
            break;
        }
        let mut retry = Vec::new();
        for item in pending {
            let cell_id = item.cell;
            let path = item.path.clone();
            if *daemon.draining.borrow() {
                log::info!("cladefsd: stopping durable-volume drainer early due to daemon drain");
                return;
            }
            let defer_drainer = (|| {
                fail::fail_point!("cladefsd::wal_drainer_cell", |arg| match arg {
                    Some(tid) => format!("{:?}", std::thread::current().id()) == tid,
                    None => true,
                });
                false
            })();
            if defer_drainer {
                retry.push(item);
                continue;
            }
            // Re-check whether the cell still has un-uploaded local files before touching bucket
            // or taking a hold (a foreground VM open may already have opened and uploaded it).
            let still_has = local_cell::wal_volume::cell_has_unuploaded_local_files(&path)
                .await
                // Fail safe (`true`): if local re-check fails, proceed to bucket check rather than skipping.
                .unwrap_or(true);
            if !still_has {
                continue;
            }
            // Coordinate with foreground opens, parked closers, and daemon shutdown via
            // `WalDrainerCoord`. Requeue on contention unless draining so an upload retry is never
            // permanently discarded behind a parked closer from an earlier failed attempt (M19).
            let Some(drain_guard) = daemon.wal_drainers.begin(cell_id) else {
                if !*daemon.draining.borrow() {
                    retry.push(item);
                }
                continue;
            };
            // Resolve this cell's authoritative bucket (supports non-default buckets; High #14).
            let bucket = tokio::select! {
                biased;
                () = crate::drain::started(daemon) => return,
                () = drain_guard.cancelled() => continue,
                res = bucket_of(daemon, &path) => res,
            };
            let bucket = match bucket {
                Ok(bucket) => bucket,
                Err(err) => {
                    log::warn!(
                        "cladefsd: durable-volume drainer resolving bucket for {cell_id}: {err}"
                    );
                    retry.push(item);
                    continue;
                }
            };
            // Read `<C>head` without holding any per-path `Hold`, cancelling immediately if a
            // foreground opener yields this cell or `SIGTERM` begins draining.
            let read = tokio::select! {
                biased;
                () = crate::drain::started(daemon) => return,
                () = drain_guard.cancelled() => continue,
                res = bucket_cell::head::read(&*bucket, cell_id) => res,
            };
            let read = match read {
                Ok(read) => read,
                Err(err) => {
                    log::warn!(
                        "cladefsd: durable-volume drainer failed reading head for {cell_id}: {err}"
                    );
                    retry.push(item);
                    continue;
                }
            };
            let head = match read.head() {
                Ok(Some(head)) => head,
                Ok(None) | Err(bucket_cell::Error::NoCell | bucket_cell::Error::Deleted) => {
                    continue;
                }
                Err(err) => {
                    log::warn!(
                        "cladefsd: durable-volume drainer reading head for {cell_id}: {err}"
                    );
                    retry.push(item);
                    continue;
                }
            };
            if head.deleted() || head.shredded {
                continue;
            }
            let Some(require_wal) = (match head.wal {
                Some(w) if w == volume.id() => Some(Some(volume.id())),
                Some(_) => {
                    // Owned by a different WAL volume; never take or fence it.
                    None
                }
                None => {
                    // `head.wal` is unset (`Fsync::Ordered`, already detached, or force-dropped
                    // onto another host): never take in the background drainer, which could fence
                    // an active writer on another host. Serialize stale `wal-attached` marker
                    // cleanup under a non-displacing path hold + re-read of `<C>head.wal` so a
                    // concurrent foreground open that just reattached can never lose its marker
                    // (Critical #5).
                    if let Ok(stale_hold) =
                        hold_to_fork_within(daemon, &path, std::time::Duration::from_millis(50))
                            .await
                    {
                        if kept(daemon, &cell_dir_key(&path)).is_none()
                            && !drain_guard.is_cancelled()
                            && !*daemon.draining.borrow()
                        {
                            let recheck = tokio::select! {
                                biased;
                                () = crate::drain::started(daemon) => {
                                    drop(stale_hold);
                                    return;
                                }
                                () = drain_guard.cancelled() => None,
                                res = bucket_cell::head::read(&*bucket, cell_id) => Some(res),
                            };
                            if let Some(Ok(recheck)) = recheck
                                && matches!(recheck.head(), Ok(Some(h)) if h.wal.is_none())
                            {
                                let marker = path.join(local_cell::wal_volume::WAL_ATTACHED);
                                // Best-effort cleanup of proven-stale marker while holding path hold.
                                let _ = host_fs::aio::remove_file(&marker).await;
                            }
                        }
                        drop(stale_hold);
                    }
                    None
                }
            }) else {
                continue;
            };

            let Ok(held) = hold_within(daemon, &path, std::time::Duration::from_millis(100)).await
            else {
                // Foreground open already holds the path; let it drive uploads.
                continue;
            };
            if drain_guard.is_cancelled() || *daemon.draining.borrow() {
                drop(held);
                continue;
            }
            #[cfg(not(madsim))]
            let shared_arena = crate::embedded::shared_arena_of(daemon, cell_id.tenant)
                // Optional arena for in-place foreground adoption; falls back to `BypassCache` below.
                .ok()
                .flatten();
            #[cfg(madsim)]
            let shared_arena = None;
            let arena = match shared_arena.clone() {
                Some(shared) => Some(shared),
                // Background drainer only uploads; `BypassCache` works without an extent arena.
                None => Arena::new_on(&daemon.host).ok(),
            };
            let adoptable = Some(AdoptableFor { tenant: cell_id.tenant, shared_arena });
            // Wire `drain_guard.set_cut_short` + daemon drain cancellation into
            // `cladefs_core::caller::with_cancel` so a stalled bucket/KMS call during recovery
            // open cancels promptly for foreground openers and `SIGTERM` shutdown, while still
            // running `open_cell.close().await` if `open_with` already reached the irreversible
            // point (Medium #18).
            let (cancel_tx, cancel_rx) = futures::channel::oneshot::channel::<()>();
            let cancel_slot = Arc::new(std::sync::Mutex::new(Some(cancel_tx)));
            let cancel_for_guard = Arc::clone(&cancel_slot);
            if !drain_guard.set_cut_short(Arc::new(move || {
                if let Some(tx) = cancel_for_guard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    // Receiver already dropped means `open_with` already returned.
                    let _ = tx.send(());
                }
            })) {
                drop(held);
                continue;
            }
            let cancel_for_drain = Arc::clone(&cancel_slot);
            let daemon_for_drain = Arc::clone(daemon);
            let drain_watcher = daemon.spawn(async move {
                crate::drain::started(&daemon_for_drain).await;
                if let Some(tx) = cancel_for_drain
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    // Receiver already dropped means `open_with` already returned.
                    let _ = tx.send(());
                }
            });
            let opened = cladefs_core::caller::with_cancel(
                cancel_rx,
                attached_detailed(daemon, &path, async |keeping| {
                    // A recovery hint cannot supply a different directory's backing volume.
                    if keeping.volume.as_ref().map(|v| v.id()) != Some(volume.id()) {
                        return Err(cladefs_core::Error::new(anyhow::anyhow!(
                            "WAL volume does not own the recovery directory"
                        )));
                    }
                    let keeping = local_cell::upload::Options {
                        require_wal,
                        wal_detach_idle: Some(std::time::Duration::ZERO),
                        ..keeping
                    };
                    let arena_choice = match arena {
                        Some(arena) => cladefs_core::ArenaChoice::Tenant(arena),
                        None => cladefs_core::ArenaChoice::BypassCache,
                    };
                    let opening = Opening::keeping_on(daemon.host.clone(), keeping, arena_choice)
                        .guest(false);
                    OpenCell::open_with(&path, opening).await
                }),
            )
            .await;
            drain_watcher.abort();

            match opened {
                Ok(open_cell) => {
                    if drain_guard.is_cancelled() || *daemon.draining.borrow() {
                        if let Some(cut) = open_cell.cut_short() {
                            cut();
                        }
                        open_cell.close().await;
                        drop(held);
                        drop(drain_guard);
                        if *daemon.draining.borrow() {
                            return;
                        }
                        continue;
                    }
                    let wait_fut = open_cell.wait_uploaded_future();
                    match keep_draining(daemon, &held, open_cell, adoptable) {
                        Ok((weak_held, mut displaced_rx)) => {
                            // Release both `held` and `drain_guard` now that the cell is parked in
                            // `daemon.table` (`adoptable`, `cut_on_displace = true`): foreground
                            // opens adopt it in place without `EBUSY` or cutting short its running
                            // uploader (board 17273).
                            drop(held);
                            drop(drain_guard);
                            let mut draining_rx = daemon.draining.subscribe();
                            let drain_stop = async {
                                while !*draining_rx.borrow() {
                                    if draining_rx.changed().await.is_err() {
                                        break;
                                    }
                                }
                            };
                            let uploaded_res = match wait_fut {
                                Ok(wait_fut) => {
                                    futures::pin_mut!(wait_fut);
                                    futures::pin_mut!(drain_stop);
                                    let wait_or_displaced = futures::future::select(
                                        wait_fut,
                                        futures::future::select(&mut displaced_rx, drain_stop),
                                    )
                                    .await;
                                    match wait_or_displaced {
                                        futures::future::Either::Left((res, _)) => Some(res),
                                        futures::future::Either::Right(_) => None,
                                    }
                                }
                                Err(err) => Some(Err(err)),
                            };
                            match uploaded_res {
                                Some(Ok(())) => {
                                    bucket_cell::buggify::maybe_yield("wal_drainer::before_detach")
                                        .await;
                                    // Explicitly detach `<C>head.wal = None` BEFORE closing so a
                                    // transient disk/bucket error during close never leaves
                                    // `head.wal` attached without retrying (board 17273).
                                    let detached = {
                                        let fut = weak_held
                                            .upgrade()
                                            .map(|h| h.open_cell.detach_wal_if_caught_up());
                                        match fut {
                                            Some(fut) => tokio::select! {
                                                biased;
                                                () = crate::drain::started(daemon) => return,
                                                _ = &mut displaced_rx => Ok(()),
                                                res = fut => res,
                                            },
                                            None => Ok(()),
                                        }
                                    };
                                    // Coordinate clean close with foreground opens via
                                    // `WalDrainerCoord` (same lock order: `close_guard` before
                                    // `close_hold`) and wire `cut_short` so a foreground VM open
                                    // arriving during the final close checkpoint hurries teardown
                                    // immediately instead of stalling 10s for `EBUSY`.
                                    let mut closed_or_displaced = weak_held.upgrade().is_none();
                                    if !closed_or_displaced
                                        && let Some(close_guard) =
                                            daemon.wal_drainers.begin(cell_id)
                                    {
                                        // Use non-displacing `hold_to_fork_within` so we inspect
                                        // `kept` identity BEFORE taking or closing anything (Medium #19).
                                        if let Ok(close_hold) = hold_to_fork_within(
                                            daemon,
                                            &path,
                                            std::time::Duration::from_millis(100),
                                        )
                                        .await
                                        {
                                            let is_ours = !close_guard.is_cancelled()
                                                && !*daemon.draining.borrow()
                                                && kept(daemon, &cell_dir_key(&path)).is_some_and(
                                                    |cur| {
                                                        weak_held
                                                            .upgrade()
                                                            .is_some_and(|w| Arc::ptr_eq(&cur, &w))
                                                    },
                                                );
                                            if is_ours {
                                                let taken = close_hold.take_kept();
                                                if let Some(cut) = taken
                                                    .as_ref()
                                                    .and_then(|k| k.held.open_cell.cut_short())
                                                    && !close_guard.set_cut_short(Arc::clone(&cut))
                                                {
                                                    cut();
                                                }
                                                close_kept_clean(daemon, taken).await;
                                                closed_or_displaced = true;
                                            } else if weak_held.upgrade().is_none() {
                                                closed_or_displaced = true;
                                            }
                                            drop(close_hold);
                                        }
                                        drop(close_guard);
                                    }
                                    if !closed_or_displaced
                                        && weak_held.upgrade().is_some()
                                        && !*daemon.draining.borrow()
                                    {
                                        spawn_drainer_parked_closer(
                                            daemon,
                                            cell_id,
                                            path.clone(),
                                            weak_held,
                                            true,
                                        );
                                    }
                                    match detached {
                                        Ok(()) => {
                                            log::info!(
                                                "cladefsd: durable-volume drainer drained cell {cell_id}"
                                            );
                                        }
                                        Err(err) => {
                                            log::warn!(
                                                "cladefsd: durable-volume drainer detaching head.wal for {cell_id}: {err}"
                                            );
                                            if !*daemon.draining.borrow() {
                                                retry.push(item);
                                            }
                                        }
                                    }
                                }
                                Some(Err(err)) => {
                                    log::warn!(
                                        "cladefsd: durable-volume drainer uploading {cell_id}: {err}"
                                    );
                                    let mut closed_or_displaced = weak_held.upgrade().is_none();
                                    if !closed_or_displaced
                                        && let Ok(close_hold) = hold_to_fork_within(
                                            daemon,
                                            &path,
                                            std::time::Duration::from_millis(100),
                                        )
                                        .await
                                    {
                                        let is_ours = kept(daemon, &cell_dir_key(&path))
                                            .is_some_and(|cur| {
                                                weak_held
                                                    .upgrade()
                                                    .is_some_and(|w| Arc::ptr_eq(&cur, &w))
                                            });
                                        if is_ours {
                                            let taken = close_hold.take_kept();
                                            close_kept(daemon, taken).await;
                                            closed_or_displaced = true;
                                        } else if weak_held.upgrade().is_none() {
                                            closed_or_displaced = true;
                                        }
                                        drop(close_hold);
                                    }
                                    if !closed_or_displaced
                                        && weak_held.upgrade().is_some()
                                        && !*daemon.draining.borrow()
                                    {
                                        spawn_drainer_parked_closer(
                                            daemon,
                                            cell_id,
                                            path.clone(),
                                            weak_held,
                                            false,
                                        );
                                    }
                                    if !*daemon.draining.borrow() {
                                        retry.push(item);
                                    }
                                }
                                None => {
                                    // Foreground open adopted/displaced this cell OR daemon began
                                    // draining; stop draining this cell cleanly.
                                }
                            }
                        }
                        Err(open_cell) => {
                            open_cell.close().await;
                            drop(held);
                            drop(drain_guard);
                        }
                    }
                }
                Err(err) => {
                    drop(held);
                    let cancelled = drain_guard.is_cancelled();
                    drop(drain_guard);
                    let errno = err.errno;
                    if matches!(errno, Errno::ESTALE | Errno::ENOENT | Errno::EROFS | Errno::EPERM)
                    {
                        log::info!(
                            "cladefsd: durable-volume drainer skipping {cell_id} (moved/fenced): {err}"
                        );
                    } else {
                        log::warn!(
                            "cladefsd: durable-volume drainer opening {cell_id}: {err}; retrying"
                        );
                        if !cancelled && !*daemon.draining.borrow() {
                            retry.push(item);
                        }
                    }
                }
            }
        }
        pending = retry;
        if !pending.is_empty() && !*daemon.draining.borrow() {
            tokio::select! {
                biased;
                () = crate::drain::started(daemon) => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(std::time::Duration::from_secs(2));
        }
    }
}

/// Spawns a `cleanup_work`-tracked closer keyed on `weak_held` whenever a drainer's inline 100ms
/// close hold expires while the parked cell is still alive (e.g. behind a concurrent `ForkCell`),
/// retrying close independently of discovery/detach so parked cells never leak (M19).
fn spawn_drainer_parked_closer(
    daemon: &Arc<Daemon>,
    cell_id: CellId,
    close_path: PathBuf,
    weak_held: Weak<HeldCell>,
    clean: bool,
) {
    let daemon_close = Arc::clone(daemon);
    let cleanup = daemon.cleanup_work.track();
    drop(daemon.spawn(async move {
        let _cleanup = cleanup;
        let mut drained = daemon_close.draining.subscribe();
        loop {
            if weak_held.upgrade().is_none() || *drained.borrow() {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                res = drained.changed() => {
                    if res.is_err() || *drained.borrow() {
                        return;
                    }
                }
            }
            if weak_held.upgrade().is_none() || *drained.borrow() {
                return;
            }
            if let Some(close_guard) = daemon_close.wal_drainers.begin(cell_id) {
                if let Ok(close_hold) = hold_to_fork_within(
                    &daemon_close,
                    &close_path,
                    std::time::Duration::from_millis(100),
                )
                .await
                {
                    let still_in_kept = kept(&daemon_close, &cell_dir_key(&close_path))
                        .is_some_and(|cur| {
                            weak_held.upgrade().is_some_and(|w| Arc::ptr_eq(&cur, &w))
                        });
                    if !still_in_kept {
                        drop(close_hold);
                        drop(close_guard);
                        return;
                    }
                    if !close_guard.is_cancelled() && !*drained.borrow() {
                        let taken = close_hold.take_kept();
                        if clean {
                            if let Some(cut) =
                                taken.as_ref().and_then(|k| k.held.open_cell.cut_short())
                                && !close_guard.set_cut_short(Arc::clone(&cut))
                            {
                                cut();
                            }
                            close_kept_clean(&daemon_close, taken).await;
                        } else {
                            close_kept(&daemon_close, taken).await;
                        }
                        drop(close_hold);
                        drop(close_guard);
                        return;
                    }
                    drop(close_hold);
                }
                drop(close_guard);
            }
        }
    }));
}

#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    use super::*;
    use shuttle::{future::block_on, thread};
    use std::time::Duration;

    #[test]
    fn exclusive_operations_and_fork_openers_cannot_overlap() {
        shuttle::check_random(
            || {
                let daemon = Daemon::new();
                let path = Path::new("pending-cell");
                let fork = {
                    let daemon = daemon.clone();
                    thread::spawn(move || {
                        match block_on(hold_to_fork_within(&daemon, path, Duration::ZERO)) {
                            Ok(held) => {
                                thread::yield_now();
                                assert!(daemon.table.try_hold(&cell_dir_key(path)).is_none());
                                drop(held);
                            }
                            Err(errno) => assert_eq!(errno, Errno::EBUSY),
                        }
                    })
                };
                match block_on(hold_alone_within(&daemon, path, Duration::ZERO)) {
                    Ok(held) => {
                        thread::yield_now();
                        assert!(daemon.table.try_hold(&cell_dir_key(path)).is_none());
                        drop(held);
                    }
                    Err(errno) => assert_eq!(errno, Errno::EBUSY),
                }
                fork.join().unwrap();
                // Neither a failed claim nor a completed operation may prevent the next migration.
                drop(block_on(hold_alone_within(&daemon, path, Duration::ZERO)).unwrap());
            },
            32,
        );
    }
}
