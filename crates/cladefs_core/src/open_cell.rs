// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! An extent store for a guest's own filesystem, Fxfs in its kernel: what a VMM's virtio
//! extent-store device serves (backlog doc-4), through the extent daemon (`crate::cladefsd`).
//!
//! An [`OpenCell`] is an image (`crates/local_cell`) whose extents the guest writes, reads and
//! frees by ID. Its I/O copies between the image's files and guest memory, and blocks the calling
//! thread: a device's queue threads call it.
//!
//! Sealed extents are cached in physical memory (`crate::cache`), keyed by extent ID, which every
//! open cell and window in the process shares: each a table of its pages, which are read in from
//! the open cell as they are first read or mapped, and evicted as memory runs out. Windows map them
//! read-only: one copy of each page, whichever open cell or fork maps it, as an extent never
//! changes once sealed, its ID its cell's to write once, which the open cell keeps to (TASK-79.6).
//! Its pages are read from any of the open cells that asked for it, open still, that hold it
//! (TASK-79.7). Reads of sealed extents read it too (TASK-32): the guest's filesystem reads its
//! metadata, which it maps not, so a fork reads what its base's other forks read before from
//! memory, not the open cell. Reads of open extents go to the open cell. The
//! open cell's files bypass the host's page cache.
//!
//! cladefs: windows map sealed extents and zeros alone, read-only (backlog doc-13): an open extent
//! is written only by `WRITE`, and a `MAP` of one fails (`EPERM`). A writer's window copies on
//! write: a write to a page gives the window a private copy of it (`crate::dax`), which no extent
//! names, so that no commit changes anything in a window.

mod opening;
#[cfg(test)]
mod tests;

pub use opening::{ArenaChoice, InspectedCell, Opening};

use crate::cache::{CachedExtent, CachedIn};
use crate::cell_dir;
use crate::dax::{
    Dax, DaxMapping, DaxWindow, SecondStage, Source, WindowChangeKind, WindowChanges,
};
use crate::error::{Errno, Error, Result};
use crate::faults::failpoint;
use crate::halt::{CellMutex, CellRwLock, Halt};
use crate::host_cell;
#[cfg(not(madsim))]
use crate::host_cell::CellOf;
use crate::memory::{VolatileSlice, VolatileSliceMut, gather, scatter};
use crate::pages::ArenaId;
use crate::stats::{self, Counter};
use bucket_cell::cell::Kind;
use bucket_cell::layout::CellId;
use bucket_cell::trace;
use extent_device::{ExtentId, NoExtent, OtherCell, SealedExtent};
use local_cell::{
    HostDir, LocalCell, NoSpace, NotQuiescent, SpentExtent, TooLong, TooSmall, Unaligned,
    Unsectored,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, PoisonError};

/// What an open cell holds, as doc-4's `INFO` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentInfo {
    /// The most bytes the open cell's extents may hold.
    pub capacity: u64,
    /// The bytes its extents hold.
    pub used: u64,
    /// The bytes it can still take.
    pub available: u64,
    /// One more than the highest sequence number of the extents the cell holds, as of
    /// its opening, and of those written since: where fxfs looks for orphans below. A number
    /// freed past it is minted no more, its writer minting from [`Info::sequence_floor`]
    /// (TASK-165.9).
    pub next_sequence: u64,
    /// cladefs: the lowest sequence number the guest may mint from: its writer's range's start,
    /// with an uploader (doc-7, The head), past which the open cell need hold nothing.
    pub sequence_floor: u64,
}

/// cladefs: what a cell holds, and whose it is: the bytes its extents hold (TASK-49), what
/// billing an open cell alone charges it and what it shares with the cells it was forked from; and
/// how many extents they are (TASK-454), which what an open cell holds in memory grows with
/// (TASK-443.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CellHolding {
    /// The bytes its extents hold.
    pub bytes: Whose,
    /// How many extents it holds.
    pub extents: Whose,
}

/// cladefs: a count of what an open cell holds ([`CellHolding`]), split by whose it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Whose {
    /// Of the extents its cell wrote.
    pub own: u64,
    /// Of the extents it inherited from the cells it was forked from, which may still share
    /// them.
    pub inherited: u64,
}

/// A mapping of an open cell's DAX window, as a snapshot of its VM records it, to map it again
/// where the VM is restored ([`OpenCell::window_mappings`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowMapping {
    /// Where in the window it is.
    pub window_offset: u64,
    /// How many bytes it maps.
    pub len: u64,
    /// What it maps.
    pub contents: MappingContents,
}

/// Result of [`OpenCell::fork_live_local`] (board 16541): either opened locally on this host with
/// its fork bucket protocol running in the background (`Local`), or materialized synchronously via
/// `fork_through_on` when the writer did not retain an in-memory snapshot for the scratch version
/// (`Synced`).
pub enum LiveForked {
    Local(OpenCell),
    Synced,
}

/// What a [`WindowMapping`] maps, read-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingContents {
    /// A sealed extent's bytes.
    Extent {
        /// The extent.
        extent: ExtentId,
        /// Where in it the bytes mapped start.
        offset: u64,
    },
    /// Zeros.
    Zeros,
}

/// cladefs: what an open cell opened is: who writes it, and whether every tenant reads it. It says
/// what may be done to it, which each of its methods that changes it checks, rather than each
/// caller (TASK-160.10). Fixed once it is open, with its uploader, which says whether it is a
/// version, as the extent daemon has it before anything asks it to do anything (`cladefsd::cells`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellAccess {
    /// Who writes it.
    pub role: CellRole,
    /// Whether its cell is public ([`OpenCell::make_public`]): a base every tenant's VM
    /// processes fork, its pages the default arena's, which each holds. As its directory said as
    /// it opened, which fails if it can't be read: an open cell made public is so to those opened
    /// since.
    pub public: bool,
}

/// cladefs: who writes an open cell ([`CellAccess`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellRole {
    /// Its writer: a guest's filesystem, or the work on it of whatever opened it.
    Writer,
    /// None: it is a version (doc-7, Versions), the name of a state, which any number of hosts read
    /// and fork at once.
    Version,
}

impl CellAccess {
    /// `Ok` if what the open cell holds may change: its extents and commits, which only its
    /// writer's do, and of no public base. A version refuses with `EROFS`; a
    /// public base with `EPERM`, as what changed would be every tenant's that forks it (TASK-43).
    pub fn may_write(self) -> Result<()> {
        match self {
            Self { public: true, .. } => Err(Errno::EPERM),
            Self { role: CellRole::Version, .. } => Err(Errno::EROFS),
            Self { role: CellRole::Writer, public: false } => Ok(()),
        }
    }

    /// `Ok` if the open cell's capacity may change, its writer's alone: `EROFS` for a version,
    /// whose forks take it as it is. A public base's grows, as no fork it made
    /// shares it.
    pub fn may_resize(self) -> Result<()> {
        match self.role {
            CellRole::Writer => Ok(()),
            CellRole::Version => Err(Errno::EROFS),
        }
    }

    /// `Ok` if the open cell may mutate its versions (`make_version`, `drop_versions`,
    /// `share_version`): its writer's alone; `EROFS` for a kept version store (board 5554).
    pub fn may_version(self) -> Result<()> {
        match self.role {
            CellRole::Writer => Ok(()),
            CellRole::Version => Err(Errno::EROFS),
        }
    }

    /// `Ok` if the open cell may be forked or made public, which changes none of its extents, as a
    /// version and a public base may.
    pub fn may_manage(self) -> Result<()> {
        match self.role {
            CellRole::Writer | CellRole::Version => Ok(()),
        }
    }
}

/// cladefs: what a request changes of an open cell, which [`OpenCell::admit`] admits it to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Changing {
    /// What it holds: its extents and commits ([`CellAccess::may_write`]).
    Contents,
    /// Its capacity ([`CellAccess::may_resize`]).
    Capacity,
    /// Its versions: making, dropping, or sharing versions ([`CellAccess::may_version`]).
    Versions,
    /// Its cell, not what it holds: forks and publicity ([`CellAccess::may_manage`]).
    Cell,
}

/// cladefs: witness that an open cell's standing was checked by [`OpenCell::admit`] before a
/// mutating operation runs (TASK-636, board 2702).
#[must_use]
pub(super) struct Admitted<'a>(&'a OpenCell);

impl Admitted<'_> {
    fn local(&self) -> &Arc<LocalCell<HostDir>> {
        &self.0.local
    }

    fn uploader(&self) -> Option<&local_cell::upload::Uploader<HostDir>> {
        self.0.uploader.as_ref()
    }
}

/// A copying DAX window prepared by [`OpenCell::prepare_copying_dax_window`] (or a read-only
/// window prepared by [`crate::ReadOnlyCell::prepare_dax_window`]) and not yet installed; dropping
/// it discards the window cleanly without mutating the cell.
pub struct PreparedDax(pub(crate) Dax);

/// An open cell: the extent store a guest's filesystem lives on. See the module docs.
pub struct OpenCell {
    /// cladefs: the host context this open cell runs on (board 10962).
    pub host: Arc<crate::Host>,
    local: Arc<LocalCell<HostDir>>,
    /// cladefs: the bucket the open cell's description names, which its cell is kept in
    /// (`host_cell::Opened`, TASK-165.6).
    bucket: Arc<bucket_cell::object_bucket::RoutedBucket>,
    /// cladefs: where it was opened: its directory, which keeps what it was forked from.
    path: std::path::PathBuf,
    dax: CellMutex<Option<Dax>>,
    /// cladefs: the arenas of physical memory its extents' pages are of (TASK-43).
    arenas: Arenas,
    /// cladefs: the open cells it was forked from, nearest first, as of the forks
    /// ([`cell_dir::ancestry`]).
    forked_from: Arc<Vec<(u64, std::path::PathBuf)>>,
    /// cladefs: the uploader of the cell to object storage, which opened it, taking its
    /// head, or holds its version: what doc-4's `COMMIT_UPLOADED` commits wait for (TASK-165.9);
    /// none once its close took it.
    uploader: Option<local_cell::upload::Uploader<HostDir>>,
    /// cladefs: of an ephemeral cell's open cell, its keys held among the host's while it is open,
    /// as an uploader holds a bucket cell's (doc-25, TASK-698.7).
    keys: Option<bucket_cell::keys::RingHold>,
    /// cladefs: of an open cell opened for a guest, a fork of a version, its version's read
    /// evidence of its tenant's: what predicts its reads, fetched ahead, and its guest's boot,
    /// measured against it, and recorded, if it records (`crate::evidence`, TASK-702.2,
    /// TASK-702.3).
    evidence: Option<crate::evidence::Evidence>,
    /// cladefs: RAII membership guard for the host-wide adaptive [`crate::hydrate::HostHydrator`]
    /// keyed by parent version [`bucket_cell::layout::Origin`] (board 15562).
    hydration: Option<crate::hydrate::ForkGuard>,
    /// cladefs: parent/version [`bucket_cell::layout::Origin`] for forks and read-only version
    /// stores (even when `guest == false`), enabling explicit [`OpenCell::warm_base`] pre-warming
    /// ahead of guest opens (board 15656).
    forked_origin: Option<bucket_cell::layout::Origin>,
    /// cladefs: held, shared, by writes, which open extents, and alone by a fork only once nothing
    /// is open, which none comes between ([`OpenCell::fork_quiescent`]).
    opening: CellRwLock<()>,
    /// Serializes `make_version` and `drop_versions` source-path bookkeeping (`versions_made`)
    /// without forcing `drop_versions` to hold `opening.write` across bucket RPCs (board 15845).
    /// Always acquired before `opening`.
    versions_ops: CellRwLock<()>,
    /// cladefs: the window's latest changes, which a refused fault's log tells of the page it was
    /// on ([`OpenCell::refused`], TASK-44.12).
    changes: CellMutex<WindowChanges>,
    /// cladefs: the turns its daemon has taken at making its commits local behind them
    /// ([`OpenCell::flush_turned`]): how a commit's lag is told in turns, which the daemon's
    /// load stretches, rather than in time (TASK-110).
    flush_turns: std::sync::atomic::AtomicU64,
    /// Monotonic counter bumped whenever `OpenCell::free` replaces a live `DaxWindow` extent
    /// mapping with zeros (hotbed review 270 finding 1489).
    window_freed: std::sync::atomic::AtomicU64,
    /// cladefs: what each of its locks is locked through: set by a panic holding one, after which
    /// it serves nothing more (`crate::halt`, TASK-153.16).
    halt: Halt,
    /// cladefs: whether it was closed ([`OpenCell::close`]), which its drop then does again not.
    closed: bool,
    /// cladefs: the incarnation of the host it was opened on: one gone since, killed, closes
    /// nothing, as a killed process doesn't (board 14567).
    incarnation: node_local::Incarnation,
    /// cladefs: what reads its extents whose data is in the bucket: of the bucket its uploader
    /// keeps the cell in, keeping what it fetches in the host's cache, if it has one.
    fetcher: Arc<crate::bucket::HostFetcher>,
    /// Test hook: if set, the next [`OpenCell::make_version`] call signals `entered` and awaits
    /// `proceed` right between sampling `self.versions()` and calling `host_cell::made_version_on`
    /// (board 15829, review 469 #2971).
    #[cfg(test)]
    before_made_version: std::sync::Mutex<
        Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>,
    >,
    /// Test observation flag set in [`OpenCell::drop_versions`] only after `versions_ops` is
    /// acquired and right before calling `uploader.drop_versions` (review 515 #3296).
    #[cfg(test)]
    drop_reached_uploader: std::sync::atomic::AtomicBool,
    /// Test hook: if set, [`OpenCell::drop_versions`] signals `entered` and awaits `proceed` right
    /// after arming its cancellation-safe cleanup guard and before awaiting `uploader.drop_versions`
    /// (review 518 #3310).
    #[cfg(test)]
    before_drop_uploader: std::sync::Mutex<
        Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>,
    >,
    /// cladefs: invoked once after all other fields of this open cell have dropped (board 8237,
    /// board 11701): last field so its `Drop` runs after `local` and `uploader` are closed.
    on_close: OnClose,
}

/// Typed close hook stored as the final field of [`OpenCell`] so it fires after the cell's
/// underlying storage and uploader have fully dropped (board 8237, board 11701).
#[derive(Default)]
struct OnClose(std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl Drop for OnClose {
    fn drop(&mut self) {
        if let Some(callback) = self.0.get_mut().unwrap_or_else(PoisonError::into_inner).take() {
            callback();
        }
    }
}

/// cladefs: an open cell says it closed as it is dropped, its close done ([`OpenCell::on_close`]):
/// what its writer's entry in the daemon's cell table waits for (board 14748).
impl crate::cell_table::SaysClosed for OpenCell {
    fn when_closed(&self, closed: Box<dyn FnOnce() + Send>) {
        self.on_close(closed);
    }
}

/// cladefs: a version of a cell, as a VM snapshot holds it and its restores fork it
/// (`CellClient::make_version`, `DaemonConnection::open_forked`): the cell's tenant, its
/// ID and the version's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CellVersion {
    /// The cell's tenant.
    pub tenant: u64,
    /// The cell's ID, its cell's.
    pub cell: u64,
    /// The version's ID.
    pub version: u64,
}

/// cladefs: what a VM snapshot records for one extent device (`CellClient::snapshot_cell`):
/// either a bucket-backed version (restored by forking on any host), or a host-local ephemeral
/// cell quiesced at its latest commit (restored in place on the same host).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CellSnapshot {
    /// A bucket-backed version of a cell, forked on restore.
    Version(CellVersion),
    /// A host-local ephemeral cell quiesced at commit `committed`, reopened in place on restore
    /// (`EEXIST` if the cell was modified or replaced since the snapshot).
    LocalEphemeral {
        /// The cell's tenant.
        tenant: u64,
        /// The cell's ID.
        cell: u64,
        /// The cell's latest commit number when the snapshot was taken.
        committed: u64,
    },
}

/// cladefs: a version of a cell ([`OpenCell::versions`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    /// Its ID, unique in its cell.
    pub id: u64,
    /// Whether the cell's head names it: forks of it on other hosts are made then.
    pub uploaded: bool,
    /// Whether forks of it into other tenants' cells are made.
    pub shared: bool,
}

/// cladefs: the `MAP`s of open extents refused (backlog doc-13), which no guest makes: a tripwire,
/// which the daemon's metrics show.
// The process's count, every simulated host's together, as a process's metrics are.
static OPEN_MAPS_REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cladefs: the `MAP`s of open extents refused so far.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn open_maps_refused() -> u64 {
    OPEN_MAPS_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

/// cladefs: refuses a `MAP` of `extent`, open: counts and logs it (each of the first thousand, and
/// every power of two after), and returns `EPERM`.
fn refuse_open_map(extent: ExtentId) -> Errno {
    let count = OPEN_MAPS_REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if count <= 1000 || count.is_power_of_two() {
        log::warn!(
            "cladefs: a MAP of {extent:?}, open, refused: windows map sealed extents alone ({count} \
             so far)"
        );
    }
    Errno::EPERM
}

/// The barriers a write is ordered with (doc-4's `WRITE` flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteBarriers<'a> {
    /// A barrier precedes the write (`WRITE_BARRIER`).
    pub before: bool,
    /// A commit follows it (`WRITE_COMMIT`), which seals the extent it writes too.
    pub after: Option<Commit>,
    /// The root that commit sets, if any (`WRITE_ROOT`), as a `COMMIT`'s with `COMMIT_ROOT` does:
    /// a sync's journal write, whose end the guest's filesystem records there (TASK-153.13).
    pub root: Option<&'a [u8]>,
}

/// What a commit asks to wait for (board 7409): a guest's commit, which a replicated cell upgrades
/// to its `replicated.fsync` / `Replicated` level (doc-21), or an ordering-only pre-barrier
/// (`WRITE_BARRIER`), which orders prior writes ahead of the write it precedes without waiting for
/// durability.
#[derive(Clone, Copy)]
enum CommitRequest {
    AdmittedDisk,
    Commit(Commit),
    Barrier,
}

impl CommitRequest {
    fn level(self) -> &'static str {
        match self {
            Self::Commit(commit) => commit.level(),
            Self::Barrier | Self::AdmittedDisk => Commit::Ordered.level(),
        }
    }
}

/// Where upload lag is enforced for an ordered image commit. Both paths wait for a
/// configured WAL. A guest disk admits work before taking the image lock so a stalled
/// uploader cannot block faults that need that lock (board 17452).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UploadLag {
    OnCommit,
    OnGuestAdmission,
}

/// When a commit completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commit {
    /// Once ordered: the open cell makes it local soon after.
    Ordered,
    /// Once uploaded (`COMMIT_UPLOADED`): its segments acknowledged by the bucket, if the open
    /// cell has one; local, if not.
    Uploaded,
}

impl Commit {
    /// Its level's name, as doc-12 and the traces say it.
    pub fn level(self) -> &'static str {
        match self {
            Commit::Ordered => "ordered",
            Commit::Uploaded => "uploaded",
        }
    }
}

/// cladefs: the errno of the uploader's failure (`Failure::errno`): `EIO`, logged, for one the
/// open cell failed to read or write.
fn upload_errno(failure: local_cell::upload::Failure) -> Errno {
    crate::bucket::errno(&failure).unwrap_or_else(|| {
        log::error!("cladefs: uploading the open cell's commits: {failure}");
        Errno::EIO
    })
}

/// cladefs: the errno of a read from the bucket that failed with `error`: the uploader's failure's,
/// or the open cell's (TASK-165.8).
fn fetch_errno(error: anyhow::Error) -> Errno {
    match error.downcast::<local_cell::upload::Failure>() {
        Ok(failure) => upload_errno(failure),
        Err(error) => errno(error),
    }
}

/// cladefs: lets `cell` go, and, if this was its last reference, closes it ([`OpenCell::close`]),
/// holding no thread as it waits: as every holder of the daemon's open cells lets one go (doc-24,
/// step 9), so that whichever holds it last, a connection's teardown, a request or a fork, closes it,
/// awaited, and none closes it in its drop, which blocks.
pub async fn release(cell: Arc<OpenCell>) {
    if let Some(cell) = Arc::into_inner(cell) {
        // Mark closing synchronously before awaiting close so a concurrent opener waits for close
        // instead of observing `claimed[id] == false` and failing with `EBUSY` (board 11340).
        cell.mark_closing();
        // Last-owner cleanup must outlive even a disconnected control call.
        crate::caller::finish_to_end(cell.close()).await;
    }
}

/// cladefs: the span of a commit's wait for object storage to hold the commits up to `epoch`, or
/// as many of them as its lag allows (`bucket_cell::trace`, TASK-258).
fn upload_wait(epoch: u64) -> trace::Span {
    let span = trace::Span::start("commit.upload_wait");
    span.set_count(trace::COMMIT, epoch);
    span
}

/// The errno of the open cell's error, as doc-4 has them: each of the open cell's errors its own,
/// and any other the open cell failing to read or write, `EIO`, logged. The one list of them, which
/// every request shares.
pub fn errno(error: anyhow::Error) -> Errno {
    if let Some(&errno) = error.downcast_ref::<Errno>() {
        // cladefs: one said already, as a halt's (`crate::halt`), passed on as it was.
        errno
    } else if error.is::<NoExtent>() {
        Errno::ENOENT
    } else if error.is::<SealedExtent>() || error.is::<SpentExtent>() || error.is::<OtherCell>() {
        Errno::EPERM
    } else if error.is::<NoSpace>()
        || error.is::<TooSmall>()
        || error.is::<local_cell::footprint::DiskFull>()
    {
        // cladefs: and its disk, or its tenant's limits, refusing it (doc-22).
        Errno::ENOSPC
    } else if error.is::<Unaligned>()
        || error.is::<Unsectored>()
        || error.is::<TooLong>()
        || error.is::<local_cell::LastSequence>()
    {
        Errno::EINVAL
    } else if full_disk(&error) {
        // cladefs: the host's disk refusing what the open cell makes for the request, a raw file or
        // a segment's, its admission past (doc-22, TASK-539.12): a full disk to the guest, as its
        // admission's refusal is, not an I/O error. An open cell failed says so instead, and has
        // none.
        Errno::ENOSPC
    } else {
        log::error!("cladefs: extent store: {error:#}");
        Errno::EIO
    }
}

/// cladefs: whether `error` is the host's disk saying it is full.
pub(crate) fn full_disk(error: &anyhow::Error) -> bool {
    error.chain().filter_map(|cause| cause.downcast_ref::<std::io::Error>()).any(|err| {
        err.raw_os_error() == Some(libc::ENOSPC) || err.kind() == std::io::ErrorKind::StorageFull
    })
}

// cladefs: closing the open cell frees its cell to be opened again, though caches of its extents
// may hold its open cell still, to read them.
impl Drop for OpenCell {
    fn drop(&mut self) {
        // cladefs: closed already, as the daemon closes its open cells (TASK-685.3).
        if self.closed {
            return;
        }
        // cladefs: the daemon closes every open cell it has, awaited ([`release`]): under madsim,
        // an open cell dropped open is one it let go of where it couldn't wait (doc-24, step 9);
        // but for its host's dying, killed, which closes nothing, as a process killed doesn't.
        // cladefs: nor one of an incarnation killed since, whose tasks the simulation may drop
        // only as the host started again (`node_local::Incarnation`, board 14567).
        if cfg!(madsim) && self.incarnation.is_gone() {
            return;
        }
        // cladefs: under madsim or RewindVM coverage builds (`rewind_cov`, board 15732), dropping
        // an open cell unclosed is a daemon lifecycle bug (never reachable on a clean shutdown or
        // error path once every holder closes via `open_cell::release`).
        if (cfg!(madsim) || cfg!(rewind_cov)) && !std::thread::panicking() {
            bucket_cell::buggify::always_fail(
                "open_cell_dropped_open",
                &format!("an open cell dropped open: {}", self.path.display()),
            );
            panic!(
                "an open cell dropped open, {}: the daemon closes its open cells \
                 (open_cell::release)",
                self.path.display()
            );
        }
        #[cfg(any(test, feature = "testing"))]
        UNCLOSED_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // cladefs: its guest's boot, measured and written behind it as its evidence goes; release
        // its adaptive base-hydration fork membership immediately so background GETs pause.
        drop(self.hydration.take());
        drop(self.evidence.take());
        // cladefs: its uploader first, which closes its open segment, uploads what it made local
        // and stops (TASK-192); then the open cell. Closing from the first: what waits for the
        // close, as a fork of a version it made does, waits for its uploads too (TASK-644).
        self.local.closing();
        fail::fail_point!("open_cell::closing");
        drop(self.uploader.take());
        // cladefs: dropped unclosed, outside the simulation, closed here, waiting on the dropping
        // thread, as its uploader's drop waits (board 2944): what closes an open cell awaits its
        // close ([`release`]).
        if let Err(err) = local_cell::wait_here(self.local.close()) {
            log::error!("cladefs: closing an extent store: {err:#}");
        }
        if self.is_ephemeral() {
            // Reclaim what is free now. No caller needs the reclaimed count.
            let _ = self.host.cache().evict_owned_cell(self.cell(), Some(&self.local));
        }
    }
}

/// Counts `OpenCell` values dropped without calling `OpenCell::close` (native fallback path),
/// letting native tests verify that `release_held_behind` / `open_cell::release` closed a cell
/// rather than relying on synchronous `Drop` (board 15704, review 437 #2771).
#[cfg(any(test, feature = "testing"))]
static UNCLOSED_DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "testing"))]
pub fn unclosed_drops() -> usize {
    UNCLOSED_DROPS.load(std::sync::atomic::Ordering::Relaxed)
}

impl OpenCell {
    /// cladefs: marks this open cell's directory claim as closing synchronously before spawning or
    /// awaiting [`OpenCell::close`], closing the window where a concurrent opener (`Here::open`,
    /// `sync`, `opened_version`) could observe `claimed[id] == false` and fail with `EBUSY`
    /// (board 11340).
    pub fn mark_closing(&self) {
        self.local.closing();
    }

    /// cladefs: closes it as dropping it does, and returns once it is closed: its uploader's
    /// uploads done and stopped (`Uploader::close`), and the open cell closed, which may be opened
    /// again at once (TASK-685.3). Holds no thread while it waits for its uploader, as the daemon
    /// closes its open cells; dropped unclosed, it blocks.
    pub async fn close(mut self) {
        // Mark closing synchronously before any `.await` so concurrent openers wait (board 11340).
        self.local.closing();
        // Release adaptive base-hydration fork membership immediately so background GETs pause.
        drop(self.hydration.take());
        // cladefs: its guest's boot, measured and written first.
        if let Some(evidence) = self.evidence.take() {
            evidence.close().await;
        }
        fail::fail_point!("open_cell::closing");
        if let Some(uploader) = self.uploader.take() {
            uploader.close().await;
        }
        if let Err(err) = self.local.close().await {
            log::error!("cladefs: closing an extent store: {err:#}");
            // Any cell's, at whatever level, as the drain stands now: an `Fsync::Wal` cell's close
            // is the last of what keeps its commits not uploaded, and an `Fsync::Ordered` cell's
            // failing is a drain's failing too (board 17370).
            if self.host.local().wal_draining() {
                self.host.local().record_wal_drain_failure(format!(
                    "closing extent store for cell {} failed: {err:#}",
                    self.cell()
                ));
            }
        }
        if self.is_ephemeral() {
            // Reclaim what is free now. No caller needs the reclaimed count.
            let _ = self.host.cache().evict_owned_cell(self.cell(), Some(&self.local));
        }
        self.closed = true;
    }

    /// Best-effort control hook: pushes this forked cell's or kept version's `Origin` straight to
    /// Stage 2 full `PartCache` hydration (subject to disk-pressure and capacity guardrails,
    /// board 15562, board 15656). Returns `false` if this cell has no version origin or no
    /// `PartCache`.
    pub fn warm_base(&self) -> bool {
        if let Some(guard) = self.hydration.as_ref() {
            return self.host.hydrator().warm_origin(guard.origin());
        }
        if let Some(origin) = self.forked_origin {
            return self.host.hydrator().warm_origin_with(origin, &self.local, &self.fetcher);
        }
        false
    }

    /// The size of the blocks extents are read and written in.
    pub const BLOCK_SIZE: u32 = host_cell::BLOCK_SIZE;

    /// The most bytes an extent holds (doc-4's `max_extent`).
    pub const MAX_EXTENT: u64 = 64 << 20;

    /// cladefs: the most bytes of its own a read or a write holds as it copies, whatever its length
    /// (TASK-149.17): which a VM process names, so that a connection of the extent daemon's held
    /// a copy of each of its requests' whole lengths, as many as it serves at once, past what the
    /// protocol bounds of it.
    pub const PIECE: usize = 1 << 20;

    /// A new cell directory at `path`, which must not exist, holding at most `capacity` bytes, with
    /// a cell of its own. cladefs: kept in this host's bucket, or, where this is no host of
    /// cladefs's system, a file bucket of its own, which its description names
    /// (`host_cell::create`, TASK-165.6), opened as this process opens open cells
    /// ([`Opening::here`]).
    #[cfg(not(madsim))]
    pub async fn create(path: impl AsRef<Path>, capacity: u64) -> Result<Self, Error> {
        Opening::here(crate::ArenaChoice::PublicOnly)?
            .create(path, capacity, CellOf::New(host_cell::DEFAULT_TENANT))
            .await
    }

    /// cladefs: where this open cell lives on the host.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// cladefs: holds this open cell's identity as an active cache holder on `placed` across a
    /// brief live-promotion swap so an unrelated cell's `forget()` cannot revoke a still-mapped
    /// extent while this `OpenCell` is closed, while shredding this cell still revokes it
    /// (review 300 finding 1751).
    pub fn hold_for_swap(
        &self,
        placed: &[Arc<crate::cache::CachedExtent>],
    ) -> crate::cache::SwapHold {
        self.host.cache().hold_for_swap(self.cell(), placed)
    }

    /// cladefs: registers this open cell (`local` and `fetcher`) as an active holder of `extent`
    /// in the host's extent cache if `extent` is held sealed here, returning the live cache entry
    /// so callers can verify identity against already-placed `CachedExtent` handles (review 300
    /// finding 1751). Used after a live `ServeMemory` handler swaps an ephemeral memory cell for
    /// its promoted bucket-backed cell so already-placed `CachedExtent`s continue paging in after
    /// eviction.
    pub async fn rebind_cached(&self, extent: ExtentId) -> Result<Arc<crate::cache::CachedExtent>> {
        match self.local.extent(extent).map_err(errno)? {
            Some((len, false)) => self.cached(extent, len).await,
            Some((_, true)) => Err(Errno::EPERM),
            None => Err(Errno::ENOENT),
        }
    }

    /// cladefs: runs `callback` once the open cell finishes dropping, after `local` and `uploader`
    /// have closed: notifies the daemon's cell table that a departing writer's cell is closed
    /// (`crate::cell_table::CellTable::closed`, board 8237, board 11701).
    // The extent daemon's (Linux).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn on_close(&self, callback: impl FnOnce() + Send + 'static) {
        let prev = self
            .on_close
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Box::new(callback));
        debug_assert!(prev.is_none(), "OpenCell::on_close registered twice");
    }

    /// cladefs: what it is, which says what may be done to it ([`CellAccess`]).
    pub fn access(&self) -> CellAccess {
        let at_version =
            self.uploader.as_ref().is_some_and(local_cell::upload::Uploader::is_at_version);
        let role = if at_version { CellRole::Version } else { CellRole::Writer };
        CellAccess { role, public: self.is_public() }
    }

    /// cladefs: halts the open cell, as `why` says, unless it is already: a panic went through it
    /// past its locks, as one serving a request of it, which a panic holding one of them does
    /// itself. It serves nothing more ([`crate::halt`], TASK-153.16).
    // The extent daemon's (Linux).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn halt(&self, why: impl FnOnce() -> String) {
        self.halt.halt(why);
    }

    /// cladefs: whether the open cell is halted ([`OpenCell::halt`]): its requests fail with `EIO`,
    /// or `EACCES` once its host forgot its tenant's or cell's keys (`crate::bucket::forget`).
    // The extent daemon's (Linux).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn is_halted(&self) -> bool {
        self.halt.is_halted()
    }

    /// cladefs: whether the underlying [`LocalCell`] has entered a permanent failed state
    /// (review 288 finding 1655).
    pub fn is_failed(&self) -> bool {
        self.local.is_failed()
    }

    /// cladefs: the errno the open cell's requests fail with, if it is halted
    /// ([`OpenCell::is_halted`]).
    // The extent daemon's (Linux).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn halted(&self) -> Option<Errno> {
        self.halt.errno()
    }

    /// cladefs: what has its uploader, once it stops, stop at once, uploading nothing more, which
    /// its write-ahead log keeps for its next opening (TASK-216): what cladefsd has a writer that
    /// waits for its going connection's open cell to close call. None for an open cell with no
    /// uploader.
    pub fn cut_short(&self) -> Option<crate::cell_table::Wanted> {
        let uploader = self.uploader.as_ref()?;
        Some(std::sync::Arc::new(uploader.cut_short()))
    }

    /// The number of the open cell's latest commit.
    pub fn committed(&self) -> Result<u64> {
        self.local.last_commit().map_err(errno)
    }

    /// cladefs: whether this open cell is a host-local ephemeral cell (doc-25).
    pub fn is_ephemeral(&self) -> bool {
        self.local.is_ephemeral()
    }

    /// cladefs: the kind of cell this open cell serves (`Fxfs`, `Sqlite`, or `Memory`).
    pub fn kind(&self) -> Option<Kind> {
        self.local.kind()
    }

    /// cladefs: live storage format ratchet version governing this cell's owning bucket (doc-28).
    pub fn storage_version(&self) -> u32 {
        let cell = self.local.description().cell;
        let live = self.bucket.cached_storage_for(cell);
        let writer = self.uploader.as_ref().and_then(|u| u.storage());
        match (live, writer) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => self.local.storage_version(),
        }
    }

    /// cladefs: quiesces an ephemeral cell for a host-local VM snapshot: verifies no extent is
    /// open (`EBUSY` otherwise), flushes every ordered commit durably to the host's disk, folds
    /// closed segments into its local checkpoint (punching freed runs), and returns the latest
    /// commit number to guard stale restores (`EEXIST`). `EINVAL` for a bucket-backed cell.
    pub async fn quiesce_ephemeral(&self) -> Result<u64, Error> {
        let admitted = self.admit(Changing::Cell)?;
        if !self.is_ephemeral() {
            return Err(Errno::EINVAL.into());
        }
        self.at_rest(&admitted, async {
            let committed = self.make_local().await?;
            self.local.checkpoint(true).await.map_err(Error::new)?;
            Ok(committed)
        })
        .await
    }

    /// cladefs: what reads the extents the open cell holds whose data is in the bucket, at their
    /// locations there, keeping what it fetches in the host's cache, if its uploader has one
    /// (TASK-165.8).
    fn fetcher(&self) -> Arc<crate::bucket::HostFetcher> {
        self.fetcher.clone()
    }

    /// cladefs: forks the open cell, as of its last commit, made uploaded first, and returns the
    /// fork's cell: a new cell of `cell`, its ID the bucket's to give (`bucket_cell::objectid`,
    /// TASK-364), holding what it holds, whose open cell is a new directory at `path`, which
    /// [`OpenCell::open`] opens: `EEXIST` if anything is at `path`. The fork is made in the
    /// bucket alone, by the open cell's uploader, which keeps its cell in the bucket its
    /// description names: a commit naming the child, whose acknowledgement gives the child its
    /// record, inheriting the open cell's extents rather than copies (doc-7, Forks). The child's
    /// directory is made then, its open cell recovering the child from the bucket as it opens, its
    /// extents read from there, or the host's cache (`host_cell::fork`, TASK-165.7, TASK-165.9).
    /// A fork that fails is deleted in the bucket, as the fork's alone, and leaves nothing at
    /// `path`.
    ///
    /// A fork of a version commits nothing in object storage: its child's record is the fork, which
    /// fails with `ENOENT` once the version is deleted (`Uploader::forked`).
    ///
    /// cladefs: in a span of its own, `store.fork` (`bucket_cell::trace`, TASK-258).
    pub async fn fork(&self, path: impl AsRef<Path>, tenant: u64) -> Result<CellId, Error> {
        let cell = self.new_child(tenant).await?;
        self.fork_to(path, cell).await?;
        Ok(cell)
    }

    /// cladefs: forks the open cell, at a version, to a new cell of `tenant`'s, an ephemeral cell
    /// kept on this host alone, whose open cell is made at `path` (doc-25, TASK-698.3;
    /// `host_cell::fork_ephemeral`), and returns its cell: `EINVAL` of an open cell at no version,
    /// `ENOTSUP` on a host keeping no ephemeral cells.
    pub async fn fork_ephemeral(
        &self,
        path: impl AsRef<Path>,
        tenant: u64,
    ) -> Result<CellId, Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        if !uploader.is_at_version() {
            return Err(Errno::EINVAL.into());
        }
        let cell = self.new_child(tenant).await?;
        let child = bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        };
        let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
            Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
        };
        let forking = host_cell::fork_ephemeral_on(
            &self.host,
            admitted.local(),
            uploader,
            path.as_ref(),
            child,
            inherited,
        );
        self.fork_span(cell).run_async(forking).await?;
        Ok(cell)
    }

    /// cladefs: forks the open cell, at a version, to a new ephemeral cell of `tenant`'s placed
    /// directly inside `parent_dir/<CELL_PADDED>` so the ephemeral host journal records its final
    /// canonical path without a post-create rename (hotbed question 547).
    pub async fn fork_ephemeral_in(
        &self,
        parent_dir: impl AsRef<Path>,
        tenant: u64,
    ) -> Result<(CellId, std::path::PathBuf), Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        if !uploader.is_at_version() {
            return Err(Errno::EINVAL.into());
        }
        let cell = self.new_child(tenant).await?;
        let path = parent_dir.as_ref().join(base32_id::Padded(cell.id).to_string());
        let child = bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        };
        let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
            Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
        };
        let forking = host_cell::fork_ephemeral_on(
            &self.host,
            admitted.local(),
            uploader,
            &path,
            child,
            inherited,
        );
        self.fork_span(cell).run_async(forking).await?;
        Ok((cell, path))
    }

    /// cladefs: a fork's child, the cell of a new cell of `tenant`'s, its ID the open cell's
    /// bucket's to give. One with no uploader forks nothing (`EROFS`). An open cell with a writer
    /// forks to no
    /// cell of another tenant's than its own unless it is the default tenant's (`EACCES`,
    /// `host_cell::may_fork_into`, TASK-395.9): refused before the bucket gives an ID.
    async fn new_child(&self, tenant: u64) -> Result<CellId, Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        host_cell::may_fork_into(self.cell(), uploader, tenant)?;
        Ok(host_cell::new_cell(uploader.bucket(), tenant).await.map_err(upload_errno)?)
    }

    /// cladefs: forks the open cell as [`OpenCell::fork`] does, to `cell`, whatever its ID: so the
    /// tests make a fork whose child's ID another cell took, which IDs given out by the bucket
    /// never are, to show a fork refuses it (`EEXIST`) and harms no other cell (TASK-79.82).
    pub async fn fork_to(&self, path: impl AsRef<Path>, cell: CellId) -> Result<(), Error> {
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            self.fork_at_version(&admitted, path.as_ref(), cell, false).await
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: forks the open cell into a pre-allocated `cell` after checking cross-tenant fork
    /// permission ([`host_cell::may_fork_into`]), so daemon restore forks can place directly at
    /// `<disk>/cells/<TENANT>/<CELL>` without losing deferred durability (board 7420).
    pub async fn fork_into(&self, path: impl AsRef<Path>, cell: CellId) -> Result<(), Error> {
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
            host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
            self.fork_at_version(&admitted, path.as_ref(), cell, false).await
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: forks the open cell, at a version, to `cell`, as [`OpenCell::fork_into`] does, its
    /// child made on this host and opened at once, as `opening` says, placed at `token` if given
    /// (board 16305, doc-33 "Cells made off the bucket path"): on the version's state as this host
    /// holds it, the fork's protocol in the background, nothing of the child uploaded before its
    /// head is made ([`host_cell::fork_local_on`]). Returns the child, open. `EINVAL` of an open
    /// cell at no version.
    pub async fn fork_local(
        &self,
        path: impl AsRef<Path>,
        (cell, token): (CellId, Option<u64>),
        opening: crate::Opening,
    ) -> Result<OpenCell, Error> {
        let path = path.as_ref();
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
            if !uploader.is_at_version() {
                return Err(Errno::EINVAL.into());
            }
            let owner = node_local::sim_random_u64().unwrap_or_else(rand::random);
            let child = bucket_cell::layout::Child { cell, owner };
            let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
                Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
            };
            let keeping = opening.keeping.clone();
            let forked = (path, child, token);
            let opened = host_cell::fork_local_on(
                &self.host,
                admitted.local(),
                uploader,
                forked,
                inherited,
                keeping,
            );
            // Boxed (board 16216): an opening's future is large.
            let opened = Box::pin(opened).await?;
            Box::pin(OpenCell::new(path, opened, opening)).await
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: checks whether this open cell can be forked into a child of `tenant`'s before any
    /// child ID is allocated (`host_cell::may_fork_into`; board 16541).
    pub fn may_fork_into(&self, tenant: u64) -> Result<(), Error> {
        let admitted = self.admit(Changing::Cell)?;
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        host_cell::may_fork_into(self.cell(), uploader, tenant)
    }

    /// cladefs: forks this writable live open cell to `cell` at `path`, placed at `token` if
    /// given, making the child on this host and running its fork bucket protocol in the background
    /// when the writer retains the scratch version's in-memory state (board 16541). Returns
    /// [`LiveForked::Local`] with the open child when started locally, or [`LiveForked::Synced`]
    /// if it fell back to synchronous `fork_with_on`. Rejects at-version cells with `EINVAL`
    /// (at-version forks must use [`Self::fork_local`] after trusted-head authorization; review
    /// 897 #5261).
    pub async fn fork_live_local(
        &self,
        path: impl AsRef<Path>,
        (cell, token): (CellId, Option<u64>),
        quiescent: bool,
        opening: crate::Opening,
    ) -> Result<LiveForked, Error> {
        let path = path.as_ref();
        let forking = async {
            let admitted = self.admit(Changing::Cell)?;
            let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
            if uploader.is_at_version() {
                return Err(Errno::EINVAL.into());
            }
            let owner = node_local::sim_random_u64().unwrap_or_else(rand::random);
            let child = bucket_cell::layout::Child { cell, owner };
            let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
                Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
            };
            host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
            let keeping = opening.keeping.clone();
            // Serialize scratch-version reservation and commit with `drop_versions` / `make_version`
            // (`versions_ops.read`, matching `make_version`'s `versions_ops` -> `opening` lock
            // order) and pin the scratch ID in `pending_drops.held` BEFORE `LocalCell` publishes
            // the cut so neither a concurrent `MakeVersion(keep_last)` nor an explicit
            // `DropVersions` can prune or race it during commit/upload (review 897 #5259/#5260,
            // review 902 #5307/#5308).
            let committed: Result<
                Result<
                    (u64, local_cell::upload::ScratchVersionHold),
                    (Error, local_cell::upload::ScratchVersionHold),
                >,
                Error,
            > = {
                let _versions_ops = self.versions_ops.read(&self.halt).await?;
                if quiescent {
                    self.at_rest(&admitted, async {
                        self.within_versions(None).await?;
                        let id = node_local::sim_random_u64().unwrap_or_else(rand::random).max(1);
                        let scratch = uploader.hold_scratch_version(id).map_err(Error::from)?;
                        match self.commit_version_with_id(&admitted, id, None, true).await {
                            Ok(()) => Ok(Ok((id, scratch))),
                            Err(err) if err.errno() == Some(Errno::EBUSY) => {
                                scratch.discard_uncommitted();
                                Err(err)
                            }
                            Err(err) => Ok(Err((err, scratch))),
                        }
                    })
                    .await
                } else {
                    // Serialize scratch-version admission with `make_version` and quiescent forks
                    // so writer forks cannot bypass `MAX_VERSIONS` (board 15830, review 460 #2932).
                    let _opening = self.opening.write(&self.halt).await?;
                    self.within_versions(None).await?;
                    let id = node_local::sim_random_u64().unwrap_or_else(rand::random).max(1);
                    let scratch = uploader.hold_scratch_version(id).map_err(Error::from)?;
                    match self.commit_version_with_id(&admitted, id, None, false).await {
                        Ok(()) => Ok(Ok((id, scratch))),
                        Err(err) => Ok(Err((err, scratch))),
                    }
                }
            };
            let (id, scratch) = match committed? {
                Ok(committed) => committed,
                Err((err, scratch)) => {
                    if let Err(drop_err) = uploader.drop_held_scratch_version(scratch).await {
                        log::error!(
                            "cladefs: live fork of {:?} failed while committing scratch version, \
                             undo drop failed: {drop_err}",
                            self.cell(),
                        );
                    }
                    return Err(err);
                }
            };
            let uploaded = async {
                self.make_uploaded().await?;
                failpoint!("fork::uploaded");
                Ok::<(), Error>(())
            }
            .await;
            if let Err(err) = uploaded {
                // Atomically transfer `scratch` from `pending_drops.held` to tracked synchronous
                // undo so `make_version(keep_last)` cannot prune an older user version before the
                // scratch version is removed (board 5546, TASK-639, review 902 #5307).
                if let Err(drop_err) = uploader.drop_held_scratch_version(scratch).await {
                    log::error!(
                        "cladefs: live fork of {:?} failed before fork_local_version, its version \
                         {id:x} not dropped: {drop_err}",
                        self.cell(),
                    );
                }
                return Err(err);
            }
            let opened = host_cell::fork_local_version_on(
                &self.host,
                admitted.local(),
                uploader,
                (id, path, child, token),
                scratch,
                inherited,
                keeping,
            );
            // Boxed (board 16216): an opening's future is large.
            match Box::pin(opened).await? {
                Some(opened) => {
                    Ok(LiveForked::Local(Box::pin(OpenCell::new(path, opened, opening)).await?))
                }
                None => Ok(LiveForked::Synced),
            }
        };
        self.fork_span(cell).run_async(forking).await
    }

    /// cladefs: the span of a fork of it to `cell`.
    fn fork_span(&self, cell: CellId) -> trace::Span {
        let span = trace::Span::start("store.fork");
        span.set_cell(self.cell());
        span.set_with(trace::CHILD, || cell.to_string());
        span
    }

    /// cladefs: forks the open cell, as [`OpenCell::fork`] says, to `cell` at `path`: an open cell
    /// at a version forks itself; any other, a version of its last commit, made (of it quiescent,
    /// if `quiescent`) and uploaded, an open cell at which, among the host cache's cells at
    /// versions ([`host_cell::version_dir`]), forks, then dropped, its child keeping what it
    /// inherits by its reference. Forks are of versions alone (TASK-508.3).
    async fn fork_at_version(
        &self,
        admitted: &Admitted<'_>,
        path: &Path,
        cell: CellId,
        quiescent: bool,
    ) -> Result<(), Error> {
        let uploader = admitted.uploader().ok_or(Errno::EROFS)?;
        // cladefs: the child's owner, which every record of it in object storage names, whoever
        // writes it, so that another fork to its ID, whose owner differs, is told apart
        // (TASK-79.82, TASK-153.9).
        let child = bucket_cell::layout::Child {
            cell,
            owner: node_local::sim_random_u64().unwrap_or_else(rand::random),
        };
        // cladefs: what is attached to it stays attached to the fork, a restored VM's too; and what
        // is public of it, and what it was forked from.
        let inherited = |making: &mut local_cell::Making<'_, HostDir>| -> anyhow::Result<()> {
            Ok(cell_dir::inherit(&self.path, self.cell().id, &self.forked_from, making)?)
        };
        // Refused before anything is made, the version among it.
        host_cell::may_fork_into(self.cell(), uploader, cell.tenant)?;
        // cladefs: at rest, if `quiescent`, until its version is committed, no write coming
        // between: what follows forks the version, its writes after it its own (TASK-685.3).
        let id = match (uploader.is_at_version(), quiescent) {
            (true, quiescent) => {
                if quiescent {
                    self.at_rest(admitted, async { Ok(()) }).await?;
                }
                return host_cell::fork_on(
                    &self.host,
                    admitted.local(),
                    uploader,
                    path,
                    child,
                    inherited,
                )
                .await;
            }
            (false, true) => {
                self.at_rest(admitted, async {
                    self.within_versions(None).await?;
                    self.commit_version(admitted, None, true).await
                })
                .await?
            }
            (false, false) => {
                // Serialize scratch-version admission with `make_version` and quiescent forks so
                // writer forks cannot bypass `MAX_VERSIONS` (board 15830, review 460 #2932).
                let _opening = self.opening.write(&self.halt).await?;
                self.within_versions(None).await?;
                self.commit_version(admitted, None, false).await?
            }
        };
        let uploaded = async {
            self.make_uploaded().await?;
            failpoint!("fork::uploaded");
            Ok::<(), Error>(())
        }
        .await;
        if let Err(err) = uploaded {
            // cladefs: undo the scratch version committed for this fork when uploading or the
            // handoff fails before `fork_through_on` takes ownership of it (board 5546, TASK-639).
            if let Err(drop_err) =
                uploader.drop_versions(&std::collections::BTreeSet::from([id])).await
            {
                log::error!(
                    "cladefs: fork of {:?} failed before fork_through, its version {id:x} not dropped: {drop_err}",
                    self.cell(),
                );
            }
            return Err(err);
        }
        host_cell::fork_through_on(
            &self.host,
            admitted.local(),
            uploader,
            id,
            path,
            child,
            inherited,
        )
        .await
    }

    /// cladefs: the bucket the open cell's description names, which its cell is kept in: what its
    /// daemon attaches it to (TASK-165.6).
    pub fn bucket(&self) -> &Arc<bucket_cell::object_bucket::RoutedBucket> {
        &self.bucket
    }

    /// cladefs: its open cell, for tests of what it holds and madsim reopening checks (board 15215).
    #[cfg(any(test, feature = "testing", madsim))]
    pub fn local(&self) -> &Arc<LocalCell<HostDir>> {
        &self.local
    }

    /// cladefs: the open cell's uploader, if it has one.
    #[cfg(test)]
    pub fn uploader(&self) -> Option<&local_cell::upload::Uploader<HostDir>> {
        self.uploader.as_ref()
    }

    /// cladefs: whether its open cell's map of the extents the bucket holds of its cell is
    /// `other`'s, one map shared (`local_cell::LocalCell::shares_extents_with`, TASK-453).
    #[cfg(test)]
    pub fn shares_extents_with(&self, other: &Self) -> bool {
        self.local.shares_extents_with(&other.local).unwrap()
    }

    /// cladefs: whether what its guest reads now is its boot's, which its version's read evidence
    /// measures, and may record ([`OpenCell::guest_read`], TASK-702.2, TASK-702.3).
    pub fn records_reads(&self) -> bool {
        self.evidence.as_ref().is_some_and(crate::evidence::Evidence::records)
    }

    /// cladefs: says its guest read `len` bytes at `offset` in `extent`, begun at `began`, by a
    /// `READ`, a `MAP` or a fault, or through a device of its image this process mounts
    /// (`cladefs_fs::OpenCellDevice`, board 16943), which its boot takes, if it is within it
    /// ([`OpenCell::records_reads`], TASK-702.2).
    pub fn guest_read(&self, extent: ExtentId, offset: u64, len: u64, began: std::time::Instant) {
        if let Some(evidence) = &self.evidence {
            evidence.read(extent, offset, len, began);
        }
    }

    /// cladefs: of a fork of a version, the version and its keys, as its uploader says them
    /// (`Uploader::forked_from`): for tests of its read evidence.
    #[cfg(any(test, feature = "testing"))]
    pub fn forked_from(&self) -> Option<local_cell::upload::Forked> {
        self.uploader.as_ref()?.forked_from()
    }

    /// cladefs: of an open cell opened for a guest, a fork of a version, what its version's read
    /// evidence predicts it reads (TASK-702.2).
    #[cfg(test)]
    pub fn predicted(&self) -> Option<crate::evidence::Predicted> {
        self.evidence.as_ref().map(crate::evidence::Evidence::predicted)
    }

    /// cladefs: of an open cell opened for a guest, a fork of a version, its version's read
    /// evidence: for tests of what it does.
    #[cfg(any(test, feature = "testing"))]
    pub fn evidence(&self) -> Option<&crate::evidence::Evidence> {
        self.evidence.as_ref()
    }

    /// cladefs: `extent`'s length, and whether it is open, if its open cell holds it, as reads ask
    /// (`local_cell::LocalCell::extent`); and as traces of reads name it (TASK-702.1).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn stored_extent(&self, extent: ExtentId) -> Result<Option<(u64, bool)>> {
        self.local.extent(extent).map_err(errno)
    }

    /// cladefs: a read's of `extent` from the extent cache ([`OpenCell::read_cached`]).
    #[cfg(test)]
    pub async fn read_from_cache(
        &self,
        extent: ExtentId,
        offset: u64,
        data: &mut [u8],
    ) -> Result<bool> {
        self.read_cached(extent, offset, data).await
    }

    /// The cell whose extents the guest mints, by its ID, in its cell (lock-free, review 494
    /// #3103).
    pub fn cell(&self) -> CellId {
        self.local.cell()
    }

    /// Holds the underlying `LocalCell::state` lock for tests verifying lock-free metrics paths
    /// (review 494 #3103).
    #[cfg(feature = "tests-kms")]
    pub fn hold_state_for_test(&self) -> impl Drop + '_ {
        self.local.hold_state_for_test()
    }

    /// The initial taking's holder ID of this open cell's bucket uploader, if any (review 444
    /// #2812).
    pub fn holder(&self) -> Option<u64> {
        self.uploader.as_ref().and_then(local_cell::upload::Uploader::initial_holder)
    }

    /// cladefs: the bytes the cell's files take of the host's disk, as its open cell's footprint
    /// counts them: what is not acknowledged in the bucket yet, and the open segment (doc-22).
    pub fn disk_bytes(&self) -> u64 {
        self.local.dir().footprint().bytes()
    }

    /// cladefs: what the cell is charged against its host disk's allowance and its tenant's limit
    /// and share: what its files take, what its own work may still add for them, by how it frames
    /// and seals ([`local_cell::footprint::Reserve`]), and its writes admitted not yet landed
    /// (doc-22, board 14868).
    pub fn disk_charged(&self) -> u64 {
        self.local.dir().footprint().charged()
    }

    /// Lets disk metrics sample the current allotment without keeping the cell
    /// or its footprint alive across detach.
    pub fn disk_footprint(&self) -> std::sync::Weak<local_cell::footprint::Footprint> {
        Arc::downgrade(self.local.dir().footprint())
    }

    /// cladefs: grants the cell's guest `ceiling` bytes to hold, as `INFO`'s `used` counts them:
    /// its writes within it are never refused for room after (doc-4's `RESERVE`, board 14982).
    /// `ENOSPC` if the cell's disk, or its tenant's limits, have no room for it, the grant as it
    /// was; none at 0.
    pub fn grant(&self, ceiling: u64) -> Result<()> {
        let _admitted = self.admit(Changing::Contents)?;
        self.local.grant(ceiling).map_err(errno)
    }

    /// cladefs: what the cell's guest was granted to hold, if anything (board 14982).
    pub fn granted(&self) -> Result<Option<u64>> {
        self.halt.check()?;
        self.local.granted().map_err(errno)
    }

    /// What the open cell holds (`INFO`).
    pub fn info(&self) -> Result<ExtentInfo> {
        self.halt.check()?;
        let info = self.local.info().map_err(errno)?;
        // cladefs: from its writer's range, with an uploader (doc-7, The head).
        let floor = self.uploader.as_ref().map_or(0, local_cell::upload::Uploader::next_sequence);
        Ok(ExtentInfo {
            capacity: info.capacity,
            used: info.used,
            available: info.available,
            next_sequence: info.next_sequence,
            sequence_floor: floor,
        })
    }

    /// All live extents of this cell with sequence number `>= since` (review 541 #3504, review 550
    /// #3554).
    pub fn live_extents_since(&self, since: u64) -> Result<Vec<ExtentId>> {
        self.halt.check()?;
        self.local.live_extents_since(since).map_err(errno)
    }

    /// Up to `limit` sorted sequence numbers of live extents owned by this cell with
    /// `sequence >= since` (review 550 #3555).
    pub fn live_extents_since_page(&self, since: u64, limit: usize) -> Result<Vec<u64>> {
        self.halt.check()?;
        self.local.live_extents_since_page(since, limit).map_err(errno)
    }

    /// Spawns a bounded background warm wave hydrating up to 160 newest single-part remote
    /// segments (`<= extent_frame::PART` uncompressed live data, capped at 64 MiB uncompressed
    /// estimate; actual RAM admission is strictly bounded to half of governed `PartMemory`) into
    /// `PartCache` and `PartMemory` (board 16874). Holds only a `Weak<OpenCell>` liveness check
    /// so it never blocks cell close or `Kept` adoption.
    pub fn spawn_warm_small_segments(self: &Arc<Self>) {
        if !self.fetcher.keeps_parts() {
            return;
        }
        const MAX_SEGMENT_BYTES: u64 = extent_frame::PART;
        const MAX_SEGMENTS: usize = 160;
        const MAX_TOTAL_BYTES: u64 = 64 << 20;
        // Best-effort speculative warm: skip silently if cell is halted or closing.
        let Ok(keys) =
            self.local.small_remote_segments(MAX_SEGMENT_BYTES, MAX_SEGMENTS, MAX_TOTAL_BYTES)
        else {
            return;
        };
        if keys.is_empty() {
            return;
        }
        let alive = Arc::downgrade(self);
        self.fetcher.spawn_warm_small_segments(keys, move || alive.strong_count() > 0);
    }

    /// Starts (or reuses) the background read of this cell's persistent boot read-evidence
    /// prediction (`Of::for_cell(cell)`) so `take_disk_cell_open` overlaps the bucket `LIST`+`GET`
    /// with returning to the caller before `fuse::open_disk` runs.
    pub fn start_disk_evidence_prediction(&self) {
        if !self.fetcher.keeps_parts() || self.local.keys().is_revoked() || self.is_public() {
            return;
        }
        drop(crate::evidence::start_cell_prediction(
            &self.host,
            self.cell(),
            self.bucket.clone(),
            self.local.keys().clone(),
            self.fetcher.runtime(),
        ));
    }

    /// Opens a persistent boot read-evidence handle for this disk cell (recording logical reads
    /// during the boot window and exposing the prediction future for parallel prefetch). None of
    /// an ephemeral cell, which no later opening of a cell in the bucket reads as its own: a fork
    /// of a version, ephemeral or not, records and predicts its version's evidence as it reads
    /// (`crate::evidence::Evidence`, board 16943).
    pub fn open_disk_evidence(&self) -> Option<crate::evidence::DiskEvidence> {
        if self.local.keys().is_revoked() || self.is_public() || self.is_ephemeral() {
            return None;
        }
        Some(crate::evidence::DiskEvidence::opened_on(
            &self.host,
            self.cell(),
            self.bucket.clone(),
            self.local.keys().clone(),
            self.fetcher.runtime(),
            self.access().may_write().is_ok(),
        ))
    }

    /// cladefs: of an open cell at a version, about to fork it into a cell of `tenant`'s for a
    /// guest, begins fetching what its version's evidence of `tenant`'s predicts into the host's
    /// part cache, as the fork is made, seconds before its child opens and its guest reads: the
    /// child's extents are the version's (`crate::evidence::prefetch_fork_on`, board 16958).
    /// Nothing of a cell at no version, revoked, or without a host's part cache.
    pub fn prefetch_forks_prediction(&self, tenant: u64) {
        let origin = self.uploader.as_ref().and_then(|up| up.at_version_origin());
        let Some(origin) = origin else { return };
        if self.local.keys().is_revoked() || !self.fetcher.keeps_parts() {
            return;
        }
        let reading = crate::evidence::Reading {
            local: self.local.clone(),
            arenas: self.arenas.clone(),
            fetcher: self.fetcher.clone(),
        };
        let of = bucket_cell::evidence::Of { origin, tenant };
        let (bucket, ring) = (self.bucket.clone(), self.local.keys().clone());
        crate::evidence::prefetch_fork_on(&self.host, of, bucket, ring, reading);
    }

    /// Prefetches resolved disk-cell `(ExtentId, offset, len)` runs in boot order into
    /// `PartCache`, and into `ExtentCache` RAM as far as `how` says, which its reader knows: a
    /// device this process mounts a filesystem on reads around the extent cache (board 16978).
    /// Bounded by `DISK_PREFETCH_MAX_BYTES`.
    pub async fn prefetch_disk_extents(
        self: &Arc<Self>,
        extents: Vec<(ExtentId, u64, u64)>,
        how: crate::evidence::Ahead,
        should_continue: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        let reading = crate::evidence::Reading {
            local: self.local.clone(),
            arenas: self.arenas.clone(),
            fetcher: self.fetcher.clone(),
        };
        crate::evidence::prefetch_extents(reading, extents, how, should_continue).await;
    }

    /// cladefs: what its cell holds, the bytes (TASK-49) and the number of its extents (TASK-454),
    /// and whose: its cell's own, or inherited. Kept on as they change, not counted now: as cheap
    /// as [`OpenCell::info`], however many extents it holds.
    pub fn holding(&self) -> Result<CellHolding> {
        self.halt.check()?;
        let info = self.local.info().map_err(errno)?;
        Ok(CellHolding {
            bytes: Whose { own: info.own, inherited: info.inherited },
            extents: Whose { own: info.own_extents, inherited: info.inherited_extents },
        })
    }

    /// Stages purely in-memory quota headroom up to `capacity` for an in-flight disk growth so
    /// copy-on-write metadata and dirty-page writes during the growth never hit `ENOSPC` under the
    /// old quota while the next root-bearing commit atomically persists both the new root and the
    /// new capacity together (board 15661, hotbed review 428 #2675/#2676).
    pub fn stage_capacity_growth(
        &self,
        capacity: u64,
    ) -> Result<Option<local_cell::CapacityGrowth<HostDir>>> {
        let admitted = self.admit(Changing::Capacity)?;
        admitted.local().stage_capacity_growth(capacity).map_err(errno)
    }

    /// Sets the most bytes the open cell's extents may hold, in a commit of its own: grows it, or
    /// shrinks it no lower than what its extents hold (`ENOSPC`). The guest's filesystem, which may
    /// hold more, agrees to a shrink first (the extent daemon's `RESIZE` asks it).
    pub async fn set_capacity(&self, capacity: u64) -> Result<()> {
        let admitted = self.admit(Changing::Capacity)?;
        admitted.local().set_capacity(capacity).await.map_err(errno)
    }

    /// Reads the bytes at `offset` in `extent` into `buffers`, in order (`READ`). Blocks never
    /// written read as zeros. cladefs: what it reads in, from the bucket or the cache's page-ins,
    /// awaited, holding no thread (doc-24, step 5).
    pub async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &mut [VolatileSliceMut<'_>],
    ) -> Result<()> {
        let len = buffers.iter().map(VolatileSliceMut::len).sum::<usize>();
        stats::add(Counter::Reads, 1);
        stats::add(Counter::ReadBytes, len as u64);
        // cladefs: nothing a panic went through is read (`crate::halt`).
        self.halt.check()?;
        // cladefs: a piece at a time, as the extent daemon's memory holds no more of a request
        // (TASK-149.17); once at least, as a read of nothing finds whether the extent is there.
        let mut piece = vec![0; len.min(Self::PIECE)];
        let mut done = 0;
        loop {
            let data = &mut piece[..(len - done).min(Self::PIECE)];
            let at = offset.checked_add(done as u64).ok_or(Errno::EINVAL)?;
            // cladefs: re-check halt on each piece and before publishing plaintext into the
            // caller's buffers so a concurrent `forget` cannot slip data out (board 5542,
            // board 2704).
            self.halt.check()?;
            if !self.read_cached(extent, at, data).await? {
                self.halt.check()?;
                self.read_stored(extent, at, data).await?;
            }
            self.halt.check()?;
            scatter(buffers, done, data);
            done += data.len();
            if done == len {
                return Ok(());
            }
        }
    }

    /// cladefs: reads as [`OpenCell::read`] does, into `data`, a buffer of this process's own, from
    /// the cell itself, or object storage, never through the extent cache: for a device this
    /// process mounts a filesystem on (`storage::device`), whose kernel caches the pages it reads
    /// itself, which the extent cache would hold a second time, at 2.4 times the cost of a read
    /// (board 8260). The extent cache is for what windows map, and their guests read.
    pub async fn read_uncached(
        &self,
        extent: ExtentId,
        offset: u64,
        data: &mut [u8],
    ) -> Result<()> {
        stats::add(Counter::Reads, 1);
        stats::add(Counter::ReadBytes, data.len() as u64);
        self.halt.check()?;
        self.read_stored(extent, offset, data).await?;
        self.halt.check()
    }

    /// Reads `extent` at `offset` into `data` using already-resident `ExtentCache` slabs when
    /// available, and otherwise reading directly from storage (`read_stored`) without allocating
    /// any new `ExtentCache` slabs (board 15816). Used by `reclaim_disk_private` verification so
    /// reclaiming cold Firecracker private pages does not copy them into `cladefsd_memory_bytes`.
    pub async fn read_no_fill(&self, extent: ExtentId, offset: u64, data: &mut [u8]) -> Result<()> {
        stats::add(Counter::Reads, 1);
        stats::add(Counter::ReadBytes, data.len() as u64);
        self.halt.check()?;
        if let Some((_, false)) = self.local.extent(extent).map_err(errno)? {
            let end = offset.checked_add(data.len() as u64).ok_or(Errno::EINVAL)?;
            if end > Self::MAX_EXTENT {
                return Err(Errno::EINVAL);
            }
            if let Some(arena) = self.arenas.of(extent)
                && self.host.cache().try_read_present(arena, extent, offset, data)?
            {
                self.halt.check()?;
                return Ok(());
            }
        }
        self.read_stored(extent, offset, data).await?;
        self.halt.check()
    }

    /// cladefs: reads `extent`'s bytes at `offset` from the extent cache, if it is sealed: which
    /// pages them in from the open cell, or object storage, unless they are in memory already, read
    /// by any open cell or fork before (TASK-32). Returns whether it read them: not an open
    /// extent's, nor one the open cell doesn't hold.
    async fn read_cached(&self, extent: ExtentId, offset: u64, data: &mut [u8]) -> Result<bool> {
        self.halt.check()?;
        if self.arenas.own().is_none() {
            return Ok(false);
        }
        let Some((len, false)) = self.local.extent(extent).map_err(errno)? else {
            return Ok(false);
        };
        let end = offset.checked_add(data.len() as u64).ok_or(Errno::EINVAL)?;
        if end > Self::MAX_EXTENT {
            return Err(Errno::EINVAL);
        }
        // Past its end, zeros.
        let held = len.saturating_sub(offset).min(data.len() as u64) as usize;
        let (bytes, zeros) = data.split_at_mut(held);
        zeros.fill(0);
        if bytes.is_empty() {
            return Ok(true);
        }
        let cached = self.cached(extent, len).await?;
        match cached.read(offset, bytes).await {
            Ok(()) => {
                self.halt.check()?;
                Ok(true)
            }
            // A revoked or halted cell must never fall back to `read_stored` (board 5542,
            // board 2704).
            Err(Errno::EACCES) => Err(Errno::EACCES),
            // Freed meanwhile, or its page-in failed: as the open cell says.
            Err(errno) => {
                self.halt.check()?;
                log::debug!("cladefs: reading {extent:?} at {offset} from the cache: {errno:?}");
                Ok(false)
            }
        }
    }

    /// Reads a sealed extent's bytes from the open cell, or, cladefs, from object storage, if the
    /// open cell holds it without its data.
    async fn read_stored(&self, extent: ExtentId, offset: u64, data: &mut [u8]) -> Result<()> {
        stats::add(Counter::ReadStoredBytes, data.len() as u64);
        match host_fs::blocking_async(|| self.local.read(extent, offset, data)).await {
            Err(ref error)
                if let Some(in_bucket) = error.downcast_ref::<local_cell::BucketData>() =>
            {
                let (location, len) = (in_bucket.location.clone(), data.len() as u64);
                // cladefs: what the cell holds of it now, if a relocation moved it meanwhile
                // (doc-27), read as first, into a buffer allocated only if the bucket reports it
                // lost (board 12313).
                let again = || {
                    let mut here = vec![0; data.len()];
                    local_cell::upload::blocking(|| self.local.read(extent, offset, &mut here))?;
                    Ok(here)
                };
                let fetcher = self.fetcher();
                let followed =
                    fetcher.read_following_chunks(extent, location, (offset, len), again);
                match followed.await.map_err(fetch_errno)? {
                    crate::bucket::Followed::Fetched(fetched) => {
                        let copied = fetched.copy_into(data);
                        data[copied..].fill(0);
                    }
                    crate::bucket::Followed::Here(here) => data.copy_from_slice(&here),
                }
                Ok(())
            }
            read => read.map_err(errno),
        }
    }

    /// Writes as [`write`](Self::write) does, ordered with `barriers` (`WRITE`'s flags): one
    /// request, where each is a round trip from the guest.
    pub async fn write_with_barriers(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &[VolatileSlice<'_>],
        barriers: WriteBarriers<'_>,
    ) -> Result<()> {
        // A root is set by the commit after the write: there is none to set it.
        if barriers.root.is_some() && barriers.after.is_none() {
            return Err(Errno::EINVAL);
        }
        if barriers.before {
            self.commit_request(None, None, CommitRequest::Barrier).await?;
        }
        self.write(extent, offset, buffers).await?;
        match barriers.after {
            None => Ok(()),
            Some(commit) => self.commit_with(barriers.root, commit).await,
        }
    }

    /// Writes the bytes of `buffers`, in order, at `offset` in `extent`, which must be the open
    /// cell's cell's, and open (`WRITE`).
    pub async fn write(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &[VolatileSlice<'_>],
    ) -> Result<()> {
        let admitted = self.admit(Changing::Contents)?;
        let len = buffers.iter().map(VolatileSlice::len).sum::<usize>();
        let _opening = self.opening.read(&self.halt).await?;
        // cladefs: from `buffers` to the open cell's file, a piece at a time, as the extent
        // daemon's memory holds no more of a request (TASK-149.17).
        let fill = |at: u64, piece: &mut [u8]| {
            gather(buffers, at as usize, piece);
        };
        let written = admitted.local().write_with(extent, offset, len as u64, Self::PIECE, fill);
        written.await.map_err(errno)
    }

    /// Frees `extent`, if the open cell holds it (`FREE`).
    pub fn free(&self, extent: ExtentId) -> Result<()> {
        let admitted = self.admit(Changing::Contents)?;
        admitted.local().free(extent).map_err(errno)?;
        // cladefs: its pages, unless another open cell that asked for them holds it still, which
        // reads them through itself (TASK-79.7): one that holds it reads them anew.
        if let Some(arena) = self.arenas.of(extent) {
            // Cache eviction is best-effort; another live opener reloads from storage.
            let _ = self.host.cache().freed(&self.local, arena, extent);
        }
        // cladefs: the window's mappings of it, which kept its pages, map zeros instead: a guest
        // rewriting the same blocks, sealing each version (a database's log, fsynced at each
        // transaction), filled the cache with pages only the window's mappings kept, which no
        // eviction could take (ENOMEM). Match by stable `ExtentId` so a concurrent public
        // promotion rebind can never hide the freed extent from `map_zeros_over_extent` (hotbed
        // review 408 #2496).
        let mut dax = self.dax.lock(&self.halt)?;
        let Some(dax) = dax.as_mut() else { return Ok(()) };
        let freed = dax.map_zeros_over_extent(extent);
        if !freed.is_empty() {
            self.window_freed.fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        let mut changes = self.changes.lock(&self.halt)?;
        for range in freed {
            changes.record(range.start, range.end - range.start, WindowChangeKind::Freed);
        }
        Ok(())
    }

    /// Monotonic sequence bumped whenever [`OpenCell::free`] replaces a live `DaxWindow` mapping
    /// with zeros (used by `F_DAX` + `F_DISK` to detect unexpected frees of mapped extents).
    pub fn window_freed_seq(&self) -> u64 {
        self.window_freed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Returns the sorted, coalesced DAX window byte ranges currently mapped to any extent in
    /// `extents` (empty if no DAX window is attached; board 16110).
    pub fn mapped_ranges_of_extents(
        &self,
        extents: &[ExtentId],
    ) -> Result<Vec<std::ops::Range<u64>>> {
        let dax = self.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map_or_else(Vec::new, |dax| dax.mapped_ranges_of_extents(extents)))
    }

    /// Commits what was written and freed, and `root` as the open cell's root if given, uploaded
    /// (`COMMIT` with `COMMIT_UPLOADED`). It seals the extents written before it; cladefs: no
    /// window maps any of them, and nothing in a window changes.
    pub async fn commit(&self, root: Option<&[u8]>) -> Result<()> {
        self.commit_with(root, Commit::Uploaded).await
    }

    /// cladefs: commits as [`OpenCell::commit`] does, but completing once ordered: a barrier,
    /// ordering what came before before what comes after (`COMMIT` without `COMMIT_UPLOADED`).
    /// [`OpenCell::flush`] makes the commits ordered so far local.
    pub async fn commit_ordered(&self, root: Option<&[u8]>) -> Result<()> {
        self.commit_with(root, Commit::Ordered).await
    }

    /// Finish an ordered image update whose caller already applied upload backpressure.
    pub async fn commit_admitted_disk(
        &self,
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> Result<()> {
        self.commit_request(root, capacity, CommitRequest::AdmittedDisk).await
    }

    /// Like [`OpenCell::commit_ordered`], atomically setting the cell's durable capacity to
    /// `capacity` in the same commit as `root` (board 15661, hotbed review 429 #2689).
    pub async fn commit_ordered_with_capacity(
        &self,
        root: Option<&[u8]>,
        capacity: u64,
    ) -> Result<()> {
        self.commit_request(root, Some(capacity), CommitRequest::Commit(Commit::Ordered)).await
    }

    /// cladefs: closes the open segment at a commit, as a commit waiting for its upload does, and
    /// returns once every segment closed is framed: for tests of what framing costs (TASK-330.2).
    #[cfg(test)]
    pub async fn frame_open_segment(&self) -> Result<()> {
        self.local.close_segment().map_err(errno)?;
        self.commit_ordered(None).await?;
        self.local.flush().await.map_err(errno)?;
        self.local.wait_framed().await.map_err(errno)
    }

    /// Makes the commits ordered so far durable on the host's local disk (`cell_dir`).
    pub async fn flush(&self) -> Result<()> {
        self.local.flush().await.map_err(errno)
    }

    /// cladefs: `Ok` if the open cell takes a request changing `what` of it: the one gate every
    /// such request passes first, each refused for the same reasons, the first that holds: the open
    /// cell closed, halted ([`crate::halt`]), which serves nothing more; its role ([`CellAccess`]);
    /// or its uploader failed for good ([`OpenCell::uploading`]), whose open cell's commits, and
    /// what they would hold, are its cell's no more (doc-4: `EROFS` on `WRITE`, `FREE` and `COMMIT`
    /// once another host took the head). Requests passing their own checks, each its own, let a
    /// halted open cell resize (TASK-611), a fenced one commit (TASK-550) and make versions
    /// (TASK-612).
    pub(super) fn admit(&self, what: Changing) -> Result<Admitted<'_>> {
        if self.closed {
            return Err(Errno::EBADF);
        }
        self.halt.check()?;
        let access = self.access();
        match what {
            Changing::Contents => access.may_write(),
            Changing::Capacity => access.may_resize(),
            Changing::Versions => access.may_version(),
            Changing::Cell => access.may_manage(),
        }?;
        self.uploading()?;
        Ok(Admitted(self))
    }

    /// cladefs: `Ok` unless the open cell's uploader stopped, failed: the open cell's commits are
    /// its cell's no more, as once a later placement took its cell (`EROFS`, TASK-364), so nothing
    /// changes it from then on ([`OpenCell::admit`]).
    pub fn uploading(&self) -> Result<()> {
        match self.uploader.as_ref().and_then(|uploader| uploader.failed()) {
            Some(failure) => Err(upload_errno(failure)),
            None => Ok(()),
        }
    }

    /// Makes the commits ordered so far durable on the host-shared POSIX WAL and guarantees
    /// `<C>head.wal == Some(wal_id)` via CAS before returning (board 16717, board 17272), then
    /// respects local cell-disk pressure via [`Self::within_lag`] (ignoring upload lag bounds
    /// while the local disk has room).
    async fn make_wal_durable(&self) -> Result<()> {
        self.sync_ordered_wal().await?;
        self.within_lag().await
    }

    async fn sync_ordered_wal(&self) -> Result<()> {
        let epoch = self.local.last_commit().map_err(errno)?;
        if let Some(uploader) = self.uploader.as_ref() {
            upload_wait(epoch)
                .run_async(uploader.make_wal_durable(epoch))
                .await
                .map_err(upload_errno)?;
        }
        Ok(())
    }

    /// Returns whether guest `fsync` commits on this open cell wait for durable EBS/PVC local
    /// flush + `Record::wal` volume attachment (`Fsync::Wal`, boards 16717, 17308) rather than
    /// completing asynchronously as `Ordered`.
    pub fn waits_for_wal(&self) -> bool {
        self.uploader.as_ref().is_some_and(|uploader| uploader.waits_for_wal())
    }

    /// Whether its host's `DrainMode::Wal` shutdown leaves what it hasn't uploaded on its durable
    /// volume rather than upload it (`local_cell::upload::Uploader::wal_drains`, boards 17273,
    /// 17370): an `Fsync::Wal` cell's, whose head's `Record::wal` fences another host's taking;
    /// never an `Fsync::Ordered` cell's, which uploads before the drain is done.
    pub fn wal_drains(&self) -> bool {
        self.uploader.as_ref().is_some_and(|uploader| uploader.wal_drains())
    }

    /// Returns the durable volume UUIDv7 currently recorded on this cell's bucket head, if any.
    pub fn wal_id(&self) -> Option<[u8; 16]> {
        self.uploader.as_ref().and_then(|uploader| uploader.wal_id())
    }

    /// Makes the commits ordered so far uploaded, if the open cell has an uploader; local, if not.
    async fn make_uploaded(&self) -> Result<()> {
        let epoch = self.make_local().await?;
        match self.uploader.as_ref() {
            Some(uploader) => {
                let uploaded = uploader.uploaded(epoch);
                upload_wait(epoch).run_async(uploaded).await.map_err(upload_errno)
            }
            None => Ok(()),
        }
    }

    /// cladefs: makes every commit ordered so far local, and returns the commit number of the
    /// latest: what [`OpenCell::uploaded`] waits for. It blocks on the open cell's I/O.
    pub async fn make_local(&self) -> Result<u64> {
        let epoch = self.local.last_commit().map_err(errno)?;
        self.flush().await?;
        Ok(epoch)
    }

    /// cladefs: returns once the commits up to `epoch` ([`OpenCell::make_local`]) are in
    /// object storage, as [`OpenCell::wait_uploaded`] does: a future, which holds no thread
    /// while it waits (TASK-43.6). `ENOTSUP` without an uploader.
    pub fn uploaded(
        &self,
        epoch: u64,
    ) -> impl std::future::Future<Output = Result<()>> + Send + use<> {
        let waiting = self.uploader.as_ref().map(|uploader| uploader.uploaded(epoch));
        async move {
            match waiting {
                Some(waiting) => waiting.await.map_err(upload_errno),
                None => Err(Errno::ENOTSUP),
            }
        }
    }

    /// Synchronously clears `<C>head.wal = None` if cold object storage has already acknowledged
    /// every WAL-durable commit, used by `SyncCell` so another host can immediately take the cell
    /// without waiting for `Options::wal_detach_idle` (board 16921).
    pub fn detach_wal_if_caught_up(
        &self,
    ) -> impl std::future::Future<Output = Result<()>> + Send + use<> {
        let detaching = self.uploader.as_ref().map(|uploader| uploader.detach_wal_if_caught_up());
        async move {
            match detaching {
                Some(detaching) => detaching.await.map_err(upload_errno),
                None => Ok(()),
            }
        }
    }

    /// Updates the idle grace window for background `<C>head.wal = None` detachment when a
    /// foreground open adopts a drainer-parked cell (Medium #20).
    pub fn set_wal_detach_idle(&self, idle: Option<std::time::Duration>) {
        if let Some(uploader) = &self.uploader {
            uploader.set_wal_detach_idle(idle);
        }
    }

    /// cladefs: what the open cell's uploader has done, and has left to do, if it has one
    /// (TASK-50.5).
    pub fn upload_status(&self) -> Result<Option<local_cell::upload::UploadStatus>> {
        let uploading = self.uploader.as_ref().filter(|uploader| !uploader.is_at_version());
        uploading.map(|uploader| uploader.status().map_err(upload_errno)).transpose()
    }

    /// cladefs: waits until every commit ordered so far is uploaded, as before
    /// a clean stop (TASK-39.7). `ENOTSUP` without an uploader.
    pub async fn wait_uploaded(&self) -> Result<()> {
        if self.uploader.as_ref().is_none() {
            return Err(Errno::ENOTSUP);
        }
        self.make_uploaded().await
    }

    /// Returns a `'static` future resolving once all currently committed epochs are acknowledged in
    /// the bucket, without retaining a strong reference to `OpenCell` (so the `OpenCell` can be
    /// parked in `Kept` and adopted in-place by a foreground writer while a background drainer
    /// waits for cold upload completion; board 17273).
    pub fn wait_uploaded_future(&self) -> Result<futures::future::BoxFuture<'static, Result<()>>> {
        let uploader = self.uploader.as_ref().ok_or(Errno::ENOTSUP)?;
        let epoch = self.local.last_commit().map_err(errno)?;
        let uploaded = uploader.uploaded(epoch);
        Ok(Box::pin(
            async move { upload_wait(epoch).run_async(uploaded).await.map_err(upload_errno) },
        ))
    }

    /// Writes `slices` at offset 0 of `extent` and immediately commits `root` (and optional
    /// `capacity`) at `Commit::Ordered` durability (POSIX WAL when `waits_for_wal()`).
    ///
    /// Holding `LocalCell`'s commit lock and write gate across both steps guarantees `slices` are
    /// the exact plaintext of `extent`, allowing the WAL encoder to copy them directly without
    /// reading and AES-XTS decrypting `extent` back from `LocalCell`.
    pub async fn write_and_commit_ordered(
        &self,
        extent: ExtentId,
        slices: &[&[u8]],
        root: Option<&[u8]>,
        capacity: Option<u64>,
    ) -> std::result::Result<(), (local_cell::WriteCommitPhase, Errno)> {
        self.write_and_commit_ordered_with_cb(
            extent,
            slices,
            root,
            capacity,
            None,
            UploadLag::OnCommit,
        )
        .await
    }

    pub async fn write_and_commit_ordered_with_cb(
        &self,
        extent: ExtentId,
        slices: &[&[u8]],
        root: Option<&[u8]>,
        capacity: Option<u64>,
        on_durable: Option<&mut (dyn FnMut() + Send)>,
        lag: UploadLag,
    ) -> std::result::Result<(), (local_cell::WriteCommitPhase, Errno)> {
        let span = trace::Span::start("store.commit");
        span.set_cell(self.cell());
        let level = if self.waits_for_wal() { "wal" } else { "ordered" };
        span.set(trace::LEVEL, level);
        let mut phase = local_cell::WriteCommitPhase::Write;
        let res = span
            .run_async(async {
                let admitted = self.admit(Changing::Contents)?;
                if capacity.is_some() {
                    phase = local_cell::WriteCommitPhase::Commit;
                    drop(self.admit(Changing::Capacity)?);
                    phase = local_cell::WriteCommitPhase::Write;
                }
                let started = std::time::Instant::now();
                // Hold `opening.read` ONLY across the local write+commit, releasing it before
                // waiting for WAL sync, head attach, or upload lag (review 1019 #5627). Defer any
                // raw-segment write-behind until after `on_durable` wakes the guest.
                let (res, behind) = {
                    let _opening = self.opening.read(&self.halt).await?;
                    let committing = std::time::Instant::now();
                    let out = admitted
                        .local()
                        .write_and_commit_ordered_deferred(extent, slices, root, capacity)
                        .await
                        .map_err(|(err_phase, err)| {
                            phase = err_phase;
                            errno(err)
                        })?;
                    stats::add_since(Counter::CommitStoreNs, committing);
                    out
                };
                phase = local_cell::WriteCommitPhase::Commit;
                let waiting = std::time::Instant::now();
                let waited = async {
                    if let Some(uploader) = self.uploader.as_ref()
                        && uploader.waits_for_wal()
                    {
                        upload_wait(res.epoch)
                            .run_async(uploader.make_wal_durable(res.epoch))
                            .await
                            .map_err(upload_errno)?;
                    }
                    if lag == UploadLag::OnCommit {
                        self.within_lag().await
                    } else {
                        self.uploading()
                    }
                }
                .await;
                stats::add_since(Counter::CommitWaitNs, waiting);
                stats::count_since(Counter::Commits, Counter::CommitNs, started);
                if waited.is_ok()
                    && let Some(cb) = on_durable
                {
                    cb();
                }
                if let Some(behind) = behind {
                    behind.run().await;
                }
                waited
            })
            .await;
        res.map_err(|e| (phase, e))
    }

    /// Whether commits ordered are not yet durable on local disk: waiting for
    /// [`OpenCell::flush`], or taken by a flush in flight, which it waits for.
    pub fn flush_pending(&self) -> bool {
        self.local.flush_pending()
    }

    /// Whether periodic background local flushing (`flush_behind`) still has work for this cell.
    pub fn background_flush_pending(&self, _grace: std::time::Duration) -> bool {
        self.local.flush_pending()
    }

    /// cladefs: a listener told once a commit is ordered after it was made
    /// ([`LocalCell::listen_ordered`](local_cell::LocalCell::listen_ordered)): what its daemon's
    /// flusher sleeps on while nothing is pending.
    pub fn listen_ordered(&self) -> event_listener::EventListener {
        self.local.listen_ordered()
    }

    /// cladefs: counts a turn its daemon took at making its commits local, whether or not it
    /// flushed: a commit made before a turn began is local once the turn ends (TASK-110).
    pub fn flush_turned(&self) {
        self.flush_turns.fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// cladefs: the turns its daemon has taken at making its commits local ([`flush_turned`]).
    ///
    /// [`flush_turned`]: OpenCell::flush_turned
    pub fn flush_turns(&self) -> u64 {
        self.flush_turns.load(std::sync::atomic::Ordering::Acquire)
    }

    /// cladefs: in a span of its own, `store.commit` (`bucket_cell::trace`, TASK-258), whose
    /// children are its phases: `commit.seal` and `commit.write`, the open cell's; then, local or
    /// uploaded, `store.flush`, and `commit.upload_wait` as it waits for object storage.
    async fn commit_with(&self, root: Option<&[u8]>, commit: Commit) -> Result<()> {
        self.commit_request(root, None, CommitRequest::Commit(commit)).await
    }

    /// Commits for `request`, tracing and counting the commit (board 7409).
    async fn commit_request(
        &self,
        root: Option<&[u8]>,
        capacity: Option<u64>,
        request: CommitRequest,
    ) -> Result<()> {
        let span = trace::Span::start("store.commit");
        span.set_cell(self.cell());
        let level = match request {
            CommitRequest::Commit(Commit::Ordered) | CommitRequest::AdmittedDisk
                if self.waits_for_wal() =>
            {
                "wal"
            }
            other => other.level(),
        };
        span.set(trace::LEVEL, level);
        span.run_async(async {
            let admitted = self.admit(Changing::Contents)?;
            if capacity.is_some() {
                drop(self.admit(Changing::Capacity)?);
            }
            let started = std::time::Instant::now();
            let committed = self.commit_and_wait(&admitted, root, capacity, request).await;
            stats::count_since(Counter::Commits, Counter::CommitNs, started);
            committed
        })
        .await
    }

    /// Commits, and waits as `request` says: for the uploader's lag, the host's disk, or object
    /// storage; the commit's phases, each counted ([`stats::Stats::commits`]).
    async fn commit_and_wait(
        &self,
        admitted: &Admitted<'_>,
        root: Option<&[u8]>,
        capacity: Option<u64>,
        request: CommitRequest,
    ) -> Result<()> {
        let committing = std::time::Instant::now();
        match capacity {
            Some(cap) => {
                admitted.local().commit_ordered_with_capacity(root, cap).await.map_err(errno)?
            }
            None => admitted.local().commit_ordered(root).await.map_err(errno)?,
        }
        stats::add_since(Counter::CommitStoreNs, committing);
        let waiting = std::time::Instant::now();
        let waited = match request {
            CommitRequest::AdmittedDisk => {
                if self.waits_for_wal() {
                    self.sync_ordered_wal().await?;
                }
                self.uploading()
            }
            CommitRequest::Barrier => self.within_lag().await,
            CommitRequest::Commit(Commit::Uploaded) => self.make_uploaded().await,
            CommitRequest::Commit(Commit::Ordered) if self.waits_for_wal() => {
                self.make_wal_durable().await
            }
            CommitRequest::Commit(Commit::Ordered) => self.within_lag().await,
        };
        stats::add_since(Counter::CommitWaitNs, waiting);
        waited
    }

    /// Non-blocking check for whether this cell currently satisfies its upload lag bound and
    /// local-disk-pressure backpressure (board 17452). Returns `Ok(true)` immediately when no
    /// uploader is attached or no backpressure wait is needed, `Ok(false)` when a caller should
    /// await [`Self::within_lag`], and `Err` on a terminal uploader or local-cell failure.
    pub fn is_within_lag(&self) -> Result<bool> {
        let Some(uploader) = self.uploader.as_ref() else { return Ok(true) };
        let epoch = self.local.last_commit().map_err(errno)?;
        uploader.is_within_lag(epoch).map_err(upload_errno)
    }

    /// Whether local disk headroom for an incoming write of `incoming_bytes` plus `margin` is
    /// tight (host disk under pressure or close to an allotment, pressure-share, or disk cap).
    pub fn disk_headroom_tight(&self, incoming_bytes: u64, margin: u64) -> bool {
        self.disk_footprint().upgrade().is_some_and(|fp| fp.headroom_tight(incoming_bytes, margin))
    }

    /// cladefs: returns once the open cell's commits are within the lag its uploader allows
    /// (doc-12) for non-WAL cells: a lost host costs what is past the bucket, no more, and the
    /// host's disk holds no more (doc-14). For `Fsync::Wal` cells backed by a durable POSIX WAL
    /// (board 17272), `Uploader::lag` bypasses `max_lag` / `max_lag_bytes` while still enforcing
    /// cell-disk pressure and immediately surfacing any terminal uploader failure (TASK-550,
    /// TASK-582).
    pub async fn within_lag(&self) -> Result<()> {
        let Some(uploader) = self.uploader.as_ref() else { return Ok(()) };
        let epoch = self.local.last_commit().map_err(errno)?;
        upload_wait(epoch).run_async(uploader.lag(epoch)).await.map_err(upload_errno)
    }

    /// The root as of the last commit, empty if none set one (`ROOT`).
    pub fn root(&self) -> Result<Vec<u8>> {
        self.halt.check()?;
        self.local.root().map_err(errno)
    }

    /// Creates the DAX window of `size` bytes that [`map`](Self::map) maps extents into, each
    /// change to whose mappings is made in `second_stage`, if given, rather than in this process's
    /// memory: the extent daemon's connection to the VM process (`crate::cladefsd`), which makes it
    /// in the VM's memory. The guest's faults on the window must be passed to
    /// [`DaxWindow::fault`], as the daemon passes those its VM process reports. An open cell has
    /// one window. cladefs: it refuses every write; a guest takes one that copies on write
    /// ([`create_copying_dax_window`](Self::create_copying_dax_window)).
    pub fn create_dax_window(
        &self,
        size: u64,
        second_stage: Option<Arc<dyn SecondStage>>,
    ) -> Result<DaxWindow, Error> {
        self.install_dax(|| {
            Ok(Dax::new_on(
                &self.host,
                self.arenas.own().ok_or(Errno::EACCES)?,
                size,
                second_stage,
            )?)
        })
    }

    /// cladefs: creates the DAX window as [`create_dax_window`](Self::create_dax_window) does, one
    /// whose `second_stage` copies on write (backlog doc-13): a write to a page gives the page a
    /// private copy there, its VM process's memory, which it bounds, and the daemon knows nothing
    /// of (TASK-501, doc-26). A cell whose extents can't change, a version or a public base, takes
    /// none (as [`CellAccess::may_write`]).
    pub fn create_copying_dax_window(
        &self,
        size: u64,
        second_stage: Arc<dyn SecondStage>,
    ) -> Result<DaxWindow, Error> {
        let (prepared, window) = self.prepare_copying_dax_window(size, second_stage)?;
        self.install_prepared_dax(prepared)?;
        Ok(window)
    }

    /// Validates and constructs a copying DAX window without installing it on `self.dax` yet, so
    /// callers can finish fallible setup (such as macOS DAX disk attachment) before publishing
    /// and drop the [`PreparedDax`] cleanly on error for a retry (board 16002).
    pub fn prepare_copying_dax_window(
        &self,
        size: u64,
        second_stage: Arc<dyn SecondStage>,
    ) -> Result<(PreparedDax, DaxWindow), Error> {
        let _admitted = self.admit(Changing::Contents)?;
        let dax = self.dax.lock(&self.halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        drop(dax);
        let (new, window) = Dax::copying_on(
            &self.host,
            self.arenas.own().ok_or(Errno::EACCES)?,
            size,
            second_stage,
        )?;
        Ok((PreparedDax(new), window))
    }

    /// Installs a previously prepared copying DAX window from [`Self::prepare_copying_dax_window`].
    pub fn install_prepared_dax(&self, prepared: PreparedDax) -> Result<(), Error> {
        let _admitted = self.admit(Changing::Contents)?;
        let mut dax = self.dax.lock(&self.halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        *dax = Some(prepared.0);
        Ok(())
    }

    fn install_dax(
        &self,
        create: impl FnOnce() -> Result<(Dax, DaxWindow), Error>,
    ) -> Result<DaxWindow, Error> {
        let mut dax = self.dax.lock(&self.halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        let (new, window) = create()?;
        *dax = Some(new);
        Ok(window)
    }

    /// Maps `len` bytes at `offset` in `extent` into the DAX window at `window_offset`, read-only,
    /// replacing what was mapped there (`MAP`), the private pages there too. Offsets and length
    /// must be multiples of the page size. Without a window, fails with `ENOSYS`.
    ///
    /// The mapping is of a sealed extent's cached pages: cladefs: of an open one, it fails with
    /// `EPERM`, a guest's bug, counted (backlog doc-13). What of the range is past the extent
    /// reads as zeros, as the padding of its last page does.
    pub async fn map(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<()> {
        let start = std::time::Instant::now();
        let mapped = self.map_counted(extent, offset, len, window_offset).await;
        stats::count_since(Counter::Maps, Counter::MapNs, start);
        let result = mapped.as_ref().map(|_| ()).map_err(|errno| *errno);
        let change = WindowChangeKind::Map { extent, offset, result };
        self.changes.lock(&self.halt)?.record(window_offset, len, change);
        mapped
    }

    async fn map_counted(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<()> {
        let (cached, within) = self.mapped_of(extent, offset, len, window_offset).await?;
        let mut dax = self.dax.lock(&self.halt)?;
        let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
        // Held still, as of the window's lock, which a free takes after its cell lets the extent
        // go: one freed since it was looked up maps not (board 14723).
        self.held_sealed(extent)?;
        if within > 0 {
            let cached = cached.current();
            let source: Arc<dyn Source> = cached.clone();
            dax.map(window_offset, &source, offset, within);
            // If `cached` was promoted to the default arena concurrently after `current()` and
            // after the promoter snapshotted `from.windows()`, rebind immediately so no stale
            // tenant source stays installed past promotion (hotbed review 408 #2496).
            if let Some(promoted) = cached.promoted_to() {
                let promoted_source: Arc<dyn Source> = promoted;
                dax.rebind(&source, promoted_source);
            }
        }
        if len > within {
            dax.map_zeros(window_offset + within, len - within);
        }
        Ok(())
    }

    /// cladefs: `Ok` if the cell holds `extent` sealed, `ENOENT` if not: what a `MAP` checks again
    /// under the window's lock, after its lookup's awaits, which a guest's `FREE` of the extent may
    /// have gone through whole between (board 14723).
    fn held_sealed(&self, extent: ExtentId) -> Result<()> {
        match self.local.extent(extent).map_err(errno)? {
            Some((_, false)) => Ok(()),
            Some((_, true)) => Err(refuse_open_map(extent)),
            None => Err(Errno::ENOENT),
        }
    }

    /// What a `MAP` of `len` bytes at `offset` in `extent` into the window at `window_offset`
    /// maps, checked: the extent's cached pages, and how many of the bytes they hold, those within
    /// the extent; zeros the rest.
    async fn mapped_of(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<(Arc<CachedExtent>, u64)> {
        self.dax_range_checked(window_offset, len)?;
        self.extent_for_list(extent, offset, len).await
    }

    /// cladefs: the sealed `extent`'s copy in the cache whose bytes `offset..offset + len` a
    /// mapping names, and how many of those bytes it holds, past which the mapping is of zeros:
    /// as a `MAP` finds it, but for no window: the memory backend's lists' (board 14630).
    pub async fn extent_for_list(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<(Arc<CachedExtent>, u64)> {
        self.halt.check()?;
        // cladefs: an open extent maps nowhere: a guest's bug, counted, as a tripwire
        // (`open_maps_refused`).
        let extent_len = match self.local.extent(extent).map_err(errno)? {
            Some((_, true)) => return Err(refuse_open_map(extent)),
            Some((len, false)) => len,
            None => return Err(Errno::ENOENT),
        };
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached = self.cached(extent, extent_len).await?;
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok((cached, within - offset))
    }

    /// Non-blocking fast path of [`OpenCell::extent_for_list`]: returns `Ok(Some((cached, within)))`
    /// only when `extent` is already present in `ExtentCache` at its target arena, or `Ok(None)`
    /// when creating or promoting the cache entry would need async work (board 15558, review 380
    /// finding 2297).
    pub fn try_extent_for_list_hot(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Arc<CachedExtent>, u64)>> {
        self.halt.check()?;
        let extent_len = match self.local.extent(extent).map_err(errno)? {
            Some((_, true)) => return Err(refuse_open_map(extent)),
            Some((len, false)) => len,
            None => return Err(Errno::ENOENT),
        };
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached_in = self.arenas.cached_in(&self.local, extent)?;
        let Some(cached) =
            self.host.cache().try_cached_sync(&self.local, cached_in, Some(self.fetcher()), extent)
        else {
            return Ok(None);
        };
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok(Some((cached, within - offset)))
    }

    /// Speculative lookahead variant of [`OpenCell::extent_for_list`]: resolves or creates the
    /// `CachedExtent` without ever triggering an unbudgeted tenant-to-public promotion copy
    /// (review 387 finding 2335).
    pub fn extent_for_lookahead(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
    ) -> Result<Option<(Arc<CachedExtent>, u64)>> {
        self.halt.check()?;
        let extent_len = match self.local.extent(extent).map_err(errno)? {
            Some((_, true)) => return Err(refuse_open_map(extent)),
            Some((len, false)) => len,
            None => return Err(Errno::ENOENT),
        };
        let unit = crate::dax::map_unit();
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let cached_in = self.arenas.cached_in(&self.local, extent)?;
        let Some(cached) = self.host.cache().cached_for_lookahead(
            &self.local,
            cached_in,
            Some(self.fetcher()),
            extent,
            extent_len,
        ) else {
            return Ok(None);
        };
        let within = end.min(extent_len.next_multiple_of(unit)).max(offset);
        Ok(Some((cached, within - offset)))
    }

    /// cladefs: maps each of `mappings`, in order, as [`OpenCell::map`] or
    /// [`OpenCell::map_zeros_at`] would, in one change of the window (`MAP_MANY`): the first
    /// that fails fails the call, those before it mapped. A snapshot's window's mappings
    /// ([`OpenCell::window_mappings`]) are mapped again so as its VM is restored, where a `MAP`
    /// each took a change of their own (TASK-92.14).
    pub async fn map_many(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, false, crate::dax::Private::End, false).await
    }

    /// Maps `mappings` atomically while keeping existing private pages in the stage
    /// (`Private::Keep`): used when lazily populating or refreshing `F_DAX` + `F_DISK` chunk
    /// mappings so live dirty or clean-private guest pages are never discarded, and a failed
    /// extent lookup never installs a partial `Zeros` prefix over a live sibling unit on a
    /// sub-host-page boundary (board 16129).
    pub async fn map_many_keeping_private(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, false, crate::dax::Private::Keep, true).await
    }

    /// cladefs: [`OpenCell::map_many`], warming each mapped extent range in the daemon's
    /// [`ExtentCache`] before installing the mappings (`MAP_MANY_WARM`, board 11681).
    pub async fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_many_with(mappings, true, crate::dax::Private::End, false).await
    }

    async fn map_many_with(
        &self,
        mappings: &[WindowMapping],
        warm: bool,
        private: crate::dax::Private,
        atomic: bool,
    ) -> Result<()> {
        let start = std::time::Instant::now();
        // What each maps, as far as the first that fails. Pre-size to `mappings.len()` so a large
        // `MAP_MANY` avoids 2x Vec growth overhead above `MAP_MANY_HELD` (TASK-614, board 2624).
        let mut pieces = Vec::with_capacity(mappings.len());
        // Parallel `(piece_index, mapping_at, cached, offset, within)` list for extent-backed
        // pieces so `map_many_with` can resolve promotions (and re-warm promoted default sources
        // outside the DAX lock for `MAP_MANY_WARM`) before and after installing into the DAX
        // window (hotbed review 409 #2501, review 410 #2517).
        let mut piece_extents: Vec<(usize, usize, Arc<CachedExtent>, u64, u64)> =
            Vec::with_capacity(mappings.len());
        // Where each mapping's pieces begin in `pieces`.
        let mut starts = Vec::with_capacity(mappings.len());
        let mut failed = None;
        for (at, mapping) in mappings.iter().enumerate() {
            starts.push(pieces.len());
            let WindowMapping { window_offset, len, contents } = *mapping;
            let mapped = match contents {
                MappingContents::Extent { extent, offset } => {
                    match self.mapped_of(extent, offset, len, window_offset).await {
                        Ok((cached, within)) => {
                            let mut cached = cached.current();
                            let mut warmed = Ok(());
                            if warm && within > 0 {
                                loop {
                                    warmed = cached.warm(offset, within).await;
                                    if warmed.is_err() {
                                        break;
                                    }
                                    if let Some(promoted) = cached.promoted_to() {
                                        cached = promoted;
                                        continue;
                                    }
                                    break;
                                }
                            }
                            warmed.map(|()| {
                                if within > 0 {
                                    // Preserve the exact `cached` identity that was warmed so
                                    // `warm` reconciliation below always detects a promotion that
                                    // happened right after `warm()` returned (hotbed review 414
                                    // #2554).
                                    let source: Arc<dyn Source> = cached.clone();
                                    piece_extents.push((pieces.len(), at, cached, offset, within));
                                    pieces.push(DaxMapping {
                                        offset: window_offset,
                                        len: within,
                                        source: Some((source, offset)),
                                    });
                                }
                                if len > within {
                                    let (offset, len) = (window_offset + within, len - within);
                                    pieces.push(DaxMapping { offset, len, source: None });
                                }
                            })
                        }
                        Err(errno) => Err(errno),
                    }
                }
                MappingContents::Zeros => self.dax_range_checked(window_offset, len).map(|()| {
                    pieces.push(DaxMapping { offset: window_offset, len, source: None });
                }),
            };
            if let Err(errno) = mapped {
                failed = Some((at, errno));
                break;
            }
        }
        if atomic && failed.is_some() {
            pieces.clear();
            piece_extents.clear();
        }
        // Reconcile any piece promoted while later pieces in the batch were collected/warmed (or
        // right before acquiring `self.dax`), warming promoted default-arena ranges outside the
        // DAX lock so `MAP_MANY_WARM` never installs a cold public extent (hotbed review 410
        // #2517). Each piece can transition tenant -> default at most once, so this loop always
        // terminates in bounded steps.
        loop {
            if warm {
                let mut warm_failed: Option<(usize, Errno)> = None;
                for (idx, at, cached, offset, within) in &mut piece_extents {
                    while let Some(promoted) = cached.promoted_to() {
                        match promoted.warm(*offset, *within).await {
                            Ok(()) => {
                                if let Some((source, _)) = &mut pieces[*idx].source {
                                    *source = promoted.clone();
                                }
                                *cached = promoted;
                            }
                            Err(errno) => {
                                warm_failed = Some((*at, errno));
                                break;
                            }
                        }
                    }
                    if warm_failed.is_some() {
                        break;
                    }
                }
                if let Some((fail_at, errno)) = warm_failed {
                    let prefix = starts[fail_at];
                    failed = Some((fail_at, errno));
                    pieces.truncate(prefix);
                    piece_extents.retain(|(p_idx, _, _, _, _)| *p_idx < prefix);
                }
            }
            let post_warm: Option<Vec<(Arc<CachedExtent>, u64, u64)>> = {
                let mut dax_guard = self.dax.lock(&self.halt)?;
                let dax = dax_guard.as_mut().ok_or(Errno::ENOSYS)?;
                // Each extent held still, as of the window's lock, as `MAP`'s is (board 14723):
                // the first freed since it was looked up fails there, as its lookup would have.
                let looked_up = failed.map_or(mappings.len(), |(at, _)| at);
                let mut kept = pieces.len();
                for (at, mapping) in mappings[..looked_up].iter().enumerate() {
                    if let MappingContents::Extent { extent, .. } = mapping.contents
                        && let Err(errno) = self.held_sealed(extent)
                    {
                        failed = Some((at, errno));
                        kept = if atomic { 0 } else { starts[at] };
                        break;
                    }
                }
                if atomic && failed.is_some() {
                    kept = 0;
                }
                pieces.truncate(kept);
                piece_extents.retain(|(idx, _, _, _, _)| *idx < kept);
                // If `warm` is requested and any kept piece was promoted right before acquiring
                // `self.dax`, release the lock and warm the promoted default-arena source before
                // installing (hotbed review 410 #2517).
                if warm
                    && piece_extents
                        .iter()
                        .any(|(_, _, cached, _, _)| cached.promoted_to().is_some())
                {
                    None
                } else {
                    // Resolve any tenant-to-public promotions that happened while collecting a
                    // non-warm batch before installing into the window (hotbed review 409 #2501;
                    // warm batches already looped above so they never substitute an unwarmed
                    // source, review 414 #2554).
                    if !warm {
                        for (idx, _, cached, _, _) in &mut piece_extents {
                            if let Some(promoted) = cached.promoted_to() {
                                if let Some((source, _)) = &mut pieces[*idx].source {
                                    *source = promoted.clone();
                                }
                                *cached = promoted;
                            }
                        }
                    }
                    if !pieces.is_empty() {
                        match private {
                            crate::dax::Private::End => dax.map_many(&pieces),
                            crate::dax::Private::Keep => dax.map_many_keeping_private(&pieces),
                        }
                    }
                    // If any kept piece's source was promoted concurrently after `promoted_to()`
                    // above and after the promoter snapshotted `from.windows()`, rebind
                    // immediately under the window lock so no stale tenant source stays installed
                    // past promotion (hotbed review 409 #2501). For `MAP_MANY_WARM`, also record
                    // those newly rebound default ranges and warm them after releasing `dax_guard`
                    // before returning (hotbed review 414 #2554).
                    let mut rebound: Option<std::collections::BTreeSet<usize>> = None;
                    let mut post_warm: Vec<(Arc<CachedExtent>, u64, u64)> = Vec::new();
                    for (_, _, cached, offset, within) in &piece_extents {
                        if let Some(promoted) = cached.promoted_to() {
                            if rebound
                                .get_or_insert_with(std::collections::BTreeSet::new)
                                .insert(Arc::as_ptr(cached) as usize)
                            {
                                let from_source: Arc<dyn Source> = cached.clone();
                                let to_source: Arc<dyn Source> = promoted.clone();
                                dax.rebind(&from_source, to_source);
                            }
                            if warm {
                                post_warm.push((promoted, *offset, *within));
                            }
                        }
                    }
                    Some(post_warm)
                }
            };
            let Some(post_warm) = post_warm else {
                continue;
            };
            for (promoted, offset, within) in post_warm {
                // Speculative warming only. Demand reads report their own failures.
                let _ = promoted.warm(offset, within).await;
            }
            break;
        }
        // Each recorded as its own MAP would have it, the one that failed too, but zeros'. When no
        // refused accesses wait to be matched, only the tail of `WindowChanges::MOST` entries can
        // remain in the ring buffer (avoiding millions of wasted `Instant::now()` calls on a large
        // `MAP_MANY`).
        let tried = failed.map_or(mappings.len(), |(at, _)| at + 1);
        let mut changes = self.changes.lock(&self.halt)?;
        let record_from = if changes.has_refused() {
            0
        } else {
            tried.saturating_sub(crate::dax::WindowChanges::MOST)
        };
        let mut maps = 0;
        for (at, mapping) in mappings[..tried].iter().enumerate() {
            let result = match failed {
                Some((failed, errno)) if failed == at => Err(errno),
                Some(_) if atomic => continue,
                _ => Ok(()),
            };
            let is_extent = matches!(mapping.contents, MappingContents::Extent { .. });
            if is_extent {
                maps += 1;
            }
            if at < record_from {
                continue;
            }
            let change = match mapping.contents {
                MappingContents::Extent { extent, offset } => {
                    WindowChangeKind::Map { extent, offset, result }
                }
                MappingContents::Zeros if result.is_ok() => WindowChangeKind::Zeros,
                MappingContents::Zeros => continue,
            };
            changes.record(mapping.window_offset, mapping.len, change);
        }
        stats::add(Counter::Maps, maps);
        stats::add_since(Counter::MapNs, start);
        failed.map_or(Ok(()), |(_, errno)| Err(errno))
    }

    /// Checks the DAX window's range for a mapping of `len` bytes at `window_offset`: `ENOSYS`
    /// without a window.
    fn dax_range_checked(&self, window_offset: u64, len: u64) -> Result<()> {
        let dax = self.dax.lock(&self.halt)?;
        dax.as_ref().ok_or(Errno::ENOSYS)?.check_range(window_offset, len)
    }

    /// Maps zeros, read-only, at `len` bytes of the DAX window at `window_offset`, as a mapping a
    /// snapshot recorded did ([`MappingContents::Zeros`]).
    pub fn map_zeros_at(&self, window_offset: u64, len: u64) -> Result<()> {
        let mut dax = self.dax.lock(&self.halt)?;
        let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
        dax.check_range(window_offset, len)?;
        self.changes.lock(&self.halt)?.record(window_offset, len, WindowChangeKind::Zeros);
        dax.map_zeros(window_offset, len);
        Ok(())
    }

    /// Whether the cell's DAX window copies on write, as a writer's does (backlog doc-13): none,
    /// without a window.
    pub fn window_copies(&self) -> Result<bool> {
        let dax = self.dax.lock(&self.halt)?;
        Ok(dax.as_ref().is_some_and(Dax::copies))
    }

    /// The DAX window's length in bytes, if the cell has one: what a guest's `MAP`, `UNMAP` and
    /// `PRIVATE` sent over its stream keep within (`VIRTIO_EXTENT_F_STREAM_WINDOW`).
    pub fn window_len(&self) -> Result<Option<u64>> {
        let dax = self.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map(Dax::size))
    }

    /// The DAX window's mappings, in order: what a snapshot of the VM records, to map them again
    /// where it is restored, at the same offsets, with [`OpenCell::map_many`]. Without a
    /// window, none. cladefs: a VM process with private pages, which no mapping names the bytes
    /// of, asks for none, as it refuses its snapshot then (TASK-203, doc-26).
    pub fn window_mappings(&self) -> Result<Vec<WindowMapping>> {
        let dax = self.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map_or_else(Vec::new, Dax::mappings))
    }

    /// cladefs: the DAX window's mappings, as [`OpenCell::window_mappings`] has them, its private
    /// pages or not: what a log says of a page.
    fn mapped(&self) -> Result<Vec<WindowMapping>> {
        let dax = self.dax.lock(&self.halt)?;
        Ok(dax.as_ref().map_or_else(Vec::new, Dax::mappings))
    }

    /// cladefs: notes the page at `window_offset` refused `what` (a guest's access), and returns
    /// what the window maps there, the extent's state here and in the open cell, and the page's
    /// latest changes, said for a log: why the access was refused (TASK-99). The next change of
    /// the window covering the page is logged too, with what it did, which the refusal met
    /// (TASK-44.12).
    pub fn refused(&self, window_offset: u64, what: &str) -> String {
        let mapped = self.describe_mapping(window_offset);
        let Ok(mut changes) = self.changes.lock(&self.halt) else {
            return format!("{mapped}; the open cell is halted");
        };
        let history = changes.of(window_offset);
        changes.refuse(window_offset, what, mapped.clone());
        format!("{mapped}; the page's latest MAPs and UNMAPs: {history:#?}")
    }

    /// cladefs: what the window maps at `window_offset`, and the extent's state here and in the
    /// open cell, said for a log.
    fn describe_mapping(&self, window_offset: u64) -> String {
        let Ok(mappings) = self.mapped() else {
            return "the open cell is halted".into();
        };
        let mapping = mappings.into_iter().find(|mapping| {
            (mapping.window_offset..mapping.window_offset + mapping.len).contains(&window_offset)
        });
        let Some(mapping) = mapping else {
            return "nothing mapped".into();
        };
        let MappingContents::Extent { extent, offset } = mapping.contents else {
            return format!("zeros, {:#x} bytes from {:#x}", mapping.len, mapping.window_offset);
        };
        let stored = self.local.extent(extent).map(|stored| {
            stored.map(|(len, open)| {
                format!("{len:#x} bytes, {}", if open { "open" } else { "sealed" })
            })
        });
        format!(
            "{extent:?} from {offset:#x}, {:#x} bytes from {:#x}; in the cell: {stored:?}",
            mapping.len, mapping.window_offset,
        )
    }

    /// Forks the open cell as [`OpenCell::fork`] does, but only once nothing is open
    /// ([`OpenCell::is_quiescent`]), and no write comes between that and the fork, which would
    /// seal it under its writer: `EBUSY` otherwise. So a running VM's open cell forks,
    /// its guest's filesystem frozen (TASK-39.3), as a snapshot of the VM does (TASK-39.1).
    pub async fn fork_quiescent(
        &self,
        path: impl AsRef<Path>,
        tenant: u64,
    ) -> Result<CellId, Error> {
        let cell = self.new_child(tenant).await?;
        self.fork_at_rest(path.as_ref(), cell).await?;
        Ok(cell)
    }

    /// cladefs: makes a version of the cell (doc-18, doc-20): a name for its state as of its
    /// last commit, once nothing is open, as [`OpenCell::fork_quiescent`] checks. One local
    /// commit closing its segment, durable here when this returns; nothing goes to the bucket on
    /// the way: the cell's head names it once its segment is uploaded, behind. Of the versions,
    /// the newest `keep_last` are kept then, if given, the rest dropped. Returns its ID.
    /// `ENOTSUP` without an uploader, which names versions.
    pub async fn make_version(&self, keep_last: Option<u32>) -> Result<u64, Error> {
        let admitted = self.admit(Changing::Versions)?;
        admitted.uploader().ok_or(Errno::ENOTSUP)?;
        // Serialize version-source bookkeeping with `drop_versions` (board 15845) before taking
        // `opening.write` inside `at_rest`, so a concurrent drop can never remove a version before
        // `made_version_on` runs and resurrect its stale source record.
        let _versions_ops = self.versions_ops.write(&self.halt).await?;
        // cladefs: count versions, commit, and update `VERSIONS_MADE` under `at_rest`'s `opening`
        // write lock so concurrent `MakeVersion` calls serialize both `MAX_VERSIONS` (board 5554)
        // and source-path bookkeeping without pruning a newer maker's record (board 15829,
        // review 460 #2931).
        self.at_rest(&admitted, async {
            self.within_versions(keep_last).await?;
            let id = self.commit_version(&admitted, keep_last, true).await?;
            let named = self.versions().into_iter().map(|version| version.id).collect();
            #[cfg(test)]
            self.pause_before_made_version().await;
            host_cell::made_version_on(&self.host, self.cell(), id, &self.path, &named);
            Ok(id)
        })
        .await
    }

    #[cfg(test)]
    async fn pause_before_made_version(&self) {
        let hook = self.before_made_version.lock().unwrap().take();
        if let Some((entered, proceed)) = hook {
            let _ = entered.send(());
            let _ = proceed.await;
        }
    }

    /// cladefs: `Ok` if a version, keeping the newest `keep_last` if given, leaves the cell within
    /// the most versions its head names (`layout::MAX_VERSIONS`, doc-18): a window of them does,
    /// dropping the oldest; or fewer named, and made here, than the most. `EMLINK` otherwise, as
    /// a version made would be named, past it, by every acknowledgement after, whose head swaps
    /// write them all (TASK-570). Checked where versions are made, not named: a version made is
    /// told made, and named once uploaded, whatever.
    async fn within_versions(&self, keep_last: Option<u32>) -> Result<(), Error> {
        let most = bucket_cell::layout::MAX_VERSIONS;
        if keep_last.is_some_and(|keep| (keep as usize) <= most) {
            // Drain any asynchronous scratch-version drops from completed live forks BEFORE a
            // windowed `make_version(Some(k))` cuts so a live host never trims an older user
            // version behind a pending scratch version, and propagate any terminal failure that
            // stopped the writer during the flush (review 850 #4981, review 853 #4997).
            if let Some(uploader) = self.uploader.as_ref() {
                uploader.flush_pending_drops().await;
                self.uploading()?;
            }
            return Ok(());
        }
        let mut versions = self.versions().len();
        if versions >= most
            && let Some(uploader) = self.uploader.as_ref()
        {
            // Drain any asynchronous scratch-version drops from completed live forks before
            // refusing a new version or fork with `EMLINK` (board 16542, review 853 #4997).
            uploader.flush_pending_drops().await;
            self.uploading()?;
            versions = self.versions().len();
        }
        if versions >= most {
            let why = format!("the cell has {versions} versions, the most it may: drop some");
            return Err(Error::new(anyhow::Error::new(Errno::EMLINK).context(why)));
        }
        Ok(())
    }

    /// cladefs: commits a version as [`OpenCell::make_version`] does, of the open cell quiescent if
    /// `quiescent` (`LocalCell::commit_version`), and returns its ID.
    async fn commit_version(
        &self,
        admitted: &Admitted<'_>,
        keep_last: Option<u32>,
        quiescent: bool,
    ) -> Result<u64, Error> {
        let id = node_local::sim_random_u64().unwrap_or_else(rand::random).max(1);
        self.commit_version_with_id(admitted, id, keep_last, quiescent).await?;
        Ok(id)
    }

    /// cladefs: commits a version with a caller-chosen `id` (used by [`Self::fork_live_local`] so
    /// the scratch ID is pinned in `pending_drops.held` before `LocalCell` makes it listable;
    /// review 902 #5308).
    async fn commit_version_with_id(
        &self,
        admitted: &Admitted<'_>,
        id: u64,
        keep_last: Option<u32>,
        quiescent: bool,
    ) -> Result<(), Error> {
        admitted.uploader().ok_or(Errno::ENOTSUP)?;
        let version = bucket_cell::layout::NewVersion { id, keep_last };
        admitted.local().commit_version(version, quiescent).await.map_err(|err| match err
            .is::<NotQuiescent>(
        ) {
            true => Error::new(anyhow::Error::new(Errno::EBUSY).context(err)),
            false => Error::new(err),
        })?;
        Ok(())
    }

    /// cladefs: the versions of the cell, oldest first: those its head names, uploaded,
    /// then those made here that it names not yet. None without an uploader. Local: it never waits
    /// for the bucket (board 17463).
    pub fn versions(&self) -> Vec<VersionInfo> {
        let Some(uploader) = self.uploader.as_ref() else { return Vec::new() };
        let versions = uploader.versions();
        let uploaded = (versions.uploaded.into_iter()).map(|version| VersionInfo {
            id: version.id,
            uploaded: true,
            shared: version.shared,
        });
        let local = (versions.local.into_iter()).map(|(_, made)| VersionInfo {
            id: made.id,
            uploaded: false,
            shared: false,
        });
        uploaded.chain(local).collect()
    }

    /// cladefs: the IDs of the versions [`OpenCell::versions`] says, uploaded or not, unless its
    /// writer's head is busy this instant: what a test reads without awaiting, its daemon's state
    /// taken at one instant (board 15001). Returns `(ids, settled)` where `settled` is `false`
    /// while lazy open is still settling (review 1031 #5659).
    #[cfg(madsim)]
    pub fn try_versions(&self) -> Option<(BTreeSet<u64>, bool)> {
        let Some(uploader) = self.uploader.as_ref() else { return Some((BTreeSet::new(), true)) };
        let (versions, settled) = uploader.try_versions()?;
        let uploaded = versions.uploaded.into_iter().map(|version| version.id);
        Some((
            uploaded.chain(versions.local.into_iter().map(|(_, made)| made.id)).collect(),
            settled,
        ))
    }

    /// cladefs: drops the versions `ids` names: the head names them no more, those not uploaded yet
    /// never. Forks of one keep what they inherited of it until they go.
    pub async fn drop_versions(&self, ids: &BTreeSet<u64>) -> Result<(), Error> {
        let admitted = self.admit(Changing::Versions)?;
        let uploader = admitted.uploader().ok_or(Errno::ENOTSUP)?;
        let _versions_ops = self.versions_ops.write(&self.halt).await?;
        #[cfg(test)]
        self.drop_reached_uploader.store(true, std::sync::atomic::Ordering::Release);
        // cladefs: forgotten as made here, dropped, failed, or cancelled: a drop that failed or
        // was cancelled mid-flight may already have suppressed or removed the version in the
        // uploader, and one that didn't is the caller's to retry, which needs no open cell made
        // here (TASK-610, review 515 #3299). Dropped before `_versions_ops`.
        struct ForgetOnDrop<'a> {
            host: &'a crate::Host,
            cell: CellId,
            ids: &'a BTreeSet<u64>,
        }
        impl Drop for ForgetOnDrop<'_> {
            fn drop(&mut self) {
                host_cell::dropped_versions_on(self.host, self.cell, self.ids);
            }
        }
        let _forget = ForgetOnDrop { host: &self.host, cell: self.cell(), ids };
        #[cfg(test)]
        self.pause_before_drop_uploader().await;
        uploader.drop_versions(ids).await.map_err(upload_errno)?;
        Ok(())
    }

    #[cfg(test)]
    async fn pause_before_drop_uploader(&self) {
        let hook = self.before_drop_uploader.lock().unwrap().take();
        if let Some((entered, proceed)) = hook {
            // Test harness may drop receiver before waiting.
            let _ = entered.send(());
            // Test harness may cancel the future without sending `proceed`.
            let _ = proceed.await;
        }
    }

    /// cladefs: shares the version `id`, if `shared`, or no longer: forks of it into other tenants'
    /// cells are made while it is shared (`EACCES` otherwise), those made living on. Once every
    /// commit ordered so far is uploaded: a version made is named by the cell's head only once its
    /// segment is (`make_version`), by this open cell's writer or by the one an open cell let go of
    /// and opened again took the cell with, so that a version just made is shared, not refused as
    /// unknown (`ENOENT`).
    pub async fn share_version(&self, id: u64, shared: bool) -> Result<(), Error> {
        let admitted = self.admit(Changing::Versions)?;
        let uploader = admitted.uploader().ok_or(Errno::ENOTSUP)?;
        self.make_uploaded().await?;
        Ok(uploader.share_version(id, shared).await.map_err(upload_errno)?)
    }

    /// cladefs: the version of its cell it is at, if it is one ([`OpenCell::open_version_at`]).
    pub fn version(&self) -> Option<u64> {
        self.local.version()
    }

    /// cladefs: opens the version `id` of the cell at `path`, which must not exist, as the daemon
    /// opens a version for forks of it ([`OpenCell::create_at_version`]), once the version is
    /// uploaded: for tests of forks of versions.
    #[cfg(test)]
    pub fn open_version_at(&self, path: impl AsRef<Path>, id: u64) -> Result<(), Error> {
        let path = path.as_ref();
        let kind = self.local.kind().ok_or(Errno::EINVAL)?;
        let url = self.local.bucket().ok_or(Errno::EINVAL)?;
        Self::create_at_version(path, (url, kind), self.local.description(), id)
    }

    /// cladefs: returns all live sealed own extents `(ExtentId, len)` of an open ephemeral cell,
    /// for background pre-copy promotion into the bucket (board 14975).
    pub fn ephemeral_live_own(&self) -> Result<Vec<(ExtentId, u64)>, Error> {
        self.halt.check()?;
        self.local.ephemeral_live_own().map_err(Error::new)
    }

    /// cladefs: reads a live sealed own extent from an open ephemeral cell into `buf` for
    /// background pre-copy promotion (board 14975). Returns `ENOENT` if the extent was freed
    /// concurrently.
    pub fn read_ephemeral_own(&self, extent: ExtentId, buf: &mut [u8]) -> Result<(), Error> {
        self.halt.check()?;
        self.local.read(extent, 0, buf).map_err(|err| {
            if err.is::<NoExtent>() {
                Error::new(err.context(Errno::ENOENT))
            } else {
                Error::new(err)
            }
        })
    }

    /// cladefs: makes a cell directory at `path` on `host`, of the version `id` of `description`,
    /// running `extra` before removing the `unmade` marker so a failure in `extra` (such as copying
    /// attached bases or public markers, board 5388) discards the directory rather than leaving it
    /// marked made.
    pub fn create_at_version_with_on(
        host: &crate::Host,
        path: &Path,
        (url, kind): (&str, Kind),
        description: local_cell::Description,
        id: u64,
        extra: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        local_cell::create_cell_dir(path).map_err(|err| match err.kind() {
            std::io::ErrorKind::AlreadyExists => Error::new(Errno::EEXIST),
            _ => Error::new(anyhow::Error::new(err).context(format!("making {}", path.display()))),
        })?;
        let made =
            local_cell::create_host_at_version_on(host.local(), path, description, url, kind, id)
                .map_err(Error::new)
                .and_then(|()| extra())
                .and_then(|()| local_cell::made_host_on(host.local(), path).map_err(Error::new));
        if let Err(err) = made {
            crate::host_cell::discard_on(host, path);
            return Err(err);
        }
        Ok(())
    }

    /// cladefs: makes a cell directory at `path`, which must not exist, of the version `id` of the
    /// cell `description` names, of `kind`, kept in the bucket at `url`: what the daemon opens a
    /// version in for forks of it on a host, nothing writing it.
    #[cfg(not(madsim))]
    pub fn create_at_version(
        path: &Path,
        (url, kind): (&str, Kind),
        description: local_cell::Description,
        id: u64,
    ) -> Result<(), Error> {
        Self::create_at_version_with_on(
            crate::Host::process(),
            path,
            (url, kind),
            description,
            id,
            || Ok(()),
        )
    }

    /// cladefs: makes a version, uploaded, and opens it at `path` as [`OpenCell::open_version_at`]
    /// does: for tests of forks of versions.
    #[cfg(test)]
    pub async fn uploaded_version_at(&self, path: impl AsRef<Path>) -> Result<u64, Error> {
        let id = self.make_version(None).await?;
        self.make_uploaded().await?;
        host_fs::may_block(|| self.open_version_at(path, id))?;
        Ok(id)
    }

    /// cladefs: runs `then` once nothing is open, and none comes between: `EBUSY` with an extent
    /// open. Private pages, whose bytes no extent holds (TASK-203, backlog doc-13), are its VM
    /// process's, which refuses its snapshot while it holds any, before it asks for the version
    /// (doc-26).
    async fn at_rest<T>(
        &self,
        _admitted: &Admitted<'_>,
        then: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        let _admitted = self.admit(Changing::Cell)?;
        let _opening = self.opening.write(&self.halt).await?;
        if !self.is_quiescent()? {
            let open = "changes since the last commit are uncommitted (an extent open, a free)";
            return Err(Error::new(anyhow::Error::new(Errno::EBUSY).context(open)));
        }
        then.await
    }

    /// cladefs: forks the open cell as [`OpenCell::fork_quiescent`] says. A VM process whose window
    /// holds private pages, whose bytes are the VM's, held by no extent, asks for no fork: it, or
    /// a VM snapshot's version, would name their sources, and a VM restored from it read their old
    /// bytes (TASK-203, backlog doc-13, doc-26). The guest's freeze writes them back and rebinds
    /// them first.
    async fn fork_at_rest(&self, path: &Path, cell: CellId) -> Result<(), Error> {
        let admitted = self.admit(Changing::Cell)?;
        self.fork_span(cell).run_async(self.fork_at_version(&admitted, path, cell, true)).await
    }

    /// cladefs: whether the open cell holds what `other` does, as of their last commits: the same
    /// root, and the same extents, of the same lengths, its ancestors' among them. As an open cell
    /// a version was taken of does, written nothing since, and a fork of the version that wrote
    /// nothing: what a VM restored from a snapshot at the version may run on, its memory the
    /// version's (TASK-194).
    pub fn holds_what(&self, other: &OpenCell) -> Result<bool> {
        let held = |local: &LocalCell<HostDir>| -> anyhow::Result<_> {
            Ok((local.root()?, local.extents()?))
        };
        Ok(held(&self.local).map_err(errno)? == held(&other.local).map_err(errno)?)
    }

    /// Whether `self` still holds every extent `other` holds, at the same lengths (review 423
    /// #2629): required before an O(1) equal-`Ref` subtree comparison may skip reading leaf
    /// extents in `self`.
    pub fn holds_extents_of(&self, other: &OpenCell) -> Result<bool> {
        let mine: std::collections::HashSet<(ExtentId, u64)> =
            self.local.extents().map_err(errno)?.into_iter().collect();
        let theirs = other.local.extents().map_err(errno)?;
        Ok(theirs.iter().all(|entry| mine.contains(entry)))
    }

    /// Check every inherited extent before skipping an equal disk subtree.
    pub fn matches_version(
        &self,
        version: &crate::read_only::VersionReader,
        exact: bool,
    ) -> Result<bool> {
        let mine: std::collections::HashSet<_> =
            self.local.extents().map_err(errno)?.into_iter().collect();
        if exact && (mine.len() != version.extents().len() || self.root()? != version.root()?) {
            return Ok(false);
        }
        Ok(version.extents().all(|entry| mine.contains(&entry)))
    }

    /// Whether nothing is open: nothing changed since the last commit, no extent written nor a free
    /// uncommitted, which a fork of the open cell as of that commit would not hold; as with its
    /// guest's filesystem frozen, a version a snapshot of its VM is taken at (board 14745).
    pub fn is_quiescent(&self) -> Result<bool> {
        // cladefs: not, as far as anyone knows, once a panic went through it (`crate::halt`).
        self.halt.check()?;
        self.local.at_rest().map_err(errno)
    }

    /// Unmaps `len` bytes of the DAX window at `window_offset` (`UNMAP`).
    pub fn unmap(&self, window_offset: u64, len: u64) -> Result<()> {
        let mut dax = self.dax.lock(&self.halt)?;
        let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
        dax.check_range(window_offset, len)?;
        self.changes.lock(&self.halt)?.record(window_offset, len, WindowChangeKind::Unmap);
        dax.unmap(window_offset, len);
        Ok(())
    }

    /// The sealed `extent`, of `len` bytes, in the cache: read from this open cell if no other open
    /// cell has it cached.
    async fn cached(&self, extent: ExtentId, len: u64) -> Result<Arc<CachedExtent>> {
        self.arenas.cached(&self.local, self.fetcher(), extent, len).await
    }

    /// cladefs: makes the cell public, and those it inherited from (TASK-43): a base,
    /// which every tenant forks, whose extents' pages, and its ancestors', are of the default
    /// arena of physical memory, which every tenant's VM processes hold read-only.
    /// Open cells opened since take it so; a tenant opens no public open cell itself, only forks of
    /// it.
    pub fn make_public(&self) -> Result<()> {
        let admitted = self.admit(Changing::Cell)?;
        cell_dir::mark_public_on(self.host.local(), admitted.local().dir().path(), &self.ancestry())
    }

    /// cladefs: the cell, and those it inherited from, nearest first.
    pub fn ancestry(&self) -> Vec<u64> {
        let inherited = self.forked_from.iter().map(|(cell, _)| *cell);
        std::iter::once(self.cell().id).chain(inherited).collect()
    }

    /// cladefs: whether the cell is public ([`OpenCell::make_public`]).
    pub fn is_public(&self) -> bool {
        self.arenas.public.contains(&self.cell().id)
    }

    /// cladefs: the arena of physical memory its own extents' pages are of
    /// ([`ArenaChoice`]): its tenant's, or the default.
    pub fn arena(&self) -> Option<ArenaId> {
        self.arenas.own()
    }
}

/// cladefs: that an extent is reachable from a published generation (TASK-234): a public open cell,
/// a generation or a base, holds it, so that every tenant attaching or forking it may read it. Only
/// an open cell makes one, having found so ([`Arenas::public_reach`]): its field is this
/// module's. The extent cache moves a tenant's copy of an extent to the default arena, which every
/// VM process maps, only with one naming that extent (`cache::CachedIn::Public`).
pub struct PublicReach(ExtentId);

impl PublicReach {
    /// The extent reachable.
    pub fn extent(&self) -> ExtentId {
        self.0
    }
}

/// cladefs: the arenas of physical memory an open cell's extents' pages are of (TASK-43).
#[derive(Clone)]
pub struct Arenas {
    host: Arc<crate::Host>,
    /// The open cell's, its tenant's, held for as long as the open cell and what reads into the
    /// extent cache for it, which clone these, allocate in it (TASK-79.36); or the explicit host policy.
    own: ArenaChoice,
    /// The public cells of its own and those it was forked from, as its directory marks them,
    /// whose extents' pages are of the default arena.
    public: Arc<std::collections::BTreeSet<u64>>,
}

impl Arenas {
    /// The open cell's arena.
    fn own(&self) -> Option<ArenaId> {
        match &self.own {
            ArenaChoice::Tenant(arena) => Some(arena.id()),
            ArenaChoice::PublicOnly => Some(ArenaId::DEFAULT),
            ArenaChoice::BypassCache => None,
        }
    }

    fn of(&self, extent: ExtentId) -> Option<ArenaId> {
        let own = self.own()?;
        Some(if self.public.contains(&extent.cell) { ArenaId::DEFAULT } else { own })
    }

    fn cached_in(&self, local: &LocalCell<HostDir>, extent: ExtentId) -> Result<CachedIn> {
        let arena = self.of(extent).ok_or(Errno::EACCES)?;
        Ok(match self.public_reach(local, extent) {
            Some(reach) => CachedIn::Public(reach),
            None => CachedIn::Arena(arena),
        })
    }

    /// The sealed `extent`, of `len` bytes, of `local`, the cell of the open cell these are the
    /// arenas of, in the cache: read from `local`, or through `fetcher`, if no other open cell has
    /// it cached. What the open cell reads, and what its fork's prefetch reads ahead of its guest
    /// (`crate::evidence`), read through.
    pub async fn cached(
        &self,
        local: &Arc<LocalCell<HostDir>>,
        fetcher: Arc<crate::bucket::HostFetcher>,
        extent: ExtentId,
        len: u64,
    ) -> Result<Arc<CachedExtent>> {
        let cached_in = self.cached_in(local, extent)?;
        self.host.cache().cached(local, cached_in, Some(fetcher), extent, len).await
    }

    /// cladefs: that `extent` is reachable from a published generation, if it is: `local`'s cell
    /// is public, a generation or a base its directory marks so, and holds it sealed (TASK-234).
    fn public_reach(&self, local: &LocalCell<HostDir>, extent: ExtentId) -> Option<PublicReach> {
        if !self.public.contains(&local.description().cell.id) {
            return None;
        }
        let held = local.extent(extent);
        matches!(held, Ok(Some((_, false)))).then_some(PublicReach(extent))
    }
}
