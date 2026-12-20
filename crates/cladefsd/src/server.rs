// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's side of a connection: a VM process's cell and window, served from this process's
//! cells, extent cache and kernel.

use crate::Daemon;
use crate::cells::{self, cell_dir_key, open_cell_at};
use crate::codec::{
    self, Data, Fault, Forked, Info, Made, Opened, ReadInto, Request, Stage, StageOp, Told,
    stream_bytes,
};
use crate::reads::Kind;
use crate::stats;
use crate::wire::*;
use bucket_cell::trace;
use cladefs_core::cell_table::{Shrinking, Writer};
use cladefs_core::{Commit, MappingContents, VolatileSlice, VolatileSliceMut, WindowMapping};
use cladefs_core::{DaxWindow, Errno, OpenCell, SecondStage};
use local_cell::shared::SharedLock;
use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak, mpsc};

mod block_image;
mod connection;
mod flush;
mod listen;
mod open;
mod tenant;
mod transfer;
mod vm_process;

pub(crate) use connection::*;
pub(crate) use flush::*;
pub(crate) use listen::*;
#[cfg(not(madsim))]
pub use listen::{serve, serve_tenant};
use open::*;
pub use tenant::*;
use transfer::*;
pub(crate) use vm_process::*;

/// How many of a connection's requests the daemon serves at once: a VM's device queues', and
/// faults waiting for the pager. Each on the thread that received it ([`receive`]); those waiting
/// for one of them, then, on the threads every connection shares ([`Pool`]).
const WORKERS: usize = 8;

/// cladefs: doc-4's stream transport (board 14663): the guest's data requests over vsock, which the
/// daemon serves itself. Linux alone, and not under madsim, whose one deterministic thread can't
/// host a stream's threads of their own, blocking on its socket, nor has the simulation Unix
/// sockets: there a `GUEST_STREAM` is refused `ENOTSUP`, the interpreter and the cell it serves
/// with run by the simulation's other paths.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
pub(crate) mod stream;

/// cladefs: how many of a connection's faults and `PRIVATE`s the daemon resolves at once
/// (TASK-149.34), each paging in what it waits for: a part of an extent, a MiB, and the two after
/// it if it reads on (`cache::PARTS_AHEAD`), each part's frames of its tenant's memory held until
/// its read, or fetch from the bucket, answers. A fault waiting for the pager holds no worker
/// (TASK-92.20), so as many paged in at once as the VM process kept faults in flight, 4,096 at most
/// (`MAX_REQUESTS`): 256 faults on cold extents held 258 MiB of the tenant's memory, and 123 MiB of
/// the heap as their fetches answered; 66 and 39 now. Those past it wait their turn, holding
/// nothing. A guest faults as many pages at once as it has threads faulting: its vCPUs, and on x86
/// KVM's asynchronous page faults' workers, 64 a vCPU queued at most; resolving 64 at once, each a
/// part from object storage in 30 to 100 ms, pages in hundreds of MiB a second for it.
pub(super) const PAGE_INS: usize = 64;

/// Target interval between the starts of background flushes. The Local lag
/// measured for doc-12 includes the time it takes to sync each batch.
pub(crate) const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_millis(50);

impl Tenant {
    /// A new tenant on `daemon`, granted, of the ID `id` in the bucket (TASK-364), whose cells are
    /// in `dir`, with an arena of its own.
    #[cfg(not(madsim))]
    pub(super) fn new_on(
        daemon: &Arc<Daemon>,
        id: u64,
        dir: impl AsRef<Path>,
    ) -> std::io::Result<Arc<Self>> {
        Self::new_many_on(daemon, id, &[dir.as_ref().to_path_buf()])
    }

    /// A new tenant on `daemon`, granted, of the ID `id` in the bucket, whose cells may live in
    /// any of the JBOD directories `dirs`, with an arena of its own and an aggregate disk limit.
    pub(super) fn new_many_on(
        daemon: &Arc<Daemon>,
        id: u64,
        dirs: &[PathBuf],
    ) -> std::io::Result<Arc<Self>> {
        if dirs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a granted tenant needs at least one directory",
            ));
        }
        let (dirs, disk) = local_cell::upload::blocking(|| -> std::io::Result<_> {
            let mut canon = Vec::with_capacity(dirs.len());
            for dir in dirs {
                // sync host_fs: synchronous `Tenant::new_many_on` directory canonicalization called
                // under `cells::blocking` / `upload::blocking`.
                canon.push(host_fs::canonicalize(dir)?);
            }
            canon.sort();
            canon.dedup();
            let disk = Some(crate::disk::Disk::new_many_on(daemon, id, &canon)?);
            Ok((canon, disk))
        })?;
        let policy = Policy::granted(dirs);
        let tenant = Arc::new(Self {
            daemon: Arc::clone(daemon),
            id,
            policy,
            memory: Arc::new(Memory::new(daemon)?),
            disk,
            #[cfg(not(madsim))]
            _owner: None,
        });
        crate::memory::register_on(daemon, &tenant);
        Ok(tenant)
    }
}

/// cladefs: what of what a VM process sends past what it was answered the daemon holds, besides its
/// requests': what it queued for the VM process that is no reply, as stage operations and commits
/// it is told of, which the protocol's bound on stream data allows for (TASK-79.16). And, its
/// window's, a reply to `MAPPINGS` (TASK-79.43), as many mappings as the window may hold, which
/// [`Peer::credit`] allows for besides.
pub(super) const QUEUED_CREDIT: u64 = 16 << 20;

use scope::{AuthorizedCell, TenantScope};

// The fields needed by opening are visible to the server, but only these
// grant checks can issue a capability.
mod scope {
    use super::{Connection, Errno, Path, cells};

    /// A name checked against this socket's grant, including its access mode.
    pub(super) struct AuthorizedCell {
        pub(super) cell: cladefs_core::CellId,
        pub(super) read_only: bool,
        _checked: (),
    }

    /// A resolved path checked under its writer hold.
    pub(super) struct TenantScope<'a> {
        pub(super) path: &'a Path,
        pub(super) named_cell: Option<cladefs_core::CellId>,
        pub(super) read_only: bool,
        pub(super) hold: &'a cells::Hold,
        _checked: (),
    }

    impl Connection {
        /// The cell `path` names with a managed `DiskPool` active: a `TENANT/CELL` cell ID (`EINVAL`
        /// for anything else, raw host paths included), `TENANT/0` a new cell of TENANT's. A granted
        /// tenant names cells of its own alone (`EACCES`), and its new ones `0/0` too, as the
        /// integrator guide has it: the cell named then is of the granted tenant (board 13876).
        pub(super) fn named(&self, path: &Path) -> Result<AuthorizedCell, Errno> {
            let mut cell: cladefs_core::CellId =
                path.to_str().ok_or(Errno::EINVAL)?.parse().map_err(|_| Errno::EINVAL)?;
            if let Some(read_only) = self.tenant.check_allowed_cell(cell)? {
                return Ok(AuthorizedCell { cell, read_only, _checked: () });
            }
            if let Some(granted) = self.tenant.granted() {
                if cell.id == 0 && cell.tenant == 0 {
                    cell.tenant = granted;
                } else if cell.tenant != granted {
                    return Err(Errno::EACCES);
                }
            }
            Ok(AuthorizedCell { cell, read_only: false, _checked: () })
        }

        pub(super) fn scope<'a>(
            &self,
            path: &'a Path,
            hold: &'a cells::Hold,
            named_cell: Option<cladefs_core::CellId>,
            read_only: bool,
        ) -> Result<TenantScope<'a>, Errno> {
            self.tenant.reaches(path)?;
            Ok(TenantScope { path, hold, named_cell, read_only, _checked: () })
        }
    }
}

impl Writer for Connection {
    fn going(&self) -> bool {
        self.closing.load(Ordering::Acquire) || self.peer.sender.peer_gone()
    }
}

impl cells::CellWriter for Connection {
    fn cell(&self) -> Option<&Arc<OpenCell>> {
        Connection::cell(self)
    }

    fn resize(
        &self,
        capacity: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Errno>> + Send + '_>> {
        Box::pin(Connection::resize(self, capacity))
    }

    fn connection(self: Arc<Self>) -> Option<Arc<Connection>> {
        Some(self)
    }
}

/// The directories `daemon` serves cells in to the default tenant's connections,
/// `CLADEFSD_ROOTS` (separated by colons), if it names any (TASK-43.4), as [`resolve_roots_on`]
/// resolved them, once. cladefs: a daemon refuses to start with one it can't resolve (board 8595);
/// served without one booted, as in a test, it refuses every path then, rather than serve beyond
/// the roots named.
fn roots(daemon: &Daemon) -> Option<Arc<[PathBuf]>> {
    // Unresolved, said as it was resolved: no root, every path refused.
    resolve_roots_on(daemon).unwrap_or_else(|_| Some(Arc::from([])))
}

/// cladefs: returns the daemon's configured cell roots (populated from `[[disks]]` via
/// `DiskPool` at boot, or `Daemon::configure_disks` in tests).
pub(super) fn resolve_roots_on(daemon: &Daemon) -> Result<Option<Arc<[PathBuf]>>, String> {
    daemon.roots.get().cloned().unwrap_or(Ok(None))
}

/// Whether `path` names a cell in `dir`, a canonical directory, whichever way it names it:
/// through symlinks, or `..`.
pub(super) fn in_dir(path: &Path, dir: &Path) -> bool {
    key_in_dir(&cell_dir_key(path), dir)
}

/// Membership for an already resolved cell key.
pub(super) fn key_in_dir(key: &Path, dir: &Path) -> bool {
    use std::path::Component;
    // A path not resolved, its directory not there, holds no `..` that leads out.
    let plain =
        key.components().all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
    plain && key.starts_with(dir) && key != dir
}

/// How long a shrink waits for the guest's answer.
const SHRINK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What works behind a connection's cell, a task, and what stops it, dropped.
type Behind = (tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<()>);

/// Outcome of asking the VM process for dirty DAX disk pages (`DISK_DIRTY_ACK`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DiskDirtyError {
    /// Valid negative `DISK_DIRTY_ACK` returned by the VMM before mutating dirty bits: caller may
    /// retry on the next commit without poisoning `disk.failed` (review 630 #3989).
    Retryable(Errno),
    /// Malformed `DISK_DIRTY_ACK` or broken VM connection where dirty-bit state is unknown: caller
    /// must abort staged writes and latch `disk.failed = true` (board 16156).
    Fatal(Errno),
}

/// A connection's cell and window.
pub(super) struct Connection {
    this: Weak<Connection>,
    /// cladefs: the tenant it is of (TASK-43).
    tenant: Arc<Tenant>,
    /// Its VM process, which it sends to: cladefs: as the daemon depends on it (TASK-79.9).
    peer: Arc<Peer>,
    /// Pending-wire FD reservation released once `serve_open` completes (or connection drops;
    /// review 488 #3081).
    #[cfg(not(madsim))]
    wire_opening: Mutex<Option<crate::embedded::WireOpeningGuard>>,
    /// Its cell, once open: set once, as its `OPEN` is, before its phase says how it has it;
    /// read by its every request, without a lock.
    open_cell: OnceLock<Arc<OpenCell>>,
    /// Pure in-memory read-only immutable version snapshot (`Opening::DiskVersion` /
    /// `Opening::SqliteVersion`): holds no local directory, no write hold, and no head taking.
    read_only_cell: OnceLock<Arc<cladefs_core::ReadOnlyCell>>,
    disk_version: OnceLock<Arc<Tenant>>,
    /// Where it is in its life: whether it has its cell, and how (TASK-160.8). Its locks are
    /// its requests', its teardown's and its window's, beyond what halts its cell: a panic
    /// holding one aborts the daemon (`local_cell::shared`, TASK-149.24).
    phase: SharedLock<Mutex<Phase>>,
    window: SharedLock<Mutex<Option<DaxWindow>>>,
    /// What works behind the cell, a task, and what stops it, dropped: making a writer's commits
    /// durable behind them.
    behind: SharedLock<Mutex<Option<Behind>>>,
    /// The shrink the guest was asked to take, and where its answer goes ([`RESIZED`]).
    shrinking: Shrinking,
    /// cladefs: guest stream `PRIVATE` requests waiting for the VM process's [`PRIVATE_ACK`]
    /// (board 15014); `None` once the connection stops receiving.
    privates: Waiters<Result<(), Errno>>,
    /// cladefs: guest stream `RESIZED` requests waiting for the VM process's [`RESIZED_ACK`]
    /// (board 15014, hotbed review 247); `None` once the connection stops receiving.
    resized_acks: Waiters<()>,
    /// cladefs: `F_DAX` + `F_DISK` commits waiting for the VM process's [`DISK_DIRTY_ACK`];
    /// `None` once the connection stops receiving.
    disk_dirty_acks: Waiters<Result<(u64, Option<OwnedFd>), DiskDirtyError>>,
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    next_vmm_ack: AtomicU64,
    /// cladefs: whether the guest's filesystem is frozen as reported over its stream
    /// (`VIRTIO_EXTENT_T_FREEZE` or [`GUEST_STREAM_FROZEN`], board 15014).
    frozen: AtomicBool,
    /// Whether this connection opened its cell under a read-only grant (`VmCellGrant::read_only`);
    /// when true, all guest mutation requests fail with `EROFS`.
    read_only: AtomicBool,
    /// Its transfer area, once its VM process gives it one ([`TRANSFER`]).
    transfer: OnceLock<TransferArea>,
    /// Daemon-managed [`BlockDevice`] attached via [`BLOCK_ATTACH`], if any.
    block_image: Mutex<Option<Arc<block_image::BlockImage>>>,
    /// cladefs: its guest's stream, once its VM process gives its listener ([`GUEST_STREAM`],
    /// board 14663), until stopped as the connection ends.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    guest_stream: Mutex<stream::GuestStreamState>,
    /// cladefs: its guest's streams' requests in flight, from their reading to their replies'
    /// writing, which a stream superseding others waits on (board 14663).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    streaming: Arc<stream::Streaming>,
    /// cladefs: its guest's streams' requests among its requests, from their admitting to their
    /// serving's end, which its VM process's own bound, [`MAX_REQUESTS`], leaves out: each stream
    /// bounds its own (hotbed review 210).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    stream_admitted: Arc<std::sync::atomic::AtomicUsize>,
    /// cladefs: its guest's streams accepted and yet to send their token (board 14663).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    streams_pending: Arc<std::sync::atomic::AtomicUsize>,
    /// cladefs: whether a prefault of its cell's own window over its stream is under way, which
    /// another waits for none of, dropped (`F_STREAM_WINDOW`, hotbed review 225).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    prefaulting: Arc<AtomicBool>,
    /// cladefs: the pmem device its guest's window is, if its stream named one, whose `MAP`,
    /// `UNMAP` and `PRIVATE` come on the stream then (board 14804); and that window, its VM's
    /// memory backend's, once found.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    stream_window: OnceLock<Box<str>>,
    #[cfg(all(target_os = "linux", not(madsim)))]
    stream_windows: OnceLock<crate::memory_backend::Window>,
    /// cladefs: whether its guest's window is its cell's block device, a disk (board 14870):
    /// set as its stream starts, if it names its window so.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    stream_disk: AtomicBool,
    /// Current logical byte size of the attached DAX disk (`F_DISK`), updated on attach and online
    /// grow before telling the guest.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    stream_disk_size: AtomicU64,
    /// Last logical disk byte size queued to the guest via `tell_capacity` (or at attach; grow
    /// notices are unacknowledged one-way notifications on the wire), tracked separately from
    /// `stream_disk_size` so retries after a transient commit/flush/send error never skip queuing
    /// the guest notification (hotbed review 428 #2674, review 429 #2697).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    notified_disk_size: AtomicU64,
    /// Serializes online DAX disk resizes on this connection.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    disk_resizing: tokio::sync::Mutex<()>,
    /// Attached DAX-window disk (`F_DAX` + `F_DISK`, macOS HVF), holding its `BlockDevice` and
    /// lazily-mapped chunk table.
    #[cfg(all(target_os = "macos", not(madsim)))]
    dax_disk: tokio::sync::Mutex<Option<stream::DaxDisk>>,
    /// cladefs: the versions its VM process made ([`FORK_QUIESCENT`]), which alone it drops
    /// ([`FORK_DROP`], TASK-575).
    versions_made: SharedLock<Mutex<std::collections::BTreeSet<u64>>>,
    /// Whether its VM process is gone, and its cell goes once durable.
    closing: AtomicBool,
    /// Set once `peer.gone()` has confirmed the VM process exited so queued/deferred read-only
    /// requests are dropped instead of fetching from storage for a dead VM (board 18707).
    peer_gone: AtomicBool,
    /// cladefs: whether its receiving ended, and what says so ([`Connection::end_receiving`]).
    ended: AtomicBool,
    /// cladefs: its turn at `MAPPINGS`, one at a time ([`Connection::mappings_turn`]).
    asking_mappings: Arc<tokio::sync::Semaphore>,
    ending: event_listener::Event,
    /// Its requests received and not done (TASK-34), and what says when none is left.
    requests: SharedLock<Mutex<Requests>>,
    drained: Arc<event_listener::Event>,
    /// cladefs: what the daemon reports of its VM process (TASK-111.4): its cell, its build, what
    /// it says of its window's second stage, and its answers to asks for its stats.
    report: Arc<stats::Report>,
    /// cladefs: its faults, `PRIVATE`s and `READ`s resolving, [`PAGE_INS`] at most (TASK-149.34).
    page_ins: Arc<tokio::sync::Semaphore>,
    /// cladefs: its cell's path, once open, which names the guest requests it serves calls for
    /// (`crate::request::RequestId::store`, TASK-260).
    named: OnceLock<Arc<str>>,
    /// cladefs: the trace of its guest's reads, from its cell's opening, if the daemon writes
    /// traces (`CLADEFSD_READ_TRACES`, TASK-702.1): written as it goes ([`finish_connection`]).
    reads: OnceLock<crate::reads::Trace>,
    /// What says, as it drops, that the connection has: dropped after its cell, window, open
    /// extents, tenant (`pinned_version`), and hold of its cell's path (TASK-79.34, board 17360).
    /// Must remain the last field of [`Connection`] so its struct-held clone drops strictly after
    /// `self.tenant`, while [`Connection::drop`] moves a second clone into the async teardown task.
    alive: Arc<tokio::sync::oneshot::Sender<std::convert::Infallible>>,
}

/// cladefs: the failpoint of requests of `kind`, if they have one (TASK-44.10).
#[cfg(feature = "failpoints")]
pub(super) fn failpoint(kind: u32) -> Option<&'static str> {
    Some(match kind {
        READ => "cladefsd::read",
        WRITE => "cladefsd::write",
        MAP => "cladefsd::map",
        UNMAP => "cladefsd::unmap",
        COMMIT => "cladefsd::commit",
        FREE => "cladefsd::free",
        FORK => "cladefsd::fork",
        _ => return None,
    })
}

impl Connection {
    /// The daemon serving this connection.
    fn daemon(&self) -> &Arc<Daemon> {
        &self.tenant.daemon
    }

    /// Its cell, once it has opened one.
    pub(super) fn cell(&self) -> Option<&Arc<OpenCell>> {
        self.open_cell.get()
    }

    pub(super) fn has_block_image(&self) -> bool {
        self.block_image.lock().unwrap_or_else(PoisonError::into_inner).is_some()
    }

    fn block_image(&self) -> Option<Arc<block_image::BlockImage>> {
        self.block_image.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(super) async fn close_block_image(&self) {
        let image = self.block_image.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(image) = image {
            image.close().await;
        }
    }

    /// Inline non-blocking fast path for `BLOCK_COMMIT` (`!sync && !uploaded && !more`) on the
    /// connection's receiver task: avoids spawning a blocking-pool task and `async_task` when no
    /// other request is in flight and the async commit queue accepts the commit immediately.
    /// Returns `true` if the request was served and replied to inline, `false` to fall through to
    /// the general async `serve_in_turn` path.
    pub(super) fn try_serve_block_commit_fast(&self, message: &Message) -> bool {
        if message.header.flags
            & (REQUEST | BLOCK_COMMIT_SYNC | BLOCK_COMMIT_UPLOADED | BLOCK_COMMIT_MORE)
            != 0
        {
            return false;
        }
        if self.closing.load(Ordering::Acquire) || self.is_read_only() {
            return false;
        }
        {
            let requests = self.requests.with(Mutex::lock);
            if requests.running != 0 || requests.deferred != 0 || !requests.waiting.is_empty() {
                return false;
            }
        }
        let Some(open_cell) = self.cell() else {
            return false;
        };
        if open_cell.halted().is_some() {
            return false;
        }
        let Some(image) = self.block_image() else {
            return false;
        };
        let started = std::time::Instant::now();
        let Ok(Request::BlockCommit {
            runs,
            data,
            size,
            sync: false,
            uploaded: false,
            more: false,
        }) = Request::decode(message)
        else {
            return false;
        };
        let bytes = match data {
            Data::Inline(slice) => block_image::CommitBytes::Inline(slice),
            Data::Transfer { at, len } => {
                let Some(transfer) = self.transfer.get() else {
                    return false;
                };
                let Ok(slice) = transfer.slice(at, len) else {
                    return false;
                };
                block_image::CommitBytes::Transfer(slice)
            }
        };
        let Some(result) = image.try_commit_fast(open_cell, &runs, bytes, size) else {
            return false;
        };
        let mut reply = Header::new(REPLY, message.header.id);
        if let Err(errno) = result {
            reply.status = -errno.raw();
        }
        crate::metrics::served(BLOCK_COMMIT, started.elapsed(), result.is_err());
        if let Err(err) = self.peer.sender.send(reply, Vec::new(), &[]) {
            log::warn!("cladefsd: replying to a VM process: {err}");
            self.peer.sender.shutdown();
        }
        true
    }

    /// Its hold of its cell, if it writes it.
    fn hold(&self) -> Option<Arc<cells::Hold>> {
        match &*self.phase.with(Mutex::lock) {
            Phase::Writing(hold) => Some(hold.clone()),
            Phase::Unopened | Phase::Opening | Phase::Reading => None,
        }
    }

    // A version's arena belongs to the reader. The connection's original
    // tenant still owns the VM's window registry and admission accounting.
    fn image_memory(&self) -> &Memory {
        if let Some(owner) = self.disk_version.get() {
            return &owner.memory;
        }
        &self.tenant.memory
    }

    /// The arena of physical memory its cell's own pages are of.
    fn arena(&self) -> &Arc<cladefs_core::pages::Arena> {
        &self.image_memory().arena
    }

    /// cladefs: the arena's ID ([`Connection::arena`]).
    pub(super) fn arena_id(&self) -> cladefs_core::pages::ArenaId {
        self.arena().id()
    }

    /// Serves `request`: what its reply says in `reply` and `payload`.
    async fn handle(
        &self,
        request: &Request<'_>,
        reply: &mut Header,
        payload: &mut Vec<u8>,
    ) -> Result<(), Errno> {
        if let Some(ro) = self.read_only_cell.get() {
            return self.handle_read_only(ro, request, reply, payload).await;
        }
        let open_cell = self.cell().ok_or(Errno::EBADF)?;
        // cladefs: a request failing, with the errno given (EIO by default), or waiting, as
        // FAILPOINTS says, in a daemon built with the failpoints feature (TASK-44.10):
        // `cladefsd::map=1%return(5)` fails one MAP in a hundred with EIO, `cladefsd::commit=
        // sleep(50)` delays each COMMIT 50 ms.
        #[cfg(feature = "failpoints")]
        if let Some(version) = failpoint(request.kind()) {
            fail::fail_point!(version, |errno: Option<String>| {
                // Not a number: EIO, the failpoint's default.
                let errno = errno.and_then(|errno| errno.parse().ok());
                Err(Errno::from_raw(errno.unwrap_or(Errno::EIO.raw())))
            });
        }
        match request {
            Request::Transfer { len, area } => {
                let area = TransferArea::map(area.0, *len, &self.tenant.daemon.transfer_refusals)?;
                self.transfer.set(area).map_err(|_| Errno::EEXIST)
            }
            Request::Read { extent, offset, len, into: ReadInto::Transfer { at } } => {
                let began = std::time::Instant::now();
                let area = self.transfer.get().ok_or(Errno::EINVAL)?;
                // cladefs: in its turn, as a fault's, as what it pages in holds memory: a read
                // served as a future holds no thread to bound it by (TASK-149.34, doc-24 step 5).
                let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
                open_cell.read(*extent, *offset, &mut [area.slice_mut(*at, *len)?]).await?;
                self.traced(Kind::Read, began, open_cell, *extent, *offset, *len);
                Ok(())
            }
            // As much as a reply holds, the codec has it (TASK-79.16).
            Request::Read { extent, offset, len, into: ReadInto::Reply } => {
                let began = std::time::Instant::now();
                payload.resize(*len as usize, 0);
                let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
                let mut into = [VolatileSliceMut::from(&mut payload[..])];
                open_cell.read(*extent, *offset, &mut into).await?;
                self.traced(Kind::Read, began, open_cell, *extent, *offset, *len);
                Ok(())
            }
            Request::Write { extent, offset, data, barriers } => {
                if self.is_read_only() {
                    return Err(Errno::EROFS);
                }
                if self.has_block_image() {
                    return Err(Errno::EBUSY);
                }
                let data = match *data {
                    Data::Inline(data) => VolatileSlice::from(data),
                    Data::Transfer { at, len } => {
                        self.transfer.get().ok_or(Errno::EINVAL)?.slice(at, len)?
                    }
                };
                // cladefs: within its disk and its tenant's limits, as its cell admits it (doc-22).
                open_cell.write_with_barriers(*extent, *offset, &[data], *barriers).await
            }
            // cladefs: one extent or many in order (TASK-92.13, board 11697).
            Request::Free { first, rest } => {
                if self.is_read_only() {
                    return Err(Errno::EROFS);
                }
                if self.has_block_image() {
                    return Err(Errno::EBUSY);
                }
                let mut extents = std::iter::once(first).chain(rest.iter());
                extents.try_for_each(|extent| open_cell.free(*extent))
            }
            // cladefs: one mapping or many in one change of the window, with optional daemon-side
            // cache warming via `MAP_WARM` (TASK-92.14, board 11681, board 11697).
            Request::Map { mappings, warm } => {
                let began = std::time::Instant::now();
                if *warm {
                    open_cell.map_many_warm(mappings).await?;
                } else if let [mapping] = mappings.as_ref() {
                    match mapping.contents {
                        MappingContents::Zeros => {
                            open_cell.map_zeros_at(mapping.window_offset, mapping.len)?
                        }
                        MappingContents::Extent { extent, offset } => {
                            open_cell
                                .map(extent, offset, mapping.len, mapping.window_offset)
                                .await?
                        }
                    }
                } else {
                    open_cell.map_many(mappings).await?;
                }
                self.traced_maps(began, open_cell, mappings);
                Ok(())
            }
            Request::Mappings { quiescent, release } => {
                #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                if self.is_disk() {
                    if *release {
                        return Err(Errno::ENOTSUP);
                    }
                    if *quiescent && !self.is_read_only() {
                        let _resizing = self.disk_resizing.lock().await;
                        self.disk_commit(open_cell.clone()).await?;
                        if !open_cell.is_quiescent()? {
                            open_cell.commit_ordered(None).await?;
                        }
                        if !open_cell.is_quiescent()? {
                            return Err(Errno::EBUSY);
                        }
                    }
                    if self.frozen.load(Ordering::Acquire) {
                        reply.flags |= MAPPINGS_FROZEN;
                    }
                    *payload = Vec::new();
                    return Ok(());
                }
                if self.frozen.load(Ordering::Acquire) {
                    reply.flags |= MAPPINGS_FROZEN;
                }
                let _ = release;
                if *quiescent {
                    if let Some(image) = self.block_image() {
                        image.drain().await?;
                        if !open_cell.is_quiescent()? {
                            open_cell.commit_ordered(None).await?;
                        }
                    }
                    if !open_cell.is_quiescent()? {
                        return Err(Errno::EBUSY);
                    }
                }
                *payload = codec::mappings_payload(&open_cell.window_mappings()?);
                Ok(())
            }
            Request::Unmap { window_offset, len } => open_cell.unmap(*window_offset, *len),
            Request::Commit { commit: Commit::Uploaded, root } => {
                if self.is_read_only() {
                    return Err(Errno::EROFS);
                }
                if let Some(image) = self.block_image() {
                    if root.is_some() {
                        return Err(Errno::EBUSY);
                    }
                    image.drain().await?;
                }
                open_cell.commit(*root).await
            }
            Request::Commit { commit: Commit::Ordered, root } => {
                if self.is_read_only() {
                    return Err(Errno::EROFS);
                }
                if let Some(image) = self.block_image() {
                    if root.is_some() {
                        return Err(Errno::EBUSY);
                    }
                    image.drain().await?;
                }
                open_cell.commit_ordered(*root).await
            }
            Request::Root => open_cell.root().map(|root| *payload = root),
            Request::Version { require_frozen } => {
                if *require_frozen && !self.frozen.load(Ordering::Acquire) {
                    return Err(Errno::EPERM);
                }
                // For an F_DISK device, flush any dirty disk pages and pending discards into the
                // cell's `BlockDevice` (and seal any uncommitted dying frees left by
                // `BlockDevice::flush`) before creating a consistent cell version/checkpoint.
                // Read-only disks never accept mutations, so skip flushing them.
                #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                let _disk_guard = if self.is_disk() && !self.is_read_only() {
                    let guard = self.disk_resizing.lock().await;
                    self.disk_commit(open_cell.clone()).await?;
                    if !open_cell.is_quiescent()? {
                        open_cell.commit_ordered(None).await?;
                    }
                    Some(guard)
                } else {
                    None
                };
                if let Some(image) = self.block_image()
                    && !self.is_read_only()
                {
                    image.drain().await?;
                    if !open_cell.is_quiescent()? {
                        open_cell.commit_ordered(None).await?;
                    }
                }
                // A VM snapshot's: a version of a bucket-backed cell (doc-20), or a local-only
                // quiesced checkpoint of an ephemeral cell (doc-25), refused while the window
                // holds private pages, whose bytes no extent holds (TASK-203). Each refusal says
                // why here, as the VMM's error can't (TASK-92.14).
                // Boxed, as a cell's opening is (`serve_message`, TASK-707).
                let cell = open_cell.cell();
                if open_cell.is_ephemeral() {
                    let committed =
                        Box::pin(open_cell.quiesce_ephemeral()).await.map_err(|err| {
                            if err.errno() == Some(Errno::EBUSY) {
                                log::warn!("cladefsd: an ephemeral snapshot refused: {err:#}");
                            }
                            cells::errno_of(format_args!("quiescing ephemeral cell"), err)
                        })?;
                    reply.set_body(
                        &Forked { version: 0, tenant: cell.tenant, committed, ephemeral: true }
                            .to_body(),
                    );
                    return Ok(());
                }
                let version = Box::pin(open_cell.make_version(None)).await.map_err(|err| {
                    if err.errno() == Some(Errno::EBUSY) {
                        log::warn!("cladefsd: a version refused: {err:#}");
                    }
                    cells::errno_of(format_args!("making a version"), err)
                })?;
                self.versions_made.with(Mutex::lock).insert(version);
                reply.set_body(
                    &Forked { version, tenant: cell.tenant, committed: 0, ephemeral: false }
                        .to_body(),
                );
                Ok(())
            }
            // cladefs: a version it made, which a VM snapshot failing past it names nowhere
            // (TASK-575): no other, which its VM manager's are (`EPERM`).
            Request::DropVersion { version } => {
                if !self.versions_made.with(Mutex::lock).contains(version) {
                    return Err(Errno::EPERM);
                }
                let ids = std::collections::BTreeSet::from([*version]);
                Box::pin(open_cell.drop_versions(&ids)).await.map_err(|err| {
                    cells::errno_of(format_args!("dropping version {version:x}"), err)
                })?;
                self.versions_made.with(Mutex::lock).remove(version);
                Ok(())
            }
            Request::Info => open_cell.info().map(|info| reply.set_body(&Info(info).to_body())),
            Request::LiveSince { since, limit } => {
                open_cell.live_extents_since_page(*since, *limit as usize).map(|seqs| {
                    let mut buf = Vec::with_capacity(seqs.len().saturating_mul(8));
                    for seq in seqs {
                        buf.extend_from_slice(&seq.to_le_bytes());
                    }
                    *payload = buf;
                })
            }
            // No larger than the daemon makes room for, the codec has it (TASK-150.3).
            Request::Window { size, copying, budget } => {
                let make_window = || {
                    let (sender, acks) = (self.peer.sender.clone(), self.peer.acks.clone());
                    let stage = Arc::new(VmProcessStage {
                        sender,
                        acks,
                        vm: self.peer.id,
                        change: SharedLock::new("stage change", Mutex::default()),
                    });
                    // cladefs: a writer's copies on write (backlog doc-13), in its VM process
                    // (doc-26).
                    if !*copying || self.hold().is_none() {
                        return Err(Errno::EINVAL);
                    }
                    open_cell.prepare_copying_dax_window(*size, stage).map_err(|err| {
                        log::warn!("cladefsd: creating a window: {err:#}");
                        // cladefs: no memory for it, or a cell that takes none, say so.
                        match err.errno() {
                            Some(errno @ (Errno::ENOMEM | Errno::EROFS | Errno::EPERM)) => errno,
                            _ => Errno::EINVAL,
                        }
                    })
                };
                let publish_window = |prepared: cladefs_core::PreparedDax,
                                      window: cladefs_core::DaxWindow|
                 -> Result<(), Errno> {
                    open_cell.install_prepared_dax(prepared).map_err(|err| {
                        log::warn!("cladefsd: installing a window: {err:#}");
                        match err.errno() {
                            Some(
                                errno @ (Errno::EEXIST
                                | Errno::ENOMEM
                                | Errno::EROFS
                                | Errno::EPERM
                                | Errno::EIO),
                            ) => errno,
                            _ => Errno::EINVAL,
                        }
                    })?;
                    // cladefs: its mappings' reply, as many as it may have, its VM process's
                    // credit holds (TASK-79.43).
                    self.peer.set_window(window.size());
                    // cladefs: its gauges, and its runs' budget, as its VM process says
                    // (TASK-111.5).
                    self.report.windowed(window.gauges(), *budget);
                    *self.window.with(Mutex::lock) = Some(window);
                    Ok(())
                };

                #[cfg(all(target_os = "macos", not(madsim)))]
                {
                    struct WindowAttachingGuard<'a> {
                        conn: &'a Connection,
                        armed: bool,
                    }
                    impl Drop for WindowAttachingGuard<'_> {
                        fn drop(&mut self) {
                            if self.armed {
                                let mut state = self
                                    .conn
                                    .guest_stream
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                state.window_attaching = false;
                            }
                        }
                    }

                    let pending = {
                        // Serialize against `serve_guest_stream` under `guest_stream` -> `window`
                        // lock order so a legacy DAX window and a pmem stream window never both
                        // attach concurrently, and concurrent macOS `GuestStream` + `Window`
                        // setup never skips `dax_disk` attachment (review 268 #1474, boards
                        // 16001, 16002). Dropped before any `.await` below so the future stays
                        // `Send`.
                        let mut state =
                            self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                        if self.stream_window.get().is_some()
                            || state.has_stream_window()
                            || state.window_attaching
                            || self.window.with(Mutex::lock).is_some()
                        {
                            return Err(Errno::EEXIST);
                        }
                        let (prepared, window) = make_window()?;
                        if state.needs_dax_disk_coordination() {
                            state.window_attaching = true;
                            Some((prepared, window))
                        } else {
                            publish_window(prepared, window)?;
                            None
                        }
                    };
                    if let Some((prepared, window)) = pending {
                        let mut guard = WindowAttachingGuard { conn: self, armed: true };
                        let resizing = self.disk_resizing.lock().await;
                        {
                            let mut state =
                                self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                            match state.dax_window_action(self.stream_window.get().is_some()) {
                                stream::DaxWindowAction::RejectConflict => {
                                    state.window_attaching = false;
                                    guard.armed = false;
                                    return Err(Errno::EEXIST);
                                }
                                stream::DaxWindowAction::AttachDiskThenPublish => {}
                                stream::DaxWindowAction::PublishNow => {
                                    let res = publish_window(prepared, window);
                                    state.window_attaching = false;
                                    guard.armed = false;
                                    return res;
                                }
                            }
                        }
                        // Attach DAX disk while holding `resizing` BEFORE installing the window
                        // on `open_cell`/`Connection`/`Peer`/`Report` so a transient attach
                        // error leaves the connection pristine for a retry (board 16002). Size
                        // atomics and the initial `CAPACITY` notice are published only after
                        // window installation succeeds (review 554 #3574).
                        let attached_size = self
                            .attach_dax_disk_locked(open_cell, window.size(), &resizing)
                            .await?;
                        let published = {
                            let mut state =
                                self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                            let res = publish_window(prepared, window);
                            state.window_attaching = false;
                            guard.armed = false;
                            res
                        };
                        if let Err(errno) = published {
                            self.detach_disk().await;
                            return Err(errno);
                        }
                        self.publish_dax_disk_size(attached_size);
                    }
                    Ok(())
                }
                #[cfg(not(all(target_os = "macos", not(madsim))))]
                {
                    // Serialize against `serve_guest_stream` under the same lock order
                    // (`guest_stream` -> `window`) so a legacy DAX window and a pmem stream window
                    // can never both attach concurrently (review 268 finding 1474).
                    #[cfg(all(target_os = "linux", not(madsim)))]
                    let _stream_guard =
                        self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                    #[cfg(all(target_os = "linux", not(madsim)))]
                    if self.stream_window.get().is_some()
                        || _stream_guard.has_stream_window()
                        || _stream_guard.window_attaching
                    {
                        return Err(Errno::EEXIST);
                    }
                    if self.window.with(Mutex::lock).is_some() {
                        return Err(Errno::EEXIST);
                    }
                    let (prepared, window) = make_window()?;
                    publish_window(prepared, window)
                }
            }
            Request::Resized { capacity, took } => {
                self.shrinking.answered(*capacity, *took);
                Ok(())
            }
            Request::Stats { ask, guest } => self.report.answered(*ask, *guest),
            Request::BlockAttach => {
                if self.has_block_image() {
                    return Err(Errno::EEXIST);
                }
                let (image, attached) = block_image::BlockImage::attach_live(
                    &self.tenant.daemon,
                    open_cell.clone(),
                    self.peer.clone(),
                    self.tenant.in_flight().clone(),
                    self.is_read_only(),
                )
                .await?;
                let duplicate = {
                    let mut slot = self.block_image.lock().unwrap_or_else(PoisonError::into_inner);
                    if slot.is_some() {
                        Some(image)
                    } else {
                        *slot = Some(image);
                        None
                    }
                };
                if let Some(image) = duplicate {
                    image.close().await;
                    return Err(Errno::EEXIST);
                }
                reply.set_body(&attached.to_body());
                Ok(())
            }
            Request::BlockFault { offset, len, read } => {
                let image = self.block_image().ok_or(Errno::EINVAL)?;
                let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
                if *read {
                    *payload = image.fault_read(*offset, *len).await?;
                } else {
                    let window_size = self
                        .window
                        .with(Mutex::lock)
                        .as_ref()
                        .map(DaxWindow::size)
                        .ok_or(Errno::EBADF)?;
                    if offset.checked_add(*len).is_none_or(|end| end > window_size) {
                        return Err(Errno::EINVAL);
                    }
                    *payload = image
                        .fault_map(
                            *offset,
                            *len,
                            block_image::BlockTarget::Live(open_cell, &self.peer),
                        )
                        .await?;
                }
                Ok(())
            }
            Request::BlockCommit { runs, data, size, sync, uploaded, more } => {
                if self.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let image = self.block_image().ok_or(Errno::EINVAL)?;
                let run_bytes = (runs.len() * cladefs_wire::wire::BLOCK_RUN_BYTES) as u64;
                let (data, already_charged, own_charge) = match *data {
                    Data::Inline(bytes) => {
                        (VolatileSlice::from(bytes), true, run_bytes + bytes.len() as u64)
                    }
                    Data::Transfer { at, len } => (
                        self.transfer.get().ok_or(Errno::EINVAL)?.slice(at, len)?,
                        false,
                        run_bytes,
                    ),
                };
                image
                    .commit(
                        open_cell,
                        runs,
                        data,
                        *size,
                        *sync,
                        *uploaded,
                        *more,
                        already_charged,
                        own_charge,
                    )
                    .await
            }
            Request::BlockDiscard { offset, len } => {
                if self.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let image = self.block_image().ok_or(Errno::EINVAL)?;
                image.discard(*offset, *len)
            }
            // Served apart, as futures ([`Connection::serve_message`]).
            Request::Open { .. } | Request::Fault(_) | Request::GuestStream { .. } => {
                Err(Errno::EINVAL)
            }
        }
    }

    /// Serves `request` against a pure in-memory [`cladefs_core::ReadOnlyCell`] snapshot
    /// (`Opening::DiskVersion` / `Opening::SqliteVersion`). Every mutating operation returns
    /// `EROFS`.
    async fn handle_read_only(
        &self,
        ro: &Arc<cladefs_core::ReadOnlyCell>,
        request: &Request<'_>,
        reply: &mut Header,
        payload: &mut Vec<u8>,
    ) -> Result<(), Errno> {
        #[cfg(feature = "failpoints")]
        if let Some(version) = failpoint(request.kind()) {
            fail::fail_point!(version, |errno: Option<String>| {
                // Only a valid errno supplies a diagnostic code.
                let errno = errno.and_then(|errno| errno.parse().ok());
                Err(Errno::from_raw(errno.unwrap_or(Errno::EIO.raw())))
            });
        }
        match request {
            Request::Transfer { len, area } => {
                let area = TransferArea::map(area.0, *len, &self.tenant.daemon.transfer_refusals)?;
                self.transfer.set(area).map_err(|_| Errno::EEXIST)
            }
            Request::Read { extent, offset, len, into: ReadInto::Transfer { at } } => {
                let area = self.transfer.get().ok_or(Errno::EINVAL)?;
                let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
                ro.read(*extent, *offset, &mut [area.slice_mut(*at, *len)?]).await
            }
            Request::Read { extent, offset, len, into: ReadInto::Reply } => {
                payload.resize(*len as usize, 0);
                let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
                let mut into = [VolatileSliceMut::from(&mut payload[..])];
                ro.read(*extent, *offset, &mut into).await
            }
            Request::Map { mappings, warm } => {
                if *warm {
                    ro.map_many_warm(mappings).await
                } else if let [mapping] = mappings.as_ref() {
                    match mapping.contents {
                        MappingContents::Zeros => {
                            ro.map_zeros_at(mapping.window_offset, mapping.len)
                        }
                        MappingContents::Extent { extent, offset } => {
                            ro.map(extent, offset, mapping.len, mapping.window_offset).await
                        }
                    }
                } else {
                    ro.map_many(mappings).await
                }
            }
            Request::Unmap { window_offset, len } => ro.unmap(*window_offset, *len),
            Request::Mappings { .. } => {
                *payload = codec::mappings_payload(&ro.window_mappings()?);
                Ok(())
            }
            Request::Root => ro.root().map(|root| *payload = root),
            Request::Info => ro.info().map(|info| reply.set_body(&Info(info).to_body())),
            Request::LiveSince { since, limit } => {
                ro.live_extents_since_page(*since, *limit as usize).map(|seqs| {
                    let mut buf = Vec::with_capacity(seqs.len().saturating_mul(8));
                    for seq in seqs {
                        buf.extend_from_slice(&seq.to_le_bytes());
                    }
                    *payload = buf;
                })
            }
            Request::Window { size, copying, .. } => {
                if *copying {
                    return Err(if self.disk_version.get().is_some() {
                        Errno::ENOTSUP
                    } else {
                        Errno::EROFS
                    });
                }
                #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                struct ReadOnlyWindowGuard<'a>(&'a Connection);
                #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                impl Drop for ReadOnlyWindowGuard<'_> {
                    fn drop(&mut self) {
                        self.0
                            .guest_stream
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .window_attaching = false;
                    }
                }
                #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                let _attaching = {
                    let mut state =
                        self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                    if !matches!(state.stream, stream::GuestStream::Unstarted) {
                        return Err(if self.disk_version.get().is_some() {
                            Errno::ENOTSUP
                        } else {
                            Errno::EEXIST
                        });
                    }
                    if state.window_attaching || self.window.with(Mutex::lock).is_some() {
                        return Err(Errno::EEXIST);
                    }
                    state.window_attaching = true;
                    ReadOnlyWindowGuard(self)
                };
                #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
                if self.window.with(Mutex::lock).is_some() {
                    return Err(Errno::EEXIST);
                }
                let (sender, acks) = (self.peer.sender.clone(), self.peer.acks.clone());
                let stage = Arc::new(VmProcessStage {
                    sender,
                    acks,
                    vm: self.peer.id,
                    change: SharedLock::new("stage change", Mutex::default()),
                });
                let (prepared, window) = ro.prepare_dax_window(*size, stage).map_err(|err| {
                    log::warn!("cladefsd: creating a read-only window: {err:#}");
                    match err.errno() {
                        Some(
                            errno @ (Errno::ENOMEM
                            | Errno::EROFS
                            | Errno::EPERM
                            | Errno::EACCES
                            | Errno::ESTALE),
                        ) => errno,
                        _ => Errno::EINVAL,
                    }
                })?;
                ro.install_prepared_dax(prepared).map_err(|err| {
                    log::warn!("cladefsd: installing a read-only window: {err:#}");
                    match err.errno() {
                        Some(
                            errno @ (Errno::EEXIST
                            | Errno::ENOMEM
                            | Errno::EROFS
                            | Errno::EPERM
                            | Errno::EACCES
                            | Errno::ESTALE
                            | Errno::EIO),
                        ) => errno,
                        _ => Errno::EINVAL,
                    }
                })?;
                self.peer.set_window(window.size());
                self.report.windowed(window.gauges(), 0);
                *self.window.with(Mutex::lock) = Some(window);
                Ok(())
            }
            Request::Write { .. }
            | Request::Free { .. }
            | Request::Commit { .. }
            | Request::Version { .. }
            | Request::DropVersion { .. }
            | Request::BlockCommit { .. }
            | Request::BlockDiscard { .. } => Err(Errno::EROFS),
            Request::BlockAttach => {
                if self.has_block_image() {
                    return Err(Errno::EEXIST);
                }
                let (image, attached) =
                    block_image::BlockImage::attach_read_only(ro.clone()).await?;
                let duplicate = {
                    let mut slot = self.block_image.lock().unwrap_or_else(PoisonError::into_inner);
                    if slot.is_some() {
                        Some(image)
                    } else {
                        *slot = Some(image);
                        None
                    }
                };
                if let Some(image) = duplicate {
                    image.close().await;
                    return Err(Errno::EEXIST);
                }
                reply.set_body(&attached.to_body());
                Ok(())
            }
            Request::BlockFault { offset, len, read } => {
                let image = self.block_image().ok_or(Errno::EINVAL)?;
                let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
                if *read {
                    *payload = image.fault_read(*offset, *len).await?;
                } else {
                    let window_size = self
                        .window
                        .with(Mutex::lock)
                        .as_ref()
                        .map(DaxWindow::size)
                        .ok_or(Errno::EBADF)?;
                    if offset.checked_add(*len).is_none_or(|end| end > window_size) {
                        return Err(Errno::EINVAL);
                    }
                    *payload = image
                        .fault_map(*offset, *len, block_image::BlockTarget::ReadOnly(ro))
                        .await?;
                }
                Ok(())
            }
            Request::Resized { capacity, took } => {
                self.shrinking.answered(*capacity, *took);
                Ok(())
            }
            Request::Stats { ask, guest } => self.report.answered(*ask, *guest),
            Request::Open { .. } | Request::Fault(_) | Request::GuestStream { .. } => {
                Err(Errno::EINVAL)
            }
        }
    }

    /// cladefs: resolves the guest's `fault` ([`FAULT`]), and replies: a future, which holds no
    /// thread while it waits for the pager (TASK-92.20), served so ([`serve_future`]).
    async fn fault(self: Arc<Self>, fault: Fault, answer: Answer) {
        let Fault { offset, .. } = fault;
        let began = std::time::Instant::now();
        let faulted = async {
            let window = self.window.with(Mutex::lock).clone().ok_or(Errno::EBADF)?;
            #[cfg(all(target_os = "macos", not(madsim)))]
            if self.is_disk() && self.stream_window.get().is_none() {
                self.ensure_dax_disk_chunk(offset).await?;
            }
            // cladefs: in its turn, as what it pages in holds memory (TASK-149.34).
            let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
            window.fault(offset, cladefs_core::Access::Read).await?;
            Ok(window)
        };
        let faulted = match faulted.await {
            Ok(window) => {
                self.traced_fault(&window, began, offset);
                Ok(())
            }
            Err(errno) => Err(errno),
        };
        // cladefs: an access to a page the window maps nothing at stops its VM if the guest goes on
        // with it for a second, with no more than KVM_RUN's EFAULT to say so: what the window had
        // there, and its latest MAPs and UNMAPs, each refusal of the first thousand, a run's few,
        // and every power of two after (TASK-99, TASK-101, TASK-119.21).
        let refused = refusal(&fault, faulted);
        if let Some(what) = refused {
            // The process's count of refusals, which spaces their warnings: every host's together.
            static REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let count = REFUSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if count <= 1000 || count.is_power_of_two() {
                let page = offset - offset % cladefs_core::pages::page_size();
                if let Some(open_cell) = self.cell() {
                    log::warn!(
                        "cladefsd: {what} at DAX window offset {offset:#x} refused ({count} so far): {}",
                        open_cell.refused(page, what)
                    );
                } else if let Some(ro) = self.read_only_cell.get() {
                    log::warn!(
                        "cladefsd: {what} at DAX window offset {offset:#x} refused ({count} so far): {}",
                        ro.refused(page, what)
                    );
                }
            }
        }
        let reply = answer.reply_header();
        answer.send(faulted, reply, Vec::new(), Vec::new());
    }

    /// Sets its cell's capacity to `capacity` bytes (the control API's `ResizeCell`): grows it,
    /// and tells the guest; or asks the guest to shrink, and shrinks it if the guest does, holding
    /// no thread while it waits for the guest's answer (TASK-43.6). The cell's I/O runs on a
    /// blocking thread.
    pub(super) async fn resize(&self, capacity: u64) -> Result<(), Errno> {
        // Serialize the raw-vs-disk mode decision and capacity notification against `F_DISK`
        // attachment and its initial `CAPACITY` notice so a concurrent raw resize can never
        // overwrite the published logical disk size (review 534 #3423).
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        let resizing = self.disk_resizing.lock().await;
        let open_cell = self.cell().ok_or(Errno::EBADF)?.clone();
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        if self.is_disk() {
            let resized = self.resize_disk_locked(&open_cell, capacity, &resizing).await;
            drop(resizing);
            cladefs_core::open_cell::release(open_cell).await;
            return resized;
        }
        let resized = self
            .shrinking
            .resize(
                capacity,
                SHRINK_WAIT,
                || cells::capacity(&open_cell),
                |cap| open_cell.set_capacity(cap),
                |cap, ask| self.tell_capacity(cap, ask),
            )
            .await;
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        drop(resizing);
        cladefs_core::open_cell::release(open_cell).await;
        resized
    }

    /// Tells the VM process the cell's capacity is `capacity` bytes, or, if `ask`, asks its guest
    /// to shrink to it ([`CAPACITY`]).
    fn tell_capacity(&self, capacity: u64, ask: bool) -> Result<(), Errno> {
        let (header, payload) = Told::Capacity { capacity, ask }.encode();
        self.peer.sender.send(header, payload, &[]).map_err(|err| {
            log::warn!("cladefsd: telling a VM process its capacity: {err}");
            Errno::EIO
        })
    }
}

/// board 15746: stopping or shutting down a VM socket's listener must exit `accepting` /
/// `Listening::serve` immediately rather than spinning `poll -> accept4 -> WouldBlock`.
#[cfg(all(test, not(madsim)))]
mod stop_accepting_tests {
    use super::{Daemon, Listening, StopAccepting, stop_accepting};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, mpsc};

    fn wait_for_accepting(daemon: &Daemon) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while daemon.accepting.lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "listener was not registered in daemon.accepting"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn stop_ends_accepting_and_serve_without_spinning() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("direct.sock")).unwrap();
        let stop = StopAccepting::new().unwrap();
        assert!(!stop.is_stopped());

        stop.stop(listener.as_fd());
        assert!(stop.is_stopped());
        assert!(!stop.accepting(&listener).unwrap());

        let daemon = Daemon::new();
        let accepting = daemon.accepting_work.begin(&daemon).unwrap();
        let listener = UnixListener::bind(dir.path().join("serve.sock")).unwrap();
        let stop = StopAccepting::new().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let serving = Arc::clone(&daemon);
        let serving_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            Listening::new(&serving, listener, serving_stop, accepting).serve_default();
            let _ = done_tx.send(());
        });
        wait_for_accepting(&daemon);
        stop_accepting(&daemon);
        assert!(stop.is_stopped());
        assert!(
            done_rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok(),
            "Listening::serve_default did not exit after stop_accepting"
        );
        handle.join().unwrap();
        assert!(daemon.accepting.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn shutdown_before_wake_stops_accepting_instead_of_spinning() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("direct.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = StopAccepting::new().unwrap();

        // Even if `shutdown(2)` races ahead of `wake()`, Linux `af_unix` `POLLHUP` on the
        // listening socket must make `accepting()` return `Ok(false)` rather than `Ok(true)`.
        crate::shut_down(listener.as_fd());
        assert!(!stop.is_stopped());
        assert!(!stop.accepting(&listener).unwrap());

        let daemon = Daemon::new();
        let accepting = daemon.accepting_work.begin(&daemon).unwrap();
        let listener = UnixListener::bind(dir.path().join("serve.sock")).unwrap();
        let dup = listener.try_clone().unwrap();
        let stop = StopAccepting::new().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let serving = Arc::clone(&daemon);
        let handle = std::thread::spawn(move || {
            Listening::new(&serving, listener, stop, accepting).serve_default();
            let _ = done_tx.send(());
        });
        wait_for_accepting(&daemon);
        crate::shut_down(dup.as_fd());
        assert!(
            done_rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok(),
            "Listening::serve_default spun instead of exiting after shutdown(2)"
        );
        handle.join().unwrap();
    }
}

/// board 16156 (review 620 #3917): a malformed `DISK_DIRTY_ACK` (e.g. `units > 0` without its
/// transfer fd) must immediately fail the waiting oneshot with `EINVAL` and let the VM process go
/// instead of silently dropping the reply and deadlocking the commit holding the disk mutex; a
/// malformed `PRIVATE_ACK` must likewise fail its matching waiter.
#[cfg(all(test, not(madsim)))]
mod malformed_ack_tests {
    use super::*;
    use crate::wire::{Header, PRIVATE_ACK, Sender};
    use std::os::unix::net::UnixStream;

    #[tokio::test]
    async fn malformed_disk_dirty_ack_fails_waiter_and_lets_vm_go() {
        let daemon = Daemon::new();
        let tenant = default_tenant_on(&daemon).unwrap();
        let (server_stream, client_stream) = UnixStream::pair().unwrap();
        let sender_stream = server_stream.try_clone().unwrap();
        sender_stream.set_nonblocking(true).unwrap();
        let sender =
            Arc::new(AsyncSender::counting(sender_stream, tenant.in_flight().clone()).unwrap());
        let peer =
            Peer::connected(&daemon, &server_stream, Connector::Socket, sender, tenant.id).unwrap();
        let (alive, _gone_for_good) = tokio::sync::oneshot::channel::<std::convert::Infallible>();
        let connection = Arc::new_cyclic(|this| Connection {
            this: this.clone(),
            tenant: Arc::clone(&tenant),
            peer: Arc::clone(&peer),
            wire_opening: Mutex::new(None),
            open_cell: OnceLock::new(),
            read_only_cell: OnceLock::new(),
            disk_version: OnceLock::new(),
            reads: OnceLock::new(),
            phase: SharedLock::new("connection phase", Mutex::new(Phase::Unopened)),
            window: SharedLock::new("connection window", Mutex::new(None)),
            behind: SharedLock::new("connection behind", Mutex::new(None)),
            shrinking: Shrinking::new(),
            privates: Waiters::new("connection privates"),
            resized_acks: Waiters::new("connection resized_acks"),
            disk_dirty_acks: Waiters::new("connection disk_dirty_acks"),
            next_vmm_ack: AtomicU64::new(1),
            frozen: AtomicBool::new(false),
            read_only: AtomicBool::new(false),
            transfer: OnceLock::new(),
            guest_stream: Mutex::default(),
            streaming: Arc::default(),
            stream_admitted: Arc::default(),
            streams_pending: Arc::default(),
            prefaulting: Arc::default(),
            stream_window: OnceLock::new(),
            #[cfg(target_os = "linux")]
            stream_windows: OnceLock::new(),
            stream_disk: AtomicBool::new(false),
            stream_disk_size: AtomicU64::new(0),
            notified_disk_size: AtomicU64::new(0),
            disk_resizing: tokio::sync::Mutex::new(()),
            #[cfg(target_os = "macos")]
            dax_disk: tokio::sync::Mutex::new(None),
            block_image: Mutex::new(None),
            versions_made: SharedLock::new("connection versions", Mutex::new(Default::default())),
            closing: AtomicBool::new(false),
            peer_gone: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            asking_mappings: Arc::new(tokio::sync::Semaphore::new(1)),
            ending: event_listener::Event::new(),
            requests: SharedLock::new("connection requests", Mutex::new(Requests::default())),
            drained: Arc::new(event_listener::Event::new()),
            report: stats::Report::new(&daemon, &peer.sender),
            page_ins: Arc::new(tokio::sync::Semaphore::new(PAGE_INS)),
            named: OnceLock::new(),
            alive: Arc::new(alive),
        });

        let (priv_tx, priv_rx) = tokio::sync::oneshot::channel();
        connection.privates.insert(7, priv_tx).unwrap();
        let (retry_tx, retry_rx) = tokio::sync::oneshot::channel();
        connection.disk_dirty_acks.insert(41, retry_tx).unwrap();
        let (dirty_tx, dirty_rx) = tokio::sync::oneshot::channel();
        connection.disk_dirty_acks.insert(42, dirty_tx).unwrap();

        let receiver = AsyncReceiver::new(server_stream).unwrap();
        let (gone_tx, gone_rx) = tokio::sync::oneshot::channel();
        let recv_task = tokio::spawn(receive(Arc::clone(&connection), receiver, gone_tx));

        let client = Sender::new(client_stream).unwrap();
        // 1. Send a malformed PRIVATE_ACK (positive status = 1 is invalid): wakes waiter with
        //    EINVAL while keeping the receive loop running.
        let bad_private = Header { status: 1, ..Header::new(PRIVATE_ACK, 7) };
        client.send(bad_private, &[], &[]).unwrap();
        let priv_res = tokio::time::timeout(std::time::Duration::from_secs(2), priv_rx)
            .await
            .expect("malformed PRIVATE_ACK must wake waiter")
            .unwrap();
        assert_eq!(priv_res, Err(Errno::EINVAL));
        assert!(!peer.let_go.load(Ordering::Acquire));

        // 2. Send a valid negative DISK_DIRTY_ACK (`Err(EIO)`): wakes waiter with
        //    `DiskDirtyError::Retryable(EIO)` without letting the VM go (review 630 #3989).
        let (retry_hdr, retry_payload) =
            Made::DiskDirtyAck { id: 41, status: Err(Errno::EIO) }.encode();
        client.send(retry_hdr, &retry_payload, &[]).unwrap();
        let retry_res = tokio::time::timeout(std::time::Duration::from_secs(2), retry_rx)
            .await
            .expect("valid negative DISK_DIRTY_ACK must wake waiter")
            .unwrap();
        assert_eq!(retry_res.unwrap_err(), DiskDirtyError::Retryable(Errno::EIO));
        assert!(!peer.let_go.load(Ordering::Acquire));

        // 3. Send a malformed DISK_DIRTY_ACK (`units = 1`, 0 fds): must immediately wake waiter
        //    with `DiskDirtyError::Fatal(EINVAL)`, mark `peer.let_go`, and terminate `receive()`.
        let (bad_dirty_hdr, bad_dirty_payload) =
            Made::DiskDirtyAck { id: 42, status: Ok(1) }.encode();
        client.send(bad_dirty_hdr, &bad_dirty_payload, &[]).unwrap();

        let dirty_res = tokio::time::timeout(std::time::Duration::from_secs(2), dirty_rx)
            .await
            .expect("malformed DISK_DIRTY_ACK must wake waiter without hanging")
            .unwrap();
        assert_eq!(dirty_res.unwrap_err(), DiskDirtyError::Fatal(Errno::EINVAL));
        let ended = tokio::time::timeout(std::time::Duration::from_secs(2), gone_rx)
            .await
            .expect("receive loop must terminate after malformed DISK_DIRTY_ACK")
            .unwrap();
        assert_eq!(ended, Ended::Closed);
        assert!(peer.let_go.load(Ordering::Acquire), "malformed DISK_DIRTY_ACK must let VM go");
        recv_task.await.unwrap();
    }
}
