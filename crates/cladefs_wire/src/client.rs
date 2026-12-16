// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM process's side of a connection: an extent store the daemon serves, and the cell's window
//! in the VM's memory.

pub use crate::codec::Opening;
use crate::codec::{Forked, Info, Opened, Request};
use crate::wire::*;
use bucket_cell::cell::Kind;
use cladefs_core::error::{Errno, Error, Result};
use cladefs_core::{
    CellId, CellSnapshot, CellVersion, Commit, ExtentId, ExtentInfo, MappingContents, WindowMapping,
};
use futures::future::BoxFuture;
use std::borrow::Cow;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

mod connection;
mod daemon_connection;
mod stage;
mod transfer;

pub use connection::spawn_on_replies;
use connection::{Client, blocking};
pub use daemon_connection::DaemonConnection;
pub use stage::{CustomStage, Unmapped};
use stage::{DaemonFaults, FaultHandle};
use transfer::{LazyTransfer, TransferShape};

/// An extent store that an extent daemon serves this process. See the module docs.
pub struct CellClient {
    client: Arc<Client>,
    cell: u64,
    tenant: u64,
    ephemeral: bool,
    /// Whether this connection opened the cell strictly read-only (`Opening::ReadOnlySqlite`,
    /// board 16957).
    read_only: bool,
    /// The daemon's physical memory, which the window maps pages of, by arena: its
    /// tenant's, the default tenant's if of none, and the default arena, read-only (TASK-43,
    /// TASK-79.17).
    memories: Vec<(cladefs_core::pages::ArenaId, OwnedFd)>,
    /// The thread serving the guest's faults on the window, once it is created.
    faults: Mutex<Option<FaultHandle>>,
    /// cladefs: worker thread serving daemon-forwarded `Told::MakePrivate` operations for the
    /// window off the receiving thread so `stage.make_private` can await `FAULT` replies without
    /// deadlocking (board 15014).
    make_private_thread: Mutex<Option<cladefs_core::thread::Thread<()>>>,
    /// cladefs: what resolves the window's faults through the daemon, once the window is created,
    /// which a `PRIVATE` reads its pages in with too ([`CellClient::make_private`], doc-26).
    window_faults: std::sync::OnceLock<Arc<DaemonFaults>>,
    /// Its transfer area, registered lazily on the first non-DAX read or write that fits a slot
    /// ([`TRANSFER`], board 11707, hotbed question 575).
    transfer: LazyTransfer,
    /// cladefs: whether its window copies on write (backlog doc-13), once created so.
    copying: std::sync::atomic::AtomicBool,
    /// Size in bytes of an in-process DAX window created via
    /// [`Self::create_in_process_dax_window_in_host_memory`] (`0` if none). On drop, `CellClient`
    /// unmaps this window on `cladefsd` and synchronizes its `Made::Ack` before closing the socket
    /// so `cladefsd`'s `Peer::gone` never SIGKILLs a long-lived host process that closes a cell
    /// and keeps running (board 16949).
    in_process_window: std::sync::atomic::AtomicU64,
    /// cladefs: how many mappings the host lets a process make, if it limits them, as the daemon
    /// says ([`Opened`]), which its window budgets its own by, sharing them with this process's
    /// other windows, its other cells' (`dax::uffd::Mappings`, board 8493): this process, in a jail
    /// without /proc, can't read it (TASK-172).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "a window's: Linux's"))]
    max_map_count: Option<u64>,
}

impl CellClient {
    /// cladefs: the most bytes of a guest's stats an answer carries
    /// ([`CellClient::answer_stats`], TASK-111.4).
    pub const MAX_STATS: usize = MAX_STATS;

    /// The cell at `cell_dir` that the daemon listening at `socket` serves, created with `capacity`
    /// bytes if it doesn't exist ([`DaemonConnection::open`]).
    pub fn connect(
        socket: impl AsRef<Path>,
        cell_dir: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<Self, Error> {
        DaemonConnection::connect(socket)?.open(cell_dir, capacity)
    }

    /// Opens an existing managed cell `cell` served by the daemon listening at `socket`
    /// ([`DaemonConnection::open_cell`], hotbed question 547).
    pub fn connect_cell(
        socket: impl AsRef<Path>,
        cell: cladefs_core::CellId,
    ) -> Result<Self, Error> {
        DaemonConnection::connect(socket)?.open_cell(cell)
    }

    /// Creates and opens a new managed cell for `tenant` with `capacity` bytes on a disk chosen by
    /// the daemon listening at `socket` ([`DaemonConnection::create_cell`], hotbed question 547).
    pub fn connect_new(
        socket: impl AsRef<Path>,
        tenant: u64,
        capacity: u64,
    ) -> Result<Self, Error> {
        DaemonConnection::connect(socket)?.create_cell(tenant, capacity)
    }

    /// Forks version `from` into a new managed cell for `tenant` on a disk chosen by the daemon
    /// listening at `socket` ([`DaemonConnection::open_forked_cell`], hotbed question 547).
    pub fn connect_forked_cell(
        socket: impl AsRef<Path>,
        tenant: u64,
        from: CellVersion,
        capacity: u64,
    ) -> Result<Self, Error> {
        DaemonConnection::connect(socket)?.open_forked_cell(tenant, from, capacity)
    }

    /// The cell at `cell_dir` that the daemon listening at `socket` serves, forked from the version
    /// `from` if it doesn't exist ([`DaemonConnection::open_forked`]).
    pub fn connect_forked(
        socket: impl AsRef<Path>,
        cell_dir: impl AsRef<Path>,
        from: CellVersion,
        capacity: u64,
    ) -> Result<Self, Error> {
        DaemonConnection::connect(socket)?.open_forked(cell_dir, from, capacity)
    }

    /// The cell at `cell_dir`, served over `stream` ([`DaemonConnection::opening`]).
    #[cfg(any(test, feature = "testing"))]
    pub fn over(stream: UnixStream, cell_dir: &Path, opening: Opening) -> Result<Self, Error> {
        DaemonConnection::over(stream)?.opening(cell_dir, opening)
    }

    /// Opens the cell at `cell_dir` over `client`'s connection ([`DaemonConnection::opening`]):
    /// `OPEN` (including the VM process's build). Its transfer area is registered lazily on the
    /// first non-DAX read or write (board 11707, hotbed question 575).
    fn open(client: Arc<Client>, cell_dir: &Path, opening: Opening) -> Result<Self, Error> {
        let shape = TransferShape::of(&opening);
        let read_only = matches!(opening, Opening::ReadOnlySqlite | Opening::DiskVersion(_));
        let open =
            Request::Open { path: cell_dir.to_owned(), opening, build: cladefs_core::BUILD_COMMIT };
        let reply = client.request_blocking(&open).map_err(|errno| match errno {
            Errno::EPROTONOSUPPORT => Error::new(anyhow::Error::new(errno).context(format!(
                "the extent daemon refused this VM process's wire version {VERSION}: it is of \
                 another, which its log names"
            ))),
            errno => Error::from(errno),
        })?;
        let opened =
            Opened::decode(&reply.header, &reply.payload).map_err(|errno| match errno {
                Errno::EPROTONOSUPPORT => Error::new(anyhow::Error::new(errno).context(format!(
                    "the extent daemon is of wire version {}, this VM process of {VERSION}",
                    crate::codec::version(&reply.header)
                ))),
                errno => Error::new(anyhow::Error::new(errno).context("the daemon named no arena")),
            })?;
        let Opened { cell, tenant, arena, max_map_count, ephemeral, capacity } = opened;
        // Preserve any non-ask `CAPACITY` notification received after the server published the
        // writer and before `OPEN`'s reply was decoded (board 11697).
        client.capacity_state.lock().unwrap().current.get_or_insert(capacity);
        let mut fds = reply.fds.into_iter();
        let (Some(own), Some(public)) = (fds.next(), fds.next()) else {
            return Err(Error::msg("the daemon sent no physical memory"));
        };
        // Its tenant's arena, and the default one, read-only.
        let memories = vec![(arena, own), (cladefs_core::pages::ArenaId::DEFAULT, public)];
        let transfer = LazyTransfer::new(shape);
        let copying = std::sync::atomic::AtomicBool::new(false);
        let in_process_window = std::sync::atomic::AtomicU64::new(0);
        let (faults, window_faults) = (Mutex::new(None), std::sync::OnceLock::new());
        let make_private_thread = Mutex::new(None);
        Ok(Self {
            client,
            cell,
            tenant,
            ephemeral,
            read_only,
            memories,
            faults,
            make_private_thread,
            window_faults,
            transfer,
            copying,
            in_process_window,
            max_map_count,
        })
    }

    /// Calls `changed` with the cell's capacity each time the daemon resizes it (the control API's
    /// `ResizeCell`), and whether the guest is asked to shrink to it, which it answers
    /// ([`CellClient::resized`]). Unless something is called so, the guest refuses every shrink.
    /// Once: a second would be called never, and panics.
    pub fn on_capacity(&self, changed: impl Fn(u64, bool) + Send + Sync + 'static) {
        assert!(self.client.capacity.set(Box::new(changed)).is_ok(), "on_capacity is called once");
    }

    /// cladefs: calls `answered` when the daemon reports that the guest answered a shrink ask on
    /// its stream ([`crate::codec::Told::Resized`], board 15014): clears the pending ask and updates the
    /// configured capacity without raising a configuration interrupt. Once.
    pub fn on_resized(&self, answered: impl Fn(u64, bool) + Send + Sync + 'static) {
        assert!(
            self.client.resized_told.set(Box::new(answered)).is_ok(),
            "on_resized is called once"
        );
    }

    /// Answers the daemon's asking the guest to shrink to `capacity` bytes: whether it took it.
    pub fn resized(&self, capacity: u64, took: bool) -> Result<()> {
        blocking(self.resized_async(capacity, took))
    }

    /// [`CellClient::resized`], waiting for the daemon holding no thread.
    pub async fn resized_async(&self, capacity: u64, took: bool) -> Result<()> {
        // Update the cached capacity before sending an accepted shrink answer: `Shrinking::resize`
        // holds its per-connection resize lock until our `RESIZED` arrives, so any subsequent
        // rollback (`Asked::drop` -> non-ask `CAPACITY(kept)`) or later resize notification is
        // causally ordered after this update (board 11697).
        self.client.capacity_state.lock().unwrap().answer(capacity, took);
        self.client.request(&Request::Resized { capacity, took }).await.map(drop)
    }

    /// cladefs: calls `asked` with each of the daemon's asks for this process's stats and its
    /// guest's (`STATS_ASK`, TASK-111.4): it asks the guest, if it has one that answers, and says
    /// so, the guest's answer then going to [`CellClient::answer_stats`]; otherwise the
    /// cell answers at once, with no guest's stats, as it does unless something is called so.
    /// Called on the thread receiving the daemon's messages, it must not wait.
    /// Once: a second would be called never, and panics.
    pub fn on_stats_asked(&self, asked: impl Fn(u64) -> bool + Send + Sync + 'static) {
        let set = self.client.stats_asked.set(Box::new(asked));
        assert!(set.is_ok(), "on_stats_asked is called once");
    }

    /// cladefs: answers the daemon's ask `ask` for this process's stats ([`STATS`]), with the
    /// guest's, `guest`, its text, if it has a guest that answered: those asked before it too.
    pub fn answer_stats(&self, ask: u64, guest: Option<&str>) -> Result<()> {
        blocking(self.answer_stats_async(ask, guest))
    }

    /// [`CellClient::answer_stats`], waiting for the daemon holding no thread.
    pub async fn answer_stats_async(&self, ask: u64, guest: Option<&str>) -> Result<()> {
        self.client.answer_stats(ask, guest).await.map(drop)
    }

    /// cladefs: has the daemon serve the guest's doc-4 requests that come to `listener`, a
    /// listening Unix stream socket this process bound where its vsock device connects the guest's
    /// connections to the device's port ([`GUEST_STREAM`], board 14663), each beginning with
    /// `token`, the device's configuration's: their uploaded commits answered once ordered if
    /// `ordered_only`; cladefs: and its window's, if it is the VM's pmem device `window`'s, which the
    /// daemon maps through the VM's memory backend (board 14804). Once a connection.
    pub fn guest_stream(
        &self,
        ordered_only: bool,
        frozen: bool,
        token: [u8; STREAM_TOKEN_LEN],
        window: Option<&str>,
        disk: bool,
        no_restore: bool,
        listener: BorrowedFd<'_>,
    ) -> Result<()> {
        self.guest_stream_with_dax_window(
            ordered_only,
            frozen,
            token,
            window,
            disk,
            no_restore,
            0,
            listener,
        )
    }

    /// Like [`CellClient::guest_stream`], carrying `dax_window_size` (bytes) for an `F_DAX` +
    /// `F_DISK` device whose DAX window will be created at activation so the daemon can validate a
    /// persisted image and report the effective logical disk size before guest config space is
    /// exposed (board 15963).
    #[allow(clippy::too_many_arguments)]
    pub fn guest_stream_with_dax_window(
        &self,
        ordered_only: bool,
        frozen: bool,
        token: [u8; STREAM_TOKEN_LEN],
        window: Option<&str>,
        disk: bool,
        no_restore: bool,
        dax_window_size: u64,
        listener: BorrowedFd<'_>,
    ) -> Result<()> {
        let listener = crate::codec::Area(listener);
        let request = Request::GuestStream {
            ordered_only,
            frozen,
            token,
            window,
            disk,
            no_restore,
            dax_window_size,
            listener,
        };
        let reply = self.client.request_blocking(&request)?;
        match reply.fds.is_empty() {
            true => Ok(()),
            // A daemon's reply of a descriptor is no reply this build's daemon sends.
            false => Err(Errno::EIO),
        }
    }

    /// The cell whose extents the guest mints.
    pub fn cell(&self) -> u64 {
        self.cell
    }

    /// The cell's tenant.
    pub fn tenant(&self) -> u64 {
        self.tenant
    }

    /// Whether the opened cell is a host-local ephemeral cell (doc-25).
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// Whether the cell was opened strictly read-only (`Opening::ReadOnlySqlite`, board 16957).
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The cell's current capacity in bytes, as reported in `OPEN`'s reply and updated by
    /// `CAPACITY` notifications and accepted shrinks (board 11697).
    pub fn capacity(&self) -> u64 {
        self.client.capacity_state.lock().unwrap().current.unwrap_or(0)
    }

    /// The daemon's physical memory, which it handed this VM process as it connected,
    /// and which its window maps pages of: its tenant's arena of it (TASK-43), the default
    /// tenant's if it is of none (TASK-79.17).
    pub fn physical_memory(&self) -> std::os::fd::BorrowedFd<'_> {
        self.memories[0].1.as_fd()
    }

    /// The default arena of the daemon's physical memory, which public bases' pages are
    /// of, as every VM process holds it: read-only (TASK-43, TASK-79.17).
    pub fn public_memory(&self) -> std::os::fd::BorrowedFd<'_> {
        self.memories[1].1.as_fd()
    }

    /// What the cell holds (`INFO`).
    pub fn info(&self) -> Result<ExtentInfo> {
        blocking(self.info_async())
    }

    /// [`CellClient::info`], waiting for the daemon holding no thread.
    pub async fn info_async(&self) -> Result<ExtentInfo> {
        let reply = self.client.request(&Request::Info).await?;
        Ok(Info::decode(&reply.header).map_err(|_| Errno::EIO)?.0)
    }

    /// Sends `header`, `payload` and `fds`, a request, as they are, however malformed, and
    /// returns its reply.
    #[cfg(any(test, feature = "testing"))]
    pub fn call(
        &self,
        header: Header,
        payload: &[u8],
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> std::result::Result<Message, Errno> {
        blocking(self.client.call(header, &[payload], fds, None))
    }

    /// Frees `extent` (`FREE`).
    pub fn free(&self, extent: ExtentId) -> Result<()> {
        blocking(self.free_async(extent))
    }

    /// [`CellClient::free`], waiting for the daemon holding no thread.
    pub async fn free_async(&self, extent: ExtentId) -> Result<()> {
        let free = Request::Free { first: extent, rest: Cow::Borrowed(&[]) };
        self.client.request(&free).await.map(drop)
    }

    /// cladefs: frees `extents`, each as [`CellClient::free`] does, in order: the first that
    /// fails fails the call, those before it freed. In as few `FREE` requests as their payloads
    /// hold, a flush's dead extents in one round trip, rather than one each (TASK-92.13, board
    /// 11697).
    pub fn free_many(&self, extents: &[ExtentId]) -> Result<()> {
        blocking(self.free_many_async(extents))
    }

    /// [`CellClient::free_many`], waiting for the daemon holding no thread.
    pub async fn free_many_async(&self, extents: &[ExtentId]) -> Result<()> {
        // Each request names its first extent in its arguments, and those after it in its payload.
        let most = 1 + MAX_PAYLOAD as usize / EXTENT_ID_BYTES;
        for extents in extents.chunks(most) {
            let [first, rest @ ..] = extents else {
                unreachable!("chunks aren't empty");
            };
            let free = Request::Free { first: *first, rest: Cow::Borrowed(rest) };
            self.client.request(&free).await?;
        }
        Ok(())
    }

    /// Commits, and sets the root to `root` if given, uploaded (`COMMIT` with `COMMIT_UPLOADED`).
    pub fn commit(&self, root: Option<&[u8]>) -> Result<()> {
        blocking(self.commit_async(root, Commit::Uploaded))
    }

    /// Commits, and sets the root to `root` if given, once ordered, not local: the daemon makes
    /// it local soon after (`COMMIT`).
    pub fn commit_ordered(&self, root: Option<&[u8]>) -> Result<()> {
        blocking(self.commit_async(root, Commit::Ordered))
    }

    /// Commits, and sets the root to `root` if given, completing as `commit` says, waiting for
    /// the daemon holding no thread ([`CellClient::commit`],
    /// [`CellClient::commit_ordered`]).
    pub async fn commit_async(&self, root: Option<&[u8]>, commit: Commit) -> Result<()> {
        self.client.request(&Request::Commit { commit, root }).await.map(drop)
    }

    /// The root as of the last commit (`ROOT`).
    pub fn root(&self) -> Result<Vec<u8>> {
        blocking(self.root_async())
    }

    /// [`CellClient::root`], waiting for the daemon holding no thread.
    pub async fn root_async(&self) -> Result<Vec<u8>> {
        Ok(self.client.request(&Request::Root).await?.payload)
    }

    /// All live extents owned by this cell with sequence number `>= since`, fetched in bounded
    /// pages via [`crate::wire::LIVE_SINCE`] (review 550 #3555).
    pub async fn live_extents_since_async(&self, since: u64) -> Result<Vec<ExtentId>> {
        let cell = self.cell;
        let mut out = Vec::new();
        let mut cursor = since;
        loop {
            let reply = self
                .client
                .request(&Request::LiveSince { since: cursor, limit: crate::wire::MAX_LIVE_SINCE })
                .await?;
            let page = decode_live_since_page(&reply.payload, cursor, crate::wire::MAX_LIVE_SINCE)?;
            let page_len = page.len();
            let last = page.last().copied();
            out.extend(page.into_iter().map(|sequence| ExtentId::new(cell, sequence)));
            if page_len < crate::wire::MAX_LIVE_SINCE as usize {
                break;
            }
            let Some(next) = last.and_then(|s| s.checked_add(1)) else {
                break;
            };
            cursor = next;
        }
        Ok(out)
    }

    /// Snapshots the cell once nothing is open: makes a bucket-backed version for a regular cell,
    /// or quiesces and checkpoints a host-local ephemeral cell at its latest commit (`EBUSY` while
    /// an extent is open or the window holds private pages).
    pub fn snapshot_cell(&self) -> Result<CellSnapshot> {
        self.snapshot_cell_with(false, false)
    }

    /// Snapshots an `F_DISK` block-device cell: skips the local private-page refusal because the
    /// daemon commits any dirty private disk pages (`DISK_DIRTY`) into the cell's `BlockDevice`
    /// before creating the version/checkpoint.
    pub fn snapshot_disk_cell(&self) -> Result<CellSnapshot> {
        self.snapshot_cell_with(false, true)
    }

    /// [`CellClient::snapshot_cell`], also requiring the guest's filesystem to be frozen on the
    /// connection's stream (`FORK_FROZEN`, returning `EPERM` when unfrozen, board 15014).
    pub fn snapshot_cell_frozen(&self) -> Result<CellSnapshot> {
        self.snapshot_cell_with(true, false)
    }

    fn snapshot_cell_with(
        &self,
        require_frozen: bool,
        allow_private: bool,
    ) -> Result<CellSnapshot> {
        // cladefs: not while its window holds private pages, whose bytes no extent holds: a VM
        // restored from the snapshot would read their sources' old bytes (TASK-203). This process
        // alone knows of them (doc-26). `F_DISK` flushes its dirty private pages via `DISK_DIRTY`
        // inside `Request::Version`.
        if !allow_private && self.private_pages() > 0 {
            return Err(Errno::EBUSY);
        }
        let reply = self.client.request_blocking(&Request::Version { require_frozen })?;
        let Forked { version, tenant, committed, ephemeral } =
            Forked::decode(&reply.header).map_err(|_| Errno::EIO)?;
        if ephemeral {
            Ok(CellSnapshot::LocalEphemeral { tenant, cell: self.cell, committed })
        } else {
            Ok(CellSnapshot::Version(CellVersion { tenant, cell: self.cell, version }))
        }
    }

    /// Makes a version of the cell, once nothing is open
    /// ([`OpenCell::is_quiescent`](crate::OpenCell::is_quiescent)), as with its guest's
    /// filesystem frozen, `EBUSY` otherwise: what a VM snapshot holds, which any number of hosts
    /// fork at once ([`DaemonConnection::open_forked`]), and none writes. `ENOTSUP` for an
    /// ephemeral cell, which has no versions.
    pub fn make_version(&self) -> Result<CellVersion> {
        if self.ephemeral {
            return Err(Errno::ENOTSUP);
        }
        match self.snapshot_cell()? {
            CellSnapshot::Version(version) => Ok(version),
            CellSnapshot::LocalEphemeral { .. } => Err(Errno::ENOTSUP),
        }
    }

    /// cladefs: drops the version `version`, which [`CellClient::make_version`] made on this
    /// connection, `EPERM` for any other: what a VM snapshot that failed past making it names
    /// nowhere, which its cell would keep for good otherwise (TASK-575).
    pub fn drop_version(&self, version: u64) -> Result<()> {
        self.client.request_blocking(&Request::DropVersion { version })?;
        Ok(())
    }

    /// The window's mappings, which a snapshot of the VM records (`MAPPINGS`).
    pub fn window_mappings(&self) -> Result<Vec<WindowMapping>> {
        let payload = self
            .client
            .request_blocking(&Request::Mappings { quiescent: false, release: false })?
            .payload;
        // A reply the daemon malformed.
        crate::codec::mappings(&payload).map_err(|_| Errno::EIO)
    }

    /// The window's mappings, refusing with `EBUSY` if any extent is open (`!is_quiescent`):
    /// used when snapshotting or releasing a paused VM's cell for live migration without making a
    /// version.
    pub fn window_mappings_quiescent(&self) -> Result<Vec<WindowMapping>> {
        Ok(self.window_mappings_quiescent_with_frozen()?.0)
    }

    /// [`CellClient::window_mappings_quiescent`], also returning whether the guest's filesystem is
    /// frozen on the connection's stream (`MAPPINGS_FROZEN`, board 15014).
    pub fn window_mappings_quiescent_with_frozen(&self) -> Result<(Vec<WindowMapping>, bool)> {
        self.quiescent_mappings(false)
    }

    /// [`CellClient::window_mappings_quiescent_with_frozen`], also unmapping the VM's pmem window
    /// and dropping its extent placements in the memory backend before replying
    /// (`MAPPINGS_RELEASE`, board 15204).
    pub fn window_mappings_quiescent_and_release(&self) -> Result<(Vec<WindowMapping>, bool)> {
        self.quiescent_mappings(true)
    }

    fn quiescent_mappings(&self, release: bool) -> Result<(Vec<WindowMapping>, bool)> {
        let reply =
            self.client.request_blocking(&Request::Mappings { quiescent: true, release })?;
        let frozen = reply.header.flags & MAPPINGS_FROZEN != 0;
        let mappings = crate::codec::mappings(&reply.payload).map_err(|_| Errno::EIO)?;
        Ok((mappings, frozen))
    }

    /// cladefs: maps `mappings`, each at its offset in the window, its extent's bytes or zeros, in
    /// order, the first that fails failing the call, those before it mapped, in as few `MAP`
    /// requests as their payloads hold, each one change of the window (TASK-92.14, board 6917,
    /// board 11697).
    pub fn map_many(&self, mappings: &[WindowMapping]) -> Result<()> {
        blocking(self.map_many_async(mappings))
    }

    /// [`CellClient::map_many`], waiting for the daemon holding no thread.
    pub async fn map_many_async(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_chunks(mappings, false).await
    }

    /// cladefs: [`CellClient::map_many`] with [`MAP_WARM`], warming each mapped extent range
    /// in the daemon's extent cache before installing the mappings so a following
    /// [`CellClient::prefault`] installs already-present pages without a throwaway `READ` IPC copy
    /// (board 11681, board 11697).
    pub fn map_many_warm(&self, mappings: &[WindowMapping]) -> Result<()> {
        blocking(self.map_many_warm_async(mappings))
    }

    /// [`CellClient::map_many_warm`], waiting for the daemon holding no thread.
    pub async fn map_many_warm_async(&self, mappings: &[WindowMapping]) -> Result<()> {
        self.map_chunks(mappings, true).await
    }

    async fn map_chunks(&self, mappings: &[WindowMapping], warm: bool) -> Result<()> {
        let most = (MAX_PAYLOAD / MAPPING_BYTES) as usize;
        for mappings in mappings.chunks(most) {
            let map = Request::Map { mappings: Cow::Borrowed(mappings), warm };
            self.client.request(&map).await?;
        }
        Ok(())
    }

    /// Maps `len` bytes at `offset` in `extent`, sealed, into the window at `window_offset`,
    /// read-only (`MAP`).
    pub fn map(&self, extent: ExtentId, offset: u64, len: u64, window_offset: u64) -> Result<()> {
        blocking(self.map_async(extent, offset, len, window_offset))
    }

    /// [`CellClient::map`], waiting for the daemon holding no thread.
    pub async fn map_async(
        &self,
        extent: ExtentId,
        offset: u64,
        len: u64,
        window_offset: u64,
    ) -> Result<()> {
        let contents = MappingContents::Extent { extent, offset };
        let mapping = WindowMapping { window_offset, len, contents };
        let map =
            Request::Map { mappings: Cow::Borrowed(std::slice::from_ref(&mapping)), warm: false };
        self.client.request(&map).await.map(drop)
    }

    /// Records the byte size of this connection's pmem window (`F_PMEM_WINDOW`) so the receiver
    /// sizes its `MAPPINGS` reply allowance to match the daemon's credit (review 268 finding 1477).
    pub fn set_window_size(&self, size: u64) {
        self.client.pmem_window_bytes.store(size, Ordering::Relaxed);
    }

    /// cladefs: maps zeros, read-only, at `len` bytes of the window at `window_offset` (doc-4's
    /// `MAP_ZEROS`, backlog doc-13): a hole's, or what is past a file's end, whose write makes a
    /// private page of zeros, nothing copied.
    pub async fn map_zeros_async(&self, window_offset: u64, len: u64) -> Result<()> {
        let zeros = WindowMapping { window_offset, len, contents: MappingContents::Zeros };
        let map =
            Request::Map { mappings: Cow::Borrowed(std::slice::from_ref(&zeros)), warm: false };
        self.client.request(&map).await.map(drop)
    }

    /// Unmaps `len` bytes of the window at `window_offset` (`UNMAP`).
    pub fn unmap(&self, window_offset: u64, len: u64) -> Result<()> {
        blocking(self.unmap_async(window_offset, len))
    }

    /// Unmaps the entire DAX window (`0..len`) and completes a synchronous round-trip so the
    /// daemon sees both `DaxWindow::maps_pages() == false` and all `Stage::Unmap` `ACK`s before
    /// the connection closes during [`virtio_extent::Device::release_cell`] (hotbed review 270
    /// finding 1492).
    pub fn unmap_window_for_release(&self, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        self.unmap(0, len)?;
        // `Told::Stage(Unmap)` arrives and is ACKed synchronously on the receive thread before the
        // `UNMAP` reply; this round-trip guarantees `cladefsd` has processed that `Made::Ack`
        // before the socket shuts down.
        self.client.request_blocking(&Request::Info)?;
        Ok(())
    }

    /// [`CellClient::unmap`], waiting for the daemon holding no thread.
    pub async fn unmap_async(&self, window_offset: u64, len: u64) -> Result<()> {
        self.client.request(&Request::Unmap { window_offset, len }).await.map(drop)
    }

    /// cladefs: whether its daemon went, closing the connection: what fails from then on fails for
    /// that (TASK-231).
    pub fn daemon_lost(&self) -> bool {
        self.client.lost.happened()
    }

    /// Has `lost` called once the daemon goes, closing the connection: at once if it went already.
    /// Nothing the cell asks is served from then on, its window's faults included, and it doesn't
    /// connect again: a VMM stops its VM, which can't go on, visibly to its host (TASK-50.2).
    /// [`DaemonConnection::on_lost`] says it before the cell opens, so that a daemon going as it
    /// opens is told of too (TASK-232). Called once, of the cell and its connection.
    pub fn on_daemon_lost(&self, lost: impl Fn() + Send + Sync + 'static) {
        self.client.lost.listen(Box::new(lost));
    }
}

/// Decodes a [`wire::LIVE_SINCE`] reply payload: at most `limit` strictly ascending little-endian
/// `u64` sequence numbers at or past `since` (review 550 #3555).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn decode_live_since_page(payload: &[u8], since: u64, limit: u32) -> Result<Vec<u64>> {
    let chunks = payload.chunks_exact(size_of::<u64>());
    if !chunks.remainder().is_empty() {
        return Err(Errno::EIO);
    }
    let count = chunks.len();
    if count > limit as usize {
        return Err(Errno::EIO);
    }
    let mut seqs = Vec::with_capacity(count);
    let mut prev: Option<u64> = None;
    for chunk in chunks {
        let Ok(bytes) = <[u8; 8]>::try_from(chunk) else {
            return Err(Errno::EIO);
        };
        let seq = u64::from_le_bytes(bytes);
        if seq < since || prev.is_some_and(|p| seq <= p) {
            return Err(Errno::EIO);
        }
        prev = Some(seq);
        seqs.push(seq);
    }
    Ok(seqs)
}
