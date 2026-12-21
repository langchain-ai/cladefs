// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The receiving thread, request credits, pending replies and window notifications.

use super::stage::WindowStage;
use super::transfer::{Kept, Slot};
use super::*;
use crate::codec::{Encoded, Made, PrivateCosts, StageCounts, StageOp, Told, stream_bytes};
#[cfg(target_os = "macos")]
use cladefs_core::dax::hvf::HvfRamStage;
use cladefs_core::hearing::Occurrence;
use cladefs_core::{VolatileSlice, WriteBarriers};
use futures::channel::oneshot;
use std::collections::HashMap;

/// A reply, or the error the daemon failed the request with.
pub(super) type Reply = std::result::Result<Message, Errno>;

thread_local! {
    /// Whether this thread receives a daemon's replies ([`Client::receive`]).
    // Per thread: whether it receives a client's replies, set for the thread's life; a client is no simulated host.
    static RECEIVING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Waits for `future`, a cell's request, holding this thread. On a thread receiving a daemon's
/// replies, as a future [`spawn_on_replies`] runs, it would wait for itself: no such path is left
/// (the VMM's requests are made with `_async` methods, its callbacks make none), but one that
/// came to be fails its request rather than the VM process (`EIO`, TASK-56).
pub(super) fn blocking<T, E: From<Errno>>(
    future: impl std::future::Future<Output = std::result::Result<T, E>>,
) -> std::result::Result<T, E> {
    if RECEIVING.get() {
        log::error!(
            "a cell's request waited for on a thread receiving replies: {}",
            std::backtrace::Backtrace::force_capture()
        );
        return Err(Errno::EIO.into());
    }
    // cladefs: outside the simulation: the sync twins of the client's `_async` calls, for sync
    // callers, tools' and tests', which wait here, an outermost entry's (board 2948); the VMM's
    // backend calls the `_async` ones (board 5614).
    futures::executor::block_on(future)
}

/// Runs `future`, which makes requests of cells daemons serve (their `_async` methods), on this
/// thread until it waits for a reply, and from then on on the thread receiving each reply it
/// waits for, as it arrives: what follows a reply runs with no thread's wake-up between them
/// (TASK-41). So it must not block, as a cell's blocking calls would, nor take long: the replies
/// and window changes behind it wait.
pub fn spawn_on_replies(future: impl std::future::Future<Output = ()> + Send + 'static) {
    // Run as scheduled, by the thread that wakes it; woken while running, by the thread running
    // it, once it has polled it.
    let (runnable, task) = async_task::spawn(future, |runnable: async_task::Runnable| {
        runnable.run();
    });
    task.detach();
    runnable.run();
}

/// Tracks the cell's current capacity across `OPEN`, non-ask `CAPACITY` notifications, and
/// accepted shrink asks (`RESIZED` with `took == true`) without letting an `OPEN` reply overwrite
/// a newer concurrent `CAPACITY` notification (board 11697).
#[derive(Default)]
pub(super) struct CapacityState {
    pub(super) current: Option<u64>,
    pending_shrink: Option<u64>,
}

impl CapacityState {
    pub(super) fn answer(&mut self, capacity: u64, took: bool) {
        if self.pending_shrink == Some(capacity) {
            self.pending_shrink = None;
            if took {
                self.current = Some(capacity);
            }
        }
    }
}

/// Daemon-forwarded window operations run off the receiving thread (`Client::window_work`,
/// board 15014).
pub(super) enum WindowWork {
    MakePrivate { id: u64, offset: u64, len: u64 },
    Prefault { offset: u64, len: u64 },
    DiskDirty { id: u64 },
}

/// The connection, its requests waiting for replies, and the window's second stage, which the
/// thread receiving from the daemon makes its changes to.
pub(super) struct Client {
    pub(super) sender: Sender,
    next: AtomicU64,
    /// The requests waiting for replies; `None` once the connection is gone.
    waiting: Mutex<Option<Waiting>>,
    /// cladefs: signaled as replies come, making room for requests ([`Waiting::has_room`]), to
    /// those waiting for it ([`Waiting::for_room`]).
    room: std::sync::Condvar,
    /// Installed second stage, cleared if `Request::Window` fails so the caller can retry on the
    /// same connection (board 16002, review 556 #3587).
    stage: Mutex<Option<Arc<WindowStage>>>,
    /// Guest RAM second stage on macOS, published only after `Request::Window` succeeds so
    /// [`CellClient::guest_ram_stage`] can return `&Arc<HvfRamStage>`.
    #[cfg(target_os = "macos")]
    pub(super) ram_stage: OnceLock<Arc<HvfRamStage>>,
    /// Byte length of this connection's pmem window (`F_PMEM_WINDOW`), if any, used to size the
    /// receiver's `MAPPINGS` reply allowance when there is no local `WindowStage` (review 268
    /// finding 1477).
    pub(super) pmem_window_bytes: AtomicU64,
    /// cladefs: what making the stage operations cost this process, which it tells the daemon
    /// (TASK-91.16).
    pub(super) stage_counts: StageCosts,
    /// cladefs: held while a [`STAGE_COUNTS`] is made and sent, by whatever thread: the last sent
    /// says its window's budget as it was last set (board 10098).
    telling: Mutex<()>,
    /// The cell's current capacity and pending shrink ask (board 11697).
    pub(super) capacity_state: Mutex<CapacityState>,
    /// What the daemon's changes of the cell's capacity go to
    /// ([`CellClient::on_capacity`]).
    pub(super) capacity: OnceLock<Box<dyn Fn(u64, bool) + Send + Sync>>,
    /// cladefs: what the daemon's notices of a stream `RESIZED` answer go to
    /// ([`CellClient::on_resized`], board 15014).
    pub(super) resized_told: OnceLock<Box<dyn Fn(u64, bool) + Send + Sync>>,
    /// cladefs: what the daemon's asks for stats go to ([`CellClient::on_stats_asked`]).
    pub(super) stats_asked: OnceLock<Box<dyn Fn(u64) -> bool + Send + Sync>>,
    /// cladefs: where daemon-forwarded [`Told::MakePrivate`] and [`Told::Prefault`] operations
    /// are sent so the receiving thread never blocks awaiting `FAULT` replies or hypervisor
    /// prefaults (board 15014).
    pub(super) window_work: Mutex<Option<std::sync::mpsc::Sender<WindowWork>>>,
    /// Whether the VM process is closing the connection itself ([`Client::close`]).
    pub(super) closing: std::sync::atomic::AtomicBool,
    /// Whether sending a request failed on the socket (used to let `receive` drain a final
    /// [`Told::Refused`] notice before formatting an open failure; board 13873).
    send_failed: std::sync::atomic::AtomicBool,
    /// Whether the receiving thread has entered [`Client::receive`] (review 487 #3074).
    receiver_entered: std::sync::atomic::AtomicBool,
    /// Reason sent by the daemon in [`Told::Refused`] when it rejected the connection (board
    /// 13873).
    refused: OnceLock<String>,
    /// Whether the daemon went, closing the connection, and what is told of it
    /// ([`DaemonConnection::on_lost`], TASK-50.2).
    pub(super) lost: Occurrence,
    /// Optional macOS App Group prefix (`<TeamID>.<group>`) derived from sockets under
    /// `.../Group Containers/<group>/...` so App Sandboxed extensions pass Seatbelt's
    /// `ipc-posix-shm` check on `shm_open`.
    #[cfg(not(target_os = "linux"))]
    pub(super) shm_prefix: Option<String>,
}

impl Client {
    /// A client of the daemon at the other end of `stream`, receiving on a thread of its own.
    #[cfg(target_os = "linux")]
    pub(super) fn start(stream: UnixStream) -> std::io::Result<Arc<Self>> {
        Self::start_inner(stream)
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn start_with_shm_prefix(
        stream: UnixStream,
        shm_prefix: Option<String>,
    ) -> std::io::Result<Arc<Self>> {
        Self::start_inner(stream, shm_prefix)
    }

    fn start_inner(
        stream: UnixStream,
        #[cfg(not(target_os = "linux"))] shm_prefix: Option<String>,
    ) -> std::io::Result<Arc<Self>> {
        let client = Arc::new(Self {
            sender: Sender::new(stream.try_clone()?)?,
            next: AtomicU64::new(1),
            waiting: Mutex::new(Some(Waiting::default())),
            room: std::sync::Condvar::new(),
            stage: Mutex::new(None),
            #[cfg(target_os = "macos")]
            ram_stage: OnceLock::new(),
            pmem_window_bytes: AtomicU64::new(0),
            stage_counts: StageCosts::default(),
            telling: Mutex::new(()),
            capacity_state: Mutex::new(CapacityState::default()),
            capacity: OnceLock::new(),
            resized_told: OnceLock::new(),
            stats_asked: OnceLock::new(),
            window_work: Mutex::new(None),
            closing: Default::default(),
            send_failed: Default::default(),
            receiver_entered: Default::default(),
            refused: OnceLock::new(),
            lost: Occurrence::new(),
            #[cfg(not(target_os = "linux"))]
            shm_prefix,
        });
        let receiving = client.clone();
        // cladefs: outside the simulation: a VM process's client's receiving thread.
        cladefs_core::thread::spawn("cladefsd client", move || {
            receiving.receive(Receiver::new(stream))
        })?;
        Ok(client)
    }

    pub(super) fn open_failed(&self, err: Error, cell_dir: &Path) -> Error {
        // If `send_stream` failed because the daemon closed the socket right after writing a
        // `Told::Refused` notice (or dying), shut down only our write half, wait for the
        // receiving thread to actually enter its receive loop (eliminating thread-scheduling
        // races; review 487 #3074), and then allow a bounded window for it to read any
        // buffered terminal frame or EOF before closing the socket (board 13873).
        if self.send_failed.load(Ordering::Acquire)
            && self.refused.get().is_none()
            && !self.lost.happened()
        {
            self.sender.shutdown_write();
            let waiting = self.waiting.lock().unwrap();
            let (waiting, _) = self
                .room
                .wait_timeout_while(waiting, std::time::Duration::from_secs(5), |w| {
                    w.is_some() && !self.receiver_entered.load(Ordering::Acquire)
                })
                .unwrap();
            // Only a bounded pause. The loop rechecks available room.
            let _ =
                self.room.wait_timeout_while(waiting, std::time::Duration::from_millis(200), |w| {
                    w.is_some()
                });
        }
        let err = if let Some(reason) = self.refused.get() {
            err.context(format!("the extent daemon refused the connection: {reason}"))
        } else if self.lost.happened() {
            err.context("the extent daemon went")
        } else {
            err
        };
        self.close();
        err.context(format!("opening cell {}", cell_dir.display()))
    }

    /// Closes the connection itself: its end is no daemon's going.
    pub(super) fn close(&self) {
        self.closing.store(true, Ordering::Release);
        self.window_work.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.sender.shutdown();
    }

    /// Sends `request`, encoded ([`Request::encode`]), and returns its reply.
    pub(super) fn request(&self, request: &Request<'_>) -> BoxFuture<'static, Reply> {
        self.request_with(request, None)
    }

    /// [`Client::request`], for a request whose data is in the transfer area's `slot`, which it
    /// keeps from other requests until the daemon answers, as until then the daemon may access it:
    /// the slot taken until both it and the request's caller are done with it, though the caller
    /// drops its request first (TASK-444.15).
    pub(super) fn request_keeping(
        &self,
        request: &Request<'_>,
        slot: &Slot,
    ) -> BoxFuture<'static, Reply> {
        self.request_with(request, Some(slot.0.clone()))
    }

    fn request_with(&self, request: &Request<'_>, kept: Option<Kept>) -> BoxFuture<'static, Reply> {
        let Encoded { header, payload, fd } = request.encode();
        let payload = payload.each_ref().map(|part| &**part);
        self.call(header, &payload, fd.as_slice(), kept)
    }

    pub(super) fn request_blocking(&self, request: &Request<'_>) -> Reply {
        blocking(self.request(request))
    }

    /// Sends an inline [`WRITE`] whose payload bytes live in `buffers`, acquiring request-credit
    /// backpressure before touching guest memory and streaming through [`Sender::send_stream`]
    /// without allocating a multi-MiB payload `Vec` (TASK-661).
    pub(super) fn write_inline(
        &self,
        extent: ExtentId,
        offset: u64,
        data_len: u64,
        buffers: &[VolatileSlice<'_>],
        barriers: WriteBarriers<'_>,
    ) -> BoxFuture<'static, Reply> {
        let (header, root) = Request::write_inline_header(extent, offset, data_len, barriers);
        self.call_stream(header, &[], buffers, &[root], &[], None)
    }

    /// Sends an inline [`BLOCK_COMMIT`] streaming dirty `buffers` after the run-table prefix
    /// without allocating an intermediate payload `Vec`.
    pub(super) fn block_commit_inline(
        &self,
        runs: &[crate::codec::BlockRun],
        data_len: u64,
        buffers: &[VolatileSlice<'_>],
        size: Option<u64>,
        sync: bool,
        uploaded: bool,
        more: bool,
    ) -> BoxFuture<'static, Reply> {
        let (header, run_bytes) =
            Request::block_commit_inline_header(runs, data_len, size, sync, uploaded, more);
        self.call_stream(header, &[&run_bytes], buffers, &[], &[], None)
    }

    /// Sends `header`, `payload`'s parts and `fds`, a request, and returns its reply: once the
    /// protocol's bounds of what is in flight leave room for it, waiting for replies to make it,
    /// but on the thread receiving them (TASK-79.16). `kept` it holds until the daemon answers
    /// ([`Client::request_keeping`]).
    pub(super) fn call(
        &self,
        header: Header,
        payload: &[&[u8]],
        fds: &[std::os::fd::BorrowedFd<'_>],
        kept: Option<Kept>,
    ) -> BoxFuture<'static, Reply> {
        self.call_stream(header, payload, &[], &[], fds, kept)
    }

    /// Sends `header` with `prefix`, volatile `buffers` (streamed after backpressure), `suffix`,
    /// and `fds`.
    fn call_stream(
        &self,
        mut header: Header,
        prefix: &[&[u8]],
        buffers: &[VolatileSlice<'_>],
        suffix: &[&[u8]],
        fds: &[std::os::fd::BorrowedFd<'_>],
        kept: Option<Kept>,
    ) -> BoxFuture<'static, Reply> {
        header.id = self.next.fetch_add(1, Ordering::Relaxed);
        // cladefs: a call for the guest request current says it, first in its payload, which the
        // daemon serves the call with (`crate::codec::guest_request`, TASK-260).
        let guest = cladefs_core::request::current_guest().map(crate::codec::request_bytes);
        let with_guest: Vec<&[u8]>;
        let prefix = match &guest {
            Some(guest) => {
                header.flags |= REQUEST;
                with_guest = std::iter::once(&guest[..]).chain(prefix.iter().copied()).collect();
                &with_guest[..]
            }
            None => prefix,
        };
        let prefix_len: u64 = prefix.iter().map(|part| part.len() as u64).sum();
        let stream_len: u64 = buffers.iter().map(|buf| buf.len() as u64).sum();
        let suffix_len: u64 = suffix.iter().map(|part| part.len() as u64).sum();
        header.len = prefix_len + stream_len + suffix_len;
        let bytes = stream_bytes(&header);
        let (reply, replied) = oneshot::channel();
        {
            let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            while !RECEIVING.get()
                && let Some(full) = waiting.as_mut().filter(|w| !w.has_room(bytes))
            {
                full.for_room += 1;
                waiting = self.room.wait(waiting).unwrap_or_else(|e| e.into_inner());
                // Unless the connection went meanwhile, and what waited with it.
                if let Some(waiting) = waiting.as_mut() {
                    waiting.for_room -= 1;
                }
            }
            match waiting.as_mut() {
                Some(waiting) => waiting.insert(header.id, reply, bytes, kept),
                None => return Box::pin(std::future::ready(Err(Errno::EIO))),
            }
        }
        if let Err(err) = self.sender.send_stream(header, prefix, buffers, suffix, fds) {
            log::error!("sending to the extent daemon: {err}");
            self.send_failed.store(true, Ordering::Release);
            self.answered(header.id);
            return Box::pin(std::future::ready(Err(Errno::EIO)));
        }
        Box::pin(async move { replied.await.unwrap_or(Err(Errno::EIO)) })
    }

    /// Takes the request `id` from those waiting, as it is answered, making room for others: those
    /// waiting for room told, if any are, but no system call made otherwise, as with none, the
    /// reply of every request.
    fn answered(&self, id: u64) -> Option<oneshot::Sender<Reply>> {
        let (answered, told) = {
            let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            let waiting = waiting.as_mut();
            let told = waiting.as_ref().is_some_and(|w| w.for_room > 0);
            (waiting.and_then(|w| w.remove(id)), told)
        };
        if told {
            self.room.notify_all();
        }
        answered
    }

    /// Current installed second stage, if any.
    pub(super) fn stage(&self) -> Option<Arc<WindowStage>> {
        self.stage.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Installs `stage` if no stage is currently set (`EEXIST` otherwise).
    pub(super) fn set_stage(&self, stage: Arc<WindowStage>) -> Result<(), Errno> {
        let mut guard = self.stage.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Err(Errno::EEXIST);
        }
        *guard = Some(stage);
        Ok(())
    }

    /// Clears the installed second stage (used to roll back a rejected `Request::Window`).
    pub(super) fn clear_stage(&self) {
        self.stage.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    /// Receives from the daemon until it closes the connection: makes the stage operations, in
    /// order, and hands replies to their requests. cladefs: it tells the daemon what they cost,
    /// with each acknowledgement, and otherwise once [`STAGE_COUNTS_EVERY`] has passed since it
    /// last did, as it makes them (TASK-91.16).
    fn receive(self: Arc<Self>, mut receiver: Receiver) {
        /// RAII teardown guard so normal loop exit AND any panic inside `Client::receive` (such as
        /// a panicking stage op or callback) always marks the daemon lost, drains `waiting`
        /// (waking all pending fault/request futures), notifies `room`, and shuts down `sender`
        /// without double-panicking on poisoned locks (board 14210). If HVF teardown fails to
        /// unmap a guest range, pins the client socket until process exit so `cladefsd` cannot
        /// recycle arena pages still mapped by the guest (board 16157, review 652 #4076).
        struct ReceiveCleanup(Option<Arc<Client>>);

        impl Drop for ReceiveCleanup {
            fn drop(&mut self) {
                let Some(client) = self.0.take() else { return };
                // The daemon went, unless the VM process closed the connection itself: no request
                // is served, nor the window's faults, from now on, and the VM can't go on. Said
                // before the requests waiting fail, so that what their failures do knows why, as
                // the window's faults do, which wait for the VM process to stop then rather than
                // abort it (TASK-231); and told of then too, so that a VMM stops its VM for it,
                // rather than for what fails, a cell's open as its VM is created among them
                // (TASK-232).
                let mut released = true;
                if !client.closing.load(Ordering::Acquire) && client.refused.get().is_none() {
                    if std::thread::panicking() {
                        log::error!(
                            "the extent daemon client receiver panicked: failing pending requests"
                        );
                    } else {
                        log::error!("the extent daemon went: the cell's requests fail from now on");
                    }
                    if let Some(stage) = client.stage() {
                        released = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            stage.on_daemon_lost()
                        }))
                        // Log the panic below and continue receiver teardown.
                        .unwrap_or_else(|_| {
                            log::error!(
                                "window stage on_daemon_lost panicked during receiver cleanup"
                            );
                            false
                        });
                    }
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        client.lost.happen();
                    }))
                    .is_err()
                    {
                        log::error!("on_daemon_lost listener panicked during receiver cleanup");
                    }
                }
                // The requests waiting fail, as do those made from now on.
                client.window_work.lock().unwrap_or_else(|e| e.into_inner()).take();
                client.waiting.lock().unwrap_or_else(|e| e.into_inner()).take();
                client.room.notify_all();
                if released {
                    // cladefs: and a send under way, waiting for room in the socket, fails too: its
                    // end shut down here, as the daemon's shutting down its own fails no send on macOS
                    // (a BSD's), where it waited for good, a daemon that let the VM process go reading
                    // nothing more (board 13065). On Linux the daemon's shutdown failed it already.
                    client.sender.shutdown();
                } else {
                    log::error!(
                        "cladefs: DAX stage release incomplete during receiver cleanup; pinning \
                         daemon connection until VM exit"
                    );
                    std::mem::forget(client);
                }
            }
        }

        RECEIVING.set(true);
        let cleanup = ReceiveCleanup(Some(Arc::clone(&self)));
        {
            let _waiting = self.waiting.lock().unwrap();
            self.receiver_entered.store(true, Ordering::Release);
            self.room.notify_all();
        }
        // What a reply to MAPPINGS or an atomic STAGE_REMAP holds at most, past a message's most
        // otherwise: up to one mapping (or Mapped+Map pair) per logical block of its window
        // (TASK-79.43, board 11673).
        let mappings = || {
            let size = self.stage().map_or_else(
                || self.pmem_window_bytes.load(Ordering::Relaxed),
                |stage| stage.size(),
            );
            let blocks = cladefs_core::protocol::max_window_mappings_for(
                size,
                cladefs_core::dax::map_unit(),
            );
            let per_block = MAPPING_BYTES.max(2 * size_of::<crate::wire::StageAnewEntry>() as u64);
            blocks * per_block
        };
        let mut told = std::time::Instant::now();
        let mut told_private = told;
        loop {
            let message = match receiver.receive(mappings) {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(err) => {
                    log::error!("receiving from the extent daemon: {err}");
                    break;
                }
            };
            let header = message.header;
            if header.kind == REPLY {
                let reply = match header.status {
                    0 => Ok(message),
                    status => Err(Errno::from_raw(-status)),
                };
                if let Some(waiting) = self.answered(header.id) {
                    // Its waiter gone: nothing to tell.
                    let _ = waiting.send(reply);
                }
                continue;
            }
            // cladefs: as the codec has it, which refuses what the daemon gives no meaning
            // (TASK-160.9).
            let stage = match Told::decode(&header, &message.payload) {
                Ok(Told::Stage(stage)) => stage,
                Ok(Told::Capacity { capacity, ask }) => {
                    {
                        let mut state = self.capacity_state.lock().unwrap();
                        if ask {
                            state.pending_shrink = Some(capacity);
                        } else {
                            state.current = Some(capacity);
                            state.pending_shrink = None;
                        }
                    }
                    match self.capacity.get() {
                        Some(changed) => changed(capacity, ask),
                        // No guest to ask: it refuses.
                        None if ask => {
                            self.capacity_state.lock().unwrap().pending_shrink = None;
                            drop(self.request(&Request::Resized { capacity, took: false }));
                        }
                        None => {}
                    }
                    continue;
                }
                // cladefs: flush the VMM's stage/private counts before raising the guest interrupt
                // (whose answer now comes directly on the guest stream) or answering with no guest
                // (TASK-111.4, board 15014, hotbed review 247).
                Ok(Told::Stats { ask }) => {
                    if let Err(err) = self.tell_counts() {
                        log::warn!("telling the extent daemon the window's counts: {err}");
                    }
                    if !self.stats_asked.get().is_some_and(|asked| asked(ask)) {
                        drop(self.request(&Request::Stats { ask, guest: None }));
                    }
                    continue;
                }
                // cladefs: the guest answered a shrink ask on its stream (board 15014): clear the
                // pending ask in VMM config space and acknowledge synchronously before the daemon
                // replies on the guest stream (hotbed review 247).
                Ok(Told::Resized { id, capacity, took }) => {
                    if capacity != 0 {
                        self.capacity_state.lock().unwrap().answer(capacity, took);
                        if let Some(answered) = self.resized_told.get() {
                            answered(capacity, took);
                        }
                    }
                    let (header, payload) = Made::ResizedAck { id }.encode();
                    if let Err(err) = self.sender.send(header, &payload, &[]) {
                        log::error!("acknowledging resized to the extent daemon: {err}");
                        break;
                    }
                    continue;
                }
                // cladefs: guest stream `PRIVATE` forwarded to the VM process's second stage
                // (board 15014).
                Ok(Told::MakePrivate { id, offset, len }) => {
                    let sent = self.window_work.lock().unwrap().as_ref().is_some_and(|tx| {
                        tx.send(WindowWork::MakePrivate { id, offset, len }).is_ok()
                    });
                    if !sent {
                        let (header, payload) =
                            Made::PrivateAck { id, status: Err(Errno::EINVAL) }.encode();
                        if let Err(err) = self.sender.send(header, &payload, &[]) {
                            log::error!("refusing make_private to the extent daemon: {err}");
                            break;
                        }
                    }
                    continue;
                }
                // cladefs: guest stream `MAP_PREFAULT` hint forwarded to install and
                // hypervisor-prefault the window's pages (board 15014, hotbed review 247).
                Ok(Told::Prefault { offset, len }) => {
                    if let Some(tx) = self.window_work.lock().unwrap().as_ref() {
                        // Prefault is advisory. The receiver may have shut down.
                        let _ = tx.send(WindowWork::Prefault { offset, len });
                    }
                    continue;
                }
                // cladefs: F_DAX + F_DISK commit asking the second stage for its dirty disk units.
                Ok(Told::DiskDirty { id }) => {
                    let sent = self
                        .window_work
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|tx| tx.send(WindowWork::DiskDirty { id }).is_ok());
                    if !sent {
                        let (header, payload) =
                            Made::DiskDirtyAck { id, status: Err(Errno::EINVAL) }.encode();
                        if let Err(err) = self.sender.send(header, &payload, &[]) {
                            log::error!("refusing disk_dirty to the extent daemon: {err}");
                            break;
                        }
                    }
                    continue;
                }
                Ok(Told::Refused { reason }) => {
                    log::error!("the extent daemon refused the connection: {reason}");
                    // Once initialized, keep the first registration.
                    let _ = self.refused.set(reason);
                    break;
                }
                Err(errno) => {
                    log::error!("the extent daemon's message refused ({errno:?}): {header:?}");
                    break;
                }
            };
            let taking = stage.op.taking();
            let start = std::time::Instant::now();
            let made = self.make(stage.op);
            self.stage_counts.count_since(start);
            if let Err(err) = made {
                log::error!("making the extent daemon's change to the window: {err}");
                break;
            }
            let tell = if taking {
                let (header, payload) =
                    Made::Ack { id: stage.id, counts: self.stage_counts() }.encode();
                self.sender.send(header, &payload, &[])
            } else if told.elapsed() >= STAGE_COUNTS_EVERY {
                let sent = self.tell_counts();
                if sent.is_ok() {
                    told_private = std::time::Instant::now();
                }
                sent
            } else {
                continue;
            };
            if let Err(err) = tell {
                log::error!("telling the extent daemon of the window's changes made: {err}");
                break;
            }
            told = std::time::Instant::now();
            // cladefs: private page counts ride on `STAGE_COUNTS` too (TASK-164.10, board 11697):
            // if continuous `taking` acks kept `told` fresh, flush `STAGE_COUNTS` periodically once
            // any private pages or `PRIVATE` requests were recorded.
            if told.duration_since(told_private) >= STAGE_COUNTS_EVERY {
                let private = self.stage_counts.private(self.stage().as_ref());
                if (private[0] | private[3]) != 0
                    && let Err(err) = self.tell_counts()
                {
                    log::error!("telling the extent daemon of the private pages made: {err}");
                    break;
                }
                told_private = told;
            }
        }
        drop(cleanup);
        // Where a test has what the failing requests do come before the rest of the connection's
        // end (TASK-231, TASK-232).
        fail::fail_point!("client::requests_failed");
    }

    /// cladefs: tells the daemon what the stage operations and private-page runs made so far cost,
    /// if any were made ([`STAGE_COUNTS`]).
    pub(super) fn tell_stage_counts(&self) {
        let private = self.stage_counts.private(self.stage().as_ref());
        if self.stage_counts().costs[0] == 0 && (private[0] | private[3]) == 0 {
            return;
        }
        let told = self.tell_counts();
        // A daemon gone counts nothing more.
        if let Err(err) = told
            && !self.lost.happened()
        {
            log::warn!("telling the extent daemon what the window's changes cost: {err}");
        }
    }

    /// cladefs: what the stage operations made so far cost, as [`STAGE_COUNTS`] says it: how many,
    /// the nanoseconds they took, and the changes among them that took access away from pages
    /// installed, by how (`dax::uffd::Taken`); and the runs of pages installed now (TASK-111.5).
    pub(super) fn stage_counts(&self) -> StageCounts {
        let [ops, ns] = self.stage_counts.counts();
        let stage = self.stage();
        let [overwritten, left_out] = stage.as_ref().map_or([0; 2], |stage| stage.taken());
        let installed = stage.as_ref().map_or(0, |stage| stage.installed());
        let private = stage.as_ref().map_or(0, |stage| stage.private_pages());
        let budget = stage.as_ref().map_or(0, |stage| stage.budget() as u64);
        StageCounts { costs: [ops, ns, overwritten, left_out], installed, private, budget }
    }

    /// cladefs: tells the daemon what the window's second stage is now ([`STAGE_COUNTS`]), its
    /// budget and private-page costs among it: the last told, of every thread's, as it is last.
    fn tell_counts(&self) -> std::io::Result<()> {
        let _telling = self.telling.lock().unwrap_or_else(|e| e.into_inner());
        let (header, payload) = Made::Counts {
            stage: self.stage_counts(),
            private: self.stage_counts.private(self.stage().as_ref()),
        }
        .encode();
        self.sender.send(header, &payload, &[])
    }

    /// cladefs: tells the daemon its window's budget as it is now, which another window of its
    /// process coming or going changed (board 10098).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "a window's: Linux's"))]
    pub(super) fn tell_budget(&self) {
        // Closing, it tells nothing more: its socket is shut down (hotbed review 133).
        if self.closing.load(Ordering::Acquire) {
            return;
        }
        // A daemon gone shows nothing more.
        if let Err(err) = self.tell_counts()
            && !self.lost.happened()
        {
            log::warn!("telling the extent daemon the window's budget: {err}");
        }
    }

    /// cladefs: answers the daemon's ask `ask` for stats ([`STATS`]), with the guest's, `guest`, if
    /// any: its stage counts said first ([`STAGE_COUNTS`]), so that the daemon has them as of the
    /// answer, which it receives after them (TASK-111.4).
    pub(super) fn answer_stats(&self, ask: u64, guest: Option<&str>) -> BoxFuture<'static, Reply> {
        if let Err(err) = self.tell_counts() {
            log::warn!("telling the extent daemon the window's counts: {err}");
        }
        self.request(&Request::Stats { ask, guest })
    }

    /// Makes the stage operation `op` to the window at once: a [`StageOp::Remap`] unmaps and
    /// applies its `anew` entries atomically (TASK-91.16, board 11673); cladefs: keeping the
    /// private pages there, or ending them, as it says (doc-26).
    fn make(&self, op: StageOp) -> std::io::Result<()> {
        use cladefs_core::dax::Private;
        let stage = self.stage().ok_or_else(|| std::io::Error::other("no window"))?;
        let private = |keep| if keep { Private::Keep } else { Private::End };
        match op {
            StageOp::Remap { offset, len, keep_private, anew } => {
                stage.remap(offset, len, private(keep_private), &anew)?;
            }
            StageOp::Map { offset, phys, len } => stage.map(offset, phys, len)?,
            StageOp::Unmap { offset, len, keep_private } => {
                stage.unmap(offset, len, private(keep_private))?;
            }
            StageOp::Mapped { offset, len } => stage.window_mapped(offset, len),
        }
        Ok(())
    }
}

/// The requests a client sent that wait for replies, by ID, with their bytes of stream data
/// ([`stream_bytes`]), and those bytes in all.
#[derive(Default)]
struct Waiting {
    /// Each request's: what its reply goes to, its stream bytes, and what it keeps until answered
    /// ([`Client::request_keeping`]), let go as it is taken from here.
    replies: HashMap<u64, (oneshot::Sender<Reply>, u64, Option<Kept>)>,
    stream_bytes: u64,
    /// cladefs: how many requests wait for room ([`Waiting::has_room`]).
    for_room: usize,
}

impl Waiting {
    /// cladefs: whether the protocol's bounds of what is in flight leave room for a request of
    /// `bytes` of stream data (TASK-79.16): any, with none in flight.
    fn has_room(&self, bytes: u64) -> bool {
        self.replies.is_empty()
            || (self.replies.len() < MAX_REQUESTS && self.stream_bytes + bytes <= MAX_STREAM_BYTES)
    }

    fn insert(&mut self, id: u64, reply: oneshot::Sender<Reply>, bytes: u64, kept: Option<Kept>) {
        self.replies.insert(id, (reply, bytes, kept));
        self.stream_bytes += bytes;
    }

    fn remove(&mut self, id: u64) -> Option<oneshot::Sender<Reply>> {
        let (reply, bytes, _kept) = self.replies.remove(&id)?;
        self.stream_bytes -= bytes;
        Some(reply)
    }
}

/// cladefs: the stage operations a VM process made of a window, and the nanoseconds they took, as
/// [`STAGE_COUNTS`] tells them: the receiving thread counts them, which makes them. And the
/// guest's `PRIVATE`s it served (TASK-164.10, doc-26).
#[derive(Default)]
pub(super) struct StageCosts {
    ops: AtomicU64,
    ns: AtomicU64,
    /// The `PRIVATE`s served, and the nanoseconds they took.
    private_requests: AtomicU64,
    private_request_ns: AtomicU64,
}

impl StageCosts {
    /// Counts an operation made since `start`.
    fn count_since(&self, start: std::time::Instant) {
        let ns = start.elapsed().as_nanos() as u64;
        self.ops.fetch_add(1, Ordering::Relaxed);
        self.ns.fetch_add(ns, Ordering::Relaxed);
    }

    fn counts(&self) -> [u64; 2] {
        [self.ops.load(Ordering::Relaxed), self.ns.load(Ordering::Relaxed)]
    }

    /// Counts a `PRIVATE` served from `start` on.
    pub(super) fn private_request_since(&self, start: std::time::Instant) {
        self.private_requests.fetch_add(1, Ordering::Relaxed);
        self.private_request_ns.fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }

    /// The runs of private pages `stage` made, if any, and the `PRIVATE`s served, as
    /// [`STAGE_COUNTS`]'s payload says them.
    pub(super) fn private(&self, stage: Option<&Arc<WindowStage>>) -> PrivateCosts {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let [runs, pages, ns] = stage.map_or([0; 3], |stage| stage.private_costs());
        [runs, pages, ns, load(&self.private_requests), load(&self.private_request_ns)]
    }
}
