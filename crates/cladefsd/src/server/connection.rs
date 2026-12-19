// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Connection lifetime, request admission and replies.

use super::*;

/// Serves the VM process at the other end of `stream`, of `tenant`, until it closes the
/// connection, or exits: then its cell and window go. Returns then: for tests, which serve
/// connections one by one.
#[cfg(test)]
pub(crate) fn serve_connection(stream: std::os::unix::net::UnixStream, tenant: Arc<Tenant>) {
    let _ = start_connection(stream.into(), tenant, Connector::Socket).recv();
}

/// cladefs: a connection of this process's own to the daemon, served as a VM process's is, of
/// `tenant`'s: its end. Under madsim, in memory, a simulated guest's (doc-24, TASK-685.6), as the
/// simulation has no Unix sockets; outside it, an end of an anonymous socket pair, which no other
/// process reaches (no listener, no path), and through which the daemon's descriptors pass as
/// through a VM process's socket: a device of a process embedding the daemon (libcladefs, board
/// 13471, hotbed question 565).
pub(crate) fn connect_in_memory(tenant: Arc<Tenant>) -> std::io::Result<crate::wire::Stream> {
    #[cfg(madsim)]
    let (daemons, ours) = crate::wire::Stream::pair();
    #[cfg(not(madsim))]
    let (daemons, ours) = std::os::unix::net::UnixStream::pair()?;
    drop(start_connection(daemons, tenant, Connector::Socket));
    Ok(ours)
}

/// cladefs: serves the VM process `child` at the other end of `stream` on `daemon`, of its default
/// tenant, as one connecting to its socket is ([`serve_on`]), on the daemon's runtime: an end of a
/// socket pair an embedding process handed a VM process it started (board 13460), the child it has
/// not reaped yet. The socket says the embedding process's own pid (`SO_PEERCRED`, made by it), so
/// the child is named instead, as the process the daemon watches and may kill.
#[cfg(not(madsim))]
pub(crate) fn serve_stream_on(
    daemon: &Arc<Daemon>,
    stream: std::os::unix::net::UnixStream,
    child: libc::pid_t,
) -> Result<(), Errno> {
    drop(start_connection(stream, default_tenant_on(daemon)?, Connector::Child(child)));
    Ok(())
}

/// cladefs: who the VM process at the other end of a connection is, as the daemon learns it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Connector {
    /// As its socket says (`SO_PEERPIDFD`; macOS's `LOCAL_PEERPID`): one that connected.
    Socket,
    /// The child of this process's of the pid, not reaped yet: one handed an end of a socket pair
    /// (`Daemon::serve_vm_process`).
    #[cfg(not(madsim))]
    Child(libc::pid_t),
}

/// Starts serving the VM process at the other end of `stream`, as [`serve_connection`] does, on
/// the daemon's runtime: no thread of its own. What it returns says when it is done.
/// cladefs: one of a tenant past [`MAX_CONNECTIONS`], or past the daemon's most, it closes at once
/// ([`Counted::new`]).
/// cladefs: one coming as the daemon drains it closes at once (TASK-141.4).
pub(super) fn start_connection(
    stream: crate::wire::Stream,
    tenant: Arc<Tenant>,
    connector: Connector,
) -> mpsc::Receiver<()> {
    start_connection_scoped(
        stream,
        tenant,
        connector,
        #[cfg(not(madsim))]
        None,
    )
}

pub(super) fn start_connection_scoped(
    stream: crate::wire::Stream,
    tenant: Arc<Tenant>,
    connector: Connector,
    #[cfg(not(madsim))] scoped: Option<(crate::drain::Doing, tokio::sync::watch::Receiver<bool>)>,
) -> mpsc::Receiver<()> {
    let daemon = Arc::clone(&tenant.daemon);
    let (done, finished) = mpsc::channel();
    #[cfg_attr(madsim, allow(unused_mut))]
    let mut counted = match Counted::new(&tenant) {
        Ok(counted) => counted,
        Err(why) => {
            log::error!(
                "cladefsd: refusing a VM process's connection of tenant {}: {why}",
                tenant.id
            );
            let (header, payload) = crate::codec::Told::Refused { reason: why }.encode();
            crate::wire::try_send_frame(&stream, header, &payload);
            return finished;
        }
    };
    let Some(connected) = daemon.connections_work.begin(&daemon) else {
        log::warn!("cladefsd: refusing a VM process's connection: the daemon drains");
        let (header, payload) =
            crate::codec::Told::Refused { reason: "the daemon drains".to_owned() }.encode();
        crate::wire::try_send_frame(&stream, header, &payload);
        return finished;
    };
    #[cfg(not(madsim))]
    let wire_opening = counted.wire_opening.take();
    #[cfg(not(madsim))]
    let (conn_doing, closing_rx) = match scoped {
        Some((doing, rx)) => (Some(doing), Some(rx)),
        None => (None, None),
    };
    daemon.spawn(async move {
        #[cfg(not(madsim))]
        let _conn_doing = conn_doing;
        let _counted = counted;
        let _connected = connected;
        #[cfg(not(madsim))]
        run_connection(stream, tenant, connector, wire_opening, closing_rx).await;
        #[cfg(madsim)]
        run_connection(stream, tenant, connector).await;
        drop((_connected, _counted));
        #[cfg(not(madsim))]
        drop(_conn_doing);
        // Its waiter gone: nothing to tell.
        let _ = done.send(());
    });
    finished
}

/// How many VM processes are connected to `daemon`.
pub(crate) fn connections_on(daemon: &Daemon) -> usize {
    daemon.connections_work.count()
}

/// How many VM processes are connected to the process's default daemon.
#[cfg(all(test, not(madsim)))]
pub(crate) fn connections() -> usize {
    connections_on(Daemon::process())
}

/// Receives the VM process's messages, serving its requests ([`receive`]), until it is gone; then,
/// once its requests are done, lets its cell go.
pub(super) async fn run_connection(
    stream: crate::wire::Stream,
    tenant: Arc<Tenant>,
    connector: Connector,
    #[cfg(not(madsim))] wire_opening: Option<crate::embedded::WireOpeningGuard>,
    #[cfg(not(madsim))] closing_rx: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let daemon = Arc::clone(&tenant.daemon);
    let sender = match stream.try_clone().and_then(|clone| {
        clone.set_nonblocking(true)?;
        // cladefs: what it queues held in its tenant's bytes in flight too (TASK-149.35).
        AsyncSender::counting(clone, tenant.in_flight().clone())
    }) {
        Ok(sender) => Arc::new(sender),
        // cladefs: a VM process gone as it connected, which macOS says making its sender (board
        // 13065): nothing to serve.
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionAborted => {
            log::info!("cladefsd: a VM process went as it connected: {err}");
            return;
        }
        Err(err) => {
            log::error!("cladefsd: cloning a connection: {err}");
            return;
        }
    };
    // cladefs: one the daemon could not let go of, once it stopped answering, it refuses
    // (TASK-79.9).
    let peer = match Peer::connected(&daemon, &stream, connector, sender, tenant.id) {
        Ok(peer) => peer,
        Err(err) => {
            log::error!("cladefsd: refusing a VM process's connection: {err}");
            return;
        }
    };
    let (alive, gone_for_good) = tokio::sync::oneshot::channel::<std::convert::Infallible>();
    let alive = Arc::new(alive);
    let connection = Arc::new_cyclic(|this| Connection {
        this: this.clone(),
        tenant,
        peer: peer.clone(),
        #[cfg(not(madsim))]
        wire_opening: Mutex::new(wire_opening),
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
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        next_vmm_ack: AtomicU64::new(1),
        frozen: AtomicBool::new(false),
        read_only: AtomicBool::new(false),
        transfer: OnceLock::new(),
        block_image: Mutex::new(None),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        guest_stream: Mutex::default(),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        streaming: Arc::default(),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        stream_admitted: Arc::default(),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        streams_pending: Arc::default(),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        prefaulting: Arc::default(),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        stream_window: OnceLock::new(),
        #[cfg(all(target_os = "linux", not(madsim)))]
        stream_windows: OnceLock::new(),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        stream_disk: AtomicBool::new(false),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        stream_disk_size: AtomicU64::new(0),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        notified_disk_size: AtomicU64::new(0),
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        disk_resizing: tokio::sync::Mutex::new(()),
        #[cfg(all(target_os = "macos", not(madsim)))]
        dax_disk: tokio::sync::Mutex::new(None),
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
        alive,
    });
    match AsyncReceiver::new(stream) {
        Ok(receiver) => {
            let (gone, mut went) = tokio::sync::oneshot::channel();
            daemon.spawn(receive(connection.clone(), receiver, gone));
            #[cfg(not(madsim))]
            let scoped_closing = async {
                match closing_rx {
                    Some(mut rx) => {
                        // Only explicit `close_and_drain` (`true`) closes live connections;
                        // dropping `VmSocketGuard` alone stops accepting new connections without
                        // disconnecting established ones.
                        if rx.wait_for(|c| *c).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            #[cfg(madsim)]
            let scoped_closing = std::future::pending::<()>();
            // cladefs: its process gone, so is it, whoever it left the socket's end to, as a child,
            // which would hold its cell open for good (TASK-79.101). And as the daemon drains,
            // its VM told so, as at the daemon's exit, and its cell closed as a connection going
            // closes it (TASK-141.4).
            let ended = tokio::select! {
                biased;
                ended = &mut went => ended,
                exited = peer.exited() => {
                    match exited {
                        Ok(()) => peer.sender.shutdown(),
                        Err(err) => log::error!("cladefsd: waiting for a VM process to exit: {err}"),
                    }
                    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                    connection.stop_guest_stream();
                    connection.end_receiving();
                    went.await
                }
                () = scoped_closing => {
                    // `VmSocketGuard::close_and_drain` runs only after `Export::stop` and
                    // `drop(export)` have already cleanly unmounted, flushed, and stopped the
                    // export helper (or on failed startup). Shut down immediately without the
                    // daemon-drain unmap handshake; `Peer::gone(connection.reaches_pages())`
                    // below still waits for any mapped peer to exit before freeing memory.
                    connection.closing.store(true, Ordering::Release);
                    peer.sender.shutdown();
                    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                    connection.stop_guest_stream();
                    connection.end_receiving();
                    went.await
                }
                () = crate::drain::closing_connections(&daemon) => {
                    // Stop admitting new requests so no new mappings race with unmapping the
                    // window, then give a responsive peer (such as a long-lived host program using
                    // `libsqlite_cladefs_ext.so`) a moment to unmap and ACK before shutting down
                    // the socket so `Peer::gone` does not SIGKILL it (board 16949).
                    connection.closing.store(true, Ordering::Release);
                    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                    connection.stop_guest_stream();
                    let mut went_result = None;
                    let has_window_or_pages = connection.window.with(Mutex::lock).is_some()
                        || connection.reaches_pages();
                    if !peer.let_go.load(Ordering::Acquire) && has_window_or_pages {
                        let unmap_peer = async {
                            loop {
                                let drained = connection.drained.listen();
                                if connection.requests.with(Mutex::lock).is_done() {
                                    break;
                                }
                                drained.await;
                            }
                            if let Some(open_cell) = connection.cell()
                                && !open_cell.is_halted()
                                && connection.reaches_pages()
                            {
                                let mapped_size = connection
                                    .window
                                    .with(Mutex::lock)
                                    .as_ref()
                                    .filter(|window| window.maps_pages())
                                    .map(DaxWindow::size);
                                if let Some(size) = mapped_size
                                    && let Err(err) = open_cell.unmap(0, size)
                                {
                                    log::warn!(
                                        "cladefsd: draining: unmapping a connection's window: \
                                         {err:?}"
                                    );
                                }
                                peer.acks.made_taking().await;
                            }
                        };
                        tokio::select! {
                            biased;
                            ended = &mut went => {
                                went_result = Some(ended);
                            }
                            exited = peer.exited() => {
                                if let Err(err) = exited {
                                    log::error!("cladefsd: waiting for a VM process to exit: {err}");
                                }
                            }
                            timed = tokio::time::timeout(DRAIN_UNMAP, unmap_peer) => {
                                if timed.is_err() {
                                    log::warn!(
                                        "cladefsd: draining: peer did not acknowledge window unmap \
                                         within {DRAIN_UNMAP:?}"
                                    );
                                }
                            }
                        }
                    }
                    peer.sender.shutdown();
                    connection.end_receiving();
                    match went_result {
                        Some(ended) => ended,
                        None => went.await,
                    }
                }
            };
            // cladefs: its guest's streams shut down first, so that none of their requests cut short
            // as the connection ends is answered, its guest sending it again once it connects
            // again (board 14663); then its receiving over however it ended, which what waits for
            // room for a request hears.
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            connection.stop_guest_stream();
            connection.end_receiving();
            // Dropped unsent if receiving failed. cladefs: a VM process past the protocol's
            // bounds the daemon lets go of (TASK-79.16).
            if ended == Ok(Ended::Broke) {
                peer.let_go(format_args!("kept more in flight than the protocol allows"));
            }
        }
        Err(err) => log::error!("cladefsd: receiving from a VM process: {err}"),
    }
    // cladefs: its guest's stream no longer accepted, nor read: the requests it took are served
    // still, and counted in its requests below (board 14663).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    connection.stop_guest_stream();
    // The VM process is gone, and its mappings of the window with it: nothing waits for it.
    // cladefs: one the daemon let go, or that still reaches pages, once it has exited (TASK-79.9,
    // TASK-79.100).
    connection.closing.store(true, Ordering::Release);
    peer.gone(connection.reaches_pages()).await;
    connection.peer_gone.store(true, Ordering::Release);
    peer.acks.close();
    // A resize waiting for its guest's answer, which none will give, stops waiting, and holds the
    // connection no more (TASK-79.34).
    connection.shrinking.stop();
    connection.privates.close();
    connection.resized_acks.close();
    connection.disk_dirty_acks.close();
    // Unblock any deferred `FAULT`/`READ`/prefault tasks waiting on `page_ins` and drop queued
    // non-mutating requests whose replies would go to a dead VM, while preserving already-received
    // mutating requests (`WRITE`, `FREE`, `COMMIT`; board 18707). Drop outside `requests` lock
    // because `Charge::drop` re-acquires `requests`.
    connection.page_ins.close();
    drop(connection.drop_dead_vm_queued_work());
    // Its remaining mutating requests received are served still, as they were before it went.
    loop {
        let drained = connection.drained.listen();
        if connection.requests.with(Mutex::lock).is_done() {
            break;
        }
        drained.await;
    }
    // Detach any attached F_DISK block device from the memory backend (Linux) or DAX disk state
    // (macOS) before closing the cell so no `OpenCell` reference lingers when `release_cell` hands
    // the cell over for live migration or connection teardown closes it.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    if connection.is_disk() {
        connection.detach_disk().await;
    }
    // Drain and detach any daemon-managed `BlockImage` (`BLOCK_ATTACH`) before closing the cell so
    // every acknowledged async commit lands and no `OpenCell` reference lingers in `BlockDevice`.
    connection.close_block_image().await;
    // What it committed is durable before another connection may open its cell.
    let behind = connection.behind.with(Mutex::lock).take();
    if let Some((stop, behind)) = behind {
        drop(stop);
        // Panicked: the panic halted its cell as it went through the cell's locks (crate::halt),
        // whose next opener has it as of its last commit.
        let _ = behind.await;
    }
    // cladefs: and in the bucket, as the daemon drains, the open segment's commits too, which a
    // cell closed leaves for the next to open it to upload (TASK-141.4). An `Fsync::Wal` cell in a
    // `DrainMode::Wal` drain (board 17273) skips waiting for S3 upload: its local commits are
    // durable in `cell_dir`, fenced by its head's `Record::wal`, and drained on restart; an
    // `Fsync::Ordered` cell's are fenced by nothing and upload now (board 17370).
    if crate::drain::draining(&daemon)
        && let (Some(_), Some(open_cell)) = (connection.hold(), connection.cell())
        // An ephemeral cell keeps nothing in the bucket: no uploader, nothing to upload.
        && !open_cell.is_ephemeral()
        && !open_cell.wal_drains()
        && let Err(errno) = cells::uploaded(open_cell).await
    {
        log::error!("cladefsd: uploading a cell's last commits as the daemon drains: {errno}");
        // Its commits left with nothing fencing them: a `DrainMode::Wal` drain fails (board
        // 17370). (A `DrainMode::Bucket` drain's failing so is board 17395's.)
        if daemon.host.local().wal_draining() {
            daemon.host.local().record_wal_drain_failure(format!(
                "uploading cell {}'s last commits as the daemon drains: {errno}",
                open_cell.cell()
            ));
        }
    }
    finish_connection(connection).await;
    // Its cell goes, with its window and open extents, before another connection may open it:
    // once nothing holds the connection any more, as a request's job, its receiving task, or the
    // control API's work through it may still, whose last to let go closes its cell and then
    // lets its path go (TASK-54, TASK-79.34).
    let _ = gone_for_good.await;
    peer.forget();
}

/// Requests awaiting an acknowledgement from the VM process, closed when receiving ends.
pub(super) struct Waiters<T> {
    replies: SharedLock<Mutex<Option<HashMap<u64, tokio::sync::oneshot::Sender<T>>>>>,
}

impl<T> Waiters<T> {
    pub(super) fn new(name: &'static str) -> Self {
        Self { replies: SharedLock::new(name, Mutex::new(Some(HashMap::new()))) }
    }

    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(super) fn insert(&self, id: u64, tx: tokio::sync::oneshot::Sender<T>) -> Result<(), Errno> {
        self.replies.with(Mutex::lock).as_mut().ok_or(Errno::EIO)?.insert(id, tx);
        Ok(())
    }

    /// Dropping a sender without a reply cancels the request.
    fn finish(&self, id: u64, result: impl FnOnce() -> Option<T>) {
        if let Some(reply) = self.replies.with(Mutex::lock).as_mut().and_then(|map| map.remove(&id))
        {
            if let Some(value) = result() {
                // A closed channel means the receiver has gone.
                let _ = reply.send(value);
            } else {
                drop(reply);
            }
        }
    }

    fn close(&self) {
        self.replies.with(Mutex::lock).take();
    }
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
struct Pending<'a, T> {
    waiters: &'a Waiters<T>,
    id: u64,
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
impl<T> Drop for Pending<'_, T> {
    fn drop(&mut self) {
        self.waiters.finish(self.id, || None);
    }
}

/// How a connection's receiving ended ([`receive`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// Its VM process closed it, or receiving failed.
    Closed,
    /// cladefs: its VM process kept more in flight than the protocol allows (TASK-79.16).
    Broke,
}

/// Receives `connection`'s messages from `receiver` until its VM process is gone, and says how
/// (`gone`). A request it may serve at once ([`Connection::admit`]) it serves on the thread that
/// received it, out of the runtime's ([`local_cell::upload::blocking`]), while a task of its own
/// receives on: no thread is woken between a request's arrival and its serving, but the next
/// receiver, meanwhile (TASK-41).
pub(super) fn receive(
    connection: Arc<Connection>,
    mut receiver: AsyncReceiver,
    gone: tokio::sync::oneshot::Sender<Ended>,
) -> futures::future::BoxFuture<'static, ()> {
    Box::pin(async move {
        let mut ended = Ended::Closed;
        loop {
            match receiver.receive(|header| connection.clone().within_bounds(*header)).await {
                // cladefs: what the stage operations cost, counted before what waits for them goes
                // on (TASK-91.16). What says so malformed, nothing replies to: it is dropped, as
                // what isn't said (TASK-160.9).
                Ok(Some((mut message, _)))
                    if [ACK, STAGE_COUNTS, PRIVATE_ACK, RESIZED_ACK, DISK_DIRTY_ACK]
                        .contains(&message.header.kind) =>
                {
                    match Made::decode(&message) {
                        Ok(Made::Ack { id, counts }) => {
                            connection.report.stage_counted(counts);
                            // cladefs: of an operation never sent, which would have every one
                            // sent after taken for made, its pages freed while it may map them
                            // and the watchdog never finding it silent: a breach (board 8463).
                            if let Err(sent) = connection.peer.acks.acked(id) {
                                connection.peer.let_go(format_args!(
                                    "acknowledged stage operation {id}, the last sent it {sent}"
                                ));
                                break;
                            }
                        }
                        Ok(Made::Counts { stage, private }) => {
                            connection.report.stage_counted(stage);
                            connection.report.private_counted(private);
                        }
                        Ok(Made::PrivateAck { id, status }) => {
                            connection.privates.finish(id, || Some(status))
                        }
                        Ok(Made::ResizedAck { id }) => {
                            connection.resized_acks.finish(id, || Some(()))
                        }
                        Ok(Made::DiskDirtyAck { id, status }) => {
                            let file = message.fds.pop();
                            connection.disk_dirty_acks.finish(id, || {
                                Some(
                                    status
                                        .map(|units| (units, file))
                                        .map_err(DiskDirtyError::Retryable),
                                )
                            });
                        }
                        Err(errno) => {
                            if should_log_refusal(&connection.tenant.daemon.malformed_messages) {
                                log::warn!(
                                    "cladefsd: a VM process's malformed {}, dropped ({errno:?}): \
                                     {:?}",
                                    match message.header.kind {
                                        ACK => "ACK",
                                        STAGE_COUNTS => "STAGE_COUNTS",
                                        PRIVATE_ACK => "PRIVATE_ACK",
                                        RESIZED_ACK => "RESIZED_ACK",
                                        _ => "DISK_DIRTY_ACK",
                                    },
                                    message.header,
                                );
                            }
                            // A malformed `DISK_DIRTY_ACK` (such as a positive unit count missing
                            // its transfer fd) must never silently leave the commit's oneshot
                            // waiter holding the disk mutex forever: fail the matching waiter
                            // immediately and let the broken VM process go (board 16156,
                            // review 620 #3917).
                            if message.header.kind == DISK_DIRTY_ACK {
                                connection.disk_dirty_acks.finish(message.header.id, || {
                                    Some(Err(DiskDirtyError::Fatal(errno)))
                                });
                                connection.peer.let_go(format_args!(
                                    "sent malformed DISK_DIRTY_ACK (id {}, {errno:?})",
                                    message.header.id,
                                ));
                                break;
                            }
                            if message.header.kind == PRIVATE_ACK {
                                connection.privates.finish(message.header.id, || Some(Err(errno)));
                            }
                            if message.header.kind == RESIZED_ACK {
                                connection.resized_acks.finish(message.header.id, || None);
                            }
                        }
                    }
                }
                Ok(Some((message, charge))) => {
                    if message.header.kind == BLOCK_COMMIT
                        && connection.try_serve_block_commit_fast(&message)
                    {
                        drop(charge);
                        continue;
                    }
                    let Some(work) = connection.admit(Work::Message(message, charge)) else {
                        continue;
                    };
                    connection.daemon().spawn(receive(connection.clone(), receiver, gone));
                    // The task does nothing more: its receiving goes on in another. Inline under
                    // madsim, which has one thread (`host_fs::blocking_async`, doc-24 step 11).
                    host_fs::blocking_async(move || connection.serve_in_turn(work)).await;
                    return;
                }
                Ok(None) => break,
                Err(err) => {
                    log::error!("cladefsd: receiving from a VM process: {err}");
                    if err.kind() == std::io::ErrorKind::QuotaExceeded {
                        ended = Ended::Broke;
                    }
                    break;
                }
            }
        }
        // Let go of first, as its going waits for the last to (TASK-79.34).
        drop(connection);
        // Its waiter gone: nothing to tell.
        let _ = gone.send(ended);
    })
}

impl Connection {
    /// cladefs: whether its VM process, should it live on, reaches pages still: those its window
    /// has mapped, or those of an operation taking access away it left unacknowledged
    /// (TASK-79.100).
    pub(super) fn reaches_pages(&self) -> bool {
        // cladefs: a halted cell's window, which a panic may have left half changed, isn't looked
        // at: it may, as far as anyone knows (TASK-153.16).
        if self.cell().is_some_and(|open_cell| open_cell.is_halted()) {
            return true;
        }
        let window = self.window.with(Mutex::lock);
        self.peer.acks.unacknowledged() || window.as_ref().is_some_and(DaxWindow::maps_pages)
    }
}

/// Lets the cell of `connection`, whose VM process is gone and whose requests are done, go: once
/// what it committed is durable, if it writes it.
pub(super) async fn finish_connection(connection: Arc<Connection>) {
    if let (Some(_), Some(open_cell)) = (connection.hold(), connection.cell()) {
        // cladefs: its disk work off the runtime's threads (doc-24, step 9).
        if let Err(err) = local_cell::upload::blocking(|| open_cell.flush()).await {
            log::error!("cladefsd: making a cell's last commits durable: {err:?}");
        }
    }
    // cladefs: the trace of its guest's reads, if it keeps one, its requests done (TASK-702.1).
    if let Some(trace) = connection.reads.get() {
        let (file, text) = (trace.file().to_owned(), trace.text());
        // cladefs: outside the simulation: a diagnostic, as the stats file is, not the host's disk
        // its cells are kept on.
        let failed = match crate::run::off_the_runtime(move || std::fs::write(&file, text)).await {
            Ok(Ok(())) => None,
            Ok(Err(err)) => Some(err.to_string()),
            Err(panicked) => Some(panicked),
        };
        if let Some(err) = failed {
            log::warn!("cladefsd: writing the read trace {}: {err}", trace.file().display());
        }
    }
    connection.peer.sender.shutdown();
    drop(connection);
}

/// A connection's requests: those waiting, and how many run (TASK-34); cladefs: how many wait for
/// what they are served on, deferred, their turns over (TASK-92.20), and the bytes of stream data
/// of those received whose replies are not queued yet ([`Answer`], TASK-79.16).
#[derive(Default)]
pub(super) struct Requests {
    pub(super) waiting: std::collections::VecDeque<Work>,
    pub(super) running: usize,
    pub(super) deferred: usize,
    pub(super) stream_bytes: u64,
    /// cladefs: whether its guest's streams stopped, after which none of their requests is
    /// admitted, so that none reaches the cell once the connection drains (board 14663).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(super) streams_stopped: bool,
}

impl Requests {
    /// Whether none waits, runs or is deferred.
    pub(super) fn is_done(&self) -> bool {
        self.running == 0 && self.deferred == 0 && self.waiting.is_empty()
    }

    /// How many were received and not answered.
    pub(super) fn in_flight(&self) -> usize {
        self.running + self.deferred + self.waiting.len()
    }
}

/// A request a connection serves in its turns: a message its socket received, with what the daemon
/// holds for it; or, cladefs, a guest's request its stream received (board 14663).
pub(super) enum Work {
    Message(Message, Charge),
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    Stream(stream::Received),
}

impl Work {
    /// Whether this request mutates cell or bucket state and must still be served after
    /// `peer.gone()` confirms the VM process exited (board 18707, review 1511 #6408).
    fn is_mutating(
        &self,
        #[cfg_attr(madsim, allow(unused_variables))] connection: &Connection,
    ) -> bool {
        match self {
            Work::Message(message, _) => Request::header_might_mutate(&message.header),
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            Work::Stream(received) => received.is_mutating(connection.is_disk()),
        }
    }
}

/// cladefs: what the daemon holds for a request, as its connection's room and its tenant's bytes in
/// flight count it ([`Connection::within_bounds`]): counted no more once dropped, however the
/// request goes: answered ([`Answer`]), refused, or never read whole, its connection lost
/// partway through its payload, which made no request to answer (TASK-548).
pub(super) struct Charge {
    pub(super) connection: Weak<Connection>,
    pub(super) tenant: Arc<Tenant>,
    pub(super) bytes: u64,
    /// cladefs: a `MAPPINGS`'s turn, the connection's one, until its reply is queued (TASK-546).
    pub(super) _mappings: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Charge {
    /// Of nothing: a request that holds nothing besides its header.
    pub(super) fn none(connection: &Connection) -> Self {
        Self {
            connection: connection.this.clone(),
            tenant: connection.tenant.clone(),
            bytes: 0,
            _mappings: None,
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        // Its connection's room, while it is there to count it.
        if let Some(connection) = self.connection.upgrade() {
            connection.requests.with(Mutex::lock).stream_bytes -= self.bytes;
        }
        self.tenant.in_flight().sub(self.bytes);
    }
}

/// A connection's turn at serving a request ([`Connection::serve_in_turn`]), which ends, the
/// request served or its serving panicking, with the connection's next ([`Connection::next_turn`]).
/// cladefs: or, its request deferred, its serving waiting for what it is served on, which the
/// connection's next is served beside, ends as it is answered at last (TASK-92.20).
pub(super) struct Turn {
    pub(super) connection: Option<Arc<Connection>>,
    pub(super) deferred: bool,
}

impl Turn {
    pub(super) fn new(connection: Arc<Connection>) -> Self {
        Self { connection: Some(connection), deferred: false }
    }

    pub(super) fn connection(&self) -> &Arc<Connection> {
        self.connection.as_ref().expect("a turn holds its connection until it ends")
    }

    /// cladefs: defers its request, which waits for what it is served on (TASK-92.20): the
    /// connection's next request waiting, if any, is served in its place, and it is counted in
    /// flight until the turn ends.
    pub(super) fn defer(&mut self) {
        let connection = self.connection().clone();
        connection.requests.with(Mutex::lock).deferred += 1;
        connection.next_turn();
        self.deferred = true;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let Some(connection) = self.connection.take() else { return };
        match self.deferred {
            false => connection.next_turn(),
            true => connection.answered_deferred(),
        }
    }
}

/// A request's answer, which it is owed until sent ([`Answer::send`]): its reply, or its error.
/// cladefs: its bytes of stream data counted in its connection's requests until its reply is
/// queued, and not after, as its VM process's credit counts it then ([`Peer::credit`]), rather than
/// both for a while, which held a VM process keeping to the protocol's bounds past them
/// (TASK-79.16); and, its serving panicking, it answers `EIO` as it is dropped, rather than leave
/// its VM process waiting for good, those bytes counted for good; and halts its cell, which the
/// panic went through: past the cell's locks, which halt it themselves (`crate::halt`,
/// TASK-153.16). cladefs: and the request's span, which ends as it is answered, before its reply is
/// sent (`super::otel`, TASK-258).
pub(super) struct Answer {
    pub(super) connection: Arc<Connection>,
    pub(super) request: Header,
    pub(super) started: std::time::Instant,
    pub(super) sent: bool,
    pub(super) span: trace::Span,
    /// cladefs: what the daemon holds for the request, counted until its reply is queued.
    pub(super) charge: Option<Charge>,
}

/// Returns whether the next refusal warning should be logged: the first 1,000 events and every
/// power of two thereafter, matching DAX fault refusal rate limiting (board 14754). Uses a
/// saturating atomic update so the stored counter pins at `u64::MAX` instead of wrapping back to 0
/// (review 388 #2349).
pub(crate) fn should_log_refusal(counter: &AtomicU64) -> bool {
    let prev = counter
        .try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |v| Some(v.saturating_add(1)),
        )
        .expect("update closure always returns Some");
    let count = prev.saturating_add(1);
    count <= 1000 || count.is_power_of_two()
}

impl Answer {
    /// The answer owed to `request`, which `connection` received, a call for the guest request
    /// `guest`, if any.
    pub(super) fn new(
        connection: &Arc<Connection>,
        request: Header,
        guest: Option<&cladefs_core::request::RequestId>,
        charge: Option<Charge>,
    ) -> Self {
        let started = std::time::Instant::now();
        let cell = connection.cell().map(|open_cell| open_cell.cell());
        let span = crate::otel::request_span(&request, cell, guest);
        Self { connection: connection.clone(), request, started, sent: false, span, charge }
    }

    /// The header of its reply, before what the reply says.
    pub(super) fn reply_header(&self) -> Header {
        Header::new(REPLY, self.request.id)
    }

    /// Replies with `reply`, `payload` and `fds`, if `result` says the request succeeded, or its
    /// error.
    pub(super) fn send(
        mut self,
        result: Result<(), Errno>,
        reply: Header,
        payload: Vec<u8>,
        fds: Vec<std::os::fd::BorrowedFd<'_>>,
    ) {
        self.reply(result, reply, payload, fds);
    }

    pub(super) fn reply(
        &mut self,
        result: Result<(), Errno>,
        mut reply: Header,
        mut payload: Vec<u8>,
        mut fds: Vec<std::os::fd::BorrowedFd<'_>>,
    ) {
        self.sent = true;
        let header = self.request;
        if let Err(errno) = result {
            // A full cell: which request found it so, and how full: of its extents' bytes, or
            // of the host's disk, which it may fill far from its capacity (TASK-79.105). cladefs:
            // not its tenant's disk at its limit, which says so itself (TASK-94).
            let tenant_full = self.connection.tenant.disk().is_some_and(|disk| disk.is_full());
            if errno == Errno::ENOSPC
                && !tenant_full
                && let Some(open_cell) = self.connection.cell()
                && should_log_refusal(&self.connection.tenant.daemon.enospc_refusals)
            {
                let used = open_cell.info().map(|info| (info.used, info.capacity));
                let disk = open_cell.disk_bytes();
                log::warn!(
                    "cladefsd: request {} (flags {:#x}, body {:#x?}) found the cell full: \
                     used and capacity {used:?}, {disk} bytes of the host's disk",
                    header.kind,
                    header.flags,
                    header.body
                );
            }
            // A request the cell refuses as malformed is the guest's mistake: which it was.
            if errno == Errno::EINVAL
                && should_log_refusal(&self.connection.tenant.daemon.einval_refusals)
            {
                log::warn!(
                    "cladefsd: request {} refused with EINVAL: flags {:#x}, body {:#x?}",
                    header.kind,
                    header.flags,
                    header.body
                );
            }
            reply.status = -errno.raw();
            payload.clear();
            fds.clear();
            self.span.set(crate::otel::ERRNO, errno.raw() as i64);
            self.span.fail(errno);
        }
        // Counted before its reply, which its VM process may then count on.
        crate::metrics::served(header.kind, self.started.elapsed(), reply.status != 0);
        // End the span before replying so it is ready to export.
        drop(std::mem::replace(&mut self.span, trace::Span::none()));
        // cladefs: and its tenant's, which its reply's bytes are counted in as they're queued.
        drop(self.charge.take());
        if let Err(err) = self.connection.peer.sender.send(reply, payload, &fds) {
            log::warn!("cladefsd: replying to a VM process: {err}");
            // Shut the connection down so a VM process whose reply failed to queue (e.g.
            // `EMFILE` cloning reply fds) observes EOF rather than hanging forever (board 15394).
            self.connection.peer.sender.shutdown();
        }
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(open_cell) = self.connection.cell()
        {
            let kind = self.request.kind;
            open_cell.halt(|| format!("a panic serving request {kind}"));
        }
        if !self.sent {
            let reply = self.reply_header();
            self.reply(Err(Errno::EIO), reply, Vec::new(), Vec::new());
        }
    }
}

/// cladefs: says what `request` asks for on `span`, its span: the bytes it reads, writes or maps,
/// and the extents it frees or maps (TASK-258).
pub(super) fn traced(span: &trace::Span, request: &Request<'_>) {
    if !span.is_on() {
        return;
    }
    let (bytes, extents) = match request {
        Request::Read { len, .. } => (Some(*len), None),
        Request::Write { data: Data::Inline(data), .. } => (Some(data.len() as u64), None),
        Request::Write { data: Data::Transfer { len, .. }, .. } => (Some(*len), None),
        Request::Map { mappings, .. } => {
            // Each within a window, as decoding has them: summed so that no count of them wraps
            // (board 2776).
            let bytes = mappings.iter().fold(0u64, |sum, mapping| sum.saturating_add(mapping.len));
            (Some(bytes), Some(mappings.len() as u64))
        }
        Request::Unmap { len, .. } => (Some(*len), None),
        Request::Free { rest, .. } => (None, Some(1 + rest.len() as u64)),
        Request::Commit { commit, .. } => {
            span.set(trace::LEVEL, commit.level());
            (None, None)
        }
        Request::Open { path, .. } => {
            span.set_with(trace::STORE, || path.display().to_string());
            (None, None)
        }
        _ => (None, None),
    };
    if let Some(bytes) = bytes {
        span.set_count(trace::BYTES, bytes);
    }
    if let Some(extents) = extents {
        span.set_count(trace::EXTENTS, extents);
    }
}

/// cladefs: serves a request admitted, in `turn`, as `serving` serves it, a future, which answers
/// it (TASK-92.20): on this thread until it first waits, in its turn; then on the [`Pool`], polled
/// there as it is woken, deferred meanwhile ([`Turn::defer`]). So a request waiting for what it is
/// served on, as a fault for the pager's fetch from object storage, holds neither a thread nor one
/// of the connection's [`WORKERS`], which its next requests are served by. It is polled where
/// blocking is allowed, a pool's thread or one out of the runtime's (`receive`), the runtime's
/// timers and tasks at hand.
pub(super) fn serve_future(
    turn: Turn,
    serving: impl std::future::Future<Output = ()> + Send + 'static,
) {
    #[cfg(not(madsim))]
    let daemon = Arc::clone(turn.connection().daemon());
    let turn = Arc::new(Mutex::new(Some(turn)));
    let answered = turn.clone();
    let future = async move {
        serving.await;
        let ended = answered.lock().unwrap().take();
        drop(ended);
    };
    // cladefs: under madsim, polled here first, in its turn, as on the pool; then, if it waits, a
    // task of the simulated host's, which polls it again at once: its wakers the simulation's, no
    // pool's to be found from wherever they fire (doc-24).
    #[cfg(madsim)]
    {
        struct MayBlock<F>(std::pin::Pin<Box<F>>);
        impl<F: std::future::Future> std::future::Future for MayBlock<F> {
            type Output = F::Output;
            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Self::Output> {
                // sync host_fs: marks this poll allowed to block, as the pool's threads are below;
                // not a disk call itself (board 10824).
                host_fs::may_block(|| self.0.as_mut().poll(cx))
            }
        }
        let mut future = MayBlock(Box::pin(future));
        let waker = futures::task::noop_waker();
        let mut context = std::task::Context::from_waker(&waker);
        if std::pin::Pin::new(&mut future).poll(&mut context).is_pending() {
            drop(tokio::spawn(future));
        }
    }
    #[cfg(not(madsim))]
    {
        let poll = move |daemon: &Daemon, runnable: async_task::Runnable| {
            let _io = daemon.runtime().enter();
            // cladefs: runs on `Pool` (dedicated blocking threads, not tokio's workers), entering
            // `daemon.runtime()` only for timers and spawns (board 10824).
            // sync host_fs: marks the pool's dedicated thread allowed to block; not a disk call.
            host_fs::may_block(|| runnable.run());
        };
        let scheduled = Arc::clone(&daemon);
        let (runnable, task) = async_task::spawn(future, move |runnable| {
            let running = Arc::clone(&scheduled);
            scheduled.pool().run(Box::new(move || poll(&running, runnable)));
        });
        task.detach();
        poll(&daemon, runnable);
    }
    // Unless answered already.
    if let Some(turn) = turn.lock().unwrap().as_mut() {
        turn.defer();
    }
}

impl Drop for Connection {
    /// Its cell goes, then its window, as they did before (TASK-79.34), and only then its hold of
    /// its cell's path, which those waiting to open it may then (TASK-54): all it has open is
    /// closed by then. Then what says it is gone. cladefs: in a task of its own, its cell let go
    /// awaited, closed if this was its last (`open_cell::release`): whatever drops the connection
    /// last, a request, its receiving or the control API, closes no cell in its drop, which blocks
    /// (doc-24, step 9). Should the daemon's work through it, a fork's or a sync's, have the cell
    /// still, the cell is closing (`cell_table::Open::Closing`), which the next writer waits for,
    /// told as it closes (`cells::Closed`, board 8237).
    ///
    /// A lock a panic poisoned is taken all the same: what it guards is whole, each changed at
    /// once, and what it holds must go, in this order, whatever panicked.
    fn drop(&mut self) {
        // Drop any DAX-window disk (`BlockDevice` -> `OpenCellDevice` -> `Arc<OpenCell>`) before
        // taking `self.open_cell` so `Arc::into_inner(open_cell)` sees the last strong reference.
        #[cfg(all(target_os = "macos", not(madsim)))]
        drop(self.dax_disk.get_mut().take());
        let open_cell = self.open_cell.take();
        let read_only_cell = self.read_only_cell.take();
        let disk_version = self.disk_version.take();
        let window = self.window.get_mut().get_mut().unwrap_or_else(PoisonError::into_inner).take();
        let phase = self.phase.get_mut().get_mut().unwrap_or_else(PoisonError::into_inner);
        let phase = std::mem::replace(phase, Phase::Unopened);
        let alive = Arc::clone(&self.alive);
        let tenant = Arc::clone(&self.tenant);
        // Its cell, opened under its hold, says as it closes, which the table waits for
        // (`cell_table::SaysClosed`, board 14748).
        let closing = open_cell.and_then(|open_cell| {
            let cell = Arc::into_inner(open_cell)?;
            cell.mark_closing();
            Some(cell)
        });
        let closing_ro = read_only_cell.and_then(Arc::into_inner);
        drop(self.tenant.daemon.spawn(async move {
            if let Some(cell) = closing {
                cell.close().await;
            }
            if let Some(cell) = closing_ro {
                cell.close().await;
            }
            drop(window);
            if let Some(owner) = disk_version {
                // Last release can evict and punch the reader's entire slab arena.
                if let Err(err) = crate::run::off_the_runtime(move || drop(owner)).await {
                    log::error!("cladefsd: releasing disk version: {err}");
                }
            }
            drop(phase);
            drop(tenant);
            drop(alive);
        }));
    }
}

impl Connection {
    /// Runs `work` behind its cell, a task on the daemon's runtime, until it is told to stop: the
    /// sender of the receiver it is given dropped.
    pub(super) fn start_behind<F: std::future::Future<Output = ()> + Send + 'static>(
        &self,
        work: impl FnOnce(tokio::sync::oneshot::Receiver<()>) -> F,
    ) {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = self.daemon().spawn(work(stopped));
        *self.behind.with(Mutex::lock) = Some((stop, task));
    }

    /// cladefs: admits a message of `header`, before its payload is read, as the protocol's bounds
    /// allow what its VM process keeps in flight (TASK-79.16): its requests not answered
    /// ([`MAX_REQUESTS`]), and their stream data ([`MAX_STREAM_BYTES`]), with what the connection
    /// has queued for the VM process, within its credit ([`Peer::credit`]). Counted in, a
    /// request's, until its reply is queued ([`Answer`]). Past them, `QuotaExceeded`: the VM
    /// process broke the protocol, and is let go, rather than held without end in the daemon's
    /// memory. cladefs: and its stream data in the bytes in flight its tenant's connections share,
    /// waiting, before its payload is read, until what they hold leaves enough for it (TASK-149.35,
    /// [`super::memory::InFlight`]).
    pub(super) async fn within_bounds(self: Arc<Self>, header: Header) -> std::io::Result<Charge> {
        // cladefs: no payload past what its kind holds, refused at its header, before any byte of
        // it is held or reserved (board 8459, TASK-581): none for a kind no request is of.
        let most = codec::most_payload(&header);
        if header.len > most {
            let what = format!(
                "a payload of {} bytes on a {}, of {most} at most",
                header.len, header.kind
            );
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, what));
        }
        // cladefs: nor what its stage operations cost, which it says unasked (TASK-91.16).
        if [ACK, STAGE_COUNTS, PRIVATE_ACK, RESIZED_ACK, DISK_DIRTY_ACK].contains(&header.kind) {
            return Ok(Charge::none(&self));
        }
        // cladefs: one `MAPPINGS` at a time, the next waiting for the last's reply, as the credit
        // holds one reply of mappings (TASK-546): asked for at once, each of a window's most is
        // past the credit with another. `WINDOW` also takes this turn so a pipelined `MAPPINGS`
        // cannot be admitted with a 0-byte charge before `WINDOW` installs `peer.mappings`
        // (board 5392). `F_DISK` `MAPPINGS` carries no mappings payload and may await
        // `DISK_DIRTY_ACK` on this receiver, so `F_DISK` skips this semaphore to prevent a
        // concurrent `WINDOW` from blocking the receiver (review 460 #2924).
        let mappings = match header.kind {
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            MAPPINGS | WINDOW if self.is_disk() => None,
            MAPPINGS | WINDOW => Some(self.mappings_turn().await?),
            _ => None,
        };
        let bytes = self.held_for(&header);
        {
            let requests = self.requests.with(Mutex::lock);
            let in_flight = requests.in_flight().saturating_sub(self.stream_requests());
            let held = requests.stream_bytes + bytes + self.peer.sender.queued();
            if in_flight >= MAX_REQUESTS || held > self.peer.credit() {
                let what = format!("{} requests, and {held} bytes, in flight", in_flight + 1);
                return Err(std::io::Error::new(std::io::ErrorKind::QuotaExceeded, what));
            }
        }
        // Admitted one at a time, as its messages are received, so nothing came in meanwhile.
        if bytes > 0 {
            self.take_in_flight(bytes).await?;
        }
        self.requests.with(Mutex::lock).stream_bytes += bytes;
        let (connection, tenant) = (self.this.clone(), self.tenant.clone());
        Ok(Charge { connection, tenant, bytes, _mappings: mappings })
    }

    /// cladefs: the connection's turn at a `MAPPINGS`, once the last one's reply is queued; or
    /// fails, the connection ending meanwhile ([`Connection::end_receiving`]).
    pub(super) async fn mappings_turn(&self) -> std::io::Result<tokio::sync::OwnedSemaphorePermit> {
        let ending = self.ending.listen();
        if !self.ended.load(Ordering::Acquire) {
            tokio::select! {
                biased;
                () = ending => {}
                turn = self.asking_mappings.clone().acquire_owned() => {
                    return Ok(turn.expect("a connection's MAPPINGS turns are never closed"));
                }
            }
        }
        let what = "the connection ended waiting for its turn at MAPPINGS";
        Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, what))
    }

    /// cladefs: what the daemon holds for a request of `header`: its stream data
    /// ([`stream_bytes`]); and a `MAPPINGS`'s reply, which holds as many mappings as its window
    /// may (TASK-546), each counted as it is admitted, not once it is made, when it would be held
    /// whatever.
    pub(super) fn held_for(&self, header: &Header) -> u64 {
        match header.kind {
            // `F_DISK` `MAPPINGS` always returns an empty payload; charging `peer.mappings` here
            // would needlessly block `receive()` on `tenant.in_flight` while a disk stream
            // `COMMIT` awaits `DISK_DIRTY_ACK` (hotbed review 270 finding 1491).
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            MAPPINGS if self.is_disk() => stream_bytes(header),
            MAPPINGS => stream_bytes(header) + self.peer.mappings.load(Ordering::Acquire),
            _ => stream_bytes(header),
        }
    }

    /// cladefs: holds `bytes` of its tenant's bytes in flight once they leave enough room
    /// ([`super::memory::InFlight::take`]); or fails, the connection ending meanwhile, its VM
    /// process gone or the daemon draining, as a receive waiting for room ends with it
    /// (TASK-548).
    pub(super) async fn take_in_flight(&self, bytes: u64) -> std::io::Result<()> {
        let ending = self.ending.listen();
        if !self.ended.load(Ordering::Acquire) {
            tokio::select! {
                biased;
                () = ending => {}
                () = self.tenant.in_flight().take(bytes) => return Ok(()),
            }
        }
        let what = "the connection ended waiting for its tenant's bytes in flight";
        Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, what))
    }

    /// cladefs: its guest's streams' requests in flight, which its VM process's own bound leaves
    /// out (board 14663): none where it has no streams.
    pub(super) fn stream_requests(&self) -> usize {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        return self.stream_admitted.load(Ordering::Relaxed);
        #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
        0
    }

    /// cladefs: ends its receiving: one waiting for room in its tenant's bytes in flight fails
    /// ([`Connection::take_in_flight`]), as its VM process went or the daemon drains.
    pub(super) fn end_receiving(&self) {
        self.ended.store(true, Ordering::Release);
        self.ending.notify(usize::MAX);
        self.privates.close();
        self.resized_acks.close();
        self.disk_dirty_acks.close();
    }

    /// cladefs: forwards a guest stream `PRIVATE` request for a cell's own DAX window to the VM
    /// process ([`Told::MakePrivate`]) and awaits its [`Made::PrivateAck`] (board 15014).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(crate) async fn request_make_private(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let id = self.next_vmm_ack.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.privates.insert(id, tx)?;
        let _pending = Pending { waiters: &self.privates, id };
        let (header, payload) = Told::MakePrivate { id, offset, len }.encode();
        if let Err(err) = self.peer.sender.send(header, payload, &[]) {
            log::warn!("cladefsd: asking a VM process to make pages private: {err}");
            return Err(Errno::EIO);
        }
        rx.await.unwrap_or(Err(Errno::EIO))
    }

    /// cladefs: pushes a guest stream `RESIZED` answer to the VM process ([`Told::Resized`]) and
    /// awaits [`Made::ResizedAck`] so its virtio configuration space clears the pending ask before
    /// `shrinking` settles or the guest stream reply returns (board 15014, hotbed review 247).
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    pub(crate) async fn request_resized(&self, capacity: u64, took: bool) -> Result<(), Errno> {
        let id = self.next_vmm_ack.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.resized_acks.insert(id, tx)?;
        let _pending = Pending { waiters: &self.resized_acks, id };
        let (header, payload) = Told::Resized { id, capacity, took }.encode();
        if let Err(err) = self.peer.sender.send(header, payload, &[]) {
            log::warn!("cladefsd: telling a VM process its resize answer: {err}");
            return Err(Errno::EIO);
        }
        rx.await.map_err(|_| Errno::EIO)
    }

    /// cladefs: asks the VM process's second stage to re-arm dirty private disk units read-only
    /// and snapshot their bytes into a temp file (`Told::DiskDirty` / `Made::DiskDirtyAck`).
    #[cfg(all(target_os = "macos", not(madsim)))]
    pub(crate) async fn request_disk_dirty(
        &self,
    ) -> Result<(u64, Option<OwnedFd>), DiskDirtyError> {
        let id = self.next_vmm_ack.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.disk_dirty_acks.insert(id, tx).map_err(DiskDirtyError::Fatal)?;
        let _pending = Pending { waiters: &self.disk_dirty_acks, id };
        let (header, payload) = Told::DiskDirty { id }.encode();
        if let Err(err) = self.peer.sender.send(header, payload, &[]) {
            log::warn!("cladefsd: asking a VM process for dirty disk pages: {err}");
            return Err(DiskDirtyError::Fatal(Errno::EIO));
        }
        rx.await.unwrap_or(Err(DiskDirtyError::Fatal(Errno::EIO)))
    }

    /// Removes non-mutating requests queued in `self.requests.waiting` after `peer.gone()`,
    /// returning them so the caller drops their `Charge`/`Owed` guards outside the `requests`
    /// mutex (board 18707).
    fn drop_dead_vm_queued_work(&self) -> Vec<Work> {
        let mut requests = self.requests.with(Mutex::lock);
        let mut kept = std::collections::VecDeque::with_capacity(requests.waiting.len());
        let mut dropped = Vec::new();
        while let Some(work) = requests.waiting.pop_front() {
            if work.is_mutating(self) {
                kept.push_back(work);
            } else {
                dropped.push(work);
            }
        }
        requests.waiting = kept;
        dropped
    }

    #[cfg(test)]
    pub(crate) fn waiting_len(&self) -> usize {
        self.requests.with(Mutex::lock).waiting.len()
    }

    #[cfg(test)]
    pub(crate) fn is_dead_vm_pruned(&self) -> bool {
        self.peer_gone.load(Ordering::Acquire)
            && self.requests.with(Mutex::lock).waiting.iter().all(|w| w.is_mutating(self))
    }

    /// `message`, a request, with what the daemon holds for it counted, to serve now, unless
    /// [`WORKERS`] of the connection's run, when it waits for one of them to be done, which serves
    /// it then ([`Connection::serve_in_turn`]).
    pub(super) fn admit(&self, work: Work) -> Option<Work> {
        let mut requests = self.requests.with(Mutex::lock);
        if self.closing.load(Ordering::Acquire) {
            drop(requests);
            drop(work);
            return None;
        }
        // cladefs: a stream's request read as its streams stopped, answered with nothing written
        // as it drops, outside the lock (board 14663).
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        if requests.streams_stopped && matches!(work, Work::Stream(_)) {
            drop(requests);
            drop(work);
            return None;
        }
        if requests.running == WORKERS {
            requests.waiting.push_back(work);
            return None;
        }
        requests.running += 1;
        Some(work)
    }

    /// Serves `work`, admitted ([`Connection::admit`]): a message
    /// ([`Connection::serve_message_in_turn`]) or, cladefs, a guest's request its stream received
    /// (board 14663).
    pub(super) fn serve_in_turn(self: Arc<Self>, work: Work) {
        match work {
            Work::Message(message, charge) => self.serve_message_in_turn(message, charge),
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            Work::Stream(received) => self.serve_stream_in_turn(received),
        }
    }

    /// Serves `message`, admitted ([`Connection::admit`]); then the next waiting, if any, on the
    /// [`Pool`], in turn with every other connection's: whether serving it returned or panicked,
    /// which would otherwise leave it counted running for good (TASK-79.1). cladefs: a fault, and a
    /// writer's opening, are futures, deferred as they wait ([`serve_future`]): for the pager
    /// (TASK-92.20), and for a connection going to let the cell go, or a restore's version
    /// (TASK-92.5). A request its kind gives no meaning ([`Request::decode`]), or naming a cell
    /// its tenant's VM processes don't ([`Connection::authorize`]), is refused, whatever it is, in
    /// one place (TASK-160.9).
    pub(super) fn serve_message_in_turn(self: Arc<Self>, message: Message, charge: Charge) {
        // cladefs: served with the guest request it is a call for current, if any, as its futures
        // are polled too, wherever: what its log records and its span name (`crate::request`,
        // TASK-260).
        let guest = match codec::guest_request(&message) {
            Ok((Some(guest), _)) => Some(cladefs_core::request::RequestId {
                guest,
                open_cell: self.named.get().cloned(),
            }),
            // Refused as it is decoded, if it says one it doesn't hold.
            Ok((None, _)) | Err(_) => None,
        };
        let answer = Answer::new(&self, message.header, guest.as_ref(), Some(charge));
        let turn = Turn::new(self.clone());
        // cladefs: the request's span the parent of what serving it does (TASK-258).
        let parent = answer.span.parent();
        // cladefs: every request a future, served as one (TASK-685.3): one that waits for nothing
        // is answered in its first poll, here, in its turn, as it was served before; one that
        // waits, as a commit for its upload or a fault for its pages, is deferred (`serve_future`).
        let serving = self.serve_message(message, answer);
        serve_future(turn, cladefs_core::request::within(guest, parent.around(serving)));
    }

    /// cladefs: serves the request `message` is, as `answer` owes (TASK-685.3): refused if its
    /// cell halted, or it is malformed, or names a cell its tenant doesn't hold.
    pub(super) async fn serve_message(self: Arc<Self>, message: Message, answer: Answer) {
        let refuse = |answer: Answer, errno| {
            let reply = answer.reply_header();
            answer.send(Err(errno), reply, Vec::new(), Vec::new())
        };
        if self.peer_gone.load(Ordering::Acquire) && !Request::header_might_mutate(&message.header)
        {
            return refuse(answer, Errno::EIO);
        }
        // cladefs: a cell a panic went through serves nothing more, of whatever the panic left half
        // done (`crate::halt`, TASK-153.16): `EIO`; nor one whose tenant's or cell's keys the
        // daemon forgot, `EACCES` (TASK-411.7).
        if let Some(errno) = self
            .cell()
            .and_then(|open_cell| open_cell.halted())
            .or_else(|| self.read_only_cell.get().and_then(|ro| ro.halted()))
        {
            return refuse(answer, errno);
        }
        let request = Request::decode(&message).and_then(|request| {
            if self.peer_gone.load(Ordering::Acquire) && !request.is_mutating() {
                return Err(Errno::EIO);
            }
            match &request {
                // Disk versions have their own grant set, checked before pinning in open().
                Request::Open { opening: codec::Opening::DiskVersion(_), .. } => {}
                Request::Open { path, opening: codec::Opening::ReadOnlySqlite, .. } => {
                    self.named(path).map(drop)?;
                }
                #[cfg(not(madsim))]
                Request::Open { path, opening: codec::Opening::Existing, .. }
                    if self.tenant.policy.pinned_version.is_some() =>
                {
                    self.named(path).map(drop)?;
                }
                _ => {
                    request.paths().try_for_each(|path| self.authorize(path))?;
                }
            }
            Ok(request)
        });
        if let Ok(request) = &request {
            traced(&answer.span, request);
        }
        match request {
            Err(Errno::EPROTONOSUPPORT) => refuse_version(&message.header, answer),
            Err(errno) => refuse(answer, errno),
            Ok(Request::Fault(fault)) => self.clone().fault(fault, answer).await,
            #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
            Ok(Request::GuestStream {
                ordered_only,
                frozen,
                token,
                window,
                disk,
                no_restore,
                dax_window_size,
                listener,
            }) => match listener.0.try_clone_to_owned() {
                Ok(listener) => {
                    let stream = stream::Started {
                        ordered_only,
                        frozen,
                        token,
                        window,
                        disk,
                        no_restore,
                        dax_window_size,
                    };
                    self.serve_guest_stream(stream, listener, answer).await
                }
                Err(err) => {
                    log::warn!("cladefsd: keeping a guest stream's listener: {err}");
                    refuse(answer, Errno::EMFILE)
                }
            },
            #[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
            Ok(Request::GuestStream { .. }) => refuse(answer, Errno::ENOTSUP),
            // cladefs: boxed, as an opening's future holds all a cell's opening awaits, some 22 KB,
            // which every request's future, commits' and writes' too, would hold and be copied
            // with, onto the heap in `serve_future`: some 15% of the daemon's CPU under pgbench
            // (TASK-707).
            Ok(Request::Open { path, opening, build }) => {
                let build = build.to_owned();
                Box::pin(self.clone().serve_open(path, opening, build, answer)).await
            }
            Ok(request) => self.serve(&request, answer).await,
        }
    }

    /// Serves the next request waiting, if any, on the [`Pool`], the last having been served; or,
    /// with none, counts one fewer running.
    pub(super) fn next_turn(self: Arc<Self>) {
        loop {
            let mut requests = self.requests.with(Mutex::lock);
            if let Some(next) = requests.waiting.pop_front() {
                drop(requests);
                // What answers it if no thread is had to serve it: a message `EAGAIN`; a stream's
                // request is answered with nothing written as it drops with what would have served
                // it.
                let refused = match &next {
                    Work::Message(message, _) => Some(message.header),
                    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
                    Work::Stream(_) => None,
                };
                let connection = self.clone();
                // Its charge, refused, dropped with what would have served it.
                if self.daemon().pool().run(Box::new(move || connection.serve_in_turn(next))) {
                    return;
                }
                if let Some(header) = refused {
                    let answer = Answer::new(&self, header, None, None);
                    let reply = answer.reply_header();
                    answer.send(Err(Errno::EAGAIN), reply, Vec::new(), Vec::new());
                }
                continue;
            }
            requests.running -= 1;
            let drained = requests.is_done().then(|| self.drained.clone());
            drop(requests);
            // Release the connection before waking the waiter (TASK-54).
            drop(self);
            if let Some(drained) = drained {
                drained.notify(usize::MAX);
            }
            return;
        }
    }

    /// cladefs: counts a request deferred ([`Turn::defer`]) answered.
    pub(super) fn answered_deferred(self: Arc<Self>) {
        let mut requests = self.requests.with(Mutex::lock);
        requests.deferred -= 1;
        let drained = requests.is_done().then(|| self.drained.clone());
        drop(requests);
        // Told once this holds the connection no more, as at the end of a turn.
        drop(self);
        if let Some(drained) = drained {
            drained.notify(usize::MAX);
        }
    }

    /// Whether it may name the cell at `path`: as [`Connection::named`] has it when a managed
    /// [`DiskPool`] is active or its view is scoped to cells (a VM socket's for a cell or a
    /// version, which names no directories); otherwise (standalone unit tests), by directory
    /// containment (`self.tenant.holds`).
    pub(super) fn authorize(&self, path: &Path) -> Result<(), Errno> {
        if self.daemon().disk_pool().is_some() || self.tenant.is_cell_scoped() {
            self.named(path).map(drop)
        } else {
            self.tenant.holds(path)
        }
    }

    pub(super) fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    /// Serves `request`, and replies, as `answer` owes.
    pub(super) async fn serve(&self, request: &Request<'_>, answer: Answer) {
        let mut reply = answer.reply_header();
        let mut payload = Vec::new();
        let handled = self.handle(request, &mut reply, &mut payload);
        let result = answer.span.around(handled).await;
        answer.send(result, reply, payload, Vec::new());
    }
}
