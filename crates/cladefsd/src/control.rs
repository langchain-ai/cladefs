// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's control API (TASK-43.3): gRPC over a Unix socket, for the host's VM manager, which
//! launches the VMMs. Its calls and their errors are `proto/cladefs/cladefsd/v1/cladefsd.proto`'s.
//!
//! The cell operations it serves are futures ([`super::cells`], TASK-43.6): their waits, for
//! uploads, guests' answers, and cells to be let go, hold no thread, and their cells' I/O runs on
//! the runtime's blocking threads, so that many calls waiting, syncs while object storage is slow,
//! keep no other call waiting.

use crate::Daemon;
use crate::cells;
use crate::disk;
use crate::grants::Grants;
use crate::grpc::Served;
use crate::memory;
use crate::storage;
use bucket_cell::Bucket as _;
use bucket_cell::cell::Kind;
use cladefs_core::Errno;
use proto::cladefsd_client::CladefsdClient;
use proto::cladefsd_server::{Cladefsd, CladefsdServer};
use proto::*;
use std::path::PathBuf;
// The real channels' sockets' (`unix_channel`, `channel`, `connect`), which madsim's has none of.
#[cfg(not(madsim))]
use std::path::Path;
use std::sync::Arc;
use tonic::codegen::http;
use tonic::{Code, Request, Response, Status};

/// The API's messages and services, generated from its .proto.
#[allow(missing_docs)]
pub mod proto {
    pub use cladefs_proto::cladefsd_v1::*;
}

/// cladefs: what a gRPC service names itself by: tonic's trait, or, under madsim, its tonic's
/// (doc-24, TASK-685.13).
#[cfg(not(madsim))]
use tonic::server::NamedService;
#[cfg(madsim)]
use tonic::transport::NamedService;

/// The metadata entry of a failed call's status holding the errno it failed with, a decimal
/// number.
pub const ERRNO: &str = "cladefs-errno";

/// How many threads the calls' cells' I/O runs on at most: what waits holds none of them, so that
/// many calls waiting, for uploads or guests, leave them to the others' I/O.
pub const BLOCKING_THREADS: usize = 32;

/// cladefs: the most bytes an answer of the API is, encoded, as its .proto says (board 8581): the
/// daemon refuses to send a larger one ([`bounded`]), and its clients, this module's and the Go
/// one's, take one of this size, where gRPC's default, 4 MiB, failed `GetStats` at some hundreds
/// of VMs at the most (each VM process some 2 KiB of it, 40 KiB with a guest saying near the most
/// it may, as `GetStats` says). 64 MiB is some 30,000 VMs at what a guest says today, 1,600 at the
/// most each may say; past it, `GetStats` leaves out what its caller chooses. The client holds an
/// answer whole, once.
pub const MAX_MESSAGE_BYTES: usize = 64 << 20;

/// Serves the control API for the process's default daemon ([`serve_control_on`]).
#[cfg(not(madsim))]
pub fn serve_control(
    listener: std::os::unix::net::UnixListener,
    tenants: impl Into<PathBuf>,
) -> std::io::Result<()> {
    serve_control_on(Daemon::process(), listener, tenants)
}

/// Serves the control API for `daemon` on `listener` synchronously, blocking on `daemon`'s
/// consolidated runtime.
#[cfg(not(madsim))]
pub(super) fn serve_control_on(
    daemon: &Arc<Daemon>,
    listener: std::os::unix::net::UnixListener,
    tenants: impl Into<PathBuf>,
) -> std::io::Result<()> {
    // Count direct `Daemon::serve_control` listeners in `control_listener_work` through listener
    // destruction so `daemon.drain(...)` never returns while the socket is still bound (review 931
    // #5396).
    let Some((guard, listener)) = daemon.control_listener_work.begin_with(daemon, listener) else {
        return Ok(());
    };
    struct GuardedListener {
        listener: Option<std::os::unix::net::UnixListener>,
        _guard: crate::drain::Doing,
    }
    let mut guarded = GuardedListener { listener: Some(listener), _guard: guard };
    guarded.listener.as_ref().unwrap().set_nonblocking(true)?;
    let listener = guarded.listener.take().unwrap();
    // cladefs: outside the simulation: blocking entry point for synchronous callers and tests.
    // `serve_control_async` owns `listener` and drops it before returning, so `guarded._guard`
    // drops strictly AFTER the listener closes.
    let res = daemon.block_on(serve_control_async(Arc::clone(daemon), listener, tenants.into()));
    drop(guarded);
    res
}

/// Broadcast cancellation signal that wakes and closes every detached tonic control connection
/// task when `serve_control_with` stops (board 16769, review 931 #5392).
#[cfg(not(madsim))]
struct ControlForceClose {
    closed: std::sync::atomic::AtomicBool,
    event: event_listener::Event,
}

#[cfg(not(madsim))]
impl ControlForceClose {
    fn new() -> Self {
        Self {
            closed: std::sync::atomic::AtomicBool::new(false),
            event: event_listener::Event::new(),
        }
    }

    fn trigger(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::Release);
        self.event.notify(usize::MAX);
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    fn poll_closed(
        &self,
        slot: &mut Option<event_listener::EventListener>,
        cx: &mut std::task::Context<'_>,
    ) -> bool {
        if self.is_closed() {
            *slot = None;
            return true;
        }
        loop {
            let listener = slot.get_or_insert_with(|| self.event.listen());
            if self.is_closed() {
                *slot = None;
                return true;
            }
            match std::future::Future::poll(std::pin::Pin::new(listener), cx) {
                std::task::Poll::Pending => return false,
                std::task::Poll::Ready(()) => {
                    *slot = None;
                    if self.is_closed() {
                        return true;
                    }
                }
            }
        }
    }
}

#[cfg(not(madsim))]
struct ForceCloseOnDrop(Arc<ControlForceClose>);

#[cfg(not(madsim))]
impl Drop for ForceCloseOnDrop {
    fn drop(&mut self) {
        self.0.trigger();
    }
}

/// Wraps an accepted control-API `UnixStream` so tonic's per-connection task closes its socket and
/// drops its cloned `Routes` (`Arc<Daemon>`) as soon as `control_shutdown` stops the control
/// server, keeping `daemon.control_listener_work` non-zero until the OS descriptor drops
/// (review 931 #5392).
#[cfg(not(madsim))]
struct ShutdownUnixStream {
    /// Underlying socket; declared BEFORE `_conn` so Rust closes the fd before releasing
    /// `daemon.control_listener_work`.
    inner: Option<tokio::net::UnixStream>,
    connect_info: <tokio::net::UnixStream as tonic::transport::server::Connected>::ConnectInfo,
    close: Arc<ControlForceClose>,
    close_listener: Option<event_listener::EventListener>,
    _conn: crate::drain::Doing,
}

#[cfg(not(madsim))]
impl ShutdownUnixStream {
    fn new(
        io: tokio::net::UnixStream,
        close: Arc<ControlForceClose>,
        conn: crate::drain::Doing,
    ) -> Self {
        use tonic::transport::server::Connected as _;
        let connect_info = io.connect_info();
        Self { inner: Some(io), connect_info, close, close_listener: None, _conn: conn }
    }

    fn aborted() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "control API listener shutting down",
        )
    }

    fn close_if_triggered(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        if self.close.poll_closed(&mut self.close_listener, cx) {
            self.inner = None;
            true
        } else {
            false
        }
    }
}

#[cfg(not(madsim))]
impl tonic::transport::server::Connected for ShutdownUnixStream {
    type ConnectInfo = <tokio::net::UnixStream as tonic::transport::server::Connected>::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.connect_info.clone()
    }
}

#[cfg(not(madsim))]
impl tokio::io::AsyncRead for ShutdownUnixStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        match std::pin::Pin::new(inner).poll_read(cx, buf) {
            std::task::Poll::Pending if self.close_if_triggered(cx) => {
                std::task::Poll::Ready(Err(Self::aborted()))
            }
            other => other,
        }
    }
}

#[cfg(not(madsim))]
impl tokio::io::AsyncWrite for ShutdownUnixStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        match std::pin::Pin::new(inner).poll_write(cx, buf) {
            std::task::Poll::Pending if self.close_if_triggered(cx) => {
                std::task::Poll::Ready(Err(Self::aborted()))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        match std::pin::Pin::new(inner).poll_flush(cx) {
            std::task::Poll::Pending if self.close_if_triggered(cx) => {
                std::task::Poll::Ready(Err(Self::aborted()))
            }
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Ok(()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Ok(()));
        };
        match std::pin::Pin::new(inner).poll_shutdown(cx) {
            std::task::Poll::Pending if self.close_if_triggered(cx) => {
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.as_ref().is_some_and(tokio::io::AsyncWrite::is_write_vectored)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.close.is_closed() {
            self.inner = None;
            return std::task::Poll::Ready(Err(Self::aborted()));
        }
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(Err(Self::aborted()));
        };
        match std::pin::Pin::new(inner).poll_write_vectored(cx, bufs) {
            std::task::Poll::Pending if self.close_if_triggered(cx) => {
                std::task::Poll::Ready(Err(Self::aborted()))
            }
            other => other,
        }
    }
}

/// Serves the control API for `daemon` to the callers that connect to `listener`, until accepting
/// fails for good, whose error it returns; the sockets of the tenants it grants go in the
/// directory `tenants`. Runs on `daemon`'s consolidated runtime (no separate Tokio runtime; Wave
/// 4C.5, board 10774).
#[cfg(not(madsim))]
pub(super) async fn serve_control_async(
    daemon: Arc<Daemon>,
    listener: std::os::unix::net::UnixListener,
    tenants: PathBuf,
) -> std::io::Result<()> {
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(
        tokio::net::UnixListener::from_std(listener)?,
    );
    serve_control_with(daemon, incoming, tenants).await
}

/// cladefs: serves the control API for `daemon`, as [`serve_control_async`] does, to the
/// connections `incoming` accepts: through `crate::run::accepting`, an accept failing as the host
/// may get over tried again after a pause, logged once (board 9760), where tonic passed each
/// over at once, a busy loop holding one of the runtime's threads while the descriptors stayed
/// short; one of the listener's own ends it, returned. Its services are [`routes`]'.
#[cfg(not(madsim))]
pub(super) async fn serve_control_with(
    daemon: Arc<Daemon>,
    incoming: impl futures::Stream<Item = std::io::Result<tokio::net::UnixStream>>
    + Unpin
    + Send
    + 'static,
    tenants: PathBuf,
) -> std::io::Result<()> {
    use futures::StreamExt as _;
    crate::rewind_faults::install();
    let shutdown_daemon = Arc::clone(&daemon);
    let routes = routes(daemon, tenants).await;
    let failed = Arc::new(std::sync::OnceLock::new());
    let force_close = Arc::new(ControlForceClose::new());
    let _force_close_guard = ForceCloseOnDrop(Arc::clone(&force_close));
    let conn_daemon = Arc::clone(&shutdown_daemon);
    let conn_close = Arc::clone(&force_close);
    let incoming =
        crate::run::accepting("a control API caller's", incoming, failed.clone()).map(move |res| {
            res.map(|io| {
                ShutdownUnixStream::new(
                    io,
                    Arc::clone(&conn_close),
                    conn_daemon.control_listener_work.track(),
                )
            })
        });
    let shutdown = async {
        let mut rx = shutdown_daemon.control_shutdown.subscribe();
        let _ = rx.wait_for(|&stop| stop).await;
    };
    let server =
        tonic::transport::Server::builder().add_routes(routes).serve_with_incoming(incoming);
    // Cancel the tonic server once `control_shutdown` fires (which happens only after
    // `stop_serving()` reported `NOT_SERVING` and `calls_work` reached 0), dropping `incoming`
    // (closing the `UnixListener`) and triggering `force_close` so every already-accepted HTTP/2
    // connection (including open `Health/Watch` streams) closes its socket and drops its cloned
    // `Routes`/`Arc<Daemon>` immediately (board 16769, review 928 #5385, review 931 #5392).
    let result = tokio::select! {
        biased;
        () = shutdown => Ok(()),
        served = server => crate::run::accepted_until("the control API's listener", served, failed),
    };
    force_close.trigger();
    result
}

/// cladefs: the control API's services for `daemon`, the sockets of the tenants it grants in the
/// directory `tenants`: Cladefsd, tonic's health service, its status reported as the daemon
/// serves VM processes or stops, and the Mount service of the daemon's FUSE mount of cells, if it
/// has one ([`crate::mount`], TASK-475.2), whose calls, without a mount, fail `UNIMPLEMENTED`:
/// saying why, of a daemon that can mount none (built without `mount`, or not on Linux).
/// Each call counted and refused as the daemon drains. What cladefsd serves on its control socket
/// ([`serve_control_with`]), and an embedder on an endpoint of its own (libcladefs, board 13471).
#[cfg(not(madsim))]
pub(crate) async fn routes(daemon: Arc<Daemon>, tenants: PathBuf) -> tonic::service::Routes {
    let control = Control {
        daemon: Arc::clone(&daemon),
        grants: Arc::new(Grants::new(Arc::clone(&daemon), tenants)),
    };
    let (reporter, health) = tonic_health::server::health_reporter();
    // Its first status reported before it serves: the reporter starts with the server's, "",
    // SERVING, which a check served before a task of its own reported otherwise saw.
    let mut serving = daemon.serving.subscribe();
    let mut now = *serving.borrow_and_update();
    report_health(&daemon, &reporter, now).await;
    let reporting = Arc::downgrade(&daemon);
    tokio::spawn(async move {
        // cladefs: its panic aborts the daemon, as a service thread's does (board 8501): the
        // health service would say what it last said for ever, the drain waiting for it.
        let _supervised = local_cell::shared::Awaited::new(HEALTH_REPORTER);
        loop {
            // cladefs: a test's reporter gone once it reported SERVING, as no panic but its
            // runtime's going leaves it, which a drain bounds (board 8503). Guarding outside
            // the macro reads `now` even when `failpoints` is off (boards 10218, 10489).
            if now {
                fail::fail_point!("cladefsd::health_reporter_gone", |_| ());
            }
            if serving.changed().await.is_err() {
                return;
            }
            now = *serving.borrow_and_update();
            // Weak ref breaks the self-referential cycle with `daemon.serving` so dropping an
            // embedded daemon + routes releases the daemon and lets this task exit (review 503
            // #3190).
            let Some(reporting) = reporting.upgrade() else {
                return;
            };
            report_health(&reporting, &reporter, now).await;
        }
    });
    daemon.control_serving.store(true, std::sync::atomic::Ordering::Release);
    let routes = tonic::service::Routes::new(health)
        // cladefs: no answer encoded past MAX_MESSAGE_BYTES (board 8581): what grows refuses
        // first, saying what to leave out (`bounded`); any other, OUT_OF_RANGE, tonic's. Its
        // calls counted and traced, refusals as the daemon drains among them (board 8565,
        // board 8569).
        .add_service(Served::new(Drained::new(
            &daemon,
            CladefsdServer::new(control).max_encoding_message_size(MAX_MESSAGE_BYTES),
        )));
    match crate::cas::on(&daemon) {
        Some(cas) => routes.add_service(cas_service(&daemon, cas)),
        None => routes,
    }
}

/// cladefs: the CAS's service (board 15894), its calls counted, traced and drained as the API's
/// are, its messages as large as the API's answers in both ways: a batch of blobs is put whole.
#[cfg(not(madsim))]
fn cas_service(
    daemon: &Arc<Daemon>,
    cas: &Arc<crate::cas::Cas>,
) -> Served<Drained<crate::cas::CasServer<crate::cas::Service>>> {
    let service = crate::cas::CasServer::new(crate::cas::Service::new(Arc::clone(cas)))
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    Served::new(Drained::new(daemon, service))
}

/// cladefs: serves `daemon`'s control API, as [`serve_control`] does, on the simulated network at
/// `address`, under madsim, which has no Unix sockets: the socket is a deployment detail (doc-24's
/// boundary, TASK-685.13). The health service, tonic's, which madsim's tonic doesn't serve, isn't;
/// its status is reported all the same, as the daemon's drain waits for it. No FUSE mount's
/// service: FUSE is outside the simulation.
#[cfg(madsim)]
pub(super) async fn serve_control_on(
    daemon: Arc<Daemon>,
    address: std::net::SocketAddr,
    tenants: impl Into<PathBuf>,
) -> std::io::Result<()> {
    let control = Control {
        daemon: Arc::clone(&daemon),
        grants: Arc::new(Grants::new(Arc::clone(&daemon), tenants.into())),
    };
    let mut serving = daemon.serving.subscribe();
    daemon.reported.send_replace(*serving.borrow_and_update());
    let reporting = Arc::downgrade(&daemon);
    tokio::spawn(async move {
        while serving.changed().await.is_ok() {
            let Some(reporting) = reporting.upgrade() else {
                return;
            };
            reporting.reported.send_replace(*serving.borrow_and_update());
        }
    });
    daemon.control_serving.store(true, std::sync::atomic::Ordering::Release);
    let cas = crate::cas::on(&daemon).map(|cas| {
        let service = crate::cas::CasServer::new(crate::cas::Service::new(Arc::clone(cas)))
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES);
        Served::new(Drained::new(&daemon, service))
    });
    tonic::transport::Server::builder()
        .add_service(Served::new(Drained::new(
            &daemon,
            CladefsdServer::new(control).max_encoding_message_size(MAX_MESSAGE_BYTES),
        )))
        .add_optional_service(cas)
        .serve(address)
        .await
        .map_err(std::io::Error::other)
}

/// cladefs: a client of the API over `channel`, which takes answers as large as the daemon sends
/// ([`MAX_MESSAGE_BYTES`], board 8581).
fn client(channel: tonic::transport::Channel) -> CladefsdClient<tonic::transport::Channel> {
    CladefsdClient::new(channel).max_decoding_message_size(MAX_MESSAGE_BYTES)
}

/// cladefs: `answer`, the answer of the API's call `call`, unless it is past [`MAX_MESSAGE_BYTES`]
/// encoded: refused then, RESOURCE_EXHAUSTED (EMSGSIZE), saying its size, and `smaller`, what the
/// caller may ask for instead (board 8581).
fn bounded<T: prost::Message>(call: &str, answer: T, smaller: &str) -> Result<Response<T>, Status> {
    let (bytes, most) = (answer.encoded_len(), most_answer());
    if bytes <= most {
        return Ok(Response::new(answer));
    }
    log::warn!("cladefsd: refusing {call}'s answer of {bytes} bytes, past {most}");
    Err(saying(
        Errno::EMSGSIZE,
        format!(
            "{call}'s answer would be {bytes} bytes, past the most the control API sends, {most}: \
             {smaller}"
        ),
    ))
}

/// cladefs: the most bytes an answer is: [`MAX_MESSAGE_BYTES`], or in a test, what the
/// `cladefsd::most_answer` failpoint says, so that one refuses an answer of a few VMs' stats rather
/// than of a thousand's.
fn most_answer() -> usize {
    fail::fail_point!("cladefsd::most_answer", |most: Option<String>| {
        // Not a number: the test's configuration wrong, which the panic says.
        most.and_then(|most| most.parse().ok()).expect("cladefsd::most_answer=return(BYTES)")
    });
    MAX_MESSAGE_BYTES
}

/// cladefs: `stats`, as the API has it (TASK-111.4), the guests' histograms left out if
/// `leave_out_histograms`, and their stats if `leave_out_guests` (board 8581).
fn stats_response(
    daemon: &Daemon,
    stats: crate::stats::HostStats,
    (leave_out_histograms, leave_out_guests): (bool, bool),
) -> GetStatsResponse {
    let named = |pairs: &[(&str, u64)]| -> std::collections::HashMap<String, u64> {
        pairs.iter().map(|(name, value)| ((*name).to_owned(), *value)).collect()
    };
    let vms = stats.vms.into_iter().map(|vm| VmStats {
        connection: vm.connection,
        tenant: vm.cell.tenant,
        cell: vm.cell.id,
        build: vm.build.clone().unwrap_or_default(),
        counters: named(&vm.counters()),
        gauges: named(&vm.gauges()),
        window: vm.window().map_or_else(Default::default, |window| named(&window)),
        answered: vm.answered.is_some(),
        answer_ns: vm.answered.map_or(0, |took| took.as_nanos() as u64),
        guest: vm.guest.filter(|_| !leave_out_guests).map(|guest| GuestStats {
            build: guest.build.unwrap_or_default(),
            counters: guest.counters.into_iter().collect(),
            histograms: (guest.histograms.into_iter())
                .filter(|_| !leave_out_histograms)
                .map(|(name, buckets)| (name, Histogram { buckets }))
                .collect(),
        }),
    });
    let taken = stats.taken.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    GetStatsResponse {
        taken_unix_ns: taken.as_nanos() as u64,
        build: stats.build.to_owned(),
        counters: stats.counters.into_iter().collect(),
        gauges: named(&stats.gauges),
        vms: vms.collect(),
        // cladefs: its ephemeral cells' directory's incarnation (board 8521); none opened
        // (ENOTSUP), it keeps no ephemeral cells, which 0 says.
        incarnation: cladefs_core::ephemeral_host::host_on(&daemon.host)
            .map_or(0, |host| host.incarnation()),
        wal_id: daemon.wal_id().map(bucket_cell::layout::format_wal_uuid).unwrap_or_default(),
    }
}

#[derive(Clone, Copy)]
enum DrainWork {
    Calls,
    #[cfg(not(madsim))]
    PeersDetached,
    PeersCancellable,
}

/// cladefs: the API's service, `S`, its calls counted in `daemon.calls_work` (or
/// `daemon.peers_work` for peer RPCs, board 5380) until they end, and refused (`UNAVAILABLE`) as
/// `daemon` drains (TASK-141.4). Mutating control/migration calls run to their end in a detached
/// task whether or not their caller waits for the answer (board 5599, [`crate::caller`]);
/// read-only `GetPart` peer calls (`peers_cancellable`) run inline so caller cancellation drops
/// the fetch immediately (review 460 #2922). The health service's calls are not wrapped, as its
/// watches never end.
#[derive(Clone)]
pub(super) struct Drained<S> {
    daemon: Arc<Daemon>,
    work: DrainWork,
    inner: S,
}

impl<S> Drained<S> {
    pub(super) fn new(daemon: &Arc<Daemon>, inner: S) -> Self {
        Self { daemon: Arc::clone(daemon), work: DrainWork::Calls, inner }
    }

    #[cfg(not(madsim))]
    pub(super) fn peers(daemon: &Arc<Daemon>, inner: S) -> Self {
        Self { daemon: Arc::clone(daemon), work: DrainWork::PeersDetached, inner }
    }

    pub(super) fn peers_cancellable(daemon: &Arc<Daemon>, inner: S) -> Self {
        Self { daemon: Arc::clone(daemon), work: DrainWork::PeersCancellable, inner }
    }
}

impl<S: NamedService> NamedService for Drained<S> {
    const NAME: &'static str = S::NAME;
}

/// cladefs: what a service answers a call it refuses with: tonic's, an HTTP response saying the
/// status; madsim's tonic's, the status itself (TASK-685.13).
pub(super) trait Refusal {
    fn refused(status: Status) -> Self;
}

impl<Answer: Default, E> Refusal for Result<http::Response<Answer>, E> {
    fn refused(status: Status) -> Self {
        Ok(status.into_http())
    }
}

#[cfg(madsim)]
impl<M> Refusal for Result<tonic::Response<M>, Status> {
    fn refused(status: Status) -> Self {
        Err(status)
    }
}

impl<S, Call> tower::Service<Call> for Drained<S>
where
    S: tower::Service<Call>,
    S::Future: Send + 'static,
    Result<S::Response, S::Error>: Refusal + Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = futures::future::BoxFuture<'static, Result<S::Response, S::Error>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Call) -> Self::Future {
        let counter = match self.work {
            DrainWork::Calls => &self.daemon.calls_work,
            #[cfg(not(madsim))]
            DrainWork::PeersDetached => &self.daemon.peers_work,
            DrainWork::PeersCancellable => &self.daemon.peers_work,
        };
        let Some(call) = counter.begin(&self.daemon) else {
            let refused = Status::unavailable("the extent daemon drains, as it is about to exit");
            return Box::pin(std::future::ready(Refusal::refused(refused)));
        };
        // Its span and what its waits are charged to (`grpc::Served`), those current as it is
        // called, current as each poll of it runs, on whatever task (board 8569, board 16307).
        let answered = bucket_cell::trace::Parent::current().around(self.inner.call(request));
        if matches!(self.work, DrainWork::PeersCancellable) {
            return Box::pin(async move {
                let _call = call;
                answered.await
            });
        }
        // cladefs: in a task of its own, which runs to its end, counted until then, whether or not
        // its caller waits for the answer (board 5599): a caller's deadline, or its stream reset,
        // drops what awaits it, which stops at whatever await it was in otherwise. Its span, the
        // one current as it is called (`grpc::Served`), current as the task runs, the parent of
        // what the call does (board 8569).
        let work = async move {
            let answered = answered.await;
            drop(call);
            answered
        };
        #[cfg(not(madsim))]
        let detached = cladefs_core::caller::detached_on(self.daemon.runtime().handle(), work);
        #[cfg(madsim)]
        let detached = cladefs_core::caller::detached(work);
        Box::pin(async move {
            // Its call unfinished, the runtime gone: said, and refused.
            detached.await.unwrap_or_else(|unfinished| {
                log::error!("cladefsd: a control call: {unfinished}");
                Refusal::refused(Status::unavailable(unfinished.to_string()))
            })
        })
    }
}

/// cladefs: the task that has the health service report whether the daemon serves, as the log
/// names it if it panics (board 8501).
#[cfg(not(madsim))]
const HEALTH_REPORTER: &str = "health reporter";

/// Reports, through the standard gRPC health service (grpc.health.v1.Health), whether `daemon`
/// serves (TASK-48), `serving`: SERVING while it accepts VM processes' connections, NOT_SERVING
/// as it starts and once it stops; the whole server's status, named "", and the control API's,
/// alike. Its callers have it reported once it returns (`Daemon::stop_serving` waits for that).
#[cfg(not(madsim))]
async fn report_health(
    daemon: &Daemon,
    reporter: &tonic_health::server::HealthReporter,
    serving: bool,
) {
    use tonic_health::ServingStatus;
    let status = if serving { ServingStatus::Serving } else { ServingStatus::NotServing };
    reporter.set_service_status("", status).await;
    reporter.set_service_status(<CladefsdServer<Control> as NamedService>::NAME, status).await;
    daemon.reported.send_replace(serving);
}

/// A tonic channel over Unix domain socket `socket`, using dummy endpoint URI `uri`.
#[cfg(not(madsim))]
pub async fn unix_channel(
    socket: impl AsRef<Path>,
    uri: &'static str,
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    let socket = socket.as_ref().to_owned();
    // The URI names no host: the connector connects to the socket, whatever it asks for.
    tonic::transport::Endpoint::from_static(uri)
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            let socket = socket.clone();
            async move {
                let stream = tokio::net::UnixStream::connect(socket).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
}

/// A channel to the control API of the daemon listening at `socket`: for its clients, the API's
/// and its health service's.
#[cfg(not(madsim))]
pub async fn channel(
    socket: impl AsRef<Path>,
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    unix_channel(socket, "http://cladefsd").await
}

/// cladefs: a channel to the control API of the daemon serving it at `address` on the simulated
/// network ([`serve_control`], TASK-685.13).
#[cfg(madsim)]
pub async fn channel(
    address: std::net::SocketAddr,
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    tonic::transport::Endpoint::from_shared(format!("http://{address}"))?.connect().await
}

/// A client of the control API of the daemon listening at `socket`, which takes answers as large
/// as the daemon sends ([`MAX_MESSAGE_BYTES`]).
#[cfg(not(madsim))]
pub async fn connect(
    socket: impl AsRef<Path>,
) -> Result<CladefsdClient<tonic::transport::Channel>, tonic::transport::Error> {
    Ok(client(channel(socket).await?))
}

/// cladefs: a client of the control API of the daemon serving it at `address` on the simulated
/// network ([`serve_control`], TASK-685.13).
#[cfg(madsim)]
pub async fn connect(
    address: std::net::SocketAddr,
) -> Result<CladefsdClient<tonic::transport::Channel>, tonic::transport::Error> {
    Ok(client(channel(address).await?))
}

/// The errno a call failed with, as its status's [`ERRNO`] entry has it, if it has one.
pub fn errno(status: &Status) -> Option<Errno> {
    // Not text: no errno said.
    let errno = status.metadata().get(ERRNO)?.to_str().ok()?;
    // Not a number: no errno said.
    errno.parse().ok().map(Errno::from_raw)
}

/// cladefs: refuses to make a cell while the host's memory is full (`super::governor::full_on`,
/// board 5662): RESOURCE_EXHAUSTED (ENOMEM), so that the VM manager places its VM on another host,
/// rather than this host's VMs lose to it the pages their windows use. A cell made already opens.
fn room_for_a_cell(daemon: &Daemon) -> Result<(), Status> {
    match crate::governor::full_on(daemon) {
        true => Err(saying(
            Errno::ENOMEM,
            "the host's memory is full: the daemon makes no cell more".to_owned(),
        )),
        false => Ok(()),
    }
}

/// cladefs: the most references one `DecommissionHost` retires unless asked for another count
/// (board 8523): its batches' requests, references then index entries, in one call.
const DECOMMISSION_MOST: usize = 10_000;

/// cladefs: the status of a call that failed with `error`, a bucket's, `what` it was doing, which
/// it logs and carries in the gRPC status message (board 14314).
fn bucket_status(what: &str, error: bucket_cell::Error) -> Status {
    let failure = local_cell::upload::Failure::Bucket(error);
    log::error!("cladefsd: {what}: {failure}");
    let errno = cladefs_core::bucket::errno(&failure).unwrap_or(Errno::EIO);
    saying(errno, failure.to_string())
}

/// The status of a call that failed with `err`, carrying its human-readable reason if present
/// (board 14314).
fn cell_status(err: cells::CellError) -> Status {
    match err.reason {
        Some(reason) if !reason.is_empty() => saying(err.errno, reason),
        _ => status(err.errno),
    }
}

/// The status of a call that failed with `errno`.
pub(crate) fn status(errno: Errno) -> Status {
    saying(errno, format!("{errno:?}"))
}

/// Maximum UTF-8 byte length of a gRPC status message emitted by [`saying`] so caller-controlled
/// inputs (such as long OCI image references) cannot produce an HTTP/2 `grpc-message` header past
/// client header-list limits and hide the original status code / `cladefs-errno` metadata (review
/// 487 #3073).
const MAX_GRPC_REASON_BYTES: usize = 1024;

fn bound_grpc_message(mut message: String) -> String {
    if message.len() <= MAX_GRPC_REASON_BYTES {
        return message;
    }
    let mut end = MAX_GRPC_REASON_BYTES.saturating_sub(3);
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message.push_str("...");
    message
}

/// The status of a call that failed with `errno`, saying `message`: as this API's errors are, and
/// those of the API of FUSE mounts of many cells (`crate::fuse_control`).
pub(crate) fn saying(errno: Errno, message: String) -> Status {
    let code = match errno {
        Errno::ENOENT => Code::NotFound,
        Errno::EEXIST => Code::AlreadyExists,
        Errno::EACCES | Errno::EPERM => Code::PermissionDenied,
        Errno::EINVAL => Code::InvalidArgument,
        // cladefs: ENOMEM, the host's memory full (board 5662); EMSGSIZE, an answer past the
        // most the API sends (board 8581).
        Errno::ENOSPC | Errno::ENOMEM | Errno::EMSGSIZE => Code::ResourceExhausted,
        Errno::ETIMEDOUT => Code::DeadlineExceeded,
        Errno::ECONNABORTED => Code::Cancelled,
        Errno::EBUSY | Errno::ESTALE | Errno::ENOTSUP | Errno::EROFS => Code::FailedPrecondition,
        _ => Code::Internal,
    };
    let mut status = Status::new(code, bound_grpc_message(message));
    status.metadata_mut().insert(ERRNO, errno.raw().into());
    status
}

/// cladefs: checks the requested `fsync` level (doc-12, board 16717), resolving the storage format
/// gate against the target routed member bucket when taking an existing cell (`target = Some(id)`,
/// review 916 #5358).
async fn check_fsync_level(
    daemon: &Daemon,
    fsync: i32,
    target: Option<bucket_cell::layout::CellId>,
) -> Result<bucket_cell::layout::Fsync, Status> {
    #[allow(deprecated)]
    match FsyncLevel::try_from(fsync) {
        Ok(FsyncLevel::Ordered) => Ok(bucket_cell::layout::Fsync::Ordered),
        Ok(FsyncLevel::Local) => {
            log::warn!(
                "cladefsd: FSYNC_LEVEL_LOCAL is deprecated and removed; using FSYNC_LEVEL_ORDERED"
            );
            Ok(bucket_cell::layout::Fsync::Ordered)
        }
        Ok(FsyncLevel::Wal) => {
            if daemon.wal().is_none() {
                return Err(saying(
                    Errno::ENOTSUP,
                    "FSYNC_LEVEL_WAL requires [wal].dir to be configured on this daemon".to_owned(),
                ));
            }
            check_wal_storage_gate(daemon, target, "FSYNC_LEVEL_WAL").await?;
            Ok(bucket_cell::layout::Fsync::Wal)
        }
        Err(_) => Err(status(Errno::EINVAL)),
    }
}

/// Fails fast with `FAILED_PRECONDITION` (`ENOTSUP`) when the target bucket's storage format gate
/// is below `STORAGE_WAL` (7), pointing the operator at `cladefsctl ratchet <URL>` (board 16717,
/// review 916 #5358).
async fn check_wal_storage_gate(
    daemon: &Daemon,
    target: Option<bucket_cell::layout::CellId>,
    what: &str,
) -> Result<(), Status> {
    let gated = match (target, daemon.bucket.get()) {
        (Some(cell), Some(bucket)) => match bucket.storage_for_once(cell).await {
            Ok(storage) => storage,
            // Defer transient bucket errors to `Shared::start`, which retries and enforces
            // `bucket.storage_for(cell)` before any `head::take` CAS.
            Err(_) => return Ok(()),
        },
        _ => daemon.host.bucket_host().ratchet().storage(),
    };
    let needed = bucket_cell::layout::STORAGE_WAL;
    if gated < needed {
        let url = cladefs_core::host_cell::host_bucket_url_on(&daemon.host)
            .filter(|u| !u.contains('@') && !u.contains('?'))
            .unwrap_or_else(|| "URL".to_owned());
        let message = format!(
            "bucket storage format gate is {gated}, POSIX WAL (FSYNC_LEVEL_WAL) requires storage \
             version {needed}; run `cladefsctl ratchet {url}` to raise it"
        );
        log::warn!("cladefsd: {what}: {message}");
        return Err(saying(Errno::ENOTSUP, message));
    }
    Ok(())
}

/// The reply to a call that did, or failed with an errno.
/// What StatCell says of a cell that is and holds `state`.
fn stat_response(state: cells::CellState) -> StatCellResponse {
    let uploading = state.upload.is_some();
    let millis = |time: std::time::SystemTime| {
        time.duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
    };
    let waited = |since: std::time::SystemTime| {
        since.elapsed().map_or(0, |waited| waited.as_millis() as u64)
    };
    let (
        taken_token,
        taken_epoch,
        taken_unix_ms,
        uploaded,
        pending_upload_bytes,
        oldest_pending_ms,
        fsync_level,
        wal,
    ) = match state.upload {
        Some(upload) => (
            upload.taking.map_or(0, |taking| taking.token),
            upload.taking.map_or(0, |taking| taking.epoch),
            upload.taking.map_or(0, |taking| millis(taking.taken)),
            upload.uploaded,
            upload.pending_bytes,
            upload.oldest_pending.map_or(0, waited),
            upload.fsync,
            upload.wal,
        ),
        None => match state.durable {
            Some(durable) => {
                (0, 0, 0, durable.uploaded, durable.pending_bytes, 0, durable.fsync, durable.wal)
            }
            None => (0, 0, 0, 0, 0, 0, bucket_cell::layout::Fsync::Ordered, None),
        },
    };
    let fsync = match fsync_level {
        bucket_cell::layout::Fsync::Wal => FsyncLevel::Wal as i32,
        _ => FsyncLevel::Ordered as i32,
    };
    let wal_id = wal.map(bucket_cell::layout::format_wal_uuid).unwrap_or_default();
    StatCellResponse {
        tenant: state.cell.tenant,
        cell: state.cell.id,
        capacity: state.info.capacity,
        used: state.info.used,
        available: state.info.available,
        public: state.public,
        open: state.open,
        own: state.holding.bytes.own,
        inherited: state.holding.bytes.inherited,
        own_extents: state.holding.extents.own,
        inherited_extents: state.holding.extents.inherited,
        committed: state.committed,
        uploading,
        taken_token,
        taken_epoch,
        taken_unix_ms,
        uploaded,
        pending_upload_bytes,
        oldest_pending_ms,
        fsync,
        ephemeral: state.ephemeral,
        placement_token: state.placement.unwrap_or(0),
        disk_bytes: state.disk.bytes,
        disk_charged_bytes: state.disk.charged,
        disk_granted_bytes: state.disk.granted,
        wal_id,
    }
}

fn reply<T, E: Into<cells::CellError>>(done: Result<T, E>) -> Result<Response<T>, Status> {
    done.map(Response::new).map_err(|err| cell_status(err.into()))
}

/// cladefs: how a VM's memory is served (`ServeMemory`): at `socket`, given to `owner`'s uid and
/// gid; its VM process connecting within `connect_deadline`, its persists taking
/// `persist_deadline` at most, or the memory backend's defaults of each.
#[cfg_attr(
    not(all(any(target_os = "linux", target_os = "macos"), not(madsim))),
    allow(dead_code, reason = "no VM's memory is served there")
)]
struct MemoryServed {
    socket: PathBuf,
    owner: (Option<u32>, Option<u32>),
    connect_deadline: Option<std::time::Duration>,
    persist_deadline: Option<std::time::Duration>,
    diff_files: Vec<PathBuf>,
}

/// Handle to an active `ServeMemory` listener/session started by [`Daemon::serve_memory_cell`].
/// Allows an embedder (such as `machined`) to cancel an unconnected listener via an owned atomic
/// signal (never connecting to or unlinking by pathname) and wait for the serving thread to drop
/// its open cell reference before deleting an ephemeral cell.
pub struct ServedMemory {
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    cancel: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    handle: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl ServedMemory {
    /// Signals any still-pending `accept` on the original listener to cancel (leaving socket
    /// unlinking exclusively to the listener thread that created it), then joins the serving
    /// thread so the open cell reference is guaranteed dropped before deleting the cell.
    pub fn abort_and_join(&mut self) {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        {
            self.cancel.store(true, std::sync::atomic::Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// Waits for the `ServeMemory` serving thread to finish (once the connected VM process has
    /// exited) so its open cell reference is guaranteed dropped before deleting the cell.
    pub fn join(&mut self) {
        #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// cladefs: serves the memory cell at `cell_dir`, `tenant`'s, as the memory of the VM process that
/// connects as `served` says (`ServeMemory`, board 14698): held as its writer, then listened for.
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn serve_memory_handle(
    daemon: &Arc<Daemon>,
    tenant: u64,
    cell_dir: &Path,
    served: MemoryServed,
) -> Result<ServedMemory, Errno> {
    let MemoryServed { socket, owner: (uid, gid), connect_deadline, persist_deadline, diff_files } =
        served;
    let owner = match tenant {
        cladefs_core::host_cell::DEFAULT_TENANT => crate::server::default_tenant_on(daemon)?,
        _ => memory::tenant_on(daemon, tenant).ok_or(Errno::EPERM)?,
    };
    let arena = owner.memory_arena().clone();
    let embedded = crate::embedded::embed_at(daemon, cell_dir, arena).await?;
    if embedded.open_cell().kind() != Some(local_cell::Kind::Memory) {
        log::warn!(
            "cladefsd: ServeMemory refused non-Memory cell {} (kind {:?})",
            cell_dir.display(),
            embedded.open_cell().kind()
        );
        return Err(Errno::EINVAL);
    }
    let diffs = if diff_files.is_empty() {
        None
    } else {
        let target = embedded.clone();
        cells::blocking(move || crate::memory_backend::open_diff_files(&target, &diff_files))
            .await?
    };
    // Its owner and group alone connect, as to a tenant's socket.
    let listener = crate::bind_given(&socket, 0o660, uid, gid).map_err(|err| {
        log::warn!("cladefsd: listening for a VM's memory at {}: {err}", socket.display());
        err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
    })?;
    let mut limits = crate::memory_backend::Limits::default();
    if let Some(&configured) = daemon.disk_private_bytes.get() {
        limits.disk_private_bytes = configured;
        limits.disk_private_reclaim_on_pressure = configured > 0;
    }
    limits.connect = connect_deadline.unwrap_or(limits.connect);
    limits.persist = persist_deadline.unwrap_or(limits.persist);
    // It serves until the VM process goes, and says how that went.
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listening = crate::memory_backend::Listening { listener, socket };
    let handle = crate::memory_backend::serve_with_diffs_cancellable(
        listening,
        owner,
        embedded,
        limits,
        diffs,
        Some(Arc::clone(&cancel)),
    );
    Ok(ServedMemory { cancel, handle: Some(handle) })
}

#[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
async fn serve_memory(
    daemon: &Arc<Daemon>,
    tenant: u64,
    cell_dir: &Path,
    served: MemoryServed,
) -> Result<ServeMemoryResponse, Errno> {
    drop(serve_memory_handle(daemon, tenant, cell_dir, served).await?);
    Ok(ServeMemoryResponse {})
}

/// cladefs: no VM's memory is served outside Linux and macOS, nor in the simulation.
#[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
async fn serve_memory_handle(
    _: &Arc<Daemon>,
    _: u64,
    _: &std::path::Path,
    _: MemoryServed,
) -> Result<ServedMemory, Errno> {
    Err(Errno::ENOTSUP)
}

/// cladefs: no VM's memory is served outside Linux and macOS, nor in the simulation.
#[cfg(not(all(any(target_os = "linux", target_os = "macos"), not(madsim))))]
async fn serve_memory(
    _: &Arc<Daemon>,
    _: u64,
    _: &std::path::Path,
    _: MemoryServed,
) -> Result<ServeMemoryResponse, Errno> {
    Err(Errno::ENOTSUP)
}

/// A non-empty host path (used for input image/memory files on import, never cell directories).
fn input_path(path: String) -> Result<PathBuf, Status> {
    if path.is_empty() {
        return Err(status(Errno::EINVAL));
    }
    Ok(PathBuf::from(path))
}

/// Validates a `(tenant, cell)` cell identifier from a control RPC (`cell == 0` -> `EINVAL`).
fn cell_id(tenant: u64, cell: u64) -> Result<cladefs_core::CellId, Status> {
    if cell == 0 {
        return Err(status(Errno::EINVAL));
    }
    Ok(cladefs_core::CellId { tenant, id: cell })
}

/// Best-effort cleanup of a failed staging directory under `daemon`, carrying any pending owned
/// bucket retirement through to retry instead of erasing the sole local record (review 444 #2816).
async fn cleanup_staging(daemon: &Arc<Daemon>, staging: PathBuf) {
    cells::remove_upload_interval(daemon, &staging);
    cells::cleanup_staged_cell(daemon, &staging).await;
}

/// The API's calls, served from `daemon`'s cells, its managed disk pool, and its grants.
struct Control {
    daemon: Arc<Daemon>,
    grants: Arc<Grants>,
}

impl Control {
    /// Formats `errno` as a gRPC `Status`, preserving the missing bucket number when `ENOENT` came
    /// from an unrecorded routed bucket (board 14543).
    async fn status_for_cell(
        &self,
        cell: cladefs_core::CellId,
        err: impl Into<cells::CellError>,
    ) -> Status {
        let err = err.into();
        if err.errno == Errno::ENOENT
            && let Some(bucket) = self.daemon.bucket.get()
            && let Err(bucket_cell::Error::NoBucket(number)) = bucket.check_bucket_for(cell).await
        {
            return saying(Errno::ENOENT, format!("cell {cell}: no bucket {number} is recorded"));
        }
        cell_status(err)
    }

    /// Returns the daemon's managed [`super::disks::DiskPool`], or `ENOTSUP` if unconfigured.
    fn disk_pool(&self) -> Result<&Arc<crate::disks::DiskPool>, Status> {
        self.daemon.disk_pool().ok_or_else(|| {
            saying(
                Errno::ENOTSUP,
                "no managed disks configured (configure [[disks]] in TOML)".to_owned(),
            )
        })
    }

    /// Resolves `(tenant, cell)` to its canonical local cell directory across the managed disk
    /// pool, returning `ENOENT` if no disk on this host holds it.
    async fn resolve_cell(
        &self,
        tenant: u64,
        cell: u64,
    ) -> Result<(cladefs_core::CellId, PathBuf), Status> {
        let id = cell_id(tenant, cell)?;
        let pool = Arc::clone(self.disk_pool()?);
        let path = cells::blocking(move || pool.find_cell(id)?.ok_or(Errno::ENOENT))
            .await
            .map_err(status)?;
        Ok((id, path))
    }

    async fn remove_cell<R>(
        &self,
        tenant: u64,
        cell: u64,
        drop_only: bool,
        response: R,
    ) -> Result<Response<R>, Status> {
        let (id, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let result = if drop_only {
            cells::drop_here_result(&self.daemon, cell_dir).await
        } else {
            cells::delete_result(&self.daemon, cell_dir).await
        };
        if result.local_removed
            && let Some(pool) = self.daemon.disk_pool()
        {
            pool.forget_cell(id);
        }
        let done = match result.outcome {
            Ok(cladefs_core::host_cell::DeleteOutcome::Deleted) => Ok(response),
            Ok(cladefs_core::host_cell::DeleteOutcome::LocalRemovedMissingMetadata) => {
                Err(cells::CellError::from(Errno::ENOENT))
            }
            Err(err) => Err(err),
        };
        reply(done)
    }

    /// Resolves `(tenant, cell)` for migration hand-over / abort, falling back to the ephemeral
    /// host journal's recorded path when a prior crash already deleted the local cell directory.
    async fn resolve_migrating_cell(
        &self,
        tenant: u64,
        cell: u64,
    ) -> Result<(cladefs_core::CellId, PathBuf), Status> {
        let id = cell_id(tenant, cell)?;
        let pool = Arc::clone(self.disk_pool()?);
        let host = Arc::clone(&self.daemon.host);
        let found = cells::blocking(move || pool.find_cell(id)).await.map_err(status)?;
        let path = if let Some(found) = found {
            found
        } else {
            match cladefs_core::ephemeral_host::host_on(&host) {
                Ok(ephemeral) => match ephemeral.entry(id).await {
                    Ok(Some(entry)) => entry.path,
                    Ok(None) => return Err(status(Errno::ENOENT)),
                    Err(err) => {
                        log::warn!("cladefsd: reading ephemeral journal for {id}: {err:#}");
                        return Err(status(Errno::EIO));
                    }
                },
                Err(Errno::ENOTSUP) => return Err(status(Errno::ENOENT)),
                Err(err) => return Err(status(err)),
            }
        };
        Ok((id, path))
    }
}

/// The daemon's managed [`super::disks::DiskPool`], or `ENOTSUP` if unconfigured.
fn disk_pool_of(daemon: &Daemon) -> Result<&Arc<crate::disks::DiskPool>, Status> {
    daemon.disk_pool().ok_or_else(|| {
        saying(
            Errno::ENOTSUP,
            "no managed disks configured (configure [[disks]] in TOML)".to_owned(),
        )
    })
}

/// Picks a managed disk of `daemon`'s and allocates a fresh staging path inside
/// `<disk>/cells/<TENANT>`.
async fn stage_for(
    daemon: &Daemon,
    tenant: u64,
) -> Result<(Arc<crate::disks::ManagedDisk>, PathBuf), Status> {
    let pool = Arc::clone(disk_pool_of(daemon)?);
    let disk = pool.pick_disk().map_err(status)?;
    let disk_for_stage = Arc::clone(&disk);
    let staging =
        cells::blocking(move || crate::disks::DiskPool::staging_path(&disk_for_stage, tenant))
            .await
            .map_err(status)?;
    Ok((disk, staging))
}

/// Atomically moves `staging` into `<disk>/cells/<TENANT>/<CELL>`, registering `made` in the
/// pool and migrating any per-cell upload interval and version source entries. Hands ownership of
/// `staging` to a daemon-owned detached task before acquiring the destination cell hold so caller
/// cancellation while awaiting the hold cleans up `staging`, and wraps publication, marker
/// finalization, and metadata relocation in `finish_to_end` so cancellation cannot release the
/// hold mid-publication (board 15967, review 515 #3300, review 524 #3371-#3373, review 528 #3400).
async fn commit_staged(
    daemon: &Arc<Daemon>,
    disk: Arc<crate::disks::ManagedDisk>,
    made: cladefs_core::CellId,
    staging: PathBuf,
) -> Result<PathBuf, Status> {
    let daemon_owned = Arc::clone(daemon);
    let work = async move {
        let pool = match disk_pool_of(&daemon_owned) {
            Ok(pool) => Arc::clone(pool),
            Err(err) => {
                cladefs_core::caller::finish_to_end(cleanup_staging(&daemon_owned, staging)).await;
                return Err(err);
            }
        };
        let expected_final_path = crate::disks::DiskPool::cell_path(&disk, made);
        let held = match cells::hold(&daemon_owned, &expected_final_path).await {
            Ok(held) => held,
            Err(errno) => {
                cladefs_core::caller::finish_to_end(cleanup_staging(&daemon_owned, staging)).await;
                return Err(status(errno));
            }
        };
        cladefs_core::caller::finish_to_end(async move {
            let _held = held;
            let staging_for_commit = staging.clone();
            match cells::blocking(move || Ok(pool.commit_staged(&disk, made, &staging_for_commit)))
                .await
                .map_err(status)?
            {
                Ok(final_path) => {
                    // Clear any `UNMADE` ownership marker carried through staging publication now
                    // that `final_path` is durably published (review 446 #2820).
                    let local = Arc::clone(daemon_owned.host.local());
                    let made_path = final_path.clone();
                    let finalized = cells::blocking(move || {
                        local_cell::made_host_on(&local, &made_path).map_err(|err| {
                            log::warn!(
                                "cladefsd: finalizing published cell at {}: {err:#}",
                                made_path.display()
                            );
                            Errno::EIO
                        })
                    })
                    .await;
                    // Relocate upload interval and version source unconditionally once
                    // `pool.commit_staged` has published `final_path`, even if `made_host_on`'s dir
                    // sync fails (review 524 #3372).
                    cells::move_upload_interval(&daemon_owned, &staging, &final_path);
                    cladefs_core::host_cell::move_version_source_on(
                        &daemon_owned.host,
                        made,
                        &staging,
                        &final_path,
                    );
                    finalized.map_err(status)?;
                    Ok(final_path)
                }
                Err(crate::disks::CommitStagedError::PublishedSyncFailed { final_path, errno }) => {
                    // The atomic rename already published `final_path` before parent-dir `sync_dir`
                    // failed: migrate the upload interval override and any recorded version source
                    // path directly without probing disk again (review 342 #2049, review 344 #2057,
                    // board 15967).
                    cells::move_upload_interval(&daemon_owned, &staging, &final_path);
                    cladefs_core::host_cell::move_version_source_on(
                        &daemon_owned.host,
                        made,
                        &staging,
                        &final_path,
                    );
                    Err(status(errno))
                }
                Err(crate::disks::CommitStagedError::NotPublished(errno)) => {
                    cleanup_staging(&daemon_owned, staging).await;
                    Err(status(errno))
                }
            }
        })
        .await
    };
    #[cfg(not(madsim))]
    let detached = cladefs_core::caller::detached_on(daemon.runtime().handle(), work);
    #[cfg(madsim)]
    let detached = cladefs_core::caller::detached(work);
    detached.await.unwrap_or_else(|unfinished| Err(Status::unavailable(unfinished.to_string())))
}

/// Fails fast with a clear `FAILED_PRECONDITION` (`ENOTSUP`) message and warning log when the
/// bucket's storage format gate is below `STORAGE_DISK_KIND` (3), pointing the operator at
/// `cladefsctl ratchet <URL>`.
fn check_disk_storage_gate(daemon: &Daemon, what: &str) -> Result<(), Status> {
    let gated = daemon.host.bucket_host().ratchet().storage();
    let needed = bucket_cell::layout::STORAGE_DISK_KIND;
    if gated < needed {
        let url = cladefs_core::host_cell::host_bucket_url_on(&daemon.host)
            .filter(|u| !u.contains('@') && !u.contains('?'))
            .unwrap_or_else(|| "URL".to_owned());
        let message = format!(
            "bucket storage format gate is {gated}, disk cells require storage version {needed}; \
             run `cladefsctl ratchet {url}` to raise it"
        );
        log::warn!("cladefsd: {what}: {message}");
        return Err(saying(Errno::ENOTSUP, message));
    }
    Ok(())
}

/// Imports an OCI image layout, tar archive, or host directory into a new managed `F_DISK`
/// `block_device::BlockDevice` cell formatted as ext4 or XFS.
async fn import_disk(
    daemon: &Arc<Daemon>,
    tenant: u64,
    capacity: u64,
    image: PathBuf,
    reference: Option<String>,
    options: cladefs_fs::import::DiskImportOptions,
) -> Result<(cladefs_core::CellId, Option<u64>), Status> {
    if options.ephemeral && options.make_version {
        return Err(status(Errno::EINVAL));
    }
    check_disk_storage_gate(daemon, "importing disk cell")?;
    room_for_a_cell(daemon)?;
    let (disk, staging) = stage_for(daemon, tenant).await?;
    let (made, version) = match cells::import_disk(
        daemon,
        staging.clone(),
        capacity,
        image,
        reference,
        tenant,
        options,
    )
    .await
    {
        Ok(imported) => imported,
        Err(err) => {
            cleanup_staging(daemon, staging).await;
            return Err(cell_status(err));
        }
    };
    let _final_path = commit_staged(daemon, disk, made, staging).await?;
    Ok((made, version))
}

impl Daemon {
    /// Imports an OCI image layout, tar archive, host directory, or raw disk image into a new
    /// managed `F_DISK` `block_device::BlockDevice` cell formatted as `options.fs`.
    pub async fn import_disk(
        self: &Arc<Self>,
        tenant: u64,
        capacity: u64,
        image: PathBuf,
        reference: Option<String>,
        options: cladefs_fs::import::DiskImportOptions,
    ) -> anyhow::Result<(cladefs_core::CellId, Option<u64>)> {
        let daemon = Arc::clone(self);
        let work =
            async move { import_disk(&daemon, tenant, capacity, image, reference, options).await };
        #[cfg(not(madsim))]
        let detached = cladefs_core::caller::detached_on(self.runtime().handle(), work);
        #[cfg(madsim)]
        let detached = cladefs_core::caller::detached(work);
        detached
            .await
            .map_err(|unfinished| anyhow::anyhow!("importing a disk image: {unfinished}"))?
            .map_err(|status| anyhow::anyhow!("importing a disk image: {}", status.message()))
    }

    /// Returns the logical capacity (in bytes) of the existing managed cell `cell`: for
    /// initialized `Kind::Disk` cells, the persisted `BlockDevice` size rather than the CoW-padded
    /// `OpenCell` quota (`disk_cell_capacity`, board 15947).
    pub async fn cell_capacity(self: &Arc<Self>, cell: cladefs_core::CellId) -> Result<u64, Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = Arc::clone(self.disk_pool().ok_or(Errno::ENOTSUP)?);
        let cell_dir = cells::blocking(move || pool.find_cell(cell)?.ok_or(Errno::ENOENT)).await?;
        cells::logical_capacity(self, cell_dir).await
    }

    /// Creates a host-local standalone ephemeral `Kind::Memory` cell of `capacity` bytes under
    /// `tenant` on the daemon's managed disk pool (zero bucket uploads), preserving the exact
    /// underlying [`Errno`] on failure. Runs in a daemon-owned detached task so dropping the
    /// caller future at any await point cannot leak the staging directory (review 528 #3400).
    pub async fn create_ephemeral_memory_cell(
        self: &Arc<Self>,
        tenant: u64,
        capacity: u64,
    ) -> Result<cladefs_core::CellId, Errno> {
        let daemon = Arc::clone(self);
        let work = async move {
            room_for_a_cell(&daemon).map_err(|s| errno(&s).unwrap_or(Errno::ENOMEM))?;
            let (disk, staging) =
                stage_for(&daemon, tenant).await.map_err(|s| errno(&s).unwrap_or(Errno::EIO))?;
            let made = match cells::create(
                &daemon,
                staging.clone(),
                capacity,
                cladefs_core::CellId { tenant, id: 0 },
                (None, Kind::Memory, None, true),
            )
            .await
            {
                Ok(made) => made,
                Err(err) => {
                    cladefs_core::caller::finish_to_end(cleanup_staging(&daemon, staging)).await;
                    return Err(err.errno);
                }
            };
            commit_staged(&daemon, disk, made, staging)
                .await
                .map_err(|s| errno(&s).unwrap_or(Errno::EIO))?;
            Ok(made)
        };
        #[cfg(not(madsim))]
        let detached = cladefs_core::caller::detached_on(self.runtime().handle(), work);
        #[cfg(madsim)]
        let detached = cladefs_core::caller::detached(work);
        detached.await.map_err(|_| Errno::EIO)?
    }

    /// Serves an existing managed `Kind::Memory` cell over Firecracker's `Mappings` Unix socket
    /// at `socket`, accessible to `(uid, gid)`, returning a [`ServedMemory`] handle that lets the
    /// caller cancel an unconnected listener or wait for its open cell reference to drop before
    /// deleting an ephemeral cell.
    pub async fn serve_memory_cell(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
        socket: PathBuf,
        uid: u32,
        gid: u32,
    ) -> Result<ServedMemory, Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = Arc::clone(self.disk_pool().ok_or(Errno::ENOTSUP)?);
        let cell_dir = cells::blocking(move || pool.find_cell(cell)?.ok_or(Errno::ENOENT)).await?;
        let served = MemoryServed {
            socket,
            owner: (Some(uid), Some(gid)),
            connect_deadline: None,
            persist_deadline: None,
            diff_files: Vec::new(),
        };
        serve_memory_handle(self, cell.tenant, &cell_dir, served).await
    }

    /// Deletes the managed cell `cell` from this host (and its bucket if persistent).
    pub async fn delete_managed_cell(
        self: &Arc<Self>,
        cell: cladefs_core::CellId,
    ) -> Result<(), Errno> {
        if cell.id == 0 {
            return Err(Errno::EINVAL);
        }
        let pool = Arc::clone(self.disk_pool().ok_or(Errno::ENOTSUP)?);
        let pool_find = Arc::clone(&pool);
        let cell_dir =
            cells::blocking(move || pool_find.find_cell(cell)?.ok_or(Errno::ENOENT)).await?;
        let result = cells::delete_result(self, cell_dir).await;
        if result.local_removed {
            pool.forget_cell(cell);
        }
        match result.outcome {
            Ok(cladefs_core::host_cell::DeleteOutcome::Deleted) => Ok(()),
            Ok(cladefs_core::host_cell::DeleteOutcome::LocalRemovedMissingMetadata) => {
                Err(Errno::ENOENT)
            }
            Err(err) => Err(err.errno),
        }
    }
}

#[tonic::async_trait]
impl Cladefsd for Control {
    async fn create_cell(
        &self,
        request: Request<CreateCellRequest>,
    ) -> Result<Response<CreateCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::create_cell").await;
        let CreateCellRequest {
            capacity,
            token,
            tenant,
            cell,
            kind,
            fsync,
            upload_interval_ms,
            ephemeral,
            force_drop_wal,
        } = request.into_inner();
        if ephemeral
            && (cell != 0
                || token.is_some()
                || fsync != FsyncLevel::Ordered as i32
                || upload_interval_ms.is_some()
                || force_drop_wal)
        {
            return Err(status(Errno::EINVAL));
        }
        if force_drop_wal && cell == 0 {
            return Err(status(Errno::EINVAL));
        }
        let upload_interval =
            cells::parse_upload_interval_ms(upload_interval_ms).map_err(status)?;
        room_for_a_cell(&self.daemon)?;
        let wal_target = (cell != 0).then_some(bucket_cell::layout::CellId { tenant, id: cell });
        let fsync = check_fsync_level(&self.daemon, fsync, wal_target).await?;
        #[allow(deprecated)]
        let kind = match CellKind::try_from(kind) {
            Ok(CellKind::Fxfs) if cell == 0 => {
                return Err(saying(
                    Errno::ENOTSUP,
                    "Fxfs cells have been removed (hotbed question 673); use CELL_KIND_DISK"
                        .to_owned(),
                ));
            }
            // When taking an existing cell from the bucket (`cell != 0`), callers that omit `kind`
            // (proto3 default 0) default to `Kind::Disk`.
            Ok(CellKind::Fxfs) => Kind::Disk,
            Ok(CellKind::Sqlite) => Kind::Sqlite,
            Ok(CellKind::Memory) => Kind::Memory,
            Ok(CellKind::Disk) => {
                check_disk_storage_gate(&self.daemon, "creating disk cell")?;
                Kind::Disk
            }
            Err(_) => return Err(status(Errno::EINVAL)),
        };
        let pool = Arc::clone(self.disk_pool()?);
        if cell != 0 {
            let target_id = cladefs_core::CellId { tenant, id: cell };
            let _reserved = pool.reserve_cell(target_id).map_err(status)?;
            let pool_find = Arc::clone(&pool);
            let existing =
                cells::blocking(move || pool_find.find_cell(target_id)).await.map_err(status)?;
            if let Some(existing) = existing {
                // Serialize unmade classification and cleanup with concurrent `DropCell` /
                // `DeleteCell` on `existing`, and only remove explicitly marked unmade creations
                // (never `store.deleted` or an empty unmarked directory left by a failed final
                // `rmdir`, review 339 #2022/#2023). If a VM or another operation already holds
                // `existing` (`EBUSY`), treat it as a live duplicate and return `EEXIST`
                // (`open_cells_are_their_vms`, review 341 #2027).
                let _held = match cells::hold_cell_alone(&self.daemon, &existing).await {
                    Ok(held) => held,
                    Err(Errno::EBUSY) => return Err(status(Errno::EEXIST)),
                    Err(errno) => return Err(status(errno)),
                };
                let pool_check = Arc::clone(&pool);
                let host = Arc::clone(&self.daemon.host);
                let still_exists = cells::blocking(move || {
                    cells::removed_if_unmade_marked_on(&host, &existing)?;
                    if cells::entry_exists(&existing)? {
                        return Ok(true);
                    }
                    pool_check.forget_cell(target_id);
                    Ok(false)
                })
                .await
                .map_err(status)?;
                if still_exists {
                    return Err(status(Errno::EEXIST));
                }
            }
            // Stage explicit-ID creation before publishing the canonical `<TENANT>/<CELL>`
            // directory so a crash mid-creation never leaves an unmarked partial directory that
            // blocks retries with `EEXIST` (review 341 #2028). For `Kind::Disk`, atomically
            // publish the `UNMADE`-marked directory to `final_path` before opening so the taken
            // `OpenCell` stays parked in `daemon.table` (`Kept`) for zero-RTT `FUSE_LOOKUP` and
            // `FUSE_OPEN` adoption (board 16873).
            let (disk, staging) = stage_for(&self.daemon, tenant).await?;
            #[cfg(not(madsim))]
            if kind == Kind::Disk {
                let final_path = crate::disks::DiskPool::cell_path(&disk, target_id);
                let hold = cells::hold(&self.daemon, &final_path).await.map_err(status)?;
                let (arena, shared_arena) =
                    crate::embedded::arena_pair_of(&self.daemon, tenant).map_err(status)?;
                let made = match cells::take_disk_cell_open(
                    &self.daemon,
                    &hold,
                    &staging,
                    &final_path,
                    capacity,
                    target_id,
                    (token, upload_interval),
                    fsync,
                    force_drop_wal,
                    arena,
                    shared_arena,
                )
                .await
                {
                    Ok(made) => made,
                    Err(err) => {
                        cleanup_staging(&self.daemon, staging).await;
                        return Err(cell_status(err));
                    }
                };
                pool.register_cell(made, final_path);
                drop(hold);
                return Ok(Response::new(CreateCellResponse {
                    tenant: made.tenant,
                    cell: made.id,
                }));
            }
            let made = match cells::create_with_wal(
                &self.daemon,
                staging.clone(),
                capacity,
                target_id,
                (token, kind, upload_interval, false),
                fsync,
                force_drop_wal,
            )
            .await
            {
                Ok(made) => made,
                Err(err) => {
                    cleanup_staging(&self.daemon, staging).await;
                    return Err(cell_status(err));
                }
            };
            let _ = commit_staged(&self.daemon, disk, made, staging).await?;
            return Ok(Response::new(CreateCellResponse { tenant: made.tenant, cell: made.id }));
        }
        if !ephemeral {
            // cladefs: a new cell, its ID its bucket's allocator's, made in its canonical
            // directory on the host, its head created behind (board 16305, doc-33 "Cells made off
            // the bucket path"): the call waits for no bucket at the Ordered level.
            let disk = pool.pick_disk().map_err(status)?;
            let (path, minted) =
                cells::new_managed_cell(&self.daemon, &disk, tenant).await.map_err(status)?;
            let asked = (token, kind, upload_interval);
            let made = cells::create_minted_with_fsync(
                &self.daemon,
                path.clone(),
                capacity,
                minted,
                asked,
                fsync,
            )
            .await;
            let made = made.map_err(cell_status)?;
            pool.register_cell(made, path);
            return Ok(Response::new(CreateCellResponse { tenant: made.tenant, cell: made.id }));
        }
        let (disk, staging) = stage_for(&self.daemon, tenant).await?;
        let made = match cells::create(
            &self.daemon,
            staging.clone(),
            capacity,
            cladefs_core::CellId { tenant, id: 0 },
            (token, kind, upload_interval, ephemeral),
        )
        .await
        {
            Ok(made) => made,
            Err(err) => {
                cleanup_staging(&self.daemon, staging).await;
                return Err(cell_status(err));
            }
        };
        let _ = commit_staged(&self.daemon, disk, made, staging).await?;
        Ok(Response::new(CreateCellResponse { tenant: made.tenant, cell: made.id }))
    }

    async fn import_image(
        &self,
        request: Request<ImportImageRequest>,
    ) -> Result<Response<ImportImageResponse>, Status> {
        let ImportImageRequest {
            capacity,
            image,
            reference,
            tenant,
            filesystem,
            make_version,
            ephemeral,
        } = request.into_inner();
        let image = input_path(image)?;
        let reference = Some(reference).filter(|reference| !reference.is_empty());
        let fs = ImportFilesystem::try_from(filesystem).map_err(|_| status(Errno::EINVAL))?;
        #[allow(deprecated)]
        let disk_fs = match fs {
            ImportFilesystem::Fxfs => {
                return Err(saying(
                    Errno::ENOTSUP,
                    "Fxfs image import has been removed (hotbed question 673); specify \
                     IMPORT_FILESYSTEM_XFS, IMPORT_FILESYSTEM_EXT4, or IMPORT_FILESYSTEM_RAW"
                        .to_owned(),
                ));
            }
            ImportFilesystem::Ext4 => cladefs_fs::import::DiskFs::Ext4,
            ImportFilesystem::Xfs => cladefs_fs::import::DiskFs::Xfs,
            ImportFilesystem::Raw => cladefs_fs::import::DiskFs::Raw,
        };
        let options =
            cladefs_fs::import::DiskImportOptions { fs: disk_fs, make_version, ephemeral };
        let (made, version) =
            import_disk(&self.daemon, tenant, capacity, image, reference, options).await?;
        Ok(Response::new(ImportImageResponse {
            tenant: made.tenant,
            cell: made.id,
            version: version.unwrap_or(0),
        }))
    }

    async fn import_memory(
        &self,
        request: Request<ImportMemoryRequest>,
    ) -> Result<Response<ImportMemoryResponse>, Status> {
        let ImportMemoryRequest { file, tenant, make_version, ephemeral } = request.into_inner();
        let file = input_path(file)?;
        if ephemeral && make_version {
            return Err(status(Errno::EINVAL));
        }
        room_for_a_cell(&self.daemon)?;
        let (disk, staging) = stage_for(&self.daemon, tenant).await?;
        let (made, version) = match cells::import_memory(
            &self.daemon,
            staging.clone(),
            file,
            tenant,
            make_version,
            ephemeral,
        )
        .await
        {
            Ok(imported) => imported,
            Err(err) => {
                cleanup_staging(&self.daemon, staging).await;
                return Err(cell_status(err));
            }
        };
        let _final_path = commit_staged(&self.daemon, disk, made, staging).await?;
        Ok(Response::new(ImportMemoryResponse {
            tenant: made.tenant,
            cell: made.id,
            version: version.unwrap_or(0),
        }))
    }

    async fn fork_cell(
        &self,
        request: Request<ForkCellRequest>,
    ) -> Result<Response<ForkCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::fork_cell").await;
        #[allow(deprecated)]
        let ForkCellRequest {
            version,
            tenant: of_tenant,
            cell,
            ephemeral,
            target_tenant,
            persistent,
            warm,
            token,
            capacity,
            fsync,
        } = request.into_inner();
        let of = cell_id(of_tenant, cell)?;
        let fsync = check_fsync_level(&self.daemon, fsync, None).await?;
        // Contradictory request: deprecated `ephemeral: true` alongside `persistent: Some(true)`.
        if ephemeral && persistent == Some(true) {
            return Err(status(Errno::EINVAL));
        }
        let is_ephemeral = match persistent {
            Some(persistent) => !persistent,
            None => ephemeral,
        };
        if is_ephemeral && fsync == bucket_cell::layout::Fsync::Wal {
            return Err(status(Errno::EINVAL));
        }
        room_for_a_cell(&self.daemon)?;
        if version == 0 && is_ephemeral {
            return Err(status(Errno::EINVAL));
        }
        // cladefs: no placement but its host's holds an ephemeral cell (board 16305).
        if is_ephemeral && token.is_some() {
            return Err(saying(
                Errno::ENOTSUP,
                "an ephemeral cell takes no placement token: its host's alone holds it".to_owned(),
            ));
        }
        // cladefs: sized in the same call: a persistent fork of a version's alone (board 16305).
        let capacity = capacity.unwrap_or(0);
        if capacity != 0 && (is_ephemeral || version == 0) {
            return Err(saying(
                Errno::EINVAL,
                "a capacity is given a persistent fork of a version alone".to_owned(),
            ));
        }
        let explicit_tenant = target_tenant.filter(|&t| t != 0);
        let dest_tenant = explicit_tenant.unwrap_or(of.tenant);
        let pool = Arc::clone(self.disk_pool()?);
        if version != 0 && is_ephemeral {
            let disk = pool.pick_disk().map_err(status)?;
            let disk_dir = Arc::clone(&disk);
            let tenant_dir = cells::blocking(move || {
                crate::disks::DiskPool::ensure_tenant_dir(&disk_dir, dest_tenant)
            })
            .await
            .map_err(status)?;
            let (forked, final_path) = match cells::fork_ephemeral_of_version_in(
                &self.daemon,
                of,
                version,
                tenant_dir,
                explicit_tenant,
            )
            .await
            {
                Ok(forked) => forked,
                Err(err) => return Err(self.status_for_cell(of, err).await),
            };
            pool.register_cell(forked, final_path);
            if warm == Some(true) {
                let _ = cells::warm_version(&self.daemon, of, version, explicit_tenant).await;
            }
            return Ok(Response::new(ForkCellResponse { tenant: forked.tenant, cell: forked.id }));
        }
        if version != 0 {
            // cladefs: made on the host, in its canonical directory, opened on the version's state
            // as the host holds it, sized and placed as asked, its fork's protocol in the background
            // (board 16305, doc-33 "Cells made off the bucket path"): the call writes nothing to the
            // bucket.
            let disk = pool.pick_disk().map_err(status)?;
            let of_version = (of, version, explicit_tenant);
            let into = (&disk, dest_tenant);
            let asked = (token, capacity);
            let forking =
                cells::fork_local_with_fsync(&self.daemon, of_version, into, asked, fsync);
            // Boxed (board 16216): it holds a cell's opening.
            let forked = Box::pin(forking).await;
            let (forked, path) = match forked {
                Ok(forked) => forked,
                Err(err) => return Err(self.status_for_cell(of, err).await),
            };
            pool.register_cell(forked, path);
            if warm == Some(true) {
                let _ = cells::warm_version(&self.daemon, of, version, explicit_tenant).await;
            }
            return Ok(Response::new(ForkCellResponse { tenant: forked.tenant, cell: forked.id }));
        }
        // cladefs: a live fork makes its child on this host in its canonical directory and runs
        // the child's fork bucket protocol in the background, as a version fork does (board
        // 16541): no child head/reference request runs on ForkCell's path.
        let disk = pool.pick_disk().map_err(status)?;
        let (_, from_path) = self.resolve_cell(of.tenant, of.id).await?;
        let forking = cells::fork_live_local_with_fsync(
            &self.daemon,
            from_path,
            (&disk, dest_tenant),
            token,
            fsync,
        );
        // Boxed (board 16216): it holds a cell's opening.
        let forked = Box::pin(forking).await;
        let (forked, path) = match forked {
            Ok(forked) => forked,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        pool.register_cell(forked, path);
        Ok(Response::new(ForkCellResponse { tenant: forked.tenant, cell: forked.id }))
    }

    async fn warm_version(
        &self,
        request: Request<WarmVersionRequest>,
    ) -> Result<Response<WarmVersionResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::warm_version").await;
        let WarmVersionRequest { tenant: of_tenant, cell, version, target_tenant } =
            request.into_inner();
        let of = cell_id(of_tenant, cell)?;
        if version == 0 {
            return Err(status(Errno::EINVAL));
        }
        let explicit_tenant = target_tenant.filter(|&t| t != 0);
        let scheduled = match cells::warm_version(&self.daemon, of, version, explicit_tenant).await
        {
            Ok(scheduled) => scheduled,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        Ok(Response::new(WarmVersionResponse { scheduled }))
    }

    async fn migrate_ephemeral_cell(
        &self,
        request: Request<MigrateEphemeralCellRequest>,
    ) -> Result<Response<MigrateEphemeralCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::migrate").await;
        let MigrateEphemeralCellRequest { peer, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let migration = crate::migration::migrate_on(&self.daemon, cell_dir, peer).await?;
        Ok(Response::new(MigrateEphemeralCellResponse { migration }))
    }

    async fn hand_over_ephemeral_cell(
        &self,
        request: Request<HandOverEphemeralCellRequest>,
    ) -> Result<Response<HandOverEphemeralCellResponse>, Status> {
        let HandOverEphemeralCellRequest { tenant, cell } = request.into_inner();
        let (id, cell_dir) = self.resolve_migrating_cell(tenant, cell).await?;
        crate::migration::hand_over_on(&self.daemon, cell_dir).await?;
        if let Some(pool) = self.daemon.disk_pool() {
            pool.forget_cell(id);
        }
        Ok(Response::new(HandOverEphemeralCellResponse {}))
    }

    async fn abort_ephemeral_migration(
        &self,
        request: Request<AbortEphemeralMigrationRequest>,
    ) -> Result<Response<AbortEphemeralMigrationResponse>, Status> {
        let AbortEphemeralMigrationRequest { tenant, cell } = request.into_inner();
        let (id, cell_dir) = self.resolve_migrating_cell(tenant, cell).await?;
        let done = crate::migration::abort_on(&self.daemon, cell_dir).await;
        if let Err(ref err) = done
            && errno(err) == Some(Errno::EEXIST)
            && let Some(pool) = self.daemon.disk_pool()
        {
            pool.forget_cell(id);
        }
        done.map(|()| Response::new(AbortEphemeralMigrationResponse {}))
    }

    async fn wait_ephemeral_hand_over(
        &self,
        request: Request<WaitEphemeralHandOverRequest>,
    ) -> Result<Response<WaitEphemeralHandOverResponse>, Status> {
        let WaitEphemeralHandOverRequest { tenant, cell, migration } = request.into_inner();
        let id = cell_id(tenant, cell)?;
        let waited = super::migration::wait_hand_over_on(&self.daemon, id, migration).await?;
        Ok(Response::new(WaitEphemeralHandOverResponse {
            migration: waited.migration,
            tenant: waited.cell.tenant,
            cell: waited.cell.id,
        }))
    }

    async fn prepare_ephemeral_promotion(
        &self,
        request: Request<PrepareEphemeralPromotionRequest>,
    ) -> Result<Response<PrepareEphemeralPromotionResponse>, Status> {
        let PrepareEphemeralPromotionRequest { tenant, cell, token } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let promoted = crate::promote::prepare_on(&self.daemon, cell_dir, token).await?;
        Ok(Response::new(PrepareEphemeralPromotionResponse {
            tenant: promoted.tenant,
            cell: promoted.id,
        }))
    }

    async fn promote_ephemeral_cell(
        &self,
        request: Request<PromoteEphemeralCellRequest>,
    ) -> Result<Response<PromoteEphemeralCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::promote").await;
        let PromoteEphemeralCellRequest { tenant, cell, token } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let promoted = crate::promote::promote_on(&self.daemon, cell_dir, token).await?;
        Ok(Response::new(PromoteEphemeralCellResponse {
            tenant: promoted.cell.tenant,
            cell: promoted.cell.id,
            segments_uploaded: promoted.segments_uploaded,
            extents_uploaded: promoted.extents_uploaded,
            bytes_uploaded: promoted.bytes_uploaded,
        }))
    }

    async fn abort_ephemeral_promotion(
        &self,
        request: Request<AbortEphemeralPromotionRequest>,
    ) -> Result<Response<AbortEphemeralPromotionResponse>, Status> {
        let AbortEphemeralPromotionRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        crate::promote::abort_on(&self.daemon, cell_dir).await?;
        Ok(Response::new(AbortEphemeralPromotionResponse {}))
    }

    async fn mount_disk(
        &self,
        request: Request<MountDiskRequest>,
    ) -> Result<Response<MountDiskResponse>, Status> {
        let MountDiskRequest { tenant, cell, version } = request.into_inner();
        let of = cell_id(tenant, cell)?;
        // Version 0, none, refused there (`EINVAL`), as UnmountDisk's.
        let mounted = match crate::mounted::mount(&self.daemon, (of, version)).await {
            Ok(mounted) => mounted,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        Ok(Response::new(MountDiskResponse {
            device: mounted.device.to_string_lossy().into_owned(),
            size: mounted.size,
        }))
    }

    async fn unmount_disk(
        &self,
        request: Request<UnmountDiskRequest>,
    ) -> Result<Response<UnmountDiskResponse>, Status> {
        let UnmountDiskRequest { tenant, cell, version, force } = request.into_inner();
        let of = cell_id(tenant, cell)?;
        crate::mounted::unmount(&self.daemon, (of, version), force).await.map_err(status)?;
        Ok(Response::new(UnmountDiskResponse {}))
    }

    async fn list_mounted_disks(
        &self,
        _: Request<ListMountedDisksRequest>,
    ) -> Result<Response<ListMountedDisksResponse>, Status> {
        let disks = crate::mounted::list(&self.daemon).into_iter().map(|mounted| MountedDisk {
            tenant: mounted.key.0.tenant,
            cell: mounted.key.0.id,
            version: mounted.key.1,
            device: mounted.device.to_string_lossy().into_owned(),
            size: mounted.size,
            reads: mounted.reads,
            bytes_read: mounted.bytes_read,
            errors: mounted.errors,
        });
        Ok(Response::new(ListMountedDisksResponse { disks: disks.collect() }))
    }

    async fn serve9p(
        &self,
        request: Request<Serve9pRequest>,
    ) -> Result<Response<Serve9pResponse>, Status> {
        let Serve9pRequest { tenant, cell, version, read_only, listen_addr } = request.into_inner();
        let of = cell_id(tenant, cell)?;
        let listen = (!listen_addr.is_empty()).then_some(listen_addr);
        let exported = match crate::export::serve(
            &self.daemon,
            (of, version, crate::export::Protocol::NineP),
            read_only,
            listen,
        )
        .await
        {
            Ok(exported) => exported,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        Ok(Response::new(Serve9pResponse {
            address: exported.address,
            read_only: exported.read_only,
            tls: exported.tls,
        }))
    }

    async fn stop9p(
        &self,
        request: Request<Stop9pRequest>,
    ) -> Result<Response<Stop9pResponse>, Status> {
        let Stop9pRequest { tenant, cell, version, force } = request.into_inner();
        let of = cell_id(tenant, cell)?;
        crate::export::stop(&self.daemon, (of, version, crate::export::Protocol::NineP), force)
            .await
            .map_err(status)?;
        Ok(Response::new(Stop9pResponse {}))
    }

    async fn list9p_exports(
        &self,
        _: Request<List9pExportsRequest>,
    ) -> Result<Response<List9pExportsResponse>, Status> {
        let exports = crate::export::list(&self.daemon, crate::export::Protocol::NineP)
            .into_iter()
            .map(|e| Export9p {
                tenant: e.key.0.tenant,
                cell: e.key.0.id,
                version: e.key.1,
                address: e.address,
                read_only: e.read_only,
                tls: e.tls,
                connections: e.connections,
                bytes_sent: e.bytes_sent,
                bytes_received: e.bytes_received,
                errors: e.errors,
            });
        Ok(Response::new(List9pExportsResponse { exports: exports.collect() }))
    }

    async fn serve_nfs(
        &self,
        request: Request<ServeNfsRequest>,
    ) -> Result<Response<ServeNfsResponse>, Status> {
        let ServeNfsRequest { tenant, cell, version, read_only, listen_addr } =
            request.into_inner();
        let of = cell_id(tenant, cell)?;
        let listen = (!listen_addr.is_empty()).then_some(listen_addr);
        let exported = match crate::export::serve(
            &self.daemon,
            (of, version, crate::export::Protocol::Nfs4),
            read_only,
            listen,
        )
        .await
        {
            Ok(exported) => exported,
            Err(err) => return Err(self.status_for_cell(of, err).await),
        };
        Ok(Response::new(ServeNfsResponse {
            address: exported.address,
            read_only: exported.read_only,
            tls: exported.tls,
        }))
    }

    async fn stop_nfs(
        &self,
        request: Request<StopNfsRequest>,
    ) -> Result<Response<StopNfsResponse>, Status> {
        let StopNfsRequest { tenant, cell, version, force } = request.into_inner();
        let of = cell_id(tenant, cell)?;
        crate::export::stop(&self.daemon, (of, version, crate::export::Protocol::Nfs4), force)
            .await
            .map_err(status)?;
        Ok(Response::new(StopNfsResponse {}))
    }

    async fn list_nfs_exports(
        &self,
        _: Request<ListNfsExportsRequest>,
    ) -> Result<Response<ListNfsExportsResponse>, Status> {
        let exports = crate::export::list(&self.daemon, crate::export::Protocol::Nfs4)
            .into_iter()
            .map(|e| ExportNfs {
                tenant: e.key.0.tenant,
                cell: e.key.0.id,
                version: e.key.1,
                address: e.address,
                read_only: e.read_only,
                tls: e.tls,
                connections: e.connections,
                bytes_sent: e.bytes_sent,
                bytes_received: e.bytes_received,
                errors: e.errors,
            });
        Ok(Response::new(ListNfsExportsResponse { exports: exports.collect() }))
    }

    async fn decommission_host(
        &self,
        request: Request<DecommissionHostRequest>,
    ) -> Result<Response<DecommissionHostResponse>, Status> {
        let DecommissionHostRequest { incarnation, most } = request.into_inner();
        let most = match most {
            0 => DECOMMISSION_MOST,
            most => usize::try_from(most).unwrap_or(usize::MAX),
        };
        let said = base32_id::Short(incarnation);
        let decommissioned = async {
            // cladefs: an incarnation no host makes (each makes an odd one, `ephemeral_host`), or
            // this daemon's own, whose live cells' references it would retire (board 8519): a
            // mistyped ID, refused before anything is written. Its directory not opened (ENOTSUP),
            // the daemon has no incarnation to be.
            let own = cladefs_core::ephemeral_host::host_on(&self.daemon.host)
                .is_ok_and(|host| host.incarnation() == incarnation);
            if incarnation % 2 == 0 || own {
                log::warn!(
                    "cladefsd: decommissioning host {said}: refused, no host's to decommission"
                );
                return Err(status(Errno::EINVAL));
            }
            let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
            let what = format!("decommissioning host {said}");
            let buckets = cladefs_core::caller::until_gone(bucket.ephemeral_buckets())
                .await
                .ok_or_else(|| status(Errno::ECONNABORTED))?
                .map_err(|err| bucket_status(&what, err))?;
            let decommissioning =
                bucket_cell::lifecycle::decommission(&*bucket, &buckets, incarnation, most);
            let done = decommissioning.await.map_err(|err| bucket_status(&what, err))?;
            let bucket_cell::lifecycle::Decommissioned { retired, left } = done;
            let auth = bucket_cell::events::authority(&bucket)
                .await
                .map_err(|err| bucket_status(&what, err))?;
            bucket_cell::events::publish(
                &*auth,
                bucket_cell::events::Publish::HostDecommissioned(incarnation),
            )
            .await
            .map_err(|err| bucket_status(&what, err))?;
            match retired + left {
                0 => log::warn!("cladefsd: decommissioning host {said}: no references of its"),
                _ => log::info!(
                    "cladefsd: decommissioning host {said}: retired {retired}, left {left}"
                ),
            }
            Ok::<_, Status>(DecommissionHostResponse { retired: retired as u64, left: left as u64 })
        };
        decommissioned.await.map(Response::new)
    }

    async fn list_ephemeral_hosts(
        &self,
        _: Request<ListEphemeralHostsRequest>,
    ) -> Result<Response<ListEphemeralHostsResponse>, Status> {
        let listed = async {
            let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
            let what = "listing the ephemeral cells' hosts";
            let buckets = cladefs_core::caller::until_gone(bucket.ephemeral_buckets())
                .await
                .ok_or_else(|| status(Errno::ECONNABORTED))?
                .map_err(|err| bucket_status(what, err))?;
            let hosts = cladefs_core::caller::until_gone(bucket_cell::lifecycle::ephemeral_hosts(
                &*bucket, &buckets,
            ))
            .await
            .ok_or_else(|| status(Errno::ECONNABORTED))?;
            let hosts = hosts.map_err(|refused| bucket_status(what, refused.into()))?;
            let hosts = hosts.into_iter().map(|(incarnation, host)| EphemeralHost {
                incarnation,
                references: host.references as u64,
                decommissioned: host.decommissioned,
            });
            Ok::<_, Status>(ListEphemeralHostsResponse { hosts: hosts.collect() })
        };
        let listed = listed.await?;
        bounded("ListEphemeralHosts", listed, "decommission hosts gone for good")
    }

    async fn serve_memory(
        &self,
        request: Request<ServeMemoryRequest>,
    ) -> Result<Response<ServeMemoryResponse>, Status> {
        let ServeMemoryRequest {
            tenant,
            cell,
            socket,
            persist_deadline_ms,
            uid,
            gid,
            connect_deadline_ms,
            diff_files,
        } = request.into_inner();
        let socket = input_path(socket)?;
        let diff_files: Vec<PathBuf> =
            diff_files.into_iter().map(input_path).collect::<Result<_, _>>()?;
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let millis = |ms: u64| Some(ms).filter(|&ms| ms > 0).map(std::time::Duration::from_millis);
        let served = MemoryServed {
            socket,
            owner: (uid, gid),
            connect_deadline: millis(connect_deadline_ms),
            persist_deadline: millis(persist_deadline_ms),
            diff_files,
        };
        reply(serve_memory(&self.daemon, tenant, &cell_dir, served).await)
    }

    async fn delete_cell(
        &self,
        request: Request<DeleteCellRequest>,
    ) -> Result<Response<DeleteCellResponse>, Status> {
        let DeleteCellRequest { tenant, cell } = request.into_inner();
        self.remove_cell(tenant, cell, false, DeleteCellResponse {}).await
    }

    async fn drop_cell(
        &self,
        request: Request<DropCellRequest>,
    ) -> Result<Response<DropCellResponse>, Status> {
        let DropCellRequest { tenant, cell } = request.into_inner();
        self.remove_cell(tenant, cell, true, DropCellResponse {}).await
    }

    async fn resize_cell(
        &self,
        request: Request<ResizeCellRequest>,
    ) -> Result<Response<ResizeCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::resize_cell").await;
        let ResizeCellRequest { capacity, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::resize(&self.daemon, cell_dir, capacity).await.map(|()| ResizeCellResponse {}))
    }

    async fn place_cell(
        &self,
        request: Request<PlaceCellRequest>,
    ) -> Result<Response<PlaceCellResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::place_cell").await;
        let PlaceCellRequest { token, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::place(&self.daemon, cell_dir, token).await.map(|()| PlaceCellResponse {}))
    }

    async fn make_public(
        &self,
        request: Request<MakePublicRequest>,
    ) -> Result<Response<MakePublicResponse>, Status> {
        let MakePublicRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::make_public(&self.daemon, cell_dir).await.map(|()| MakePublicResponse {}))
    }

    async fn make_version(
        &self,
        request: Request<MakeVersionRequest>,
    ) -> Result<Response<MakeVersionResponse>, Status> {
        let MakeVersionRequest { keep_last, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let keep_last = Some(keep_last).filter(|&keep| keep > 0);
        let made = cells::make_version(&self.daemon, cell_dir, keep_last).await;
        reply(made.map(|version| MakeVersionResponse { version }))
    }

    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
    ) -> Result<Response<ListVersionsResponse>, Status> {
        let ListVersionsRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let versions = cells::versions(&self.daemon, cell_dir).await.map_err(status)?;
        let listed = ListVersionsResponse {
            versions: (versions.into_iter())
                .map(|cladefs_core::VersionInfo { id, uploaded, shared }| Version {
                    id,
                    uploaded,
                    shared,
                })
                .collect(),
        };
        bounded("ListVersions", listed, "drop versions (DropVersions)")
    }

    async fn drop_versions(
        &self,
        request: Request<DropVersionsRequest>,
    ) -> Result<Response<DropVersionsResponse>, Status> {
        let DropVersionsRequest { versions, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let dropped =
            cells::drop_versions(&self.daemon, cell_dir, versions.into_iter().collect()).await;
        reply(dropped.map(|()| DropVersionsResponse {}))
    }

    async fn share_version(
        &self,
        request: Request<ShareVersionRequest>,
    ) -> Result<Response<ShareVersionResponse>, Status> {
        let ShareVersionRequest { version, shared, tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        let shared = cells::share_version(&self.daemon, cell_dir, version, shared).await;
        reply(shared.map(|()| ShareVersionResponse {}))
    }

    async fn sync_cell(
        &self,
        request: Request<SyncCellRequest>,
    ) -> Result<Response<SyncCellResponse>, Status> {
        let SyncCellRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::sync(&self.daemon, cell_dir).await.map(|()| SyncCellResponse {}))
    }

    async fn stat_cell(
        &self,
        request: Request<StatCellRequest>,
    ) -> Result<Response<StatCellResponse>, Status> {
        let StatCellRequest { tenant, cell } = request.into_inner();
        let (_, cell_dir) = self.resolve_cell(tenant, cell).await?;
        reply(cells::stat(&self.daemon, cell_dir).await.map(stat_response))
    }

    async fn list_cells(
        &self,
        _request: Request<ListCellsRequest>,
    ) -> Result<Response<ListCellsResponse>, Status> {
        let pool = self.daemon.disk_pool();
        let cells = cells::list(&self.daemon).map_err(status)?.into_iter().map(|(path, state)| {
            let disk_id = pool.and_then(|pool| pool.disk_id_for_path(&path)).unwrap_or_default();
            ListedCell {
                tenant: state.cell.tenant,
                cell: state.cell.id,
                disk_id,
                stat: Some(stat_response(state)),
            }
        });
        let listed = ListCellsResponse { stores: cells.collect() };
        bounded("ListCells", listed, "StatCell each cell instead")
    }

    async fn get_counters(
        &self,
        _request: Request<GetCountersRequest>,
    ) -> Result<Response<GetCountersResponse>, Status> {
        let cladefs_core::stats::Stats {
            maps,
            map_ns,
            faults,
            fault_ns,
            page_ins,
            page_in_bytes,
            fetched_bytes,
            reads,
            read_bytes,
            read_stored_bytes,
            prefetches,
            unpacks,
            // The VM processes' changes to their windows, as they told the daemon, which its
            // stats file and metrics report: not the API.
            stage_ops: _,
            stage_ns: _,
            commits,
            commit_ns,
            commit_store_ns,
            commit_wait_ns,
            segment_closes,
            segment_close_ns,
            // cladefs: the maps the daemon sent the VM processes' windows, which its stats file and
            // metrics report: not the API (TASK-108.1).
            stage_maps: _,
            stage_map_bytes: _,
            // And the VM processes' changes that took access away, as they told it (TASK-91.16).
            stage_overwrites: _,
            stage_leave_outs: _,
            // And the extent cache's trims (TASK-109.2).
            cache_trims: _,
            cache_trim_ns: _,
            // And the faults by kind (TASK-111.1).
            fault_refusals: _,
            fault_waits: _,
            // And the windows' runs of pages (TASK-131.1).
            stage_segments: _,
            // And the runs of private pages they made (TASK-164.10).
            stage_private_runs: _,
            stage_private_pages: _,
            stage_private_ns: _,
            vm_private_requests: _,
            vm_private_request_ns: _,
            // How well forks' boots were predicted, and what of it was read into memory ahead of
            // them, which its stats file and metrics report.
            predicted_units: _,
            predicted_read: _,
            predicted_unread: _,
            read_unpredicted: _,
            prefetch_page_ins: _,
        } = cladefs_core::stats::stats();
        use bucket_cell::object_bucket::{Request, Upload};
        let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?.stats();
        let object_storage = Some(ObjectStorageStats {
            requests: (Request::ALL.into_iter())
                .map(|request| (request.name().to_owned(), bucket.requests(request)))
                .collect(),
            uploaded_bytes: (Upload::ALL.into_iter())
                .map(|upload| (upload.name().to_owned(), bucket.uploaded(upload)))
                .collect(),
            downloaded_bytes: bucket.downloaded,
            failures: (Request::ALL.into_iter())
                .map(|request| (request.name().to_owned(), bucket.failures(request)))
                .collect(),
        });
        Ok(Response::new(GetCountersResponse {
            maps,
            map_ns,
            faults,
            fault_ns,
            page_ins,
            page_in_bytes,
            fetched_bytes,
            reads,
            read_bytes,
            read_stored_bytes,
            prefetches,
            unpacks,
            object_storage,
            commits,
            commit_ns,
            commit_store_ns,
            commit_wait_ns,
            segment_closes,
            segment_close_ns,
        }))
    }

    async fn get_stats(
        &self,
        request: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        let GetStatsRequest { wait_ms, leave_out_histograms, leave_out_guests, leave_out_vms } =
            request.into_inner();
        let wait = match wait_ms {
            0 => crate::stats::WAIT,
            ms => std::time::Duration::from_millis(ms.into()),
        };
        let stats = crate::stats::take_on(&self.daemon, wait, !leave_out_vms).await;
        let answer = stats_response(&self.daemon, stats, (leave_out_histograms, leave_out_guests));
        let smaller = match (leave_out_histograms, leave_out_guests, leave_out_vms) {
            (false, false, _) => "leave out the guests' histograms (leave_out_histograms)",
            (true, false, _) => "leave out the guests' stats (leave_out_guests)",
            (_, true, _) => "leave out the VM processes (leave_out_vms)",
        };
        bounded("GetStats", answer, smaller)
    }

    async fn grant(
        &self,
        request: Request<GrantRequest>,
    ) -> Result<Response<GrantResponse>, Status> {
        let GrantRequest { tenant, uid, gid } = request.into_inner();
        let pool = Arc::clone(self.disk_pool()?);
        let grants = self.grants.clone();
        let granted = cells::blocking(move || {
            let all_dirs = pool.ensure_tenant_dirs(tenant)?;
            let socket = grants.grant_many(tenant, &all_dirs, (uid, gid))?;
            let socket = socket.into_os_string().into_string().map_err(|_| Errno::EINVAL)?;
            Ok(GrantResponse { socket })
        });
        reply(granted.await)
    }

    async fn revoke(
        &self,
        request: Request<RevokeRequest>,
    ) -> Result<Response<RevokeResponse>, Status> {
        let tenant = request.into_inner().tenant;
        let grants = self.grants.clone();
        reply(cells::blocking(move || grants.revoke(tenant).map(|()| RevokeResponse {})).await)
    }

    async fn set_memory_limit(
        &self,
        request: Request<SetMemoryLimitRequest>,
    ) -> Result<Response<SetMemoryLimitResponse>, Status> {
        let SetMemoryLimitRequest { tenant, bytes } = request.into_inner();
        reply(memory::set_limit_on(&self.daemon, tenant, bytes).map(|()| SetMemoryLimitResponse {}))
    }

    async fn set_memory_weight(
        &self,
        request: Request<SetMemoryWeightRequest>,
    ) -> Result<Response<SetMemoryWeightResponse>, Status> {
        let SetMemoryWeightRequest { tenant, weight } = request.into_inner();
        reply(
            memory::set_weight_on(&self.daemon, tenant, weight)
                .map(|()| SetMemoryWeightResponse {}),
        )
    }

    async fn set_tenant_in_flight(
        &self,
        request: Request<SetTenantInFlightRequest>,
    ) -> Result<Response<SetTenantInFlightResponse>, Status> {
        let SetTenantInFlightRequest { tenant, bytes } = request.into_inner();
        reply(
            memory::set_in_flight_on(&self.daemon, tenant, bytes)
                .map(|()| SetTenantInFlightResponse {}),
        )
    }

    async fn shrink_memory(
        &self,
        request: Request<ShrinkMemoryRequest>,
    ) -> Result<Response<ShrinkMemoryResponse>, Status> {
        bucket_cell::buggify::maybe_yield("control::shrink_memory").await;
        let ShrinkMemoryRequest { tenant, target_bytes } = request.into_inner();
        // cladefs: on the call's task: its evictions' passes are synchronous, and it waits for the
        // pages they evict holding no thread (board 2946).
        let shrunk = memory::shrink_on(&self.daemon, tenant, target_bytes).await;
        reply(shrunk.map(|bytes| ShrinkMemoryResponse { bytes }))
    }

    async fn set_disk_limit(
        &self,
        request: Request<SetDiskLimitRequest>,
    ) -> Result<Response<SetDiskLimitResponse>, Status> {
        let SetDiskLimitRequest { tenant, bytes } = request.into_inner();
        reply(disk::set_limit_on(&self.daemon, tenant, bytes).map(|()| SetDiskLimitResponse {}))
    }

    async fn get_tenant_disk(
        &self,
        request: Request<GetTenantDiskRequest>,
    ) -> Result<Response<GetTenantDiskResponse>, Status> {
        let tenant = request.into_inner().tenant;
        let response = |disk::Counted { bytes, limit, reserved }| GetTenantDiskResponse {
            bytes,
            limit_bytes: limit,
            reserved_bytes: reserved,
        };
        reply(disk::count_on(&self.daemon, tenant).map(response))
    }

    async fn set_disk_weight(
        &self,
        request: Request<SetDiskWeightRequest>,
    ) -> Result<Response<SetDiskWeightResponse>, Status> {
        let SetDiskWeightRequest { tenant, weight } = request.into_inner();
        reply(disk::set_weight_on(&self.daemon, tenant, weight).map(|()| SetDiskWeightResponse {}))
    }

    async fn set_scoped_peers(
        &self,
        request: Request<SetScopedPeersRequest>,
    ) -> Result<Response<SetPeersResponse>, Status> {
        let _update = self.daemon.peers_update.lock().await;
        let SetScopedPeersRequest { peers } = request.into_inner();
        let resolved = match crate::peers::resolve_scoped_peers(&self.daemon, peers) {
            Ok(resolved) => resolved,
            Err(errno) => return reply(Err(errno)),
        };
        reply(crate::peers::set_local_on(&self.daemon, resolved).map(|()| SetPeersResponse {}))
    }

    async fn set_peers(
        &self,
        request: Request<SetPeersRequest>,
    ) -> Result<Response<SetPeersResponse>, Status> {
        let _update = self.daemon.peers_update.lock().await;
        #[allow(deprecated)]
        let SetPeersRequest { addresses, peers, scoped } = request.into_inner();
        let (resolved, publish_events) =
            match crate::peers::resolve_set_peers(&self.daemon, addresses, peers, scoped) {
                Ok(resolved) => resolved,
                Err(errno) => return reply(Err(errno)),
            };
        if !publish_events {
            return reply(
                crate::peers::set_local_on(&self.daemon, resolved).map(|()| SetPeersResponse {}),
            );
        }
        // Refuse legacy flat `SetPeers` on a daemon already switched to scoped governance before
        // touching the bucket-global `events` log (review 517 finding 3315).
        if crate::peers::is_scoped_governed(&self.daemon) {
            return Err(Status::failed_precondition(
                "this daemon's peer list is governed by SetScopedPeers; use SetScopedPeers instead",
            ));
        }
        // cladefs: thin v1 gRPC shim over global `events` (board 11711): for unscoped single-site
        // daemons, publish `PeersUpdated` so other unscoped daemons sharing the bucket converge
        // without fan-out, then apply locally.
        let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
        let authority =
            cladefs_core::caller::until_gone(bucket_cell::events::resolve_authority(&bucket))
                .await
                .ok_or_else(|| status(Errno::ECONNABORTED))?;
        let published = match authority {
            Ok((auth, number)) => bucket_cell::events::publish(
                &*auth,
                bucket_cell::events::Publish::PeersUpdated {
                    bucket: number,
                    addresses: resolved.clone(),
                },
            )
            .await
            .map(|log| (number, log)),
            Err(err) => Err(err),
        };
        let (number, log) = match published {
            Ok(published) => published,
            Err(err) => {
                let failure = local_cell::upload::Failure::Bucket(err);
                let errno = cladefs_core::bucket::errno(&failure).unwrap_or(Errno::EIO);
                log::error!("cladefsd: publishing SetPeers to events: {failure}");
                return Err(saying(errno, format!("publishing SetPeers to events: {failure}")));
            }
        };
        let generation = log.peers_for(number).map_or(0, |peers| peers.generation);
        match crate::peers::set_generation_on(&self.daemon, number, generation, resolved) {
            Ok(crate::peers::ApplyGeneration::Scoped) => Err(Status::failed_precondition(
                "this daemon's peer list switched to SetScopedPeers concurrently; use SetScopedPeers instead",
            )),
            Ok(crate::peers::ApplyGeneration::Applied | crate::peers::ApplyGeneration::Stale) => {
                Ok(Response::new(SetPeersResponse {}))
            }
            Err(errno) => reply(Err(errno)),
        }
    }

    async fn shred_cell(
        &self,
        request: Request<ShredCellRequest>,
    ) -> Result<Response<ShredCellResponse>, Status> {
        let ShredCellRequest { tenant, cell } = request.into_inner();
        let cell = cladefs_core::CellId { tenant, id: cell };
        let bucket = storage::daemon_bucket_on(&self.daemon).map_err(status)?;
        let shredded = cladefs_core::bucket::shred_cell_on(&self.daemon.host, &bucket, cell)
            .await
            .map_err(|err| {
                let failure = local_cell::upload::Failure::Bucket(err);
                let errno = cladefs_core::bucket::errno(&failure).unwrap_or(Errno::EIO);
                log::error!("cladefsd: shredding cell {cell}: {failure}");
                saying(errno, format!("shredding cell {cell}: {failure}"))
            })?;
        let (removed, forgotten) = shredded;
        let keks_removed = u32::try_from(removed).unwrap_or(u32::MAX);
        Ok(Response::new(ShredCellResponse {
            keks_removed,
            forgotten: Some(forgotten_of(forgotten)),
        }))
    }

    async fn forget_tenant_keys(
        &self,
        request: Request<ForgetTenantKeysRequest>,
    ) -> Result<Response<ForgetTenantKeysResponse>, Status> {
        let ForgetTenantKeysRequest { tenant, why } = request.into_inner();
        let why = match why.is_empty() {
            true => {
                format!("tenant {tenant}: its KEK is revoked or destroyed, the control API says")
            }
            false => why,
        };
        let scope = bucket_cell::keys::Scope::Tenant(tenant);
        let host = Arc::clone(&self.daemon.host);
        let forgotten =
            cells::blocking(move || Ok(cladefs_core::bucket::forget_on(&host, scope, &why))).await;
        reply(
            forgotten.map(|forgotten| ForgetTenantKeysResponse {
                forgotten: Some(forgotten_of(forgotten)),
            }),
        )
    }

    async fn shred_tenant(
        &self,
        request: Request<ShredTenantRequest>,
    ) -> Result<Response<ShredTenantResponse>, Status> {
        use cladefs_core::bucket::ShredError;
        let ShredTenantRequest { tenant } = request.into_inner();
        let (destroyed, forgotten) =
            cladefs_core::bucket::shred_tenant_on(&self.daemon.host, tenant).await.map_err(
                |err| {
                    let errno = match &err {
                        ShredError::InvalidTenant(_) => Errno::EINVAL,
                        ShredError::Unsupported(_) => Errno::ENOTSUP,
                        ShredError::Failed(_) => Errno::EIO,
                    };
                    log::error!("cladefsd: shredding tenant {tenant}: {err}");
                    saying(errno, err.to_string())
                },
            )?;
        let shredded_now = destroyed == bucket_cell::bucket_kms::Destroyed::Now;
        Ok(Response::new(ShredTenantResponse {
            shredded_now,
            forgotten: Some(forgotten_of(forgotten)),
        }))
    }

    async fn reload_kms(
        &self,
        request: Request<ReloadKmsRequest>,
    ) -> Result<Response<ReloadKmsResponse>, Status> {
        use bucket_cell::bucket_kms::Unreloaded;
        let ReloadKmsRequest {} = request.into_inner();
        let reloaded =
            cladefs_core::bucket::reload_kms_on(&self.daemon.host).await.map_err(|refused| {
                let errno = match &refused {
                    Unreloaded::Malformed(_) => Errno::EINVAL,
                    Unreloaded::InUse(_) => Errno::EBUSY,
                    Unreloaded::Unreached(_) => Errno::EIO,
                    Unreloaded::Unsupported(_) => Errno::ENOTSUP,
                };
                log::error!("cladefsd: reloading the KMS: {refused}");
                saying(errno, format!("reloading the KMS: {refused}"))
            })?;
        let ids = |ids: Vec<extent_keys::kms::master::MasterKeyId>| {
            ids.iter().map(ToString::to_string).collect()
        };
        let master_keys = (reloaded.master_keys.into_iter())
            .map(|changed| MasterKeysReloaded {
                bucket: changed.bucket.into(),
                added: ids(changed.added),
                removed: ids(changed.removed),
            })
            .collect();
        Ok(Response::new(ReloadKmsResponse { renamed: reloaded.renamed, master_keys }))
    }

    async fn list_disks(
        &self,
        _request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        use bucket_cell::host_disk::{DiskHealthState, DiskPlacement};
        let pool = Arc::clone(self.disk_pool()?);
        let disks = cells::blocking(move || {
            let mut out = Vec::with_capacity(pool.disks().len() + pool.degraded().len());
            for disk in pool.disks() {
                let hd = &disk.host_disk;
                let device = hd.dev().map_or_else(String::new, |dev| {
                    format!(
                        "{}:{}",
                        libc::major(dev as libc::dev_t),
                        libc::minor(dev as libc::dev_t)
                    )
                });
                // Sample failure on an offline/broken disk reports 0 size/free without failing the
                // whole ListDisks RPC.
                let (size_bytes, free_bytes) =
                    hd.sample().map_or((0, 0), |sample| (sample.size, sample.free));
                let state = match hd.health() {
                    DiskHealthState::Online => DiskHealthMode::DiskHealthOnline,
                    DiskHealthState::Suspect => DiskHealthMode::DiskHealthSuspect,
                    DiskHealthState::Offline => DiskHealthMode::DiskHealthOffline,
                    DiskHealthState::Returning => DiskHealthMode::DiskHealthReturning,
                } as i32;
                let placement = match disk.placement() {
                    DiskPlacement::ReadWrite => DiskPlacementMode::DiskPlacementReadWrite,
                    DiskPlacement::Drain => DiskPlacementMode::DiskPlacementDrain,
                    DiskPlacement::ReadOnly => DiskPlacementMode::DiskPlacementReadOnly,
                } as i32;
                out.push(DiskInfo {
                    id: disk.id.clone(),
                    device,
                    state,
                    placement,
                    size_bytes,
                    free_bytes,
                    cap_bytes: disk.cap().unwrap_or(0),
                    headroom_bytes: hd.headroom(),
                    allowance_bytes: hd.allowance(),
                    cells_bytes: hd.cells.bytes(),
                    reserved_bytes: hd.cells.reserved() + hd.cells.pledged(),
                    cache_bytes: hd.cache.get(),
                    cache_cap_bytes: disk.cache_cap().unwrap_or(0),
                    spare_bytes: disk.spare(),
                    under_pressure: hd.under_pressure(),
                    dirty_budget_bytes: disk.dirty_budget().unwrap_or(0),
                });
            }
            for degraded in pool.degraded() {
                let placement = match degraded.policy.placement {
                    DiskPlacement::ReadWrite => DiskPlacementMode::DiskPlacementReadWrite,
                    DiskPlacement::Drain => DiskPlacementMode::DiskPlacementDrain,
                    DiskPlacement::ReadOnly => DiskPlacementMode::DiskPlacementReadOnly,
                } as i32;
                out.push(DiskInfo {
                    id: degraded.id.clone(),
                    device: String::new(),
                    state: DiskHealthMode::DiskHealthOffline as i32,
                    placement,
                    size_bytes: 0,
                    free_bytes: 0,
                    cap_bytes: degraded.policy.cap.unwrap_or(0),
                    headroom_bytes: 0,
                    allowance_bytes: 0,
                    cells_bytes: 0,
                    reserved_bytes: 0,
                    cache_bytes: 0,
                    cache_cap_bytes: degraded.policy.cache_cap.unwrap_or(0),
                    spare_bytes: 0,
                    under_pressure: false,
                    dirty_budget_bytes: degraded.policy.dirty_budget.unwrap_or(0),
                });
            }
            Ok(out)
        })
        .await
        .map_err(status)?;
        bounded("ListDisks", ListDisksResponse { disks }, "fewer managed disks")
    }

    async fn set_disk_governance(
        &self,
        request: Request<SetDiskGovernanceRequest>,
    ) -> Result<Response<SetDiskGovernanceResponse>, Status> {
        use bucket_cell::host_disk::{DiskHeadroom, DiskPlacement};
        let SetDiskGovernanceRequest {
            id,
            cap_bytes,
            clear_cap,
            cache_cap_bytes,
            clear_cache_cap,
            headroom_bytes,
            headroom_percent,
            clear_headroom,
            dirty_budget_bytes,
            clear_dirty_budget,
            placement,
        } = request.into_inner();
        if id.is_empty()
            || (cap_bytes.is_some() && clear_cap)
            || (cache_cap_bytes.is_some() && clear_cache_cap)
            || (headroom_bytes.is_some() && headroom_percent.is_some())
            || ((headroom_bytes.is_some() || headroom_percent.is_some()) && clear_headroom)
            || (dirty_budget_bytes.is_some() && clear_dirty_budget)
        {
            return Err(status(Errno::EINVAL));
        }
        let placement = match placement {
            None => None,
            Some(raw) => Some(match DiskPlacementMode::try_from(raw) {
                Ok(DiskPlacementMode::DiskPlacementReadWrite) => DiskPlacement::ReadWrite,
                Ok(DiskPlacementMode::DiskPlacementDrain) => DiskPlacement::Drain,
                Ok(DiskPlacementMode::DiskPlacementReadOnly) => DiskPlacement::ReadOnly,
                Err(_) => return Err(status(Errno::EINVAL)),
            }),
        };
        let headroom = if clear_headroom {
            Some(None)
        } else if let Some(bytes) = headroom_bytes {
            Some(Some(DiskHeadroom::Bytes(bytes)))
        } else {
            headroom_percent.map(|pct| Some(DiskHeadroom::Percent(u64::from(pct))))
        };
        let update = crate::disks::GovernanceUpdate {
            cap: if clear_cap { Some(None) } else { cap_bytes.map(Some) },
            cache_cap: if clear_cache_cap { Some(None) } else { cache_cap_bytes.map(Some) },
            headroom,
            dirty_budget: if clear_dirty_budget {
                Some(None)
            } else {
                dirty_budget_bytes.map(Some)
            },
            placement,
        };
        let pool = self.disk_pool()?;
        reply(pool.update_governance(&id, update).map(|()| SetDiskGovernanceResponse {}))
    }
}

/// cladefs: what a host forgot of a tenant's or a cell's keys, as the API has it (TASK-411.7).
fn forgotten_of(forgotten: cladefs_core::bucket::Forgotten) -> Forgotten {
    let count = |count: usize| u32::try_from(count).unwrap_or(u32::MAX);
    let cladefs_core::bucket::Forgotten { stores, rings, kept, extents, bytes } = forgotten;
    Forgotten { stores: count(stores), rings: count(rings), kept: count(kept), extents, bytes }
}

/// The error of a call that failed with `status`, saying it was `what`: with the errno it failed
/// with, if any ([`crate::Error::errno`] finds it), and what the daemon said of it (board 8583),
/// unless it said no more than the errno's name ([`status`]); without an errno, the status whole.
pub fn failed(what: String, status: Status) -> cladefs_core::Error {
    cladefs_core::Error::new(match errno(&status) {
        Some(errno) => match status.message() {
            said if said.is_empty() || said == format!("{errno:?}") => {
                anyhow::Error::new(errno).context(what)
            }
            said => anyhow::Error::new(errno).context(said.to_owned()).context(what),
        },
        None => anyhow::Error::new(status).context(what),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::channel::oneshot;

    /// A service of one call, which waits for `go`, then says whether its caller had given up.
    struct OneCall(Option<(oneshot::Receiver<()>, oneshot::Sender<&'static str>)>);

    impl tower::Service<()> for OneCall {
        type Response = http::Response<()>;
        type Error = std::convert::Infallible;
        type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, (): ()) -> Self::Future {
            let (go, ended) = self.0.take().expect("one call");
            Box::pin(async move {
                go.await.unwrap();
                let heard = match futures::FutureExt::now_or_never(cladefs_core::caller::gone()) {
                    Some(()) => "its caller gone",
                    None => "its caller waiting",
                };
                ended.send(heard).unwrap();
                Ok(http::Response::new(()))
            })
        }
    }

    /// cladefs: board 5662: while the host's memory is full, a cell is refused, RESOURCE_EXHAUSTED
    /// with ENOMEM, which the client reads back; once it isn't, made.
    #[test]
    fn cells_are_refused_while_the_hosts_memory_is_full() {
        let daemon = Daemon::new();
        crate::governor::set_full_on(&daemon, true);
        let refused = room_for_a_cell(&daemon).unwrap_err();
        assert_eq!(refused.code(), Code::ResourceExhausted);
        assert_eq!(errno(&refused), Some(Errno::ENOMEM));
        assert_eq!(refused.message(), "the host's memory is full: the daemon makes no cell more");
        crate::governor::set_full_on(&daemon, false);
        assert!(room_for_a_cell(&daemon).is_ok());
    }

    /// cladefs: board 11669: `ImportImage` enforces full-host memory admission control
    /// (`room_for_a_cell`), returning `RESOURCE_EXHAUSTED` with `ENOMEM` when the host is full.
    #[tokio::test]
    async fn import_image_is_refused_while_the_hosts_memory_is_full() {
        let daemon = Daemon::new();
        crate::governor::set_full_on(&daemon, true);
        let grants = Arc::new(Grants::new(Arc::clone(&daemon), PathBuf::new()));
        let control = Control { daemon, grants };
        let refused = Cladefsd::import_image(
            &control,
            Request::new(ImportImageRequest {
                capacity: 1 << 24,
                image: "/nonexistent/image".into(),
                reference: String::new(),
                tenant: 0,
                filesystem: ImportFilesystem::Xfs.into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code(), Code::ResourceExhausted);
        assert_eq!(errno(&refused), Some(Errno::ENOMEM));
        assert_eq!(refused.message(), "the host's memory is full: the daemon makes no cell more");
    }

    #[tokio::test]
    async fn fxfs_cell_and_import_are_refused() {
        let daemon = Daemon::new();
        let grants = Arc::new(Grants::new(Arc::clone(&daemon), PathBuf::new()));
        let control = Control { daemon, grants };
        #[allow(deprecated)]
        let create_err = Cladefsd::create_cell(
            &control,
            Request::new(CreateCellRequest {
                capacity: 16 << 20,
                kind: CellKind::Fxfs as i32,
                ..Default::default()
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(create_err.code(), Code::FailedPrecondition);
        assert_eq!(errno(&create_err), Some(Errno::ENOTSUP));

        #[allow(deprecated)]
        let import_err = Cladefsd::import_image(
            &control,
            Request::new(ImportImageRequest {
                capacity: 16 << 20,
                image: "/nonexistent/image".into(),
                filesystem: ImportFilesystem::Fxfs as i32,
                ..Default::default()
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(import_err.code(), Code::FailedPrecondition);
        assert_eq!(errno(&import_err), Some(Errno::ENOTSUP));
    }

    /// Storage-format-gated refusals for `Kind::Disk` (`ImportImage` and `CreateCell`) return a
    /// `FAILED_PRECONDITION` (`ENOTSUP`) status naming the bucket's current storage gate, the
    /// required version (3), and `cladefsctl ratchet`.
    #[tokio::test]
    async fn disk_storage_gate_refusal_mentions_ratchet() {
        let daemon = Daemon::new();
        daemon
            .host
            .bucket_host()
            .ratchet()
            .load(formats::Gates { storage: 1, removed_fxfs: formats::gates::CURRENT_REMOVED_FXFS })
            .unwrap();
        let grants = Arc::new(Grants::new(Arc::clone(&daemon), PathBuf::new()));
        let control = Control { daemon, grants };

        let import_err = Cladefsd::import_image(
            &control,
            Request::new(ImportImageRequest {
                capacity: 16 << 20,
                image: "/nonexistent/raw.img".into(),
                reference: String::new(),
                tenant: 0,
                filesystem: ImportFilesystem::Raw.into(),
                make_version: false,
                ephemeral: false,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(import_err.code(), Code::FailedPrecondition);
        assert_eq!(errno(&import_err), Some(Errno::ENOTSUP));
        let msg = import_err.message();
        assert!(msg.contains("storage format gate is 1"), "{msg}");
        assert!(msg.contains("require storage version 3"), "{msg}");
        assert!(msg.contains("cladefsctl ratchet"), "{msg}");

        let create_err = Cladefsd::create_cell(
            &control,
            Request::new(CreateCellRequest {
                capacity: 16 << 20,
                token: None,
                tenant: 0,
                cell: 0,
                kind: CellKind::Disk as i32,
                fsync: FsyncLevel::Ordered as i32,
                upload_interval_ms: None,
                ephemeral: false,
                force_drop_wal: false,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(create_err.code(), Code::FailedPrecondition);
        assert_eq!(errno(&create_err), Some(Errno::ENOTSUP));
        let msg = create_err.message();
        assert!(msg.contains("storage format gate is 1"), "{msg}");
        assert!(msg.contains("require storage version 3"), "{msg}");
        assert!(msg.contains("cladefsctl ratchet"), "{msg}");
    }

    /// A call of the API whose caller gives up, dropping what awaits its answer, runs to its end,
    /// counted for the drain until then (board 5599): stopped at the await it was in, it left what
    /// it began half done (board 5382, board 5384).
    #[tokio::test]
    async fn calls_given_up_on_run_to_their_end() {
        let daemon = Daemon::new();
        let (go, going) = oneshot::channel();
        let (ended, end) = oneshot::channel();
        let mut service = Drained::new(&daemon, OneCall(Some((going, ended))));
        let answer = tower::Service::call(&mut service, ());
        assert_eq!(daemon.calls_work.count(), 1);
        drop(answer);
        assert_eq!(daemon.calls_work.count(), 1, "a call given up on stopped");
        go.send(()).unwrap();
        assert_eq!(end.await, Ok("its caller gone"));
        daemon.calls_work.done().await;

        // One whose caller waits is answered, its caller never heard gone.
        let (go, going) = oneshot::channel();
        let (ended, end) = oneshot::channel();
        let mut service = Drained::new(&daemon, OneCall(Some((going, ended))));
        let answer = tower::Service::call(&mut service, ());
        go.send(()).unwrap();
        assert!(answer.await.is_ok());
        assert_eq!(end.await, Ok("its caller waiting"));
        assert_eq!(daemon.calls_work.count(), 0);
    }

    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    #[tokio::test(flavor = "multi_thread")]
    async fn serve_memory_refuses_non_memory_cell_kind() {
        // SAFETY: Nextest runs each test in its own process; matches `crate::tests` setup.
        unsafe {
            std::env::set_var("CLADEFSD_TOKEN", "1");
            std::env::set_var("CLADEFSD_BUCKET", "memory:///serve-mem-kind");
        }
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new();
        let disk_root = dir.path().join("disk0");
        local_cell::upload::blocking(|| daemon.configure_disks(&[disk_root])).unwrap();
        let bucket = Arc::new(
            bucket_cell::object_bucket::ObjectBucket::new(
                Arc::new(object_store::memory::InMemory::new()),
                "serve-mem-kind",
            )
            .unrouted(),
        );
        crate::storage::use_bucket_on(&daemon, bucket);
        let grants = Arc::new(Grants::new(Arc::clone(&daemon), dir.path().join("grants")));
        let control = Control { daemon: Arc::clone(&daemon), grants };

        // Create a Disk (non-Memory) cell.
        let created = Cladefsd::create_cell(
            &control,
            Request::new(CreateCellRequest {
                capacity: 1 << 20,
                token: None,
                tenant: 0,
                cell: 0,
                kind: CellKind::Disk as i32,
                fsync: FsyncLevel::Ordered as i32,
                upload_interval_ms: None,
                ephemeral: false,
                force_drop_wal: false,
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let sock = dir.path().join("vm-mem.sock");
        let served = Cladefsd::serve_memory(
            &control,
            Request::new(ServeMemoryRequest {
                tenant: created.tenant,
                cell: created.cell,
                socket: sock.to_string_lossy().into_owned(),
                persist_deadline_ms: 0,
                uid: None,
                gid: None,
                connect_deadline_ms: 50,
                diff_files: vec![],
            }),
        )
        .await;

        assert!(
            served.is_err() && errno(served.as_ref().unwrap_err()) == Some(Errno::EINVAL),
            "ServeMemory must refuse a non-Memory (Kind::Disk) cell with EINVAL, got: {served:?}"
        );
    }

    /// board 14543: ForkCell of a version whose cell belongs to a bucket unrecorded in this
    /// daemon's root fails promptly with ENOENT (`Code::NotFound`) naming the bucket rather than
    /// retrying every 5 s forever.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(madsim)))]
    #[tokio::test(flavor = "multi_thread")]
    async fn fork_cell_in_unrecorded_bucket_fails_promptly() {
        // SAFETY: Nextest runs each test in its own process; matches `crate::tests` setup.
        unsafe {
            std::env::set_var("CLADEFSD_TOKEN", "1");
            std::env::set_var("CLADEFSD_BUCKET", "memory:///unrecorded-bucket-fork");
        }
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new();
        let disk_root = dir.path().join("disk0");
        local_cell::upload::blocking(|| daemon.configure_disks(&[disk_root])).unwrap();
        let home = Arc::new(bucket_cell::object_bucket::ObjectBucket::new(
            Arc::new(object_store::memory::InMemory::new()),
            "unrecorded-bucket-fork",
        ));
        let registered = Arc::new(bucket_cell::object_bucket::Registered::new(Vec::new()));
        let bucket = Arc::new(bucket_cell::object_bucket::RoutedBucket::new(home, registered));
        crate::storage::use_bucket_on(&daemon, bucket);
        let grants = Arc::new(Grants::new(Arc::clone(&daemon), dir.path().join("grants")));
        let control = Control { daemon: Arc::clone(&daemon), grants };

        // Cell in bucket 1 on a daemon whose root bucket records no bucket 1.
        let cell_in_bucket_1 = (1u64 << 48) | 0x42;
        #[allow(deprecated)]
        let req = ForkCellRequest {
            tenant: 0,
            cell: cell_in_bucket_1,
            version: 1,
            ephemeral: false,
            target_tenant: None,
            persistent: Some(true),
            warm: None,
            token: None,
            capacity: None,
            fsync: 0,
        };
        let forked = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Cladefsd::fork_cell(&control, Request::new(req)),
        )
        .await
        .expect("ForkCell in an unrecorded bucket must fail promptly, not retry forever");

        let status = forked.expect_err("ForkCell in an unrecorded bucket must fail");
        assert_eq!(status.code(), Code::NotFound, "got status: {status:?}");
        assert!(
            status.message().contains("bucket 1"),
            "error message must name bucket 1, got: {:?}",
            status.message()
        );
    }

    /// Board 15907 / review 503 #3187 & #3190: dropping an embedded `Daemon` (and its control
    /// `routes`) inside an async Tokio runtime releases the daemon (no health-reporter strong
    /// cycle) and does not panic even when the daemon's consolidated runtime and the host's
    /// bucket runtime have both been initialized.
    #[cfg(not(madsim))]
    #[tokio::test(flavor = "multi_thread")]
    async fn dropping_embedded_daemon_with_initialized_runtimes_releases_and_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new();
        let _ = daemon.runtime();
        let _ = daemon.host().local().bucket_runtime().unwrap();
        let control_routes = routes(Arc::clone(&daemon), dir.path().join("tenants")).await;
        let weak = Arc::downgrade(&daemon);
        drop(control_routes);
        drop(daemon);
        assert!(
            weak.upgrade().is_none(),
            "control health reporter must not retain a strong Arc<Daemon> after routes drop"
        );
    }

    /// Review 528 #3400: cancelling a direct `commit_staged` call while it is blocked waiting for
    /// the destination path hold must still clean up its staging directory via the daemon-owned
    /// detached task, even while the competing hold remains active.
    #[cfg(not(madsim))]
    #[tokio::test(flavor = "multi_thread")]
    async fn commit_staged_cancelled_during_hold_cleans_up_staging() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new();
        let disk_root = dir.path().join("disk0");
        local_cell::upload::blocking(|| daemon.configure_disks(&[disk_root])).unwrap();

        let (disk, staging) = stage_for(&daemon, 1).await.unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("marker"), b"staged").unwrap();

        let made = cladefs_core::CellId { tenant: 1, id: 7 };
        let expected_final_path = crate::disks::DiskPool::cell_path(&disk, made);
        let blocker = cells::hold(&daemon, &expected_final_path).await.unwrap();

        let mut commit = Box::pin(commit_staged(&daemon, disk, made, staging.clone()));
        // Poll once so `commit_staged` spawns its daemon-owned task and blocks on `cells::hold`.
        let parked = tokio::time::timeout(std::time::Duration::from_millis(50), &mut commit).await;
        assert!(parked.is_err(), "commit_staged must block while destination path is held");
        assert!(staging.exists(), "staging must still exist while awaiting the destination hold");

        // Dropping the caller future while `blocker` is still held must wake `gone()` in the
        // detached task, cancel `cells::hold`, and remove `staging`.
        drop(commit);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while staging.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "staging directory {} leaked after commit_staged cancellation",
                staging.display()
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        drop(blocker);
    }

    /// Review 931 #5392 & #5396: direct `serve_control_on` registers its listener in
    /// `control_listener_work`, and `daemon.drain(...)` force-closes established control
    /// connections (such as an open `Health/Watch` stream) so the client sees EOF/error AND the
    /// old `Arc<Daemon>` drops even while the client stays open.
    #[cfg(not(madsim))]
    #[test]
    fn serve_control_on_closes_established_watch_and_releases_daemon_on_drain() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let tenants = dir.path().join("tenants");
        std::fs::create_dir_all(&tenants).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let daemon = Daemon::new();
        let weak_daemon = Arc::downgrade(&daemon);
        let serve_daemon = Arc::clone(&daemon);
        let handle = std::thread::spawn(move || serve_control_on(&serve_daemon, listener, tenants));

        let client_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let mut held_watch = client_rt.block_on(async {
            use tonic_health::pb::{HealthCheckRequest, health_client::HealthClient};
            let channel = channel(&sock).await.unwrap();
            let mut stream = HealthClient::new(channel)
                .watch(HealthCheckRequest { service: String::new() })
                .await
                .unwrap()
                .into_inner();
            let _ = stream.message().await.unwrap();
            stream
        });

        assert!(
            daemon.control_listener_work.count() >= 2,
            "direct serve_control_on listener + open Health/Watch must both be tracked"
        );

        daemon.block_on(daemon.drain(std::time::Duration::from_secs(1))).unwrap();
        handle.join().unwrap().unwrap();
        assert_eq!(daemon.control_listener_work.count(), 0);

        client_rt.block_on(async {
            let ended = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                loop {
                    match held_watch.message().await {
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => break,
                    }
                }
            })
            .await;
            assert!(ended.is_ok(), "open Health/Watch stream must reach EOF/error on drain");
        });

        // Drop `daemon` BEFORE `held_watch` to prove tonic's detached connection task released its
        // cloned `Routes` (`Arc<Daemon>`).
        drop(daemon);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while weak_daemon.upgrade().is_some() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            weak_daemon.upgrade().is_none(),
            "drained daemon must drop even while Health/Watch client remains open"
        );
        drop(held_watch);
    }

    /// board 16717: POSIX WAL (`FSYNC_LEVEL_WAL`) daemon wiring — `GetStatsResponse.wal_id` and
    /// `cladefsd_wal_info` Prometheus gauge expose the WAL UUIDv7, `FSYNC_LEVEL_WAL` fails fast
    /// without `[wal].dir` or before storage ratchet v7, and succeeds with `StatCellResponse.fsync`
    /// reporting `FSYNC_LEVEL_WAL` once `[wal].dir` and storage v7 are active.
    #[cfg(not(madsim))]
    #[tokio::test(flavor = "multi_thread")]
    async fn wal_control_api_reports_wal_id_in_stats_stat_metrics_and_gates_storage_v7() {
        let dir = tempfile::tempdir().unwrap();
        let disk_root = dir.path().join("disk0");

        // 1. Daemon without `[wal].dir` refuses `FSYNC_LEVEL_WAL` with ENOTSUP.
        let daemon_no_wal = Daemon::new();
        daemon_no_wal
            .host
            .bucket_host()
            .ratchet()
            .load(formats::Gates { storage: 7, ..formats::Gates::current() })
            .unwrap();
        local_cell::upload::blocking({
            let d = Arc::clone(&daemon_no_wal);
            let r = disk_root.clone();
            move || d.configure_disks(&[r])
        })
        .unwrap();
        let grants_no_wal =
            Arc::new(Grants::new(Arc::clone(&daemon_no_wal), dir.path().join("grants-no-wal")));
        let control_no_wal = Control { daemon: Arc::clone(&daemon_no_wal), grants: grants_no_wal };
        let err = Cladefsd::create_cell(
            &control_no_wal,
            Request::new(CreateCellRequest {
                capacity: 1 << 20,
                kind: CellKind::Disk as i32,
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert_eq!(errno(&err), Some(Errno::ENOTSUP));
        assert!(err.message().contains("[wal].dir"), "got: {}", err.message());
        let stats_no_wal = Cladefsd::get_stats(
            &control_no_wal,
            Request::new(GetStatsRequest { leave_out_vms: true, ..Default::default() }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(stats_no_wal.wal_id.is_empty());

        // 2. Daemon with `[wal].dir` opened on storage gate v6 refuses `FSYNC_LEVEL_WAL` with
        //    ratchet guidance, and exposes `wal_id` in `GetStatsResponse` and `/metrics`.
        let wal_dir = dir.path().join("wal");
        let wal = local_cell::posix_wal::PosixWal::open(
            &wal_dir,
            local_cell::posix_wal::WalOptions {
                segment_bytes: 256 * 1024,
                preallocate_segments: 1,
                max_bytes: Some(512 * 1024),
            },
        )
        .await
        .unwrap();
        let expected_wal_uuid = bucket_cell::layout::format_wal_uuid(wal.id());

        let daemon = Daemon::new();
        local_cell::upload::blocking({
            let d = Arc::clone(&daemon);
            let w = Arc::clone(&wal);
            let dir = wal_dir.clone();
            move || d.set_wal(w, &dir)
        });
        daemon
            .host
            .bucket_host()
            .ratchet()
            .load(formats::Gates { storage: 6, ..formats::Gates::current() })
            .unwrap();
        let disk_root2 = dir.path().join("disk1");
        local_cell::upload::blocking({
            let d = Arc::clone(&daemon);
            let r = disk_root2.clone();
            move || d.configure_disks(&[r])
        })
        .unwrap();
        let grants = Arc::new(Grants::new(Arc::clone(&daemon), dir.path().join("grants-wal")));
        let control = Control { daemon: Arc::clone(&daemon), grants };

        let stats = Cladefsd::get_stats(
            &control,
            Request::new(GetStatsRequest { leave_out_vms: true, ..Default::default() }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(stats.wal_id, expected_wal_uuid);
        let metrics = daemon.metrics();
        assert!(
            metrics.contains(&format!("cladefsd_wal_info{{wal_id=\"{expected_wal_uuid}\"}} 1")),
            "metrics missing cladefsd_wal_info:\n{metrics}"
        );
        assert!(
            metrics.contains("cladefsd_wal_used_bytes 262144"),
            "metrics missing cladefsd_wal_used_bytes:\n{metrics}"
        );
        assert!(
            metrics.contains("cladefsd_wal_max_bytes 524288"),
            "metrics missing cladefsd_wal_max_bytes:\n{metrics}"
        );
        assert!(
            metrics.contains("cladefsd_wal_device_size_bytes "),
            "metrics missing cladefsd_wal_device_size_bytes:\n{metrics}"
        );
        assert!(
            metrics.contains("cladefsd_wal_device_free_bytes "),
            "metrics missing cladefsd_wal_device_free_bytes:\n{metrics}"
        );

        let gated_err = Cladefsd::create_cell(
            &control,
            Request::new(CreateCellRequest {
                capacity: 1 << 20,
                kind: CellKind::Disk as i32,
                fsync: FsyncLevel::Wal as i32,
                ..Default::default()
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(gated_err.code(), Code::FailedPrecondition);
        assert_eq!(errno(&gated_err), Some(Errno::ENOTSUP));
        assert!(gated_err.message().contains("storage version 7"), "got: {}", gated_err.message());
        assert!(gated_err.message().contains("cladefsctl ratchet"), "got: {}", gated_err.message());
    }
}
