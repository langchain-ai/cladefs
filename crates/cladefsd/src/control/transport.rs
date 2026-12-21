// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Control API transport: Unix socket listener/force-close shutdown, gRPC route wiring, health
//! reporting, client connectors, and the [`Drained`] drain-tracking service wrapper.

use super::proto::cladefsd_client::CladefsdClient;
use super::proto::cladefsd_server::CladefsdServer;
use super::{Control, MAX_MESSAGE_BYTES};
use crate::Daemon;
use crate::grants::Grants;
use crate::grpc::Served;
#[cfg(not(madsim))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use tonic::Status;
use tonic::codegen::http;

/// cladefs: what a gRPC service names itself by: tonic's trait, or, under madsim, its tonic's
/// (doc-24, TASK-685.13).
#[cfg(not(madsim))]
use tonic::server::NamedService;
#[cfg(madsim)]
use tonic::transport::NamedService;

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
pub(crate) fn serve_control_on(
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
pub(crate) async fn serve_control_async(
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
async fn serve_control_with(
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
        // Closing the channel also ends the wait.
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
    tonic::service::Routes::new(health)
        // cladefs: no answer encoded past MAX_MESSAGE_BYTES (board 8581): what grows refuses
        // first, saying what to leave out (`bounded`); any other, OUT_OF_RANGE, tonic's. Its
        // calls counted and traced, refusals as the daemon drains among them (board 8565,
        // board 8569).
        .add_service(Served::new(Drained::new(
            &daemon,
            CladefsdServer::new(control).max_encoding_message_size(MAX_MESSAGE_BYTES),
        )))
}

/// cladefs: serves `daemon`'s control API, as [`serve_control`] does, on the simulated network at
/// `address`, under madsim, which has no Unix sockets: the socket is a deployment detail (doc-24's
/// boundary, TASK-685.13). The health service, tonic's, which madsim's tonic doesn't serve, isn't;
/// its status is reported all the same, as the daemon's drain waits for it. No FUSE mount's
/// service: FUSE is outside the simulation.
#[cfg(madsim)]
pub(crate) async fn serve_control_on(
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
    tonic::transport::Server::builder()
        .add_service(Served::new(Drained::new(
            &daemon,
            CladefsdServer::new(control).max_encoding_message_size(MAX_MESSAGE_BYTES),
        )))
        .serve(address)
        .await
        .map_err(std::io::Error::other)
}

/// cladefs: a client of the API over `channel`, which takes answers as large as the daemon sends
/// ([`MAX_MESSAGE_BYTES`], board 8581).
pub fn client(channel: tonic::transport::Channel) -> CladefsdClient<tonic::transport::Channel> {
    CladefsdClient::new(channel).max_decoding_message_size(MAX_MESSAGE_BYTES)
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
pub(crate) struct Drained<S> {
    daemon: Arc<Daemon>,
    work: DrainWork,
    inner: S,
}

impl<S> Drained<S> {
    pub(crate) fn new(daemon: &Arc<Daemon>, inner: S) -> Self {
        Self { daemon: Arc::clone(daemon), work: DrainWork::Calls, inner }
    }

    #[cfg(not(madsim))]
    pub(crate) fn peers(daemon: &Arc<Daemon>, inner: S) -> Self {
        Self { daemon: Arc::clone(daemon), work: DrainWork::PeersDetached, inner }
    }

    pub(crate) fn peers_cancellable(daemon: &Arc<Daemon>, inner: S) -> Self {
        Self { daemon: Arc::clone(daemon), work: DrainWork::PeersCancellable, inner }
    }
}

impl<S: NamedService> NamedService for Drained<S> {
    const NAME: &'static str = S::NAME;
}

/// cladefs: what a service answers a call it refuses with: tonic's, an HTTP response saying the
/// status; madsim's tonic's, the status itself (TASK-685.13).
pub(crate) trait Refusal {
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
