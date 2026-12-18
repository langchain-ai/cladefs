// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Where machined serves its API, and who may call it.
//!
//! - **A Unix socket**, as cladefsd's control API is served: mode 0600 from the moment it exists,
//!   whatever the umask, so that only machined's user can connect; and each caller's peer
//!   credentials are checked too, machined's user or root, others' connections closed at once.
//!   Every caller may do everything: the socket is for the host's VM manager.
//! - **TCP, with mutual TLS**: machined's certificate and key, and the CA whose certificates its
//!   callers must present; a caller without one, or with another CA's, is refused in the
//!   handshake. There is no TCP in the clear (hotbed question 570).

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as _;
use tokio::net::UnixListener;
use tokio::sync::watch;
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

use crate::cladefs::CladefsBackend;
use crate::config::{CladefsMode, Config, Tcp};
use crate::machines::Machines;
use crate::proto::machined_server::MachinedServer;
use crate::service::Service;

/// How long a server pauses after an accept fails, as when no descriptor is free (EMFILE): rather
/// than try again at once, in a loop holding a thread while the host is short.
pub(crate) const ACCEPT_PAUSE: Duration = Duration::from_millis(50);
/// How long machined's stop waits for an embedded cladefs daemon to drain: its cells' commits
/// uploaded.
const CLADEFS_DRAIN: Duration = Duration::from_secs(60);
/// How long machined waits on startup for an external `--cladefs-socket` to connect and report
/// `SERVING` over `grpc.health.v1.Health/Watch`.
const EXTERNAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long machined's shutdown waits for open gRPC connections (such as an idle `Health/Watch`
/// stream on `machined.sock`) to finish after every machine has stopped before aborting them,
/// keeping total shutdown well within `CladeFS.app`'s 10s quit drain budget.
const SERVER_STOP_GRACE: Duration = Duration::from_secs(3);

/// A listener at `socket`, which only this process's user may connect to: mode 0600 from the
/// moment it is there, whatever the process's umask (cladefsd's `bind_owner_only`): bound in a
/// directory beside it only this user may enter, given its mode there, and only then linked at
/// `socket`, which fails with `EEXIST` if anything is there already.
pub(crate) fn bind_owner_only(socket: &Path) -> io::Result<UnixListener> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let name = socket.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let mut hidden = std::ffi::OsString::from(".");
    hidden.push(name);
    let private = socket.with_file_name(hidden);
    let bound = private.join("s");
    remove_unfinished(&private, &bound)?;
    std::fs::DirBuilder::new().mode(0o700).create(&private)?;
    let listener = UnixListener::bind(&bound).and_then(|listener| {
        std::fs::set_permissions(&bound, std::fs::Permissions::from_mode(0o600))?;
        std::fs::hard_link(&bound, socket)?;
        Ok(listener)
    });
    if let Err(e) = remove_unfinished(&private, &bound) {
        log::warn!("machined: removing {}: {e}", private.display());
    }
    listener
}

/// Removes the directory `private` that [`bind_owner_only`] binds in, and the socket `bound` in
/// it, whichever of them is there.
fn remove_unfinished(private: &Path, bound: &Path) -> io::Result<()> {
    let gone = |removed: io::Result<()>| match removed {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    gone(std::fs::remove_file(bound))?;
    gone(std::fs::remove_dir(private))
}

/// Refuses a Unix socket's caller that is neither machined's user nor root.
pub(crate) fn check_peer(stream: &tokio::net::UnixStream) -> io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    // SAFETY: A plain system call, which cannot fail.
    let ours = unsafe { libc::geteuid() };
    if uid == ours || uid == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("uid {uid} is neither machined's ({ours}) nor root"),
        ))
    }
}

/// What `incoming` accepts, its failures logged and passed over after a pause ([`ACCEPT_PAUSE`]),
/// so that one never ends the server.
fn pausing<T: Send + 'static>(
    incoming: impl futures::Stream<Item = io::Result<T>> + Send + 'static,
) -> impl futures::Stream<Item = io::Result<T>> + Send + 'static {
    incoming.filter_map(|accepted| async move {
        match accepted {
            Ok(stream) => Some(Ok(stream)),
            Err(e) => {
                log::warn!("machined: accepting a caller: {e}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                None
            }
        }
    })
}

/// The connections `listener` accepts whose callers [`check_peer`] lets in.
fn checked(
    listener: UnixListener,
) -> impl futures::Stream<Item = io::Result<tokio::net::UnixStream>> + Send + 'static {
    pausing(tokio_stream::wrappers::UnixListenerStream::new(listener)).filter(|accepted| {
        let admitted = match accepted {
            Ok(stream) => check_peer(stream)
                .map_err(|e| log::warn!("machined: a caller refused: {e}"))
                .is_ok(),
            // Pass the accept error through the filter. It contains no stream.
            Err(_) => true,
        };
        std::future::ready(admitted)
    })
}

/// The TLS configuration of TCP: machined's identity, and its callers' CA, required.
fn tls(tcp: &Tcp) -> io::Result<ServerTlsConfig> {
    let read = |path: &Path| {
        std::fs::read(path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    };
    let identity = Identity::from_pem(read(&tcp.cert)?, read(&tcp.key)?);
    Ok(ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(Certificate::from_pem(read(&tcp.client_ca)?))
        .client_auth_optional(false))
}

/// Ownership of the extent daemon behind a running [`Server`].
enum OwnedCladefs {
    /// Embedded in this process: drained during [`Server::shutdown`].
    Embedded(libcladefs::Daemon),
    /// External daemon connected over `--cladefs-socket`: NOT drained by machined; instead
    /// monitored via `grpc.health.v1.Health/Watch` so machined exits whenever it stops serving.
    External {
        health: libcladefs::tonic_health::server::HealthReporter,
        watcher: tokio::task::JoinHandle<()>,
    },
}

async fn set_machined_health(
    reporter: &libcladefs::tonic_health::server::HealthReporter,
    serving: bool,
) {
    use libcladefs::tonic_health::ServingStatus;
    use tonic::server::NamedService as _;
    let status = if serving { ServingStatus::Serving } else { ServingStatus::NotServing };
    reporter.set_service_status("", status).await;
    reporter.set_service_status(<MachinedServer<Service>>::NAME, status).await;
}

/// machined serving, from [`start`]: [`shutdown`](Server::shutdown) stops it.
pub struct Server {
    socket: Option<PathBuf>,
    tcp: Option<SocketAddr>,
    machines: Arc<Machines>,
    /// cladefs's daemon (embedded and drained on shutdown, or external and monitored via health).
    cladefs: OwnedCladefs,
    /// Fires with a reason string in external-daemon mode as soon as the external `cladefsd`
    /// begins draining (`NOT_SERVING`) or disconnects; `None` in embedded mode.
    daemon_lost: Option<watch::Receiver<Option<String>>>,
    shutdown: watch::Sender<bool>,
    serving: Vec<tokio::task::JoinHandle<Result<(), tonic::transport::Error>>>,
}

impl Server {
    /// The Unix socket it serves on, if any.
    pub fn socket(&self) -> Option<&Path> {
        self.socket.as_deref()
    }

    /// The TCP address it serves on, if any: its port the one bound, if the config asked for 0.
    pub fn tcp_address(&self) -> Option<SocketAddr> {
        self.tcp
    }

    /// Resolves with a human-readable reason when running in external-daemon mode
    /// ([`CladefsMode::External`]) and the external `cladefsd` stops serving (`NOT_SERVING`) or
    /// disconnects. Pends forever in embedded mode (and once [`Server::shutdown`] has begun).
    pub async fn daemon_lost(&self) -> String {
        let Some(mut rx) = self.daemon_lost.clone() else {
            return std::future::pending().await;
        };
        match rx.wait_for(Option::is_some).await {
            Ok(reason) => reason.clone().unwrap_or_else(|| "external cladefsd stopped".to_owned()),
            // A dropped signal sender does not request shutdown.
            Err(_) => std::future::pending().await,
        }
    }

    /// Stops serving: takes no more callers, stops every machine and waits until each is freed,
    /// ends the streams on them (watches, consoles, execs), then waits for the calls under way.
    pub async fn shutdown(self) -> io::Result<()> {
        if let OwnedCladefs::External { health, .. } = &self.cladefs {
            set_machined_health(health, false).await;
        }
        self.shutdown.send_replace(true);
        // Before the servers' graceful ends, which wait for every stream to end.
        self.machines.close().await;
        log::info!("machined: every machine stopped; waiting for the calls under way");
        let mut failed = None;
        let deadline = tokio::time::Instant::now() + SERVER_STOP_GRACE;
        for mut serving in self.serving {
            match tokio::time::timeout_at(deadline, &mut serving).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => failed = Some(io::Error::other(e)),
                Ok(Err(e)) => failed = Some(io::Error::other(e)),
                // Abort remaining streams after logging the timeout.
                Err(_) => {
                    log::warn!(
                        "machined: gRPC listener did not drain within {SERVER_STOP_GRACE:?}; \
                         aborting remaining streams"
                    );
                    serving.abort();
                    // Wait briefly for the aborted task to release its listening socket.
                    let _ = serving.await;
                }
            }
        }
        if let Some(socket) = &self.socket {
            match std::fs::remove_file(socket) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    log::warn!("machined: removing Unix socket {}: {e}", socket.display());
                    if failed.is_none() {
                        failed = Some(e);
                    }
                }
            }
        }
        match self.cladefs {
            OwnedCladefs::Embedded(cladefs) => {
                // Its cells closed and their commits uploaded, once no machine has one open.
                log::info!("machined: draining cladefs's daemon");
                if let Err(e) = cladefs.stop(CLADEFS_DRAIN).await {
                    log::warn!("machined: draining cladefs's daemon: {e:#}");
                    if failed.is_none() {
                        failed =
                            Some(io::Error::other(format!("draining cladefs's daemon: {e:#}")));
                    }
                }
            }
            OwnedCladefs::External { watcher, .. } => {
                // Watcher was already signalled via `self.shutdown`; abort as a safety net.
                watcher.abort();
                // Joining on shutdown. The task may already be cancelled.
                let _ = watcher.await;
            }
        }
        failed.map_or(Ok(()), Err)
    }
}

/// Starts machined as `config` says: its state directory made ready, its listeners bound, and
/// its API served on them, on the current tokio runtime, until [`Server::shutdown`].
pub async fn start(config: Config) -> io::Result<Server> {
    if config.socket.is_none() && config.tcp.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "machined serves on nothing: give it a Unix socket, TCP, or both",
        ));
    }
    let (backend, embedded_daemon, external_watch) = match config.cladefs {
        CladefsMode::Embedded(cladefs_cfg) => {
            let daemon = libcladefs::Daemon::start(*cladefs_cfg)
                .await
                .map_err(|e| io::Error::other(format!("starting cladefs's daemon: {e:#}")))?;
            (CladefsBackend::Embedded(daemon.clone()), Some(daemon), None)
        }
        CladefsMode::External(cladefs_socket) => {
            // Its VMs' vsock relays and sockets take descriptors, as many as they may
            // (`vmm::vsock_bridge::MOST_RELAYED` a VM): the most there may be, as an embedded
            // daemon's boot raises them to (board 17535).
            libcladefs::raise_open_files_limit()
                .map_err(|e| io::Error::other(format!("raising the limit of open files: {e}")))?;
            let (ext, watch) =
                libcladefs::ExternalDaemon::connect(&cladefs_socket, EXTERNAL_CONNECT_TIMEOUT)
                    .await
                    .map_err(|e| {
                        io::Error::other(format!(
                            "connecting to external cladefsd {}: {e:#}",
                            cladefs_socket.display()
                        ))
                    })?;
            (CladefsBackend::External(ext), None, Some(watch))
        }
    };
    let machines = Arc::new(Machines::new(
        &config.images,
        &config.helper,
        &config.state,
        backend,
        #[cfg(target_os = "linux")]
        config.cgroup_base,
        #[cfg(target_os = "linux")]
        config.allow_ungoverned_cgroup,
        #[cfg(target_os = "linux")]
        config.vm_uid_base,
    )?);
    let service = Service::new(machines.clone());
    let (routes, external_health) = match &embedded_daemon {
        Some(daemon) => {
            // Embedded mode: cladefs's daemon's control API (Cladefsd and its health
            // service) alongside machined's own on each endpoint.
            let routes = daemon
                .control_service()
                .await
                .map_err(|e| io::Error::other(format!("cladefs's control API: {e:#}")))?
                .add_service(MachinedServer::new(service));
            (routes, None)
        }
        None => {
            // External mode: machined serves Machined and its own gRPC health service; callers
            // dial `--cladefs-socket` directly for Cladefsd RPCs.
            let (reporter, health_service) = libcladefs::tonic_health::server::health_reporter();
            set_machined_health(&reporter, true).await;
            let routes = tonic::service::Routes::new(health_service)
                .add_service(MachinedServer::new(service));
            (routes, Some(reporter))
        }
    };
    let (shutdown, _) = watch::channel(false);
    let stopped = |shutdown: &watch::Sender<bool>| {
        let mut stop = shutdown.subscribe();
        async move {
            // The sender lives in the Server: gone, it stops too.
            let _ = stop.wait_for(|stop| *stop).await;
        }
    };
    // TCP's listener and TLS first: a failure there leaves no Unix socket behind.
    let tcp = match &config.tcp {
        Some(tcp) => {
            let builder = tonic::transport::Server::builder()
                .tls_config(tls(tcp)?)
                .map_err(io::Error::other)?;
            Some((builder, tokio::net::TcpListener::bind(tcp.address).await?))
        }
        None => None,
    };
    let bound_tcp = tcp.as_ref().map(|(_, l)| l.local_addr()).transpose()?;
    let mut serving = Vec::new();
    if let Some(socket) = &config.socket {
        let incoming = checked(bind_owner_only(socket)?);
        let server = tonic::transport::Server::builder()
            .add_routes(routes.clone())
            .serve_with_incoming_shutdown(incoming, stopped(&shutdown));
        serving.push(tokio::spawn(server));
    }
    if let Some((mut builder, listener)) = tcp {
        let incoming = pausing(tokio_stream::wrappers::TcpListenerStream::new(listener));
        let server =
            builder.add_routes(routes).serve_with_incoming_shutdown(incoming, stopped(&shutdown));
        serving.push(tokio::spawn(server));
    }
    let (cladefs, daemon_lost) = match (embedded_daemon, external_watch, external_health) {
        (Some(daemon), None, None) => (OwnedCladefs::Embedded(daemon), None),
        (None, Some(health_watch), Some(health_reporter)) => {
            let (lost_tx, lost_rx) = watch::channel(None);
            let watcher_health = health_reporter.clone();
            let mut watcher_stop = shutdown.subscribe();
            let watcher = tokio::spawn(async move {
                let reason = tokio::select! {
                    biased;
                    _ = watcher_stop.wait_for(|stop| *stop) => return,
                    reason = health_watch.wait_lost() => reason,
                };
                set_machined_health(&watcher_health, false).await;
                // Receiver lives in `Server`; ignore if already dropped during shutdown.
                let _ = lost_tx.send(Some(reason));
            });
            (OwnedCladefs::External { health: health_reporter, watcher }, Some(lost_rx))
        }
        _ => unreachable!("cladefs mode invariants hold"),
    };
    Ok(Server {
        socket: config.socket,
        tcp: bound_tcp,
        machines,
        cladefs,
        daemon_lost,
        shutdown,
        serving,
    })
}

#[cfg(test)]
mod external_tests {
    use super::*;
    use cladefsd::control::proto::{CellKind, CreateCellRequest, StatCellRequest};
    use libcladefs::tonic_health::ServingStatus;
    use libcladefs::tonic_health::pb::HealthCheckRequest;
    use libcladefs::tonic_health::pb::health_check_response::ServingStatus as PbServingStatus;
    use libcladefs::tonic_health::pb::health_client::HealthClient;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn make_machined_dirs(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let images = root.join("images");
        let state = root.join("st");
        let helper = root.join("helper");
        let socket = root.join("m.sock");
        std::fs::create_dir_all(&images).unwrap();
        std::fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        (images, state, helper, socket)
    }

    fn external_config(
        images: PathBuf,
        state: PathBuf,
        helper: PathBuf,
        socket: PathBuf,
        cladefs_socket: PathBuf,
    ) -> Config {
        Config {
            socket: Some(socket),
            tcp: None,
            images,
            helper,
            state,
            cladefs: CladefsMode::External(cladefs_socket),
            #[cfg(target_os = "linux")]
            cgroup_base: None,
            #[cfg(target_os = "linux")]
            allow_ungoverned_cgroup: true,
            #[cfg(target_os = "linux")]
            vm_uid_base: None,
        }
    }

    /// Wraps a `UnixStream` so the mock server can forcibly sever accepted HTTP/2 connections
    /// without sending `NOT_SERVING` (simulating an abrupt crash / `SIGKILL` of the external
    /// daemon, since `tonic::Server::serve_with_incoming` spawns detached per-connection tasks).
    struct AbortableUnixStream {
        inner: tokio::net::UnixStream,
        aborted: std::pin::Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    }

    impl AbortableUnixStream {
        fn new(inner: tokio::net::UnixStream, mut rx: watch::Receiver<bool>) -> Self {
            let aborted = Box::pin(async move {
                // Sender lives in the test harness; dropped also means server stopped.
                let _ = rx.wait_for(|a| *a).await;
            });
            Self { inner, aborted }
        }
    }

    impl tonic::transport::server::Connected for AbortableUnixStream {
        type ConnectInfo =
            <tokio::net::UnixStream as tonic::transport::server::Connected>::ConnectInfo;

        fn connect_info(&self) -> Self::ConnectInfo {
            self.inner.connect_info()
        }
    }

    impl tokio::io::AsyncRead for AbortableUnixStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.aborted.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "mock external daemon crashed",
                )));
            }
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for AbortableUnixStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            if self.aborted.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mock external daemon crashed",
                )));
            }
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn spawn_mock_health_server(
        sock: &Path,
        initial: ServingStatus,
    ) -> (
        libcladefs::tonic_health::server::HealthReporter,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (reporter, health_svc) = libcladefs::tonic_health::server::health_reporter();
        reporter.set_service_status("", initial).await;
        let listener = bind_owner_only(sock).unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let conn_abort = stop_tx.subscribe();
        let task = tokio::spawn(async move {
            let incoming =
                tokio_stream::wrappers::UnixListenerStream::new(listener).map(move |res| {
                    res.map(|inner| AbortableUnixStream::new(inner, conn_abort.clone()))
                });
            let server = tonic::transport::Server::builder()
                .add_service(health_svc)
                .serve_with_incoming(incoming);
            tokio::select! {
                biased;
                // Test harness stop signal aborts the server and accepted streams immediately.
                _ = stop_rx.wait_for(|s| *s) => {}
                _ = server => {}
            }
        });
        (reporter, stop_tx, task)
    }

    #[tokio::test]
    async fn external_start_fails_before_creating_socket_when_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let (images, state, helper, socket) = make_machined_dirs(dir.path());
        let missing = dir.path().join("missing.sock");
        let cfg = external_config(images, state, helper, socket.clone(), missing);
        let err = start(cfg).await.err().expect("missing external socket must fail start");
        assert!(
            err.to_string().contains("connecting to external cladefsd"),
            "unexpected error: {err}"
        );
        assert!(
            !socket.exists(),
            "machined.sock must not be created when external cladefsd is unreachable"
        );
    }

    #[tokio::test]
    async fn external_start_fails_before_creating_socket_when_not_serving() {
        let dir = tempfile::tempdir().unwrap();
        let (images, state, helper, socket) = make_machined_dirs(dir.path());
        let ext_sock = dir.path().join("ext.sock");
        let (_reporter, stop_tx, task) =
            spawn_mock_health_server(&ext_sock, ServingStatus::NotServing).await;

        let cfg = external_config(images, state, helper, socket.clone(), ext_sock);
        let err = start(cfg).await.err().expect("NOT_SERVING external daemon must fail start");
        assert!(err.to_string().contains("not SERVING"), "unexpected error: {err}");
        assert!(
            !socket.exists(),
            "machined.sock must not be created when external cladefsd is NOT_SERVING"
        );
        let _ = stop_tx.send(true);
        let _ = task.await;
    }

    #[tokio::test]
    async fn external_disconnect_triggers_daemon_lost_and_flips_health() {
        let dir = tempfile::tempdir().unwrap();
        let (images, state, helper, socket) = make_machined_dirs(dir.path());
        let ext_sock = dir.path().join("ext.sock");
        let (_reporter, stop_tx, task) =
            spawn_mock_health_server(&ext_sock, ServingStatus::Serving).await;

        let cfg = external_config(images, state, helper, socket.clone(), ext_sock);
        let server = start(cfg).await.expect("start against SERVING mock");

        let ch = crate::client::channel_unix(&socket).await.unwrap();
        let mut health = HealthClient::new(ch.clone());
        let resp =
            health.check(HealthCheckRequest { service: String::new() }).await.unwrap().into_inner();
        assert_eq!(resp.status, PbServingStatus::Serving as i32);

        // Abruptly terminate the mock external daemon without sending NOT_SERVING (crash/SIGKILL).
        let _ = stop_tx.send(true);
        let _ = task.await;

        let reason = tokio::time::timeout(Duration::from_secs(5), server.daemon_lost())
            .await
            .expect("daemon_lost must fire when external daemon disconnects");
        assert!(!reason.is_empty(), "daemon_lost reason should be descriptive");

        // machined's own health should flip to NOT_SERVING before shutdown completes.
        let resp =
            health.check(HealthCheckRequest { service: String::new() }).await.unwrap().into_inner();
        assert_eq!(resp.status, PbServingStatus::NotServing as i32);

        server.shutdown().await.expect("clean machined shutdown after disconnect");
        assert!(!socket.exists(), "machined.sock should be removed on shutdown");
    }

    #[tokio::test]
    async fn external_full_lifecycle_symlink_serve_vm_cells_and_drain() {
        let dir = tempfile::tempdir().unwrap();
        // Mirror CladeFS.app's layout: real socket in a separate dir, symlinked from cladefsd.sock.
        let ext_dir = dir.path().join("ext");
        let group_dir = dir.path().join("grp");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::create_dir_all(&group_dir).unwrap();
        let key = ext_dir.join("master.key");
        std::fs::write(&key, [0x42u8; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

        let real_control = group_dir.join("c.sock");
        let symlink_control = ext_dir.join("cladefsd.sock");
        let mut raw_cfg = libcladefs::Config::local(&ext_dir)
            .master_key_file(&key)
            .memory(64 << 20)
            .disk_headroom(0)
            .inner()
            .clone();
        raw_cfg.daemon.control_socket = Some(real_control.clone());
        raw_cfg.daemon.tenants_dir = Some(group_dir.join("t"));

        let ext_daemon = cladefsd::Daemon::new();
        let booting = Arc::clone(&ext_daemon);
        ext_daemon
            .run(async move { booting.boot_embedded(raw_cfg).await })
            .await
            .expect("boot external cladefsd");
        symlink(&real_control, &symlink_control).unwrap();

        // Create three real Kind::Disk cells on the external cladefsd.
        let mut ctrl = cladefsd::control::connect(&symlink_control).await.unwrap();
        let make_cell = |ctrl: &mut cladefsd::control::proto::cladefsd_client::CladefsdClient<
            tonic::transport::Channel,
        >| {
            let mut ctrl = ctrl.clone();
            async move {
                let resp = ctrl
                    .create_cell(CreateCellRequest {
                        capacity: 8 << 20,
                        kind: CellKind::Disk as i32,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner();
                libcladefs::CellId { tenant: resp.tenant, id: resp.cell }
            }
        };
        let rw_cell = make_cell(&mut ctrl).await;
        let ro_cell = make_cell(&mut ctrl).await;
        let denied_cell = make_cell(&mut ctrl).await;

        // Start machined in external mode via the symlinked socket (never embedding cladefsd).
        let (images, state, helper, socket) = make_machined_dirs(dir.path());
        let cfg = external_config(images, state, helper, socket.clone(), symlink_control.clone());
        let server = start(cfg).await.expect("start machined in external mode");
        assert!(
            libcladefs::Daemon::current().is_none(),
            "external mode must not start an embedded libcladefs::Daemon"
        );

        // machined.sock serves Machined + Health, and does NOT proxy Cladefsd.
        let mch = crate::client::channel_unix(&socket).await.unwrap();
        let mut mclient = crate::client::MachinedClient::new(mch.clone());
        let listed =
            mclient.list_machines(crate::proto::ListMachinesRequest {}).await.unwrap().into_inner();
        assert!(listed.machines.is_empty());

        let mut mhealth = HealthClient::new(mch.clone());
        for svc in ["", "machined.v1.Machined"] {
            let resp = mhealth
                .check(HealthCheckRequest { service: svc.to_owned() })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(resp.status, PbServingStatus::Serving as i32, "service {svc:?}");
        }
        let mut wrong_cladefs = cladefsd::control::client(mch);
        let unimpl = wrong_cladefs
            .stat_cell(StatCellRequest { tenant: rw_cell.tenant, cell: rw_cell.id })
            .await
            .expect_err("machined.sock must not serve Cladefsd in external mode");
        assert_eq!(unimpl.code(), tonic::Code::Unimplemented);

        // Exercise ExternalDaemon::serve_vm_cells trust boundaries and real cell isolation.
        let (ext_client, _watch) =
            libcladefs::ExternalDaemon::connect(&symlink_control, Duration::from_secs(5))
                .await
                .unwrap();

        let vm_sock_dir = dir.path().join("vms");
        std::fs::create_dir_all(&vm_sock_dir).unwrap();
        let my_pid = std::process::id();

        // Trust boundary rejections.
        assert_eq!(
            ext_client
                .serve_vm_cells(vec![], vm_sock_dir.join("empty.sock"), None, None, Some(my_pid))
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        let too_many: Vec<_> = (1..=65u64)
            .map(|id| libcladefs::VmCellGrant {
                version: 0,
                cell: libcladefs::CellId { tenant: 0, id },
                read_only: false,
            })
            .collect();
        assert_eq!(
            ext_client
                .serve_vm_cells(too_many, vm_sock_dir.join("many.sock"), None, None, Some(my_pid))
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant {
                        version: 0,
                        cell: libcladefs::CellId { tenant: 0, id: 0 },
                        read_only: false,
                    }],
                    vm_sock_dir.join("zero.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![
                        libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false },
                        libcladefs::VmCellGrant {
                            version: 0,
                            cell: libcladefs::CellId { tenant: 7, id: ro_cell.id },
                            read_only: true,
                        },
                    ],
                    vm_sock_dir.join("mixed.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![
                        libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false },
                        libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: true },
                    ],
                    vm_sock_dir.join("dup.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false }],
                    Path::new("relative.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false }],
                    vm_sock_dir.join("../escape.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false }],
                    vm_sock_dir.join("pid0.sock"),
                    None,
                    None,
                    Some(0),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant {
                        version: 0,
                        cell: libcladefs::CellId { tenant: 0, id: 0xdead_beef },
                        read_only: false,
                    }],
                    vm_sock_dir.join("missing.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::ENOENT)
        );

        let version_cell = libcladefs::CellId { tenant: 0, id: 0xdead_beef };
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant {
                        version: 7,
                        cell: version_cell,
                        read_only: false
                    }],
                    vm_sock_dir.join("writable-version.sock"),
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EINVAL)
        );

        // Bind a real per-VM cell-scoped socket with matching peer_pid.
        let vm_sock = vm_sock_dir.join("vm1.c");
        let guard = ext_client
            .serve_vm_cells(
                vec![
                    libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false },
                    libcladefs::VmCellGrant { version: 0, cell: ro_cell, read_only: true },
                    // No placement on this host. Serving the socket must not open a live cell.
                    libcladefs::VmCellGrant { version: 7, cell: version_cell, read_only: true },
                ],
                &vm_sock,
                None,
                None,
                Some(my_pid),
            )
            .await
            .expect("ServeVmCells must bind scoped socket");
        let mode = std::fs::metadata(&vm_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "per-VM socket must be mode 0600");

        // Existing socket path must be refused with EEXIST.
        assert_eq!(
            ext_client
                .serve_vm_cells(
                    vec![libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false }],
                    &vm_sock,
                    None,
                    None,
                    Some(my_pid),
                )
                .await
                .err(),
            Some(libcladefs::Errno::EEXIST)
        );

        // Verify per-VM cell scoping & read-only enforcement over the real VM wire.
        let sock_for_io = vm_sock.clone();
        tokio::task::spawn_blocking(move || {
            // Unauthorized cell must be refused with EACCES.
            let conn = libcladefs::DaemonConnection::connect(&sock_for_io).unwrap();
            let err = conn.open_cell(denied_cell).err().expect("unauthorized cell must fail");
            assert_eq!(err.errno(), Some(libcladefs::Errno::EACCES), "unexpected error: {err:#}");

            for version in [0, 6, 8, u64::MAX] {
                let conn = libcladefs::DaemonConnection::connect(&sock_for_io).unwrap();
                let opened = if version == 0 {
                    conn.open_cell(version_cell)
                } else {
                    conn.open_disk_version(version_cell.to_string(), version)
                };
                assert_eq!(opened.err().unwrap().errno(), Some(libcladefs::Errno::EACCES));
            }

            // RW cell opens writable and commits cleanly.
            let rw = libcladefs::DaemonConnection::connect(&sock_for_io)
                .unwrap()
                .open_cell(rw_cell)
                .unwrap();
            assert!(!rw.is_read_only());
            rw.commit_ordered(None).unwrap();
            drop(rw);

            // RO cell opens, and server-side read_only enforcement refuses commits with EROFS.
            let ro = libcladefs::DaemonConnection::connect(&sock_for_io)
                .unwrap()
                .open_cell(ro_cell)
                .unwrap();
            let err = ro.commit_ordered(None).expect_err("RO cell commit must fail");
            assert_eq!(err, libcladefs::Errno::EROFS, "unexpected error: {err:?}");
            drop(ro);
        })
        .await
        .unwrap();

        // Synchronous teardown via `close().await` must unlink `vm_sock` BEFORE returning.
        guard.close().await.expect("ServeVmCells::close must succeed");
        assert!(!vm_sock.exists(), "ServeVmCells::close must unlink socket before returning");

        // Wrong peer_pid must refuse connections, and dropping the guard must unlink on cancel.
        let wrong_pid_sock = vm_sock_dir.join("vm2.c");
        let wrong_guard = ext_client
            .serve_vm_cells(
                vec![libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false }],
                &wrong_pid_sock,
                None,
                None,
                Some(1),
            )
            .await
            .unwrap();
        let sock_check = wrong_pid_sock.clone();
        tokio::task::spawn_blocking(move || {
            let res = libcladefs::DaemonConnection::connect(&sock_check)
                .and_then(|c| c.open_cell(rw_cell));
            assert!(res.is_err(), "connection from non-matching peer_pid must be refused");
        })
        .await
        .unwrap();
        drop(wrong_guard);
        let unlink_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while wrong_pid_sock.exists() && tokio::time::Instant::now() < unlink_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!wrong_pid_sock.exists(), "dropped ServeVmCells guard must unlink socket");

        // Verify StatCell logical_capacity and ExternalDaemon::cell_capacity.
        let cap = ext_client.cell_capacity(rw_cell).await.unwrap();
        assert_eq!(cap, 8 << 20);
        let invalid = libcladefs::CellId { id: 0, ..rw_cell };
        let failure = CladefsBackend::External(ext_client.clone())
            .cell_capacity(invalid, "root")
            .await
            .unwrap_err();
        assert_eq!(failure.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            failure.message(),
            format!(
                "inspecting root cell {invalid} (external StatCell InvalidArgument): Errno(EINVAL)"
            )
        );

        // Drain coordination: open one more per-VM socket, start draining external cladefsd, and
        // verify machined observes daemon_lost, flips Health to NOT_SERVING, shuts down cleanly,
        // and external cladefsd finishes draining with Ok(()).
        let drain_sock = vm_sock_dir.join("vm3.c");
        let drain_guard = ext_client
            .serve_vm_cells(
                vec![libcladefs::VmCellGrant { version: 0, cell: rw_cell, read_only: false }],
                &drain_sock,
                None,
                None,
                Some(my_pid),
            )
            .await
            .unwrap();

        // Drain waits for embedded cells before closing control connections. Hold an
        // otherwise unused cell so teardown cannot overtake Health/Watch delivery.
        // The per-VM listener alone is stopped by drain and offers no such barrier.
        let held_cell = ext_daemon.open_embedded(denied_cell).await.unwrap();
        let draining_daemon = Arc::clone(&ext_daemon);
        let drain_task = tokio::spawn(async move {
            let d = Arc::clone(&draining_daemon);
            draining_daemon.run(async move { d.drain(Duration::from_secs(10)).await }).await
        });

        let reason = tokio::time::timeout(Duration::from_secs(5), server.daemon_lost())
            .await
            .expect("machined must detect external cladefsd drain via Health/Watch");
        assert_eq!(reason, "external cladefsd health changed to NotServing");
        drop(held_cell);

        // machined's health flips to NOT_SERVING immediately.
        let resp = mhealth
            .check(HealthCheckRequest { service: String::new() })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.status, PbServingStatus::NotServing as i32);

        // Close our active VM socket guard and shut down machined.
        drain_guard.close().await.expect("ServeVmCells::close during drain must unlink socket");
        server.shutdown().await.expect("machined shuts down cleanly on external drain");
        assert!(!socket.exists(), "machined.sock must be removed on shutdown");
        assert!(!drain_sock.exists(), "per-VM socket must be unlinked on drain");

        // External cladefsd's drain completes cleanly without leaking listeners or connections.
        let drain_res = tokio::time::timeout(Duration::from_secs(10), drain_task)
            .await
            .expect("external cladefsd drain must finish in time")
            .unwrap();
        assert_eq!(drain_res, Ok(()), "external cladefsd must drain cleanly");
    }
}
