// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a bucket's link failing for a while (board 15000; TASK-330.4's proxy, from guest
//! tests' `faulty_s3`): a proxy between a host's client and an S3 server, on a port of 127.0.0.1
//! of its own, which passes each request on, or fails it as it is told ([`Mode`]), until told
//! otherwise:
//!
//! - as a degraded S3 server answers: a write as a full one does, every request as one out of
//!   service, or refusing the credentials ([`Mode::Failing`], [`Failing`]'s); with another status
//!   and S3 error code, `500 InternalError`, `503 SlowDown`, `429 TooManyRequests`
//!   ([`Mode::Answering`]); each after reading the request whole, as a server does; or reading
//!   each and answering none ([`Mode::Stall`]);
//! - as the network between fails: carrying no byte either way, of a connection made or new, nor
//!   answering a connect ([`Mode::BlackHole`]): a connect's SYN dropped, as a listener whose queue
//!   is full drops it, so that the client's connect times out; or resetting every connection
//!   ([`Mode::Reset`]).
//!
//! Each request may wait so long first ([`FaultProxy::set_latency`]). A daemon whose bucket is
//! through it (its `AWS_ENDPOINT`) meets what its own S3 client makes of those, retries and all:
//! what it must get over, once the proxy serves again. Requests keep their `Host`, which their
//! signatures sign: the server checks them against what they were sent to, this proxy.
//!
//! Between a daemon and its bucket, not in the daemon ([`crate::faults`], `CLADEFS_BUCKET_FAULTS`,
//! fails requests above the HTTP client): so that the client's own connections, its pool and its
//! timeouts, meet the faults; and so that a qualification's daemons of two builds meet the same.

use crate::faults::{Failing, Fault};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Either, Full};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

type Body = Either<Incoming, Full<Bytes>>;

/// What the proxy does with what comes to it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Passes each request on, and its answer back.
    #[default]
    Serve,
    /// Fails requests as a degraded S3 server does, as [`Failing`] says: its writes as a full
    /// one, `507 Insufficient Storage`, or every request as one out of service, `503 Service
    /// Unavailable`, or refusing its credentials.
    Failing(Failing),
    /// Answers every request with this status and S3 error code.
    Answering(u16, &'static str),
    /// Reads each request, and answers none, its connection open.
    Stall,
    /// Carries no byte, of a connection made or new, nor answers a connect: a route gone.
    BlackHole,
    /// Resets every connection, made and new.
    Reset,
}

impl Mode {
    /// An S3 server failing inside: `500 InternalError`.
    pub const INTERNAL: Self = Self::Answering(500, "InternalError");
    /// An S3 server telling its clients to slow down: `503 SlowDown`.
    pub const SLOW_DOWN: Self = Self::Answering(503, "SlowDown");
    /// A server refusing more requests than it takes, as GCS and R2 do: `429 TooManyRequests`.
    pub const TOO_MANY: Self = Self::Answering(429, "TooManyRequests");
}

/// What it counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Connections it accepted from clients: its own fillers of its queue not among them.
    pub connections: u64,
    /// Requests it read.
    pub requests: u64,
    /// Requests it passed on, and connections it carried, answered by the server.
    pub passed: u64,
}

/// What the proxy's connections and its controller share.
#[derive(Default)]
struct State {
    now: Mutex<Now>,
    counts: Mutex<Counts>,
}

#[derive(Default)]
struct Now {
    mode: Mode,
    latency: Duration,
    /// How many times it was set to reset: a connection made before the last is reset.
    resets: u64,
    /// What waits for the mode to change: the accepting loop.
    waiting: Vec<Waker>,
    /// Each connection's last waker, woken as the mode changes: one carrying nothing, black-holed,
    /// carries again; one idle, a client's pooled connection, is reset at once once it is set to.
    connections: Vec<std::sync::Weak<Mutex<Option<Waker>>>>,
}

impl State {
    fn set(&self, change: impl FnOnce(&mut Now)) {
        let mut now = self.now.lock().unwrap();
        change(&mut now);
        for waker in now.waiting.drain(..) {
            waker.wake();
        }
        now.connections.retain(|connection| {
            let Some(connection) = connection.upgrade() else { return false };
            if let Some(waker) = connection.lock().unwrap().take() {
                waker.wake();
            }
            true
        });
    }

    fn count(&self, count: impl FnOnce(&mut Counts)) {
        count(&mut self.counts.lock().unwrap());
    }

    /// Waits until the mode is no longer `mode`.
    async fn left(&self, mode: Mode) {
        std::future::poll_fn(|cx| {
            let mut now = self.now.lock().unwrap();
            if now.mode != mode {
                return Poll::Ready(());
            }
            now.waiting.push(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }
}

/// A proxy in front of an S3 server, serving on a port of 127.0.0.1 of its own as long as it
/// lives: on a thread of its own, its runtime's.
pub struct FaultProxy {
    state: Arc<State>,
    address: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FaultProxy {
    /// A proxy in front of the S3 server at `upstream`, passing every request on until told
    /// otherwise. Started from any thread, a runtime's too: it runs on a runtime of its own.
    pub fn start(upstream: SocketAddr) -> std::io::Result<Self> {
        let state = Arc::new(State::default());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (listening, listened) = std::sync::mpsc::sync_channel(1);
        let served = state.clone();
        let thread = std::thread::Builder::new().name("fault proxy".into()).spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let runtime = match runtime {
                Ok(runtime) => runtime,
                Err(err) => return drop(listening.send(Err(err))),
            };
            runtime.block_on(async move {
                let listener = tokio::net::TcpSocket::new_v4().and_then(|socket| {
                    socket.bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
                    socket.listen(QUEUE)
                });
                let listener = match listener.and_then(|l| Ok((l.local_addr()?, l))) {
                    Ok((address, listener)) => {
                        // Its starter waits for it: there while this runs.
                        let _ = listening.send(Ok(address));
                        listener
                    }
                    Err(err) => return drop(listening.send(Err(err))),
                };
                tokio::select! {
                    _ = stopped => {}
                    () = serve(listener, upstream, served) => {}
                }
            })
        })?;
        let address = listened.recv().map_err(std::io::Error::other)??;
        Ok(Self { state, address, stop: Some(stop), thread: Some(thread) })
    }

    /// The proxy in front of the S3 server at `upstream`, an `http://HOST:PORT` endpoint.
    pub fn in_front_of(upstream: &str) -> std::io::Result<Self> {
        let invalid = |what: &str| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{upstream}: {what}"))
        };
        let address =
            upstream.strip_prefix("http://").ok_or_else(|| invalid("no http:// endpoint"))?;
        let address = address.trim_end_matches('/').parse().map_err(|_| invalid("no HOST:PORT"))?;
        Self::start(address)
    }

    /// Its address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Its endpoint, an S3 client's `AWS_ENDPOINT`.
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.address)
    }

    /// Does as `mode` says from now on.
    pub fn set_mode(&self, mode: Mode) {
        self.state.set(|now| {
            now.mode = mode;
            if mode == Mode::Reset {
                now.resets += 1;
            }
        });
    }

    /// Has each request wait `latency` before it is passed on or failed, from now on.
    pub fn set_latency(&self, latency: Duration) {
        self.state.set(|now| now.latency = latency);
    }

    /// Degrades the bucket as `fault` says from now on, as the soaks say it (TASK-330.4): its
    /// latency, and its failing, if it fails. cladefs: not a [`crate::faults::Model`]'s, which it
    /// refuses: a cloud's spread is drawn in the daemon's bucket (`CLADEFS_BUCKET_LATENCY_MODEL`),
    /// not between it and its server (board 16526).
    pub fn set(&self, fault: Fault) {
        assert!(fault.model.is_none(), "a fault proxy waits no model's latency: {}", fault.words());
        let mode = match fault.failing {
            Failing::Not => Mode::Serve,
            failing => Mode::Failing(failing),
        };
        self.state.set(|now| {
            now.mode = mode;
            now.latency = fault.latency;
        });
    }

    /// What it counted so far.
    pub fn counts(&self) -> Counts {
        *self.state.counts.lock().unwrap()
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            // Its thread gone already: nothing to stop.
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            // A panic of its thread's is the test's, which saw it printed.
            let _ = thread.join();
        }
    }
}

/// Serves each connection `listener` accepts, on a task of its own; black-holed, accepts none, its
/// queue filled so that the kernel drops each connect's SYN, until the mode changes.
async fn serve(listener: tokio::net::TcpListener, upstream: SocketAddr, state: Arc<State>) {
    let address = listener.local_addr().expect("a bound listener's address");
    let mut fillers: Vec<(SocketAddr, std::net::TcpStream)> = Vec::new();
    loop {
        let mode = state.now.lock().unwrap().mode;
        if mode == Mode::BlackHole {
            // A queue of one connection, filled, then its own again once served.
            queue(&listener, 0);
            fill(address, &mut fillers).await;
            state.left(Mode::BlackHole).await;
            queue(&listener, QUEUE);
            continue;
        }
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            // Told otherwise, perhaps to black-hole: looks again.
            () = state.left(mode) => continue,
        };
        let (stream, from) = match accepted {
            Ok(accepted) => accepted,
            Err(err) => {
                eprintln!("fault proxy: accepting: {err}");
                continue;
            }
        };
        // Its own fillers, which filled its queue while it was black-holed, closed.
        if let Some(at) = fillers.iter().position(|(filler, _)| *filler == from) {
            fillers.swap_remove(at);
            continue;
        }
        state.count(|counts| counts.connections += 1);
        let (state, resets) = (state.clone(), state.now.lock().unwrap().resets);
        let woken = Arc::new(Mutex::new(None));
        state.now.lock().unwrap().connections.push(Arc::downgrade(&woken));
        tokio::spawn(async move {
            let gated = Gated { stream, state: state.clone(), resets, woken };
            if state.now.lock().unwrap().mode == Mode::Reset {
                return gated.reset();
            }
            let service = hyper::service::service_fn(move |request| {
                let state = state.clone();
                async move { answer(request, upstream, &state).await }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(gated), service);
            if let Err(err) = connection.await {
                // A client that hung up mid-request, as one does that gave up, or a reset.
                log::debug!("fault proxy: a connection: {err}");
            }
        });
    }
}

/// How many connections its listener's queue holds unaccepted while it serves: a server's, so
/// that connects coming at once as its single thread is busy wait in it, none dropped.
const QUEUE: u32 = 1024;

/// Has `listener`'s queue hold `connections` unaccepted (Linux holds one more), as `listen(2)`
/// called again on a listening socket sets it.
fn queue(listener: &tokio::net::TcpListener, connections: u32) {
    use std::os::fd::AsRawFd;
    // SAFETY: Plain system call on a socket this borrows.
    let set = unsafe { libc::listen(listener.as_raw_fd(), connections as libc::c_int) };
    assert_eq!(set, 0, "fault proxy: its queue: {}", std::io::Error::last_os_error());
}

/// Connects to its own `address` until its queue is full, as a connect that gets no answer shows,
/// each connection kept in `fillers`: the kernel then drops each SYN that comes, as a route gone.
async fn fill(address: SocketAddr, fillers: &mut Vec<(SocketAddr, std::net::TcpStream)>) {
    loop {
        let connecting = tokio::net::TcpStream::connect(address);
        match tokio::time::timeout(Duration::from_millis(200), connecting).await {
            Ok(Ok(stream)) => {
                let from = stream.local_addr().expect("a connected socket's address");
                fillers.push((from, stream.into_std().expect("a tokio stream's socket")));
            }
            Ok(Err(err)) => panic!("fault proxy: filling its own queue: {err}"),
            // No answer: full.
            Err(_) => return,
        }
    }
}

/// What `request` gets: the server's answer, after the latency, or the mode's failure.
async fn answer(
    request: Request<Incoming>,
    upstream: SocketAddr,
    state: &State,
) -> Result<Response<Body>, hyper::Error> {
    state.count(|counts| counts.requests += 1);
    let latency = state.now.lock().unwrap().latency;
    tokio::time::sleep(latency).await;
    let mode = state.now.lock().unwrap().mode;
    let write = matches!(*request.method(), Method::PUT | Method::POST);
    let failure = match mode {
        Mode::Failing(Failing::NoSpace) if write => Some((
            StatusCode::INSUFFICIENT_STORAGE,
            "XRustFSStorageFull",
            "Storage backend has reached its minimum free drive threshold",
        )),
        Mode::Failing(Failing::Unavailable) => {
            Some((StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", "Service unavailable"))
        }
        // cladefs: refusals as faults.rs's own make them, which object_store tells apart by their
        // status and code (boards 5736, 6666).
        Mode::Failing(Failing::Unauthenticated) => {
            Some((StatusCode::UNAUTHORIZED, "Unauthorized", "The credentials are no longer valid"))
        }
        Mode::Failing(Failing::Forbidden) => {
            Some((StatusCode::FORBIDDEN, "AccessDenied", "Access Denied"))
        }
        Mode::Failing(Failing::ExpiredToken) => {
            Some((StatusCode::BAD_REQUEST, "ExpiredToken", "The provided token has expired."))
        }
        Mode::Answering(status, code) => {
            let status = StatusCode::from_u16(status).expect("an HTTP status");
            Some((status, code, "Failing as the test says"))
        }
        Mode::Stall => {
            request.into_body().collect().await?;
            return std::future::pending().await;
        }
        Mode::Failing(Failing::Not | Failing::NoSpace)
        | Mode::Serve
        | Mode::BlackHole
        | Mode::Reset => None,
    };
    if let Some((status, code, message)) = failure {
        // Read whole, as a server reads a request before it answers.
        request.into_body().collect().await?;
        return Ok(failed(status, code, message));
    }
    match forward(request, upstream).await {
        Ok(response) => {
            state.count(|counts| counts.passed += 1);
            Ok(response.map(Either::Left))
        }
        Err(err) => {
            eprintln!("fault proxy: passing a request on: {err}");
            Ok(failed(StatusCode::BAD_GATEWAY, "BadGateway", "The S3 server didn't answer"))
        }
    }
}

/// `request`, sent on to the server at `upstream` on a connection of its own, and its answer.
async fn forward(
    request: Request<Incoming>,
    upstream: SocketAddr,
) -> Result<Response<Incoming>, Box<dyn std::error::Error + Send + Sync>> {
    let stream = TcpStream::connect(upstream).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        if let Err(err) = connection.await {
            log::debug!("fault proxy: a connection to the server: {err}");
        }
    });
    Ok(sender.send_request(request).await?)
}

/// An S3 error's answer.
fn failed(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Error><Code>{code}</Code><Message>{message}</Message></Error>"
    );
    Response::builder()
        .status(status)
        .header("content-type", "application/xml")
        .body(Either::Right(Full::new(Bytes::from(body))))
        .unwrap()
}

/// A client's connection, which carries nothing while the proxy is black-holed, and is reset once
/// it is set to reset.
struct Gated {
    stream: TcpStream,
    state: Arc<State>,
    /// The proxy's resets when it was accepted.
    resets: u64,
    /// Its last waker, which the proxy wakes as its mode changes.
    woken: Arc<Mutex<Option<Waker>>>,
}

impl Gated {
    /// Resets the connection: its socket closed lingering not, which sends RST.
    fn reset(self) {
        self.linger_not();
    }

    /// Has the socket send RST as it closes, rather than end its stream.
    fn linger_not(&self) {
        use std::os::fd::AsRawFd;
        let linger = libc::linger { l_onoff: 1, l_linger: 0 };
        // SAFETY: Sets an option of the socket this owns, from `linger`, its size.
        let set = unsafe {
            libc::setsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const linger).cast(),
                size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    }

    /// Whether the connection may carry bytes now: pending while black-holed; failing once reset,
    /// the socket set to send RST as it closes.
    fn gate(&self, cx: &Context<'_>) -> Poll<std::io::Result<()>> {
        let now = self.state.now.lock().unwrap();
        // Woken as the mode changes, whatever it waits on: the socket, or the mode.
        let mut woken = self.woken.lock().unwrap();
        if !woken.as_ref().is_some_and(|waker| waker.will_wake(cx.waker())) {
            *woken = Some(cx.waker().clone());
        }
        drop(woken);
        if now.resets != self.resets {
            drop(now);
            self.linger_not();
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        match now.mode {
            Mode::BlackHole => Poll::Pending,
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncRead for Gated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.gate(cx))?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Gated {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        std::task::ready!(self.gate(cx))?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.gate(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::time::Instant;

    /// An S3 server's stand-in: answers each request 200, saying the `Host` it was sent with and
    /// the body's length; its address.
    fn upstream() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (head, body) = request(&mut stream);
                let host = (head.lines())
                    .find_map(|line| line.strip_prefix("host: ").or(line.strip_prefix("Host: ")))
                    .unwrap_or("-")
                    .to_owned();
                let said = format!("host={host} body={}", body.len());
                // The connection kept, as a server's: the proxy's to the client is.
                let answer =
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{said}", said.len());
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        address
    }

    /// A request's head and body, read from `stream`, its body by its content-length.
    fn request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut read = Vec::new();
        let mut byte = [0];
        while !read.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            read.push(byte[0]);
        }
        let head = String::from_utf8(read).unwrap();
        let length = (head.lines())
            .find_map(|line| {
                line.to_ascii_lowercase().strip_prefix("content-length: ")?.parse().ok()
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        (head, body)
    }

    /// Sends `method` of an object on `stream`, with a body of `body` bytes, as a client signing
    /// for `signed.example:9000` sends it, and asks for the connection to be kept.
    fn send(stream: &mut std::net::TcpStream, method: &str, body: usize) {
        let head = format!(
            "{method} /cladefs/object HTTP/1.1\r\nHost: signed.example:9000\r\ncontent-length: \
             {body}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&vec![7; body]).unwrap();
    }

    /// The answer to the request sent last on `stream`: its status and body.
    fn answered(stream: &mut std::net::TcpStream) -> std::io::Result<(u16, String)> {
        let mut answer = Vec::new();
        let mut byte = [0];
        while !answer.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte)?;
            answer.push(byte[0]);
        }
        let head = String::from_utf8(answer).unwrap();
        let length: usize = (head.lines())
            .find_map(|line| {
                line.to_ascii_lowercase().strip_prefix("content-length: ")?.parse().ok()
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        stream.read_exact(&mut body)?;
        Ok((head[9..12].parse().unwrap(), String::from_utf8(body).unwrap()))
    }

    /// `method` of an object through the proxy at `address`, on a connection of its own: the
    /// answer's status and body.
    fn ask(address: SocketAddr, method: &str, body: usize) -> (u16, String) {
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        send(&mut stream, method, body);
        answered(&mut stream).unwrap()
    }

    /// TASK-330.4: requests pass on whole, their Host as signed; a full bucket fails writes alone,
    /// 507, after reading them; one out of service fails every request, 503; latency delays each.
    /// Board 15000: one answering as told answers so, read whole; a stalled one reads requests and
    /// answers none, until it serves again, a new connection served then.
    #[test]
    fn the_proxy_degrades_the_bucket_as_it_is_told() {
        let proxy = FaultProxy::start(upstream()).unwrap();
        let at = proxy.address();
        let passed = (200, "host=signed.example:9000 body=4096".to_owned());
        assert_eq!(ask(at, "PUT", 4096), passed);
        proxy.set(Fault::parse("failing=no-space").unwrap());
        let (status, said) = ask(at, "PUT", 1 << 20);
        assert_eq!(status, 507);
        assert!(said.contains("<Code>XRustFSStorageFull</Code>"), "{said}");
        assert_eq!(ask(at, "GET", 0), (200, "host=signed.example:9000 body=0".into()));
        proxy.set(Fault::parse("failing=unavailable").unwrap());
        assert_eq!(ask(at, "GET", 0).0, 503);
        proxy.set_mode(Mode::TOO_MANY);
        let (status, said) = ask(at, "PUT", 1 << 20);
        assert_eq!(status, 429);
        assert!(said.contains("<Code>TooManyRequests</Code>"), "{said}");
        proxy.set(Fault::parse("latency-ms=300").unwrap());
        let began = Instant::now();
        assert_eq!(ask(at, "GET", 0).0, 200);
        assert!(began.elapsed() >= Duration::from_millis(300), "{:?}", began.elapsed());
        proxy.set_latency(Duration::ZERO);
        proxy.set_mode(Mode::Stall);
        let mut stalled = std::net::TcpStream::connect(at).unwrap();
        stalled.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        send(&mut stalled, "GET", 0);
        let unanswered = answered(&mut stalled).unwrap_err();
        assert_eq!(unanswered.kind(), std::io::ErrorKind::WouldBlock, "{unanswered}");
        proxy.set_mode(Mode::Serve);
        assert_eq!(ask(at, "GET", 0).0, 200);
        let counts = proxy.counts();
        assert_eq!((counts.requests, counts.passed), (8, 4));
    }

    /// Board 15000: connects coming at once, many more than a black hole's queue holds, are each
    /// answered at once as it serves: none of their SYNs dropped (hotbed review 240).
    #[test]
    fn connects_at_once_are_all_answered() {
        let proxy = FaultProxy::start(upstream()).unwrap();
        let at = proxy.address();
        let all = std::sync::Arc::new(std::sync::Barrier::new(64));
        let connecting: Vec<_> = (0..64)
            .map(|_| {
                let all = all.clone();
                std::thread::spawn(move || {
                    all.wait();
                    std::net::TcpStream::connect_timeout(&at, Duration::from_millis(500)).map(drop)
                })
            })
            .collect();
        let refused: Vec<_> =
            connecting.into_iter().filter_map(|thread| thread.join().unwrap().err()).collect();
        assert_eq!(refused.len(), 0, "{refused:?}");
    }

    /// Board 15000: reset, every connection made is reset at once, idle or not, and each new one as
    /// it is accepted; served again, a new one is served.
    #[test]
    fn a_reset_proxy_resets_every_connection() {
        let proxy = FaultProxy::start(upstream()).unwrap();
        let at = proxy.address();
        let mut made = std::net::TcpStream::connect(at).unwrap();
        send(&mut made, "GET", 0);
        assert_eq!(answered(&mut made).unwrap().0, 200);
        proxy.set_mode(Mode::Reset);
        // The one made, idle, as a client's pooled connection, reset at once; a new one too.
        let mut byte = [0];
        let reset = made.read(&mut byte).unwrap_err();
        assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset, "{reset}");
        let mut new = std::net::TcpStream::connect(at).unwrap();
        let reset = new.read(&mut byte).unwrap_err();
        assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset, "{reset}");
        proxy.set_mode(Mode::Serve);
        assert_eq!(ask(at, "GET", 0).0, 200);
    }

    /// Board 15000: black-holed, a connect gets no answer, its SYN dropped, and a connection made
    /// carries nothing; mended, the connection made carries its request's answer, and a connect
    /// still trying gets through and is served, as after a route comes back.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_black_holed_proxy_answers_no_connect_and_carries_nothing() {
        let proxy = FaultProxy::start(upstream()).unwrap();
        let at = proxy.address();
        let mut made = std::net::TcpStream::connect(at).unwrap();
        send(&mut made, "GET", 0);
        assert_eq!(answered(&mut made).unwrap().0, 200);
        proxy.set_mode(Mode::BlackHole);
        // Its queue filled once it saw the mode: a connect until then may still get through.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match std::net::TcpStream::connect_timeout(&at, Duration::from_millis(500)) {
                Err(err) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
                    break;
                }
                Ok(_) => assert!(Instant::now() < deadline, "connects still answered"),
            }
        }
        made.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        send(&mut made, "GET", 0);
        let unanswered = answered(&mut made).unwrap_err();
        assert_eq!(unanswered.kind(), std::io::ErrorKind::WouldBlock, "{unanswered}");
        // A connect that keeps trying, as a client's does, its SYN sent again.
        let trying = std::thread::spawn(move || {
            std::net::TcpStream::connect_timeout(&at, Duration::from_secs(20))
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!trying.is_finished(), "a connect answered while black-holed");
        proxy.set_mode(Mode::Serve);
        made.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        assert_eq!(answered(&mut made).unwrap().0, 200);
        let mut through = trying.join().unwrap().expect("the connect got through once mended");
        send(&mut through, "GET", 0);
        assert_eq!(answered(&mut through).unwrap().0, 200);
    }
}
