// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The daemon's HTTP server, on the address `CLADEFSD_METRICS` names: its metrics, `GET /metrics`,
//! for whoever scrapes them (TASK-47, `super::metrics`); cladefs: and its z-pages, under `/z/`, for
//! whoever looks into it (TASK-672, `super::zpages`). A server of its own, small, as what it
//! answers is a few requests, each on a thread of its own, within deadlines that no client holds
//! past.
//!
//! cladefs: `CLADEFSD_ZPAGES` says where the z-pages are served (board 8559): unset, with the
//! metrics, on `CLADEFSD_METRICS`' address; `off`, nowhere; an address (`HOST:PORT`), there alone,
//! the metrics' address serving `/metrics` alone. Whoever may reach the z-pages may profile the
//! daemon's CPU and change what it logs, which whoever scrapes its metrics need not
//! (hotbed question 501).

use crate::Daemon;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a client has to send its request, and then to take the response: one deadline for
/// each half of the exchange, as a client sending a byte at a time, or taking nothing, would hold
/// its turn for good against a timeout of each read or write (TASK-79.27). cladefs: two, as what is
/// asked for may take long to make, as a CPU profile of the seconds asked for (TASK-672.3), which
/// waits for those seconds alone, and ends once its client hangs up ([`Client::hung_up`], board
/// 8559).
const EXCHANGE: Duration = Duration::from_secs(5);

/// The most bytes of a request's line and headers read: a scraper's are a line and a few headers.
/// More are refused, unread, as a line read whole would grow without end.
const HEAD_MAX: u64 = 8 << 10;

/// How many clients are served at once: those after wait to be accepted, holding nothing, so that
/// clients slow to send or take what they asked for hold up no scrape but past these.
const AT_ONCE: usize = 4;

/// The content type of Prometheus' text exposition format.
const METRICS: &str = "text/plain; version=0.0.4";

/// What a request is answered: its status line's code and reason, the type of what it carries, and
/// that.
pub(super) struct Response {
    pub status: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    /// `body`, of `content_type`, found.
    pub fn ok(content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self { status: "200 OK", content_type, body: body.into() }
    }

    /// `status`, saying `why` in plain text.
    pub fn plain(status: &'static str, why: impl Into<String>) -> Self {
        let mut body = why.into();
        body.push('\n');
        Self { status, content_type: "text/plain; charset=utf-8", body: body.into() }
    }

    /// Nothing at the path asked for.
    pub fn not_found() -> Self {
        Self::plain("404 Not Found", "not found")
    }
}

/// cladefs: what a server answers (board 8559): the metrics, the z-pages, or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pages {
    /// `/metrics` and `/z/`, on one address: `CLADEFSD_ZPAGES` unset.
    All,
    /// `/metrics` alone: the z-pages served on an address of their own, or nowhere.
    Metrics,
    /// `/z/` alone, on `CLADEFSD_ZPAGES`' address.
    Zpages,
}

/// cladefs: where the z-pages are served, as `CLADEFSD_ZPAGES` says (board 8559).
#[cfg(not(madsim))]
enum Zpages {
    /// With the metrics: unset.
    WithMetrics,
    /// Nowhere: `off`.
    Off,
    /// At an address of their own.
    At(String),
}

/// Bound HTTP listeners ready to serve metrics and/or z-pages once the rest of daemon boot
/// succeeds (`prepare` binds synchronously without spawning threads so any earlier boot failure
/// drops and closes the ports cleanly; review 884 #5195).
#[cfg(not(madsim))]
pub(super) struct Prepared {
    listeners: Vec<(TcpListener, Pages)>,
}

/// cladefs: binds `daemon`'s HTTP listeners as TOML `[telemetry]` says (`metrics`, `zpages`)
/// without starting accept loops yet. Call [`serve_prepared`] once fallible boot steps succeed.
#[cfg(not(madsim))]
pub(super) fn prepare(telemetry: &cladefs_config::TelemetryConfig) -> anyhow::Result<Prepared> {
    use anyhow::Context;
    fn non_empty(opt: &Option<String>) -> Option<&str> {
        opt.as_deref().filter(|v| !v.is_empty())
    }
    let zpages = match non_empty(&telemetry.zpages) {
        None => Zpages::WithMetrics,
        Some("off") => Zpages::Off,
        Some(address) => Zpages::At(address.to_owned()),
    };
    let mut listeners = Vec::new();
    let mut bind = |address: &str, pages: Pages| -> anyhow::Result<()> {
        let listener =
            TcpListener::bind(address).with_context(|| format!("serving HTTP at {address}"))?;
        listeners.push((listener, pages));
        Ok(())
    };
    if let Some(metrics) = non_empty(&telemetry.metrics) {
        let pages = match zpages {
            Zpages::WithMetrics => Pages::All,
            Zpages::Off | Zpages::At(_) => Pages::Metrics,
        };
        bind(metrics, pages)?;
    }
    match zpages {
        Zpages::At(address) => bind(&address, Pages::Zpages)?,
        Zpages::Off => log::info!("cladefsd: z-pages off ([telemetry].zpages = \"off\")"),
        Zpages::WithMetrics => {}
    }
    Ok(Prepared { listeners })
}

/// Owns a bound HTTP `TcpListener` together with its `accepting_work` admission guard so Rust's
/// field drop order ALWAYS closes the TCP socket BEFORE releasing the drain count on every early
/// return, thread-spawn error, or unwind (review 928 #5386).
struct GuardedTcp {
    listener: TcpListener,
    _accepting: crate::drain::Doing,
}

/// Spawns HTTP accept threads for listeners previously bound by [`prepare`], registering each
/// listener with `daemon`'s drain/stop machinery so rollback on partial startup failure or
/// `daemon.drain(...)` stops every spawned thread and releases its TCP port before returning
/// (board 16769).
#[cfg(not(madsim))]
pub(super) fn serve_prepared(daemon: &Arc<Daemon>, prepared: Prepared) -> anyhow::Result<()> {
    use anyhow::Context;
    let mut ready = Vec::with_capacity(prepared.listeners.len());
    for (listener, pages) in prepared.listeners {
        let Some((accepting, listener)) = daemon.accepting_work.begin_with(daemon, listener) else {
            anyhow::bail!("daemon is draining");
        };
        let guarded = GuardedTcp { listener, _accepting: accepting };
        let stop =
            crate::server::StopAccepting::new().context("making stop pipe for HTTP listener")?;
        ready.push((guarded, pages, stop));
    }
    for (guarded, pages, stop) in ready {
        fail::fail_point!("cladefsd::http_thread_spawn", |_| Err(anyhow::anyhow!(
            "failpoint cladefsd::http_thread_spawn"
        )));
        let daemon = Arc::clone(daemon);
        // cladefs: outside the simulation: metrics and z-pages over HTTP (doc-24).
        crate::run::thread("cladefsd http", move || {
            if let Err(err) = serve_http_on_stoppable(&daemon, guarded, pages, stop) {
                log::error!("cladefsd: serving HTTP: {err}");
            }
        })?;
    }
    Ok(())
}

/// Serves `pages` of `daemon` to whoever connects to `listener` and asks for them over HTTP, until
/// `daemon` drains or `listener` listens no more (`EINVAL`). Survives temporary descriptor
/// exhaustion (`EMFILE`/`ENFILE`) when creating the stop pipe (review 928 #5382, #5386).
pub(super) fn serve_http_on(
    daemon: &Arc<Daemon>,
    listener: TcpListener,
    pages: Pages,
) -> std::io::Result<()> {
    let Some((accepting, listener)) = daemon.accepting_work.begin_with(daemon, listener) else {
        return Ok(());
    };
    let guarded = GuardedTcp { listener, _accepting: accepting };
    let Some(stop) = crate::server::StopAccepting::once_made_on(daemon)? else {
        return Ok(());
    };
    serve_http_on_stoppable(daemon, guarded, pages, stop)
}

fn serve_http_on_stoppable(
    daemon: &Arc<Daemon>,
    guarded: GuardedTcp,
    pages: Pages,
    stop: Arc<crate::server::StopAccepting>,
) -> std::io::Result<()> {
    // Drop order is strict: unregister raw fd (`_registered`), then drop `guarded` (which closes
    // `guarded.listener` BEFORE dropping `guarded._accepting`) so `drain_daemon` observes the TCP
    // port already free (board 16769, review 363 #2137/#2144, review 928 #5386).
    let guarded = guarded;
    let _registered = crate::server::Accepting::new(daemon, &guarded.listener, &stop);
    // Set nonblocking so `accept()` after `poll(2)` readiness never blocks again on macOS if a
    // cloned listener already accepted the connection (review 928 #5384).
    guarded.listener.set_nonblocking(true)?;
    let slots = Arc::new(Slots::default());
    let slots_for_stop = Arc::clone(&slots);
    stop.on_wake(move || slots_for_stop.stop());
    let mut failing = false;
    loop {
        match stop.accepting(&guarded.listener) {
            Ok(true) => {}
            Ok(false) => {
                if stop.is_stopped() {
                    return Ok(());
                }
                // `poll(2)` succeeded and `revents` reported `POLLHUP`/`POLLERR`/`POLLNVAL` on the
                // listener itself — it is no longer listening.
                return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
            }
            Err(err) => {
                // Transient `poll(2)` failure (e.g. `EINVAL` on Linux when `RLIMIT_NOFILE < 2`,
                // or `ENOMEM`): keep the listener open, back off while honoring `stop`, and retry
                // rather than permanently tearing down HTTP serving (review 931 #5393).
                if stop.is_stopped() {
                    return Ok(());
                }
                if !failing {
                    log::error!("cladefsd: polling HTTP listener: {err}: trying again");
                    failing = true;
                }
                if !stop.pause(crate::server::ACCEPT_AGAIN) {
                    return Ok(());
                }
                continue;
            }
        }
        let Some(slot) = slots.take() else {
            return Ok(());
        };
        if stop.is_stopped() {
            return Ok(());
        }
        let stream = match guarded.listener.accept() {
            Ok((stream, _)) => stream,
            // Listener shutdown was requested. There is no next accept.
            Err(_) if stop.is_stopped() => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => return Err(err),
            // That client's, gone before it was accepted.
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionAborted => continue,
            Err(err) => {
                if !failing {
                    log::error!("cladefsd: accepting an HTTP client: {err}: trying again");
                    failing = true;
                }
                if !stop.pause(crate::server::ACCEPT_AGAIN) {
                    return Ok(());
                }
                continue;
            }
        };
        if let Err(err) = stream.set_nonblocking(false) {
            log::warn!("cladefsd: configuring HTTP client socket: {err}");
            continue;
        }
        failing = false;
        let daemon = Arc::clone(daemon);
        // cladefs: outside the simulation: metrics and z-pages over HTTP (doc-24).
        let spawned = std::thread::Builder::new().name("cladefsd http".into()).spawn(move || {
            // Given back as the thread ends, however it does: a page's panic unwinding through it
            // too, which held its slot for good before (board 8559).
            let _slot = slot;
            if let Err(err) = answer(&daemon, stream, pages) {
                log::warn!("cladefsd: serving HTTP: {err}");
            }
        });
        // Its slot, in what the thread would have run, given back with it.
        if let Err(err) = spawned {
            log::warn!("cladefsd: serving HTTP: {err}");
        }
    }
}

/// Serves `pages` of the process's default daemon over HTTP.
#[cfg(not(madsim))]
pub fn serve_http(listener: TcpListener, pages: Pages) -> std::io::Result<()> {
    serve_http_on(Daemon::process(), listener, pages)
}

/// cladefs: the clients being served, [`AT_ONCE`] at most, each holding a [`Slot`] (board 8559).
/// Interruptible by [`Self::stop`] on drain so saturated HTTP handlers never stall listener
/// teardown (review 928 #5383).
#[derive(Default)]
struct Slots {
    state: Mutex<(usize, bool)>,
    done: Condvar,
}

impl Slots {
    /// A slot, once one is free, or `None` once stopped.
    fn take(self: &Arc<Self>) -> Option<Slot> {
        // A count, which no panic leaves half changed: poisoned, as it is.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.0 == AT_ONCE && !state.1 {
            state = self.done.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        if state.1 {
            return None;
        }
        state.0 += 1;
        Some(Slot(Arc::clone(self)))
    }

    /// Wakes any waiter in [`Self::take`] so the accept loop exits immediately on drain.
    fn stop(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.done.notify_all();
    }
}

/// cladefs: a client's turn among [`AT_ONCE`], given back as it drops.
struct Slot(Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        // As in `Slots::take`.
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner).0 -= 1;
        self.0.done.notify_one();
    }
}

/// cladefs: the client of an exchange, as a page that takes long to make asks after it, so that
/// what it asked for is made no longer once it is gone (board 8559).
pub(super) struct Client<'a>(Option<&'a TcpStream>);

impl Client<'_> {
    /// A client that never hangs up: a test's, asking a page itself.
    #[cfg(test)]
    pub const NONE: Client<'static> = Client(None);

    /// Whether it hung up: its connection ended, or reset. Asked without waiting: what it sent
    /// past its request, which means nothing here, read and dropped, so that the end behind it is
    /// seen (a byte left there, peeked, hid it for good). A client that shuts down its
    /// connection's writing half, waiting to read, counts as gone, as no scraper, browser or `go
    /// tool pprof` does that.
    pub fn hung_up(&self) -> bool {
        let Some(stream) = self.0 else { return false };
        if let Err(err) = stream.set_nonblocking(true) {
            log::warn!("cladefsd: asking whether an HTTP client hung up: {err}");
            return true;
        }
        let gone = ended(stream);
        if let Err(err) = stream.set_nonblocking(false) {
            log::warn!("cladefsd: asking whether an HTTP client hung up: {err}");
            return true;
        }
        gone
    }
}

/// cladefs: whether `stream`, not blocking, has ended or reset: what it has to read read and
/// dropped, [`HUNG_UP_READ`] at most, as one sending on is there.
fn ended(mut stream: &TcpStream) -> bool {
    let mut dropped = [0; 4096];
    let mut read = 0;
    while read < HUNG_UP_READ {
        match stream.read(&mut dropped) {
            Ok(0) => return true,
            Ok(bytes) => read += bytes,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return err.kind() != std::io::ErrorKind::WouldBlock,
        }
    }
    false
}

/// cladefs: the most bytes [`Client::hung_up`] reads and drops of a client at once.
const HUNG_UP_READ: usize = 64 << 10;

/// What `method` asks of `target`, a path and its query, of `pages`: the metrics, at `/metrics`;
/// the z-pages, under `/z/`. None, if `client` hung up before it was made.
fn route(
    daemon: &Daemon,
    method: &str,
    target: &str,
    pages: Pages,
    client: &Client<'_>,
) -> Option<Response> {
    // cladefs: a page's panic, which the server's tests inject (board 8559).
    fail::fail_point!("cladefsd::http::route");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let zpage = path.strip_prefix("/z").filter(|_| pages != Pages::Metrics);
    match (method, path, zpage) {
        ("GET", "/metrics", _) if pages != Pages::Zpages => {
            Some(Response::ok(METRICS, crate::metrics::render_on(daemon)))
        }
        (method, _, Some(page)) => crate::zpages::serve(method, page, query, client),
        _ => Some(Response::not_found()),
    }
}

/// A client's connection within its exchange's deadline: each read and write waits at most for
/// what is left of it, and fails with `TimedOut` once nothing is.
struct Deadlined<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Deadlined<'_> {
    fn left(&self) -> std::io::Result<Duration> {
        match self.deadline.saturating_duration_since(Instant::now()) {
            Duration::ZERO => Err(std::io::ErrorKind::TimedOut.into()),
            left => Ok(left),
        }
    }
}

impl Read for Deadlined<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        (&*self.stream).read(bytes)
    }
}

impl Write for Deadlined<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        (&*self.stream).write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Answers the HTTP request `stream` carries of `pages` ([`route`]), its head read within
/// [`EXCHANGE`] and what it asked for sent within another; `431`, for a request whose line and
/// headers are more than [`HEAD_MAX`] bytes; nothing, to a client that hung up before what it asked
/// for was made.
fn answer(daemon: &Daemon, stream: TcpStream, pages: Pages) -> std::io::Result<()> {
    let deadline = Instant::now() + EXCHANGE;
    let mut reader = BufReader::new(Deadlined { stream: &stream, deadline }.take(HEAD_MAX));
    let mut request = String::new();
    let mut whole = read_line(&mut reader, &mut request)?;
    // The headers, which say nothing it needs.
    while whole {
        let mut line = String::new();
        whole = read_line(&mut reader, &mut line)?;
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    let too_large = !whole && reader.get_ref().limit() == 0;
    let mut parts = request.split_whitespace();
    let response = match (parts.next(), parts.next()) {
        _ if too_large => {
            Some(Response::plain("431 Request Header Fields Too Large", "request too large"))
        }
        (Some(method), Some(target)) => {
            route(daemon, method, target, pages, &Client(Some(&stream)))
        }
        _ => Some(Response::plain("400 Bad Request", "no request line")),
    };
    let Some(Response { status, content_type, body }) = response else {
        log::info!("cladefsd: an HTTP client hung up before its answer was made");
        return Ok(());
    };
    let deadline = Instant::now() + EXCHANGE;
    let mut connection = Deadlined { stream: &stream, deadline };
    write!(
        connection,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )?;
    connection.write_all(&body)?;
    if too_large {
        // What it sent past its head is read and dropped, until it is done or its time is: the
        // connection closed with bytes unread would be reset, and the response lost with it.
        stream.shutdown(std::net::Shutdown::Write)?;
        std::io::copy(&mut Deadlined { stream: &stream, deadline }, &mut std::io::sink())?;
    }
    Ok(())
}

/// Reads a line into `line` as `read_line` does: whether it is whole, ended by a newline; not, at
/// the end of what `reader` reads.
fn read_line(reader: &mut impl BufRead, line: &mut String) -> std::io::Result<bool> {
    reader.read_line(line)?;
    Ok(line.ends_with('\n'))
}

#[cfg(all(test, target_os = "linux", not(madsim)))]
mod tests {
    use super::*;

    /// Review 931 #5393: temporarily lowering Linux `RLIMIT_NOFILE` to 1 after the stop pipe is
    /// created makes `poll(nfds = 2)` return `EINVAL` even though the TCP listener is valid.
    /// `serve_http_on_stoppable` must retry across the transient `poll` failure rather than
    /// dropping the HTTP listener permanently.
    #[test]
    fn http_listener_survives_transient_poll_einval() {
        let daemon = Daemon::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (accepting, listener) = daemon.accepting_work.begin_with(&daemon, listener).unwrap();
        let guarded = GuardedTcp { listener, _accepting: accepting };
        // Allocate the stop pipe BEFORE lowering `RLIMIT_NOFILE` to 1 so the thread enters
        // `stop.accepting(&guarded.listener)` directly and hits `poll(nfds=2) -> EINVAL`.
        let stop = crate::server::StopAccepting::new().unwrap();

        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: Reads the process's file-descriptor limit into `limit`.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
        struct RestoreLimit(libc::rlimit);
        impl Drop for RestoreLimit {
            fn drop(&mut self) {
                // SAFETY: Restores the process's original file-descriptor limit on exit/unwind.
                let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) };
            }
        }
        let restore = RestoreLimit(limit);
        let one = libc::rlimit { rlim_cur: 1, ..limit };
        // SAFETY: Temporarily lowers `RLIMIT_NOFILE` to 1; restored by `restore` below.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &one) }, 0);

        let (serving_tx, stopped_rx) = std::sync::mpsc::channel::<()>();
        let serving_daemon = Arc::clone(&daemon);
        let handle = std::thread::spawn(move || {
            let _serving = serving_tx;
            serve_http_on_stoppable(&serving_daemon, guarded, Pages::All, stop)
        });
        let exited = stopped_rx.recv_timeout(Duration::from_millis(200));
        drop(restore);
        assert_eq!(
            exited,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "HTTP listener must not exit on transient poll(2) EINVAL"
        );

        let mut stream = TcpStream::connect(address).unwrap();
        write!(stream, "GET /metrics HTTP/1.1\r\nHost: cladefsd\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {response}");

        daemon.block_on(daemon.drain(Duration::from_secs(2))).unwrap();
        handle.join().unwrap().unwrap();
    }
}
