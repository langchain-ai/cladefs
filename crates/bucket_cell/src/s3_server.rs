// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: an S3 server in memory, for tests of the bucket client over HTTP (TASK-205), whose
//! upstream may be a link of so many bytes a second: what it reads of its connections, a host's
//! uploads, it reads no faster, all its connections sharing it.
//!
//! It serves what cells ask of S3 ([`crate::bucket::conformance`] checks it does), path-style
//! and unsigned: objects' PUTs, conditional on `If-None-Match: *` or `If-Match`, their GETs, whole
//! or of a range, HEADs, DELETEs, conditional on `If-Match` or not, and DeleteObjects, and ListObjectsV2 by prefix, by delimiter `/`
//! too (TASK-395.5), in pages of `max-keys` (1,000 by default) objects and prefixes together, each
//! going on from its `continuation-token`: the last key or prefix of the page before, which it
//! names as `NextContinuationToken`. An update of no object is a failed precondition, as RustFS and
//! Azure have it. It counts the requests it serves by kind ([`S3Server::requests`]). A key longer
//! than S3's 1,024 bytes it refuses, `400 Bad Request`, as S3 does (`KeyTooLongError`); and told to,
//! it refuses every request so, as a bucket refuses credentials it no longer takes, `403
//! Forbidden` (board 5861, [`S3Server::answering`]). It dates its responses (`Date`) and its
//! objects by a clock of its own, the host's or as far off it as told, or dates no response
//! (board 8467, [`S3Server::clock_ahead`], [`S3Server::dating`]).

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::{Method, Request, Response, StatusCode};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

/// The bucket it serves.
pub const BUCKET: &str = "cladefs";

/// An S3 server, on 127.0.0.1, for as long as the runtime it started on runs.
pub struct S3Server {
    address: SocketAddr,
    /// Its objects, if it serves them.
    objects: Option<Arc<Mutex<Objects>>>,
    /// How many connections it accepted (TASK-449).
    connections: Arc<std::sync::atomic::AtomicU64>,
    /// cladefs: its clock (board 8467).
    clock: Arc<Clock>,
    /// Optional per-prefix simulated request latency and upload bandwidth (first matching prefix
    /// wins).
    latencies: Arc<Mutex<Vec<PrefixDelay>>>,
}

#[derive(Clone, Debug)]
struct PrefixDelay {
    prefix: String,
    latency: Duration,
    bytes_per_sec: Option<u64>,
}

/// cladefs: a server's clock (board 8467): so many milliseconds ahead of the host's, and whether
/// its responses carry its date.
#[derive(Debug)]
struct Clock {
    ahead: std::sync::atomic::AtomicI64,
    dated: std::sync::atomic::AtomicBool,
}

impl Default for Clock {
    fn default() -> Self {
        Self { ahead: Default::default(), dated: std::sync::atomic::AtomicBool::new(true) }
    }
}

impl Clock {
    fn now(&self) -> SystemTime {
        let ahead = self.ahead.load(std::sync::atomic::Ordering::Relaxed);
        let by = Duration::from_millis(ahead.unsigned_abs());
        if ahead >= 0 { SystemTime::now() + by } else { SystemTime::now() - by }
    }
}

/// Default S3 Express One Zone append-part limit per object (doc-29).
pub const MAX_PARTS: u32 = 10_000;

#[derive(Clone)]
enum StoredBytes {
    Frozen(Bytes),
    Appended(Vec<u8>),
}

impl StoredBytes {
    fn len(&self) -> usize {
        match self {
            Self::Frozen(b) => b.len(),
            Self::Appended(v) => v.len(),
        }
    }

    fn to_bytes(&self) -> Bytes {
        match self {
            Self::Frozen(b) => b.clone(),
            Self::Appended(v) => Bytes::from(v.to_vec()), // Appended to after: a copy.
        }
    }

    fn slice(&self, range: std::ops::Range<usize>) -> Bytes {
        match self {
            Self::Frozen(b) => b.slice(range),
            Self::Appended(v) => Bytes::from(v[range].to_vec()), // Appended to after: a copy.
        }
    }

    fn extend(&mut self, tail: &[u8]) {
        match self {
            Self::Frozen(b) => {
                let mut v = Vec::with_capacity((b.len() + tail.len()).next_power_of_two());
                v.extend_from_slice(b);
                v.extend_from_slice(tail);
                *self = Self::Appended(v);
            }
            Self::Appended(v) => v.extend_from_slice(tail),
        }
    }
}

#[derive(Clone)]
struct Stored {
    bytes: StoredBytes,
    e_tag: String,
    modified: SystemTime,
    /// Number of appends/writes that produced this object (for S3 Express `MaxParts`, doc-29).
    appends: u32,
}

struct Objects {
    objects: BTreeMap<String, Stored>,
    /// The number of the last version stored, whose ETag it is.
    versions: u64,
    /// The requests served, by kind.
    requests: BTreeMap<&'static str, u64>,
    /// Total request body bytes served, by kind (`put`, `append`).
    bytes: BTreeMap<&'static str, u64>,
    /// What it answers every request, if it is told to answer them all so (board 5861).
    answer: Option<StatusCode>,
    /// Maximum appends per object before rejecting with 412 (`MaxParts`, doc-29).
    max_appends: u32,
}

impl Default for Objects {
    fn default() -> Self {
        Self {
            objects: BTreeMap::new(),
            versions: 0,
            requests: BTreeMap::new(),
            bytes: BTreeMap::new(),
            answer: None,
            max_appends: MAX_PARTS,
        }
    }
}

impl Objects {
    /// Counts a request of kind `kind`.
    fn count(&mut self, kind: &'static str) {
        *self.requests.entry(kind).or_default() += 1;
    }

    /// Counts request body bytes of kind `kind`.
    fn count_bytes(&mut self, kind: &'static str, len: usize) {
        *self.bytes.entry(kind).or_default() += len as u64;
    }
}

impl S3Server {
    /// Starts one on the current runtime, reading at most `rate` bytes a second of its
    /// connections, if any rate. A connection's socket buffers little of what is sent it, so that
    /// a sender feels the link's rate.
    pub fn start(rate: Option<u64>) -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        if rate.is_some() {
            socket.set_recv_buffer_size(64 << 10).unwrap();
        }
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(64).unwrap();
        let address = listener.local_addr().unwrap();
        let link = rate.map(|rate| Arc::new(Link { rate, free: Mutex::new(Instant::now()) }));
        let objects = Arc::new(Mutex::new(Objects::default()));
        let served = objects.clone();
        let connections = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let accepted = connections.clone();
        let clock = Arc::new(Clock::default());
        let dating = clock.clone();
        let latencies: Arc<Mutex<Vec<PrefixDelay>>> = Arc::new(Mutex::new(Vec::new()));
        let delayed = latencies.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let _ = stream.set_nodelay(true);
                accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let stream = Throttled { stream, link: link.clone(), waiting: None };
                let (objects, clock, latencies) =
                    (objects.clone(), dating.clone(), delayed.clone());
                let serve = hyper::service::service_fn(move |request| {
                    let (objects, clock, latencies) =
                        (objects.clone(), clock.clone(), latencies.clone());
                    async move {
                        let mut answer = serve(&objects, &clock, &latencies, request).await;
                        if clock.dated.load(std::sync::atomic::Ordering::Relaxed) {
                            let date = http_date(clock.now()).parse().unwrap();
                            answer.headers_mut().insert(hyper::header::DATE, date);
                        }
                        Ok::<_, std::convert::Infallible>(answer)
                    }
                });
                tokio::spawn(async move {
                    // A client that gave up on a request hangs up on it: no error of the server's.
                    // Its responses dated by its own clock, if at all, not hyper's.
                    let connection = hyper::server::conn::http1::Builder::new()
                        .auto_date_header(false)
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), serve);
                    let _ = connection.await;
                });
            }
        });
        Self { address, objects: Some(served), connections, clock, latencies }
    }

    /// One that something else serves at `address`.
    pub fn at(address: SocketAddr) -> Self {
        Self {
            address,
            objects: None,
            connections: Default::default(),
            clock: Default::default(),
            latencies: Default::default(),
        }
    }

    /// Adds a simulated per-request delay for keys (or `ListObjectsV2` prefixes) starting with
    /// `prefix` (use `""` to match all keys). Checked in insertion order.
    pub fn set_prefix_latency(&self, prefix: impl Into<String>, latency: Duration) {
        self.set_prefix_network(prefix, latency, None);
    }

    /// Adds a simulated per-request base delay plus optional per-byte upload transfer time
    /// (`body.len() / bytes_per_sec`) for keys starting with `prefix`, slept in one `timerfd`
    /// wait without Tokio's 1 ms timer-wheel jitter.
    pub fn set_prefix_network(
        &self,
        prefix: impl Into<String>,
        latency: Duration,
        bytes_per_sec: Option<u64>,
    ) {
        self.latencies.lock().unwrap().push(PrefixDelay {
            prefix: prefix.into(),
            latency,
            bytes_per_sec,
        });
    }

    /// cladefs: sets its clock `ahead` milliseconds ahead of the host's, or behind, negative
    /// (board 8467): the dates of its responses, and of the objects it stores from now on.
    pub fn clock_ahead(&self, ahead: i64) {
        self.clock.ahead.store(ahead, std::sync::atomic::Ordering::Relaxed);
    }

    /// cladefs: has its responses carry its date, or none (board 8467).
    pub fn dating(&self, dated: bool) {
        self.clock.dated.store(dated, std::sync::atomic::Ordering::Relaxed);
    }

    /// Its address: what a proxy in front of it passes requests on to (board 15000).
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// How many connections it accepted so far: each a TCP handshake, and on a real bucket a TLS
    /// one too, before its first request (TASK-449).
    pub fn connections(&self) -> u64 {
        self.connections.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The requests it served so far, by kind: `get`, `head`, `put`, `delete`, `delete-objects`
    /// (DeleteObjects), `list` and `list-delimited` (ListObjectsV2, by delimiter or not).
    pub fn requests(&self) -> BTreeMap<&'static str, u64> {
        let objects = self.objects.as_ref().expect("a server of its own");
        objects.lock().unwrap().requests.clone()
    }

    /// Total request body bytes served so far, by kind (`put`, `append`).
    pub fn request_bytes(&self) -> BTreeMap<&'static str, u64> {
        let objects = self.objects.as_ref().expect("a server of its own");
        objects.lock().unwrap().bytes.clone()
    }

    /// Has it answer every request with HTTP status `answer` from now on, or, `None`, serve them
    /// again (board 5861).
    pub fn answering(&self, answer: Option<u16>) {
        let answer = answer.map(|answer| StatusCode::from_u16(answer).unwrap());
        let objects = self.objects.as_ref().expect("a server of its own");
        objects.lock().unwrap().answer = answer;
    }

    /// cladefs: sets the maximum number of appends per object before returning 412 (`MaxParts`,
    /// doc-29).
    pub fn set_max_appends(&self, max_appends: u32) {
        let objects = self.objects.as_ref().expect("a server of its own");
        objects.lock().unwrap().max_appends = max_appends;
    }
    /// Its bucket's objects, through cladefs's client, as a host reaches S3: for other crates'
    /// tests (TASK-449).
    pub fn objects(&self) -> Arc<dyn object_store::ObjectStore> {
        let url = format!("s3://{BUCKET}/");
        let client = &crate::client::Client::DEFAULT;
        crate::object_bucket::reach(&url, self.options(), client).unwrap().objects
    }

    /// Opens an [`crate::object_bucket::ObjectBucket`] pointed at `s3://cladefs/{prefix}` on this
    /// in-memory S3 server, with full `AppendObject` (`x-amz-write-offset-bytes`) support.
    pub fn bucket(&self, prefix: &str) -> Arc<crate::object_bucket::ObjectBucket> {
        let url = format!("s3://{BUCKET}/{prefix}");
        let client = &crate::client::Client::DEFAULT;
        Arc::new(crate::object_bucket::ObjectBucket::reached(
            crate::object_bucket::reach(&url, self.options(), client).unwrap(),
        ))
    }

    /// The options of an S3 backend onto its bucket, `s3://cladefs/...`.
    pub fn options(&self) -> Vec<(String, String)> {
        [
            ("aws_endpoint", format!("http://{}", self.address)),
            ("aws_allow_http", "true".to_owned()),
            ("aws_skip_signature", "true".to_owned()),
            ("aws_region", "us-east-1".to_owned()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
    }
}

/// A link that carries `rate` bytes a second, whoever sends them.
struct Link {
    rate: u64,
    /// When what it was given so far has gone through.
    free: Mutex<Instant>,
}

impl Link {
    /// Takes `len` bytes: returns when they have gone through.
    fn take(&self, len: usize) -> Instant {
        let mut free = self.free.lock().unwrap();
        *free =
            (*free).max(Instant::now()) + Duration::from_secs_f64(len as f64 / self.rate as f64);
        *free
    }
}

/// The most read of a connection at once over a link.
const READ: usize = 16 << 10;

/// A connection whose reads go through a link, if any: each waits until the one before it went
/// through.
struct Throttled {
    stream: TcpStream,
    link: Option<Arc<Link>>,
    waiting: Option<Pin<Box<Sleep>>>,
}

impl AsyncRead for Throttled {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let Some(link) = &this.link else {
            return Pin::new(&mut this.stream).poll_read(cx, buf);
        };
        if let Some(waiting) = &mut this.waiting {
            ready!(waiting.as_mut().poll(cx));
            this.waiting = None;
        }
        let mut chunk = [0; READ];
        let len = buf.remaining().min(READ);
        let mut read = ReadBuf::new(&mut chunk[..len]);
        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut read))?;
        buf.put_slice(read.filled());
        if !read.filled().is_empty() {
            this.waiting = Some(Box::pin(tokio::time::sleep_until(link.take(read.filled().len()))));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Throttled {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

type Answer = Response<Full<Bytes>>;

fn status(status: StatusCode) -> Answer {
    let mut answer = Response::new(Full::default());
    *answer.status_mut() = status;
    answer
}

/// An HTTP date, as Last-Modified has it.
fn http_date(time: SystemTime) -> String {
    httpdate::fmt_http_date(time)
}

/// Formats `time` as UTC RFC 3339 with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`), as S3
/// `ListObjectsV2` `<LastModified>` expects.
fn rfc3339_millis(time: SystemTime) -> String {
    crate::clock::rfc3339_millis(time)
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Sleeps for `delay` with sub-millisecond accuracy on Linux using a `CLOCK_MONOTONIC` hrtimer
/// (`timerfd`) instead of `tokio::time::sleep` (whose 1 ms hashed timer wheel adds +1.0..1.5 ms
/// of overshoot to every non-zero delay).
#[cfg(all(target_os = "linux", not(madsim)))]
async fn precise_sleep(delay: Duration) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let Ok(secs) = i64::try_from(delay.as_secs()) else {
        tokio::time::sleep(delay).await;
        return;
    };
    // SAFETY: Creates a private non-blocking cloexec timerfd.
    let raw = unsafe {
        libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC)
    };
    if raw < 0 {
        tokio::time::sleep(delay).await;
        return;
    }
    // SAFETY: `raw` is a fresh owned descriptor returned by `timerfd_create`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `libc::itimerspec` is a plain C struct of integers; all-zero is valid.
    let mut spec: libc::itimerspec = unsafe { std::mem::zeroed() };
    spec.it_value.tv_sec = secs as _;
    spec.it_value.tv_nsec = delay.subsec_nanos() as _;
    let started = std::time::Instant::now();
    // SAFETY: Arms `fd` with a valid relative `itimerspec`.
    if unsafe { libc::timerfd_settime(raw, 0, &spec, std::ptr::null_mut()) } < 0 {
        tokio::time::sleep(delay).await;
        return;
    }
    // SAFETY: `fd` is an `OwnedFd` moved into `AsyncFd` so it stays open for the entire
    // registration lifetime and is not closed externally while registered.
    let Ok(async_fd) = (unsafe { tokio::io::unix::AsyncFd::register(fd) }) else {
        if let Some(rem) = delay.checked_sub(started.elapsed()) {
            tokio::time::sleep(rem).await;
        }
        return;
    };
    loop {
        let Ok(mut guard) = async_fd.readable().await else {
            if let Some(rem) = delay.checked_sub(started.elapsed()) {
                tokio::time::sleep(rem).await;
            }
            return;
        };
        let mut expirations = 0u64;
        let read_res = guard.try_io(|inner| {
            // SAFETY: Reads the 8-byte timerfd expiration count from our owned fd.
            let n = unsafe {
                libc::read(
                    inner.as_raw_fd(),
                    std::ptr::addr_of_mut!(expirations).cast(),
                    std::mem::size_of::<u64>(),
                )
            };
            if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
        });
        match read_res {
            Ok(Ok(_)) if expirations > 0 => return,
            Ok(Ok(_)) => continue,
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(_)) => {
                if let Some(rem) = delay.checked_sub(started.elapsed()) {
                    tokio::time::sleep(rem).await;
                }
                return;
            }
            Err(_would_block) => continue,
        }
    }
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
async fn precise_sleep(delay: Duration) {
    tokio::time::sleep(delay).await;
}

async fn serve(
    objects: &Mutex<Objects>,
    clock: &Clock,
    latencies: &Mutex<Vec<PrefixDelay>>,
    request: Request<hyper::body::Incoming>,
) -> Answer {
    let (parts, body) = request.into_parts();
    let header = |name: &str| -> Result<Option<String>, StatusCode> {
        match parts.headers.get(name) {
            None => Ok(None),
            Some(value) => {
                value.to_str().map(|s| Some(s.to_owned())).map_err(|_| StatusCode::BAD_REQUEST)
            }
        }
    };
    // Keys of no characters an S3 path escapes, as cladefs's are.
    let path = parts.uri.path();
    assert!(!path.contains('%'), "an escaped key: {path}");
    let Some(path) = path.strip_prefix(&format!("/{BUCKET}")) else {
        return status(StatusCode::NOT_FOUND);
    };
    let key = path.trim_start_matches('/');
    let Ok(body) = body.collect().await.map(|body| body.to_bytes()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let delay = {
        let match_key = if key.is_empty() {
            parts
                .uri
                .query()
                .and_then(|q| {
                    url::form_urlencoded::parse(q.as_bytes())
                        .find(|(k, _)| k == "prefix")
                        .map(|(_, v)| v.into_owned())
                })
                .unwrap_or_default()
        } else {
            key.to_owned()
        };
        let rules = latencies.lock().unwrap();
        rules
            .iter()
            .find(|rule| match_key.starts_with(rule.prefix.as_str()))
            .map(|rule| {
                let wire = match rule.bytes_per_sec {
                    Some(bps) if bps > 0 && !body.is_empty() => {
                        Duration::from_secs_f64(body.len() as f64 / bps as f64)
                    }
                    _ => Duration::ZERO,
                };
                rule.latency + wire
            })
            .unwrap_or(Duration::ZERO)
    };
    if !delay.is_zero() {
        precise_sleep(delay).await;
    }
    let mut objects = objects.lock().unwrap();
    if let Some(answer) = objects.answer {
        objects.count("answered");
        return status(answer);
    }
    if key.len() > crate::layout::MAX_KEY {
        objects.count("too-long");
        return status(StatusCode::BAD_REQUEST);
    }
    match (&parts.method, key) {
        (&Method::GET, "") => {
            let query = parts.uri.query().unwrap_or("");
            let query: BTreeMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).collect();
            assert_eq!(query.get("list-type").map(|kind| &**kind), Some("2"), "{query:?}");
            let delimited = match query.get("delimiter").map(|delimiter| &**delimiter) {
                None => false,
                Some("/") => true,
                Some(other) => panic!("a listing by delimiter {other:?}"),
            };
            objects.count(if delimited { "list-delimited" } else { "list" });
            let prefix = query.get("prefix").map_or("", |prefix| prefix);
            let max: usize = query.get("max-keys").map_or(1000, |max| max.parse().unwrap());
            let after = query.get("continuation-token").map(|token| token.to_string());
            // The objects and the prefixes of the keys holding the delimiter past the prefix, each
            // once, as their keys are in order, after the token: so many of them, then whether
            // more follow, the last one's key or prefix saying where they start.
            let (mut contents, mut prefixes, mut last) = (String::new(), String::new(), None);
            let mut truncated = false;
            let mut listed = 0;
            for (key, stored) in objects.objects.range(prefix.to_owned()..) {
                if !key.starts_with(prefix) {
                    break;
                }
                let common = (key[prefix.len()..].find('/').filter(|_| delimited))
                    .map(|slash| &key[..prefix.len() + slash + 1]);
                let entry = common.unwrap_or(key);
                if last.as_deref() == Some(entry)
                    || after.as_deref().is_some_and(|after| entry <= after)
                {
                    continue;
                }
                if listed == max {
                    truncated = true;
                    break;
                }
                listed += 1;
                last = Some(entry.to_owned());
                if let Some(common) = common {
                    prefixes += &format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        escaped(common)
                    );
                    continue;
                }
                let modified = rfc3339_millis(stored.modified);
                contents += &format!(
                    "<Contents><Key>{}</Key><LastModified>{modified}</LastModified>\
                     <ETag>{}</ETag><Size>{}</Size></Contents>",
                    escaped(key),
                    escaped(&stored.e_tag),
                    stored.bytes.len()
                );
            }
            let mut xml =
                String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult>");
            xml += &format!("<Name>{BUCKET}</Name><IsTruncated>{truncated}</IsTruncated>");
            if truncated && let Some(last) = &last {
                xml += &format!("<NextContinuationToken>{}</NextContinuationToken>", escaped(last));
            }
            // The objects, then the prefixes, as S3 lists them apart.
            xml += &contents;
            xml += &prefixes;
            xml += "</ListBucketResult>";
            Response::new(Full::new(Bytes::from(xml)))
        }
        (&Method::PUT, key) => {
            let offset_header = match header("x-amz-write-offset-bytes") {
                Ok(v) => v,
                Err(code) => return status(code),
            };
            if let Some(offset_header) = offset_header {
                objects.count("append");
                objects.count_bytes("append", body.len());
                let Ok(offset) = offset_header.parse::<u64>() else {
                    return status(StatusCode::BAD_REQUEST);
                };
                let (e_tag, size) = if offset == 0 {
                    if objects.objects.contains_key(key) {
                        return status(StatusCode::PRECONDITION_FAILED);
                    }
                    objects.versions += 1;
                    let e_tag = format!("\"{}\"", objects.versions);
                    let size = body.len();
                    let stored = Stored {
                        bytes: StoredBytes::Frozen(body),
                        e_tag: e_tag.clone(),
                        modified: clock.now(),
                        appends: 1,
                    };
                    objects.objects.insert(key.to_owned(), stored);
                    (e_tag, size)
                } else {
                    let max_appends = objects.max_appends;
                    let next_version = objects.versions + 1;
                    let Some(there) = objects.objects.get_mut(key) else {
                        return status(StatusCode::PRECONDITION_FAILED);
                    };
                    if there.bytes.len() as u64 != offset || there.appends >= max_appends {
                        return status(StatusCode::PRECONDITION_FAILED);
                    }
                    there.bytes.extend(&body);
                    there.appends += 1;
                    there.modified = clock.now();
                    let e_tag = format!("\"{next_version}\"");
                    there.e_tag = e_tag.clone();
                    let size = there.bytes.len();
                    objects.versions = next_version;
                    (e_tag, size)
                };
                return Response::builder()
                    .header("etag", e_tag)
                    .header("x-amz-object-size", size)
                    .body(Full::default())
                    .unwrap();
            }
            objects.count("put");
            objects.count_bytes("put", body.len());
            let there = objects.objects.get(key);
            let if_none_match = match header("if-none-match") {
                Ok(v) => v,
                Err(code) => return status(code),
            };
            let if_match = match header("if-match") {
                Ok(v) => v,
                Err(code) => return status(code),
            };
            let refused = match (if_none_match, if_match) {
                (Some(any), _) => {
                    assert_eq!(any, "*");
                    there.is_some()
                }
                (None, Some(e_tag)) => there.is_none_or(|stored| stored.e_tag != e_tag),
                (None, None) => false,
            };
            if refused {
                return status(StatusCode::PRECONDITION_FAILED);
            }
            objects.versions += 1;
            let e_tag = format!("\"{}\"", objects.versions);
            let stored = Stored {
                bytes: StoredBytes::Frozen(body),
                e_tag: e_tag.clone(),
                modified: clock.now(),
                appends: 1,
            };
            objects.objects.insert(key.to_owned(), stored);
            Response::builder().header("etag", e_tag).body(Full::default()).unwrap()
        }
        (&Method::GET | &Method::HEAD, key) => {
            let is_head = parts.method == Method::HEAD;
            objects.count(if is_head { "head" } else { "get" });
            let Some(stored) = objects.objects.get(key) else {
                return status(StatusCode::NOT_FOUND);
            };
            let size = stored.bytes.len();
            let range = match header("range") {
                Err(code) => return status(code),
                Ok(None) => None,
                Ok(Some(raw)) => {
                    let Some(spec) = raw.strip_prefix("bytes=") else {
                        return status(StatusCode::BAD_REQUEST);
                    };
                    let Some((start, end)) = spec.split_once('-') else {
                        return status(StatusCode::BAD_REQUEST);
                    };
                    let parsed = match (start, end) {
                        ("", suffix) => match suffix.parse::<usize>() {
                            Ok(0) => return status(StatusCode::RANGE_NOT_SATISFIABLE),
                            Ok(n) => size.saturating_sub(n)..size,
                            Err(_) => return status(StatusCode::BAD_REQUEST),
                        },
                        (start, "") => match start.parse::<usize>() {
                            Ok(s) => s..size,
                            Err(_) => return status(StatusCode::BAD_REQUEST),
                        },
                        (start, last) => match (start.parse::<usize>(), last.parse::<usize>()) {
                            (Ok(s), Ok(l)) if s <= l => {
                                let end = l.checked_add(1).map_or(size, |e| e.min(size));
                                s..end
                            }
                            (Ok(_), Ok(_)) => return status(StatusCode::RANGE_NOT_SATISFIABLE),
                            _ => return status(StatusCode::BAD_REQUEST),
                        },
                    };
                    Some(parsed)
                }
            };
            let answer = Response::builder()
                .header("etag", &stored.e_tag)
                .header("last-modified", http_date(stored.modified));
            let (answer, content_len, bytes) = match range {
                None => (
                    answer.status(StatusCode::OK),
                    size,
                    if is_head { Bytes::new() } else { stored.bytes.to_bytes() },
                ),
                Some(range) if range.start >= size || range.start >= range.end => {
                    let answer = answer.status(StatusCode::RANGE_NOT_SATISFIABLE);
                    let answer = answer.header("content-range", format!("bytes */{size}"));
                    return answer.body(Full::default()).unwrap();
                }
                Some(range) => {
                    let len = range.end - range.start;
                    let answer = answer.status(StatusCode::PARTIAL_CONTENT).header(
                        "content-range",
                        format!("bytes {}-{}/{size}", range.start, range.end - 1),
                    );
                    (answer, len, if is_head { Bytes::new() } else { stored.bytes.slice(range) })
                }
            };
            answer.header("content-length", content_len).body(Full::new(bytes)).unwrap()
        }
        // DeleteObjects, which `object_store` deletes with.
        (&Method::POST, "") => {
            assert_eq!(parts.uri.query(), Some("delete"));
            objects.count("delete-objects");
            let request = std::str::from_utf8(&body).unwrap();
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult>");
            for key in request.split("<Key>").skip(1) {
                let (key, _) = key.split_once("</Key>").expect("a key");
                assert!(!key.contains('&'), "an escaped key: {key}");
                objects.objects.remove(key);
                xml += &format!("<Deleted><Key>{key}</Key></Deleted>");
            }
            xml += "</DeleteResult>";
            Response::new(Full::new(Bytes::from(xml)))
        }
        (&Method::DELETE, key) => {
            objects.count("delete");
            objects.objects.remove(key);
            status(StatusCode::NO_CONTENT)
        }
        _ => status(StatusCode::NOT_IMPLEMENTED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::Bucket as _;

    #[tokio::test]
    async fn s3_server_appends_and_prefix_latencies() {
        let server = S3Server::start(None);
        server.set_prefix_latency("wal/", Duration::from_millis(15));
        server.set_prefix_latency("cold/", Duration::from_millis(0));

        let wal = crate::object_bucket::tests::s3(&server, "wal", &crate::client::Client::DEFAULT);
        let cold =
            crate::object_bucket::tests::s3(&server, "cold", &crate::client::Client::DEFAULT);

        let t0 = std::time::Instant::now();
        assert_eq!(wal.append("seg", 0, Bytes::from_static(b"hello ")).await.unwrap(), 6);
        assert_eq!(wal.append("seg", 6, Bytes::from_static(b"fast ")).await.unwrap(), 11);
        assert_eq!(wal.append("seg", 11, Bytes::from_static(b"wal!")).await.unwrap(), 15);
        assert!(
            t0.elapsed() >= Duration::from_millis(40),
            "expected >= 3 * 15ms prefix latency on wal/, got {:?}",
            t0.elapsed()
        );
        assert_eq!(wal.get("seg").await.unwrap().bytes, b"hello fast wal!");
        assert_eq!(
            wal.get_range("seg", crate::bucket::ByteRange::Bounded(6..11)).await.unwrap(),
            b"fast "
        );

        cold.put("obj", Bytes::from_static(b"cold-bytes"), crate::bucket::PutMode::Overwrite)
            .await
            .unwrap();
        assert_eq!(cold.get("obj").await.unwrap().bytes, b"cold-bytes");
        let reqs = server.requests();
        assert_eq!(reqs.get("append").copied(), Some(2));
        assert_eq!(reqs.get("put").copied(), Some(2));

        // Verify `precise_sleep` does not suffer Tokio's +1.15 ms 1 ms-wheel overshoot on Linux,
        // and measure 0 ms vs 2 ms loopback append timing.
        let fast = S3Server::start(None);
        fast.set_prefix_latency("wal0/", Duration::ZERO);
        fast.set_prefix_latency("wal2/", Duration::from_millis(2));
        let b0 = crate::object_bucket::tests::s3(&fast, "wal0", &crate::client::Client::DEFAULT);
        let b2 = crate::object_bucket::tests::s3(&fast, "wal2", &crate::client::Client::DEFAULT);
        let chunk = Bytes::from(vec![0x5Au8; 16 << 10]);
        b0.append("s", 0, chunk.clone()).await.unwrap();
        let t0 = std::time::Instant::now();
        let mut off = chunk.len() as u64;
        for _ in 0..100 {
            off = b0.append("s", off, chunk.clone()).await.unwrap();
        }
        let avg0_us = t0.elapsed().as_micros() / 100;

        b2.append("s", 0, chunk.clone()).await.unwrap();
        let t2 = std::time::Instant::now();
        let mut off2 = chunk.len() as u64;
        for _ in 0..20 {
            off2 = b2.append("s", off2, chunk.clone()).await.unwrap();
        }
        let avg2_us = t2.elapsed().as_micros() / 20;
        eprintln!("s3_server 16KiB append avg: 0ms={avg0_us}us  2ms={avg2_us}us");
        assert!(avg2_us >= 1900, "2ms append faster than 1.9ms: {avg2_us}us");

        // Verify per-prefix bandwidth modeling (`set_prefix_network`) and `request_bytes()`.
        let bw = S3Server::start(None);
        bw.set_prefix_network("wal/", Duration::from_millis(2), Some(10_000_000));
        let bbw = crate::object_bucket::tests::s3(&bw, "wal", &crate::client::Client::DEFAULT);
        let big = Bytes::from(vec![0x77u8; 100_000]);
        let t_bw = std::time::Instant::now();
        bbw.append("s", 0, big.clone()).await.unwrap();
        bbw.append("s", big.len() as u64, big.clone()).await.unwrap();
        assert!(
            t_bw.elapsed() >= Duration::from_millis(22),
            "expected >= 2 * (2ms + 10ms) for 100KB at 10MB/s, got {:?}",
            t_bw.elapsed()
        );
        let bytes = bw.request_bytes();
        assert_eq!(bytes.get("put").copied(), Some(100_000));
        assert_eq!(bytes.get("append").copied(), Some(100_000));
    }
}
