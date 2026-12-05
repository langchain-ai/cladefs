// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: doc-4's stream transport (board 14663): a guest's data requests, `READ`, `WRITE`,
//! `FREE`, `COMMIT`, `ROOT` and `INFO`, come over vsock to the daemon, which serves them itself,
//! with the interpreter a VMM's device serves its queues with (`cladefs_core::extent_requests`), in
//! the guest's dialect, the connection's cell their backend. Its VMM copies them between guest
//! memory and the vsock connection, as a stock vsock device does; the daemon reaches no guest memory.
//!
//! The VM process binds a listening socket in its jail where its vsock device connects the guest's
//! connections to the device's port (Firecracker's `<uds_path>_<port>`), and hands it to the daemon
//! on its connection, once its cell is open ([`crate::wire::GUEST_STREAM`]): bound so to that
//! authorized cell and tenant. The daemon accepts on it, on a thread of the connection's own, as the
//! VM process may make the accept wait, the connections the VM process makes (`SO_PEERCRED`),
//! closing any other, as another's may reach the listener too. The VM process's vsock device
//! connects any process of the guest's that connects to the port, so a stream is served only once
//! it begins with the device's token, which only the guest's kernel reads (doc-4's `stream_token`,
//! hotbed review 210). A guest connects again after its connection resets: the stream that
//! begins so supersedes those before it, which are shut down, and is read only once every request
//! they took is done, so that none of theirs, sent again on it, is applied after it again (a
//! commit's root set back). Until the connection's stop shuts the listener down, and every stream
//! with it.
//!
//! Each stream is read on a thread of its own, each request ([`StreamRequest`]) checked against the
//! protocol's bounds as it is read, a stream past them closed, as nothing after it could be read in
//! step; admitted in the connection's turns ([`super::Work`]); served as a future
//! ([`super::serve_future`]), its bytes held in its tenant's bytes in flight while it is; and
//! answered ([`StreamReply`]) as it is done: by the thread that served it, at once, without waiting,
//! while no one else writes, or by a thread of the stream's own, the rest ([`Writer`]), so that a
//! guest slow to read holds up no serving. A stream has [`STREAM_REQUESTS`] requests in flight at
//! most, and [`STREAM_BYTES`] of their bytes, its reading waiting for room past them.
//! A request no transport's guest sends on it, any of the window's or of the device's state, is
//! refused (`EINVAL`): its VMM's device serves those on its queues. A panic serving one halts the
//! cell, and answers it with nothing written, as an unanswered request is.

use super::{Connection, Turn, Work, serve_future};
use crate::codec::Told;
use crate::reads::Kind;
use crate::wire::{COMMIT, FREE, Header, INFO, MAP, READ, RESIZED, ROOT, STATS, UNMAP, WRITE};
use bucket_cell::trace;
use cladefs_core::extent_requests::protocol::{
    self, Bounds, MAX_EXTENT, MAX_READABLE, MAX_WRITABLE, RequestHeader, Response,
    STREAM_TOKEN_LEN, StreamReply, StreamRequest,
};
use cladefs_core::extent_requests::{Backend, Buffers, Guest, GuestBackend, GuestNotices, handle};
use cladefs_core::{
    Commit, Errno, ExtentId, ExtentInfo, OpenCell, VolatileSlice, VolatileSliceMut, WindowMapping,
    WriteBarriers,
};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, mpsc, oneshot};
use zerocopy::{FromBytes, IntoBytes};

/// Wrapper around `Arc<OwnedFd>` implementing `AsRawFd` for `tokio::io::unix::AsyncFd`.
struct SharedFd(Arc<OwnedFd>);

impl AsRawFd for SharedFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Sets `O_NONBLOCK` on `fd` so it can be registered with Tokio's `AsyncFd` reactor.
fn set_nonblocking(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: `fd` is a valid open descriptor held by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK != 0 {
        return Ok(());
    }
    // SAFETY: `fd` is a valid open descriptor held by the caller.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Reads exactly `buf.len()` bytes from an `AsyncFd<UnixStream>` without blocking an OS thread.
async fn read_exact_async(afd: &AsyncFd<UnixStream>, buf: &mut [u8]) -> std::io::Result<()> {
    let mut pos = 0;
    while pos < buf.len() {
        let mut guard = afd.readable().await?;
        // SAFETY: Valid descriptor owned by `afd`; writes within `buf[pos..]`.
        let n = unsafe {
            libc::recv(
                afd.as_raw_fd(),
                buf[pos..].as_mut_ptr().cast(),
                buf.len() - pos,
                libc::MSG_DONTWAIT,
            )
        };
        if n > 0 {
            pos += n as usize;
        } else if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "guest stream closed",
            ));
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

/// The bounds a guest's data requests on a stream keep to: its device's, with no window; a pmem
/// window's requests', those of the window ([`Connection::window`]).
const BOUNDS: Bounds = Bounds {
    block_size: OpenCell::BLOCK_SIZE as u64,
    max_extent: MAX_EXTENT,
    map_alignment: OpenCell::BLOCK_SIZE as u64,
    window: 0,
};

/// The most requests a stream has in flight, from its reading to its reply's writing: its reading
/// waits for one to be done past them.
const STREAM_REQUESTS: usize = 256;

/// The most bytes a stream's requests in flight hold, what the device reads and writes of each,
/// beside the tenant's bytes in flight that their serving holds too: its reading waits for room
/// past them, so that a guest holds no more of the daemon's memory however slowly it reads its
/// replies, or however long they wait for their turns. Room for one request whatever its size.
const STREAM_BYTES: u64 = 64 << 20;

/// The most streams a connection has accepted and not yet heard the token of: one connecting past
/// them is closed. Any process of the guest's may connect, and send nothing: these and
/// [`TOKEN_WAIT`] bound what such hold of the daemon's threads and descriptors, and leave its
/// kernel's driver, which sends its token as it connects, room to connect.
const MAX_PENDING: usize = 8;

/// How long a stream has to send its token once accepted, after which it is closed.
const TOKEN_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Active stream generation, accept order watermark, and total requests in flight across a
/// connection's streams ([`Streaming`]).
#[derive(Default)]
struct StreamingState {
    in_flight: usize,
    generation: u64,
    active_accept_seq: u64,
}

/// A connection's streams' requests in flight, from their reading to their replies' writing, every
/// stream's together: what a stream superseding others waits on to be none before it reads
/// ([`Connection::read_requests`]), together with the active stream generation that fences older
/// streams out of [`Credit::take`] and [`Connection::admit`] even if bytes remain buffered in
/// `sk_receive_queue` after `shutdown(Both)` (board 15315, review 273 #1513, #1517).
#[derive(Default)]
pub(super) struct Streaming {
    state: Mutex<StreamingState>,
    idle: Notify,
}

impl Streaming {
    /// Advances the active stream generation if `accept_seq` is newer than the currently active
    /// authenticated socket, fencing every older stream and waking any superseded `wait_idle`
    /// waiters (review 273 #1513, #1517). Returns `None` if a newer accepted socket is already
    /// active (or the guest stream has been stopped).
    fn supersede(&self, accept_seq: u64) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if accept_seq <= state.active_accept_seq {
            return None;
        }
        state.active_accept_seq = accept_seq;
        state.generation = state.generation.wrapping_add(1);
        self.idle.notify_waiters();
        Some(state.generation)
    }

    /// Permanently fences all streams on this connection when the guest stream stops and wakes
    /// any readers parked in `wait_idle`.
    fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_accept_seq = u64::MAX;
        state.generation = state.generation.wrapping_add(1);
        self.idle.notify_waiters();
    }

    fn is_current(&self, generation: u64) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).generation == generation
    }

    /// Counts one more request in flight if and only if `generation` is still the active stream.
    fn try_add(&self, generation: u64) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.generation != generation {
            return false;
        }
        state.in_flight += 1;
        true
    }

    fn sub(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight -= 1;
        if state.in_flight == 0 {
            self.idle.notify_waiters();
        }
    }

    /// Waits asynchronously for none to be in flight, exiting early if `generation` is superseded
    /// or stopped (review 273 #1517, board 15067). Returns whether `generation` is still current.
    async fn wait_idle(&self, generation: u64) -> bool {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            // Register waiter before inspecting state so concurrent `notify_waiters()` is never missed.
            notified.as_mut().enable();
            {
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.in_flight == 0 || state.generation != generation {
                    return state.generation == generation;
                }
            }
            notified.await;
        }
    }
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use super::*;
    use std::collections::HashMap;
    use std::sync::LazyLock;

    #[derive(Default)]
    pub(crate) struct Probe {
        pub(crate) credit_waits: AtomicUsize,
        pub(crate) readers_exited: AtomicUsize,
        pub(crate) admitted: AtomicUsize,
        #[cfg(target_os = "macos")]
        pub(crate) hold_before_resizing: Mutex<Option<(Arc<tokio::sync::Semaphore>, Arc<Notify>)>>,
        #[cfg(target_os = "macos")]
        pub(crate) hold_before_listening: Mutex<Option<(Arc<tokio::sync::Semaphore>, Arc<Notify>)>>,
        #[cfg(target_os = "macos")]
        pub(crate) window_attaching: Notify,
    }

    #[cfg(target_os = "macos")]
    impl Probe {
        pub(super) async fn pause_before_resizing(&self) {
            let hold = self.hold_before_resizing.lock().unwrap().take();
            if let Some((gate, held)) = hold {
                held.notify_one();
                let _ = gate.acquire().await.map(tokio::sync::SemaphorePermit::forget);
            }
        }

        pub(super) async fn pause_before_listening(&self) {
            let hold = self.hold_before_listening.lock().unwrap().take();
            if let Some((gate, held)) = hold {
                held.notify_one();
                let _ = gate.acquire().await.map(tokio::sync::SemaphorePermit::forget);
            }
        }
    }

    #[cfg(target_os = "macos")]
    static FAIL_NEXT_DAX_ATTACH: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    #[cfg(target_os = "macos")]
    pub(crate) fn fail_next_dax_attach() {
        FAIL_NEXT_DAX_ATTACH.store(true, Ordering::Release);
    }

    #[cfg(target_os = "macos")]
    pub(super) fn take_fail_dax_attach() -> bool {
        FAIL_NEXT_DAX_ATTACH.swap(false, Ordering::AcqRel)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn notify_window_attaching() {
        for probe in PROBES.lock().unwrap().values() {
            probe.window_attaching.notify_one();
        }
    }

    static PROBES: LazyLock<Mutex<HashMap<[u8; STREAM_TOKEN_LEN], Arc<Probe>>>> =
        LazyLock::new(Mutex::default);

    pub(crate) fn register(token: [u8; STREAM_TOKEN_LEN]) -> Arc<Probe> {
        let probe = Arc::new(Probe::default());
        PROBES.lock().unwrap().insert(token, probe.clone());
        probe
    }

    pub(crate) fn unregister(token: [u8; STREAM_TOKEN_LEN]) {
        PROBES.lock().unwrap().remove(&token);
    }

    pub(super) fn get(token: &[u8; STREAM_TOKEN_LEN]) -> Option<Arc<Probe>> {
        PROBES.lock().unwrap().get(token).cloned()
    }
}

/// A stream's request counted in its connection's turns' requests, from its admitting to its
/// serving's end: what its VM process's own bound, [`super::MAX_REQUESTS`], leaves out of them
/// ([`Connection::stream_requests`]), never more than they hold of its.
pub(super) struct Admitted(Arc<AtomicUsize>);

impl Admitted {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        // Relaxed: a count alone, publishing nothing, read only for a bound.
        count.fetch_add(1, Ordering::Relaxed);
        Self(count.clone())
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        // Relaxed: a count alone, as in `Admitted::new`.
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Next step for `Request::Window` after acquiring `disk_resizing` to coordinate macOS DAX disk
/// attachment with a concurrent or already-started `GuestStream` (boards 16001, 16002).
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DaxWindowAction {
    /// A pmem stream window is already present or starting; reject with `EEXIST`.
    RejectConflict,
    /// A DAX disk stream (`F_DISK` without a pmem stream window) is active; attach `dax_disk`
    /// before installing the window so attachment failure stays cleanly retryable.
    AttachDiskThenPublish,
    /// Either no disk stream is active or one is still `Starting` behind `disk_resizing`; publish
    /// the window now so any starting/future disk stream sees it and performs the attachment.
    PublishNow,
}

/// Shared setup state guarded by `Connection::guest_stream`, serializing `GuestStream` lifecycle
/// transitions against `Request::Window` (review 268 #1474, boards 16001, 16002).
#[derive(Default)]
pub(super) struct GuestStreamState {
    pub(super) stream: GuestStream,
    /// True while `Request::Window` is coordinating macOS DAX disk attachment before publishing
    /// `Connection::window`.
    pub(super) window_attaching: bool,
}

impl GuestStreamState {
    /// Whether an in-flight `GuestStream` carries a pmem stream window name.
    pub(super) fn has_stream_window(&self) -> bool {
        matches!(self.stream, GuestStream::Starting { has_stream_window: true, .. })
    }

    /// Whether `Request::Window` must coordinate with an active or starting `F_DISK` DAX stream
    /// under `disk_resizing` before publishing `Connection::window` (board 16001).
    #[cfg(any(target_os = "macos", test))]
    pub(super) fn needs_dax_disk_coordination(&self) -> bool {
        matches!(
            self.stream,
            GuestStream::Starting { disk: true, has_stream_window: false }
                | GuestStream::Listening { disk: true, .. }
        )
    }

    /// Action `Request::Window` must take after acquiring `disk_resizing` (boards 16001, 16002).
    #[cfg(any(target_os = "macos", test))]
    pub(super) fn dax_window_action(&self, has_published_stream_window: bool) -> DaxWindowAction {
        if has_published_stream_window || self.has_stream_window() {
            return DaxWindowAction::RejectConflict;
        }
        match self.stream {
            GuestStream::Listening { disk: true, .. } => DaxWindowAction::AttachDiskThenPublish,
            GuestStream::Starting { .. }
            | GuestStream::Unstarted
            | GuestStream::Listening { disk: false, .. }
            | GuestStream::Stopped => DaxWindowAction::PublishNow,
        }
    }
}

/// A connection's guest's stream: none yet; preparing window/disk setup before publishing;
/// accepted on the VM process's listener, and the streams it accepted, which a stop shuts down; or
/// stopped as the connection ends, after which none starts (board 15314).
#[derive(Default)]
pub(super) enum GuestStream {
    #[default]
    Unstarted,
    /// `serve_guest_stream` is running fallible window/disk setup before publishing the listener
    /// and spawning the accept thread.
    Starting {
        #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
        disk: bool,
        has_stream_window: bool,
    },
    Listening {
        listener: Arc<OwnedFd>,
        /// Dropping `_stop` wakes the async `accept_streams` task immediately on both Linux and
        /// macOS without allocating a per-VM wakeup pipe or OS thread.
        _stop: oneshot::Sender<()>,
        streams: Streams,
        #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
        disk: bool,
    },
    Stopped,
}

/// A connection's streams that began with their token, from then to their last reply ([`Slot`]).
type Streams = Arc<Mutex<Vec<Arc<AsyncFd<UnixStream>>>>>;

/// A guest's request a stream received, to serve in its connection's turns: the bytes the device
/// reads, the bytes it writes, and the reply it is owed.
pub(super) struct Received {
    ordered_only: bool,
    readable: Vec<u8>,
    writable: usize,
    owed: Owed,
    admitted: Admitted,
}

/// The reply a stream's request is owed, to the request tagged `tag`, which holds `bytes` of its
/// stream's credit: sent once ([`Owed::send`]), or, dropped unsent, as one of nothing written,
/// which its guest takes for an `EIO`, so that none waits for good, whatever ends its serving: a
/// panic, the connection ending first, or no thread to serve it. Its credit is given back once its
/// reply is written ([`write_replies`]), or couldn't be, and its tenant's bytes in flight its
/// serving took, `held`, with it.
struct Owed {
    tag: u64,
    bytes: u64,
    replies: Option<Replies>,
    held: Option<InFlight>,
}

/// A reply to write: its head, the bytes the device wrote, the credit its request held, how much
/// of it (head and bytes) is written already, when it was created (to bound total reservation hold
/// age against slow-drip readers, review 265 finding 1464), and its tenant's bytes in flight, held
/// until it is written, as its bytes are.
struct Reply {
    head: StreamReply,
    written: Vec<u8>,
    bytes: u64,
    skip: usize,
    enqueued: std::time::Instant,
    _held: Option<InFlight>,
}

impl Reply {
    fn len(&self) -> usize {
        size_of::<StreamReply>() + self.written.len()
    }

    /// Writes what is left of it to `stream` asynchronously, failing with `TimedOut` if the guest
    /// accepts no reply bytes for `stall` (board 15124) or if the reply's total reservation age
    /// exceeds `4 * stall` (review 265 finding 1464, preventing slow-drip starvation of shared
    /// `total_in_flight`).
    async fn write_rest_async(
        &self,
        afd: &AsyncFd<UnixStream>,
        stall: std::time::Duration,
    ) -> std::io::Result<()> {
        let mut skip = self.skip;
        let total = self.len();
        let mut moved = std::time::Instant::now();
        let max_hold = stall.saturating_mul(4);
        while skip < total {
            let wrote = self.write_from(afd.get_ref(), skip)?;
            if wrote > 0 {
                skip += wrote;
                moved = std::time::Instant::now();
                continue;
            }
            let stall_left = stall.saturating_sub(moved.elapsed());
            let hold_left = max_hold.saturating_sub(self.enqueued.elapsed());
            let left = stall_left.min(hold_left);
            if left.is_zero() {
                let reason = if stall_left.is_zero() {
                    format!("guest stream took no reply bytes for {stall:?}")
                } else {
                    format!("guest stream held reply reservation past {max_hold:?}")
                };
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, reason));
            }
            // Cap each `writable()` wait so Linux Unix stream sockets (whose `POLLOUT` watermark
            // is ~1/4 of `sk_sndbuf` while `sendmsg` succeeds whenever room exists below
            // `sk_sndbuf`) retry nonblocking sends before timing out (review 265 finding 1465).
            let step = left.min(std::time::Duration::from_millis(50));
            if let Ok(ready) = tokio::time::timeout(step, afd.writable()).await {
                let mut guard = ready?;
                // Clear readiness if the immediate retry below still returns WouldBlock.
                let wrote = self.write_from(afd.get_ref(), skip)?;
                if wrote > 0 {
                    skip += wrote;
                    moved = std::time::Instant::now();
                } else {
                    guard.clear_ready();
                }
            }
        }
        Ok(())
    }

    /// Writes what it can of it to `stream` now, without waiting (`MSG_DONTWAIT`): the bytes it
    /// wrote, 0 if the stream's socket is full.
    fn write_now(&self, stream: &UnixStream) -> std::io::Result<usize> {
        self.write_from(stream, 0)
    }

    /// Writes what it can of it from byte `skip` to `stream` now, without waiting
    /// (`MSG_DONTWAIT`): the bytes it wrote, 0 if the stream's socket is full.
    fn write_from(&self, stream: &UnixStream, skip: usize) -> std::io::Result<usize> {
        let head = self.head.as_bytes();
        let head_rest = head.get(skip..).unwrap_or_default();
        let body_rest = &self.written[skip.saturating_sub(head.len())..];
        let mut iov = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; 2];
        let mut iov_len = 0;
        if !head_rest.is_empty() {
            iov[iov_len] =
                libc::iovec { iov_base: head_rest.as_ptr() as *mut _, iov_len: head_rest.len() };
            iov_len += 1;
        }
        if !body_rest.is_empty() {
            iov[iov_len] =
                libc::iovec { iov_base: body_rest.as_ptr() as *mut _, iov_len: body_rest.len() };
            iov_len += 1;
        }
        if iov_len == 0 {
            return Ok(0);
        }
        // SAFETY: Zeroes are no name, no control data, and no flags; its padding, on musl, private.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iov.as_mut_ptr();
        message.msg_iovlen = iov_len as _;
        loop {
            // macOS's sockets say `SO_NOSIGPIPE` as they are accepted ([`accept`]).
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
            #[cfg(target_os = "macos")]
            let flags = libc::MSG_DONTWAIT;
            // SAFETY: Sends the bytes `iov` describes, which `self` holds through the call.
            let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &message, flags) };
            if sent >= 0 {
                return Ok(sent as usize);
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => return Ok(0),
                _ => return Err(err),
            }
        }
    }
}

/// What a stream's writer thread is told: a reply to write, or to write what a serving thread began
/// of one and the socket had no room for ([`Writing::partial`]).
enum Queued {
    Reply(Reply),
    Wake,
}

/// Who writes a stream's replies, one at a time, each whole, under its lock: a reply's serving
/// thread, at once, without waiting, while no one writes, rather than handing it to the stream's
/// writer thread, which costs a reply a wakeup (board 14663's A/B: one each fsync waits on); or
/// the writer thread, the rest.
struct Writer {
    stream: Arc<AsyncFd<UnixStream>>,
    writing: Mutex<Writing>,
}

/// What its writers share: a reply a serving thread began and the socket had no room for the rest
/// of, which the async writer task writes before any other; whether the async writer task is
/// currently draining; and whether the stream failed, after which replies go unwritten, their
/// credit given back.
#[derive(Default)]
struct Writing {
    partial: Option<Reply>,
    in_progress: bool,
    failed: bool,
}

impl Writer {
    /// Writes what is left of `reply` asynchronously, waiting for room without holding `writing`
    /// across `.await`, then gives back its credit: the stream shut down if it fails.
    async fn write_async(&self, reply: Reply, credit: &Credit) {
        let failed = self.writing.lock().unwrap_or_else(PoisonError::into_inner).failed;
        if !failed
            && let Err(err) = reply.write_rest_async(&self.stream, super::stall_bound()).await
        {
            log::warn!("cladefsd: replying on a guest's stream: {err}");
            let _ = self.stream.get_ref().shutdown(std::net::Shutdown::Both);
            self.writing.lock().unwrap_or_else(PoisonError::into_inner).failed = true;
        }
        credit.give(reply.bytes);
    }
}

impl Owed {
    /// Sends the reply, `written` the bytes the device wrote.
    fn send(mut self, written: Vec<u8>) {
        let replies = self.replies.take().expect("a reply sent once");
        Self::reply(&replies, self.tag, self.bytes, written, self.held.take());
    }

    /// Writes the reply at once, if no one writes, or what of it the socket has room for, the rest
    /// the writer task's; or hands it to the writer task.
    fn reply(replies: &Replies, tag: u64, bytes: u64, written: Vec<u8>, held: Option<InFlight>) {
        // At most MAX_WRITABLE, a u32's.
        let len = written.len() as u32;
        let head = StreamReply { tag: tag.to_le(), written: len.to_le(), reserved: 0 };
        let reply = Reply {
            head,
            written,
            bytes,
            skip: 0,
            enqueued: std::time::Instant::now(),
            _held: held,
        };
        let writer = &replies.writer;
        if let Ok(mut writing) = writer.writing.try_lock() {
            if writing.failed {
                drop(writing);
                return replies.credit.give(bytes);
            }
            if !writing.in_progress && writing.partial.is_none() {
                match reply.write_now(writer.stream.get_ref()) {
                    Ok(wrote) if wrote == reply.len() => {
                        drop(writing);
                        return replies.credit.give(bytes);
                    }
                    Ok(wrote) => {
                        bucket_cell::buggify::probe("stream_partial_write");
                        writing.partial = Some(Reply { skip: wrote, ..reply });
                        drop(writing);
                        // Its writer gone, the stream ended: the partial reply is no one's.
                        let _ = replies.sender.send(Queued::Wake);
                        return;
                    }
                    Err(err) => {
                        log::info!("cladefsd: replying on a guest's stream: {err}");
                        let _ = writer.stream.get_ref().shutdown(std::net::Shutdown::Both);
                        writing.failed = true;
                        drop(writing);
                        return replies.credit.give(bytes);
                    }
                }
            }
        }
        // Its writer gone, the stream ended: no guest to tell, its credit given back here.
        if let Err(mpsc::error::SendError(Queued::Reply(reply))) =
            replies.sender.send(Queued::Reply(reply))
        {
            replies.credit.give(reply.bytes);
        }
    }
}

impl Drop for Owed {
    fn drop(&mut self) {
        if let Some(replies) = self.replies.take() {
            Self::reply(&replies, self.tag, self.bytes, Vec::new(), self.held.take());
        }
    }
}

/// Where a stream's replies go, and its credit, which each reply gives back as it is written; and
/// its place among its connection's streams, which the last of them, the reading's and its
/// requests' own, gives up as it goes.
#[derive(Clone)]
struct Replies {
    sender: mpsc::UnboundedSender<Queued>,
    credit: Arc<Credit>,
    writer: Arc<Writer>,
    slot: Arc<std::sync::OnceLock<Slot>>,
}

/// A stream's requests in flight and their bytes, [`STREAM_REQUESTS`] and [`STREAM_BYTES`] at most,
/// what its reading waits on; and its connection's count of every stream's ([`Streaming`]).
struct Credit {
    held: Mutex<(usize, u64)>,
    done: Notify,
    connection: Arc<Streaming>,
}

impl Credit {
    fn new(connection: Arc<Streaming>) -> Self {
        Self { held: Mutex::new((0, 0)), done: Notify::new(), connection }
    }

    /// Waits asynchronously for room for a request more, of `bytes`, and counts it if `generation`
    /// is still the active stream: room for one whatever its size, with none held. Returns `false`
    /// if a newer stream superseded `generation` (board 15315).
    async fn take(
        &self,
        bytes: u64,
        generation: u64,
        #[cfg(test)] probe: Option<&test_hooks::Probe>,
    ) -> bool {
        loop {
            let done_wait = self.done.notified();
            let gen_wait = self.connection.idle.notified();
            tokio::pin!(done_wait);
            tokio::pin!(gen_wait);
            done_wait.as_mut().enable();
            gen_wait.as_mut().enable();
            {
                let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
                if !(held.0 >= STREAM_REQUESTS || (held.0 > 0 && held.1 + bytes > STREAM_BYTES)) {
                    if !self.connection.try_add(generation) {
                        return false;
                    }
                    *held = (held.0 + 1, held.1 + bytes);
                    return true;
                }
                bucket_cell::buggify::probe("stream_credit_wait");
                if !self.connection.is_current(generation) {
                    return false;
                }
                #[cfg(test)]
                if let Some(probe) = probe {
                    probe.credit_waits.fetch_add(1, Ordering::Release);
                }
            }
            tokio::select! {
                _ = done_wait => {}
                _ = gen_wait => {}
            }
        }
    }

    /// A request of `bytes` is done.
    fn give(&self, bytes: u64) {
        {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            *held = (held.0 - 1, held.1 - bytes);
        }
        self.connection.sub();
        self.done.notify_waiters();
    }
}

/// A stream its reading holds: shut down as the reading ends, however, a panic serving a request on
/// its task included, so that no guest waits on a stream no one reads; counted among those yet
/// to send their token until it does (`pending`).
struct Reading {
    stream: Arc<AsyncFd<UnixStream>>,
    streams: Streams,
    pending: Option<Pending>,
    /// Monotonic acceptance sequence assigned when `accept()` returned this socket so a delayed
    /// older socket can never supersede a newer authenticated replacement (review 273 #1513).
    accept_seq: u64,
}

/// A stream accepted and yet to send its token, counted in its connection's ([`MAX_PENDING`]).
struct Pending(Arc<AtomicUsize>);

impl Pending {
    /// Counted, unless [`MAX_PENDING`] are.
    fn new(count: &Arc<AtomicUsize>) -> Option<Self> {
        let counted = count.try_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
            (pending < MAX_PENDING).then_some(pending + 1)
        });
        counted.ok().map(|_| Self(count.clone()))
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        let _ = self.stream.get_ref().shutdown(std::net::Shutdown::Both);
    }
}

/// A stream's place among its connection's streams that began with their token, given up once
/// every request of the stream's is answered ([`Replies::slot`]): a stream whose requests are
/// served still is among them, which a stream superseding it waits for, though its guest left it.
struct Slot {
    stream: Arc<AsyncFd<UnixStream>>,
    streams: Streams,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        streams.retain(|open| !Arc::ptr_eq(open, &self.stream));
    }
}

/// The requests a guest sends on a stream: doc-4's data requests and device-state requests
/// (`F_STREAM`, board 14663, board 15014).
fn on_stream(type_: u32) -> bool {
    matches!(
        type_,
        protocol::VIRTIO_EXTENT_T_READ
            | protocol::VIRTIO_EXTENT_T_WRITE
            | protocol::VIRTIO_EXTENT_T_FREE
            | protocol::VIRTIO_EXTENT_T_COMMIT
            | protocol::VIRTIO_EXTENT_T_ROOT
            | protocol::VIRTIO_EXTENT_T_INFO
            | protocol::VIRTIO_EXTENT_T_RESERVE
            | protocol::VIRTIO_EXTENT_T_RESIZED
            | protocol::VIRTIO_EXTENT_T_FREEZE
            | protocol::VIRTIO_EXTENT_T_STATS
    )
}

/// cladefs board 14804: the requests a guest of a pmem window sends on its stream besides
/// (`F_PMEM_WINDOW`): its window's.
fn of_window(type_: u32) -> bool {
    matches!(
        type_,
        protocol::VIRTIO_EXTENT_T_MAP
            | protocol::VIRTIO_EXTENT_T_UNMAP
            | protocol::VIRTIO_EXTENT_T_PRIVATE
    )
}

/// cladefs board 14870: the requests a guest of a disk sends on its stream, its window its cell's
/// block device (`F_DISK`): its disk's size (`INFO`), its commits (`COMMIT`, of no root), and its
/// discards (`UNMAP`). Their bounds, the window's if of it.
fn of_disk(type_: u32) -> Option<bool> {
    match type_ {
        protocol::VIRTIO_EXTENT_T_INFO => Some(false),
        protocol::VIRTIO_EXTENT_T_COMMIT | protocol::VIRTIO_EXTENT_T_UNMAP => Some(true),
        _ => None,
    }
}

/// A [`crate::wire::GUEST_STREAM`]: its streams' uploaded commits answered once ordered if
/// `ordered_only`, its filesystem already frozen if `frozen` (board 15014), each stream beginning
/// with `token`; its guest's window the VM's pmem device `window`, if it named one, its cell's
/// block device if `disk` (board 14870).
pub(super) struct Started<'a> {
    pub ordered_only: bool,
    pub frozen: bool,
    pub token: [u8; STREAM_TOKEN_LEN],
    pub window: Option<&'a str>,
    pub disk: bool,
    pub no_restore: bool,
    pub dax_window_size: u64,
}

/// Validates and computes the effective logical disk capacity (bytes) for an `F_DAX` + `F_DISK`
/// cell before its DAX window is created at activation (board 15963, review 536 #3437/#3438):
/// - For an initialized image (`persisted_disk_size == Some(size)`), rejects sizes exceeding
///   `dax_window_size` or not aligned to `unit` with `EINVAL` rather than clipping them.
/// - For an uninitialized image (`persisted_disk_size == None`), computes
///   `(cell_cap.min(dax_window_size) / unit) * unit` from the live cell capacity (rejecting 0),
///   matching `attach_dax_disk_locked`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) fn dax_disk_initial_capacity(
    open_cell: &OpenCell,
    dax_window_size: u64,
    unit: u64,
) -> Result<u64, Errno> {
    if let Some(kind) = open_cell.kind()
        && kind != bucket_cell::cell::Kind::Disk
    {
        return Err(Errno::EINVAL);
    }
    let cell_cap = open_cell.info()?.capacity;
    if let Some(size) = crate::cells::persisted_disk_size(open_cell)? {
        if dax_window_size > 0 && (size > dax_window_size || !size.is_multiple_of(unit)) {
            log::warn!(
                "cladefsd: DAX disk cell {}'s image of {size} bytes is not whole {unit}-byte \
                 units within its window's {dax_window_size}",
                open_cell.cell()
            );
            return Err(Errno::EINVAL);
        }
        return Ok(size);
    }
    if dax_window_size > 0 {
        let initial_len = (cell_cap.min(dax_window_size) / unit) * unit;
        if initial_len == 0 {
            log::warn!(
                "cladefsd: uninitialized DAX disk cell {} capacity {cell_cap} / window \
                 {dax_window_size} smaller than unit {unit}",
                open_cell.cell()
            );
            return Err(Errno::EINVAL);
        }
        return Ok(initial_len);
    }
    Ok(cell_cap)
}

/// What a guest tells its device beside its cell's requests (`FREEZE`, `RESIZED`), served on the
/// stream (board 15014): `frozen` lives authoritatively on [`Connection`], while `RESIZED` is
/// pushed synchronously to the VM process in [`Connection::resized`] (`Told::Resized` /
/// `Made::ResizedAck`) before settling `shrinking` and replying to the guest (hotbed review 247).
impl GuestNotices for Connection {
    fn set_frozen(&self, frozen: bool) {
        self.frozen.store(frozen, Ordering::Release);
    }

    fn resize_answered(&self, _: u64, _: bool) {}
}

impl Connection {
    /// Serves a [`crate::wire::GUEST_STREAM`], `started`: prepares its window/disk setup first,
    /// and only once that succeeds publishes its stream state and spawns the accept thread on
    /// `listener` (board 15314). On any setup error or cancellation, `StartingGuard` rolls
    /// `guest_stream` back from `Starting` to `Unstarted` without leaking a listener thread or
    /// poisoning `stream_window` / `stream_disk` / `frozen`.
    pub(super) async fn serve_guest_stream(
        self: &Arc<Self>,
        started: Started<'_>,
        listener: OwnedFd,
        answer: super::Answer,
    ) {
        /// RAII guard restoring `GuestStream::Starting` to `GuestStream::Unstarted` unless
        /// disarmed after publishing `GuestStream::Listening`.
        struct StartingGuard<'a> {
            conn: &'a Connection,
            armed: bool,
        }
        impl Drop for StartingGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut state =
                        self.conn.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                    if matches!(state.stream, GuestStream::Starting { .. }) {
                        state.stream = GuestStream::Unstarted;
                    }
                }
            }
        }

        let Started { ordered_only, frozen, token, window, disk, no_restore, dax_window_size } =
            started;
        #[cfg(not(target_os = "macos"))]
        let _ = dax_window_size;
        let reply = answer.reply_header();
        let prepared = self.serving().and_then(|open_cell| {
            if let Some(kind) = open_cell.kind()
                && disk
                && kind != bucket_cell::cell::Kind::Disk
            {
                log::warn!(
                    "cladefsd: refusing F_DISK guest stream for cell {} of kind {}",
                    open_cell.cell(),
                    kind.name()
                );
                return Err(Errno::EINVAL);
            }
            let listener = Arc::new(check_listener(listener)?);
            #[cfg(target_os = "linux")]
            if disk && window.is_none() {
                return Err(Errno::EINVAL);
            }
            if let Err(err) = set_nonblocking(listener.as_raw_fd()) {
                log::error!("cladefsd: setting guest stream listener non-blocking: {err}");
                return Err(Errno::EIO);
            }
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            // cladefs: claim `Starting` under the lock `stop_guest_stream` takes so two
            // concurrent `GUEST_STREAM` requests serialize (`EEXIST`) and a stopped connection
            // refuses (`EBADF`) before any setup runs (board 15314). Also enforce mutual
            // exclusion with `Request::Window` under `guest_stream` -> `window` lock order
            // (review 268 finding 1474).
            let mut state = self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
            match state.stream {
                GuestStream::Unstarted => {}
                GuestStream::Starting { .. } | GuestStream::Listening { .. } => {
                    return Err(Errno::EEXIST);
                }
                GuestStream::Stopped => return Err(Errno::EBADF),
            }
            if window.is_some()
                && (state.window_attaching || self.window.with(Mutex::lock).is_some())
            {
                return Err(Errno::EEXIST);
            }
            state.stream = GuestStream::Starting { disk, has_stream_window: window.is_some() };
            Ok((listener, stop_rx, stop_tx))
        });

        /// Outcome of fallible `F_DISK` setup before publishing `GuestStream::Listening` (review
        /// 554 #3574): size atomics and `CAPACITY` notices are deferred until publication succeeds.
        enum AttachedDisk {
            None,
            #[cfg(target_os = "macos")]
            PendingCapacity(u64),
            Attached(u64),
        }

        let outcome = match prepared {
            Err(errno) => Err(errno),
            Ok((listener, stop_rx, stop_tx)) => {
                let mut guard = StartingGuard { conn: self, armed: true };
                #[cfg(all(test, target_os = "macos"))]
                if let Some(probe) = test_hooks::get(&token) {
                    probe.pause_before_resizing().await;
                }
                // Its window, restored, maps what it did before the guest runs (board 14696); a
                // disk's is its cell's image, from then on (board 14870). For a DAX-window disk
                // (`F_DAX` + `F_DISK`, macOS), the window may already exist or arrive next in
                // `Request::Window`. All fallible setup completes BEFORE publishing stream state
                // or spawning the accept thread (board 15314).
                // Hold `disk_resizing` across `F_DISK` attachment, stream publication, and the
                // initial `CAPACITY` notice so a concurrent `ResizeCell` cannot race on the raw
                // path and overwrite the logical disk size (review 534 #3423).
                let resizing = if disk { Some(self.disk_resizing.lock().await) } else { None };
                let attached = match (window, disk) {
                    (Some(device), true) => {
                        self.attach_disk_on(device).await.map(AttachedDisk::Attached)
                    }
                    // Non-disk pmem windows were Fxfs-only and have been removed (hotbed question 673).
                    (Some(_), false) => Err(Errno::ENOTSUP),
                    #[cfg(target_os = "macos")]
                    (None, true) => {
                        let resizing = resizing.as_ref().expect("disk stream holds disk_resizing");
                        self.attach_dax_disk_if_windowed(dax_window_size, resizing).await.map(
                            |(size, attached_now)| match attached_now {
                                true => AttachedDisk::Attached(size),
                                false => AttachedDisk::PendingCapacity(size),
                            },
                        )
                    }
                    #[cfg(not(target_os = "macos"))]
                    (None, true) => Err(Errno::EINVAL),
                    (None, false) => Ok(AttachedDisk::None),
                };
                #[cfg(all(test, target_os = "macos"))]
                if attached.is_ok()
                    && let Some(probe) = test_hooks::get(&token)
                {
                    probe.pause_before_listening().await;
                }
                match attached {
                    Err(errno) => {
                        drop(resizing);
                        Err(errno)
                    }
                    Ok(attached) => {
                        let published = {
                            let mut state =
                                self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
                            match state.stream {
                                GuestStream::Starting { .. } => {
                                    if window.is_some()
                                        && (state.window_attaching
                                            || self.window.with(Mutex::lock).is_some())
                                    {
                                        Err(Errno::EEXIST)
                                    } else {
                                        let streams = Arc::new(Mutex::new(Vec::new()));
                                        let (connection, accepting, accepted) =
                                            (self.clone(), listener.clone(), streams.clone());
                                        let runtime = self.tenant.daemon.runtime();
                                        let _enter = runtime.enter();
                                        // SAFETY: `SharedFd` holds an `Arc<OwnedFd>` that keeps
                                        // the listener open for the entire lifetime of `AsyncFd`.
                                        match unsafe {
                                            AsyncFd::register_with_interest(
                                                SharedFd(accepting),
                                                Interest::READABLE,
                                            )
                                        } {
                                            Ok(afd) => {
                                                runtime.spawn(async move {
                                                    connection
                                                        .accept_streams(
                                                            afd,
                                                            stop_rx,
                                                            accepted,
                                                            ordered_only,
                                                            token,
                                                        )
                                                        .await
                                                });
                                                self.frozen.store(frozen, Ordering::Release);
                                                if let Some(window) = window {
                                                    let _ = self.stream_window.set(window.into());
                                                }
                                                if disk {
                                                    self.stream_disk.store(true, Ordering::Release);
                                                }
                                                let _ = no_restore;
                                                if let AttachedDisk::Attached(size) = attached {
                                                    self.stream_disk_size
                                                        .store(size, Ordering::Release);
                                                    self.notified_disk_size
                                                        .store(size, Ordering::Release);
                                                }
                                                state.stream = GuestStream::Listening {
                                                    listener,
                                                    _stop: stop_tx,
                                                    streams,
                                                    disk,
                                                };
                                                guard.armed = false;
                                                Ok(())
                                            }
                                            Err(err) => {
                                                log::error!(
                                                    "cladefsd: accepting a guest's streams: {err}"
                                                );
                                                Err(Errno::EAGAIN)
                                            }
                                        }
                                    }
                                }
                                GuestStream::Stopped => Err(Errno::EBADF),
                                GuestStream::Unstarted | GuestStream::Listening { .. } => {
                                    Err(Errno::EEXIST)
                                }
                            }
                        };
                        let capacity_notice = match attached {
                            AttachedDisk::Attached(size) => Some(size),
                            #[cfg(target_os = "macos")]
                            AttachedDisk::PendingCapacity(size) => Some(size),
                            AttachedDisk::None => None,
                        };
                        if published.is_ok()
                            && let Some(size) = capacity_notice
                        {
                            // Queue an initial `CAPACITY` notice with the attached logical disk
                            // size BEFORE replying to `GuestStream` on the same ordered socket so
                            // `F_DISK` consumers update from the padded `OPEN` quota to the
                            // logical `BlockDevice` size (board 15963).
                            if let Err(err) = self.tell_capacity(size, false) {
                                log::warn!(
                                    "cladefsd: sending initial disk capacity {size} after attach: \
                                     {err}"
                                );
                            }
                        }
                        #[cfg(target_os = "macos")]
                        if published.is_err()
                            && matches!(attached, AttachedDisk::Attached(_))
                            && window.is_none()
                        {
                            self.detach_disk().await;
                        }
                        drop(resizing);
                        if published.is_err()
                            && matches!(attached, AttachedDisk::Attached(_))
                            && let Some(device) = window
                        {
                            self.detach_disk_on(device).await;
                        }
                        published
                    }
                }
            }
        };
        answer.send(outcome, reply, Vec::new(), Vec::new());
    }

    /// Whether its guest's window is its cell's block device (board 14870).
    pub(super) fn is_disk(&self) -> bool {
        self.stream_disk.load(Ordering::Acquire)
    }

    /// Accepts its guest's streams asynchronously on `listener`, recording each in `streams`, and
    /// serves each as a Tokio task on the daemon runtime: any connection from another process
    /// closed, until the connection's stop drops `stop_rx` (or shuts the listener down), or it
    /// fails permanently. Transient resource exhaustion (`EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`)
    /// backs off and retries (board 14983, matching `server::serve_as`).
    async fn accept_streams(
        self: Arc<Self>,
        listener: AsyncFd<SharedFd>,
        mut stop_rx: oneshot::Receiver<()>,
        streams: Streams,
        ordered_only: bool,
        token: [u8; STREAM_TOKEN_LEN],
    ) {
        let stopped = || {
            matches!(
                self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner).stream,
                GuestStream::Stopped
            )
        };
        let mut failing = false;
        let mut next_accept_seq = 0u64;
        loop {
            let mut guard = tokio::select! {
                biased;
                _ = &mut stop_rx => {
                    // SAFETY: Shuts down a listener this holds.
                    unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
                    return;
                }
                ready = listener.readable() => match ready {
                    Ok(guard) => guard,
                    Err(err) => {
                        if err.raw_os_error() == Some(libc::ENOMEM) && !stopped() {
                            if !failing {
                                log::warn!(
                                    "cladefsd: waiting for a guest's stream: {err}: trying again"
                                );
                                failing = true;
                            }
                            self.tenant
                                .daemon
                                .stream_accept_retries
                                .fetch_add(1, Ordering::Relaxed);
                            tokio::time::sleep(super::ACCEPT_AGAIN).await;
                            continue;
                        }
                        log::error!("cladefsd: waiting for a guest's stream: {err}");
                        return;
                    }
                }
            };
            let mut backoff = false;
            loop {
                let accepted = accept(&listener.get_ref().0);
                if accepted < 0 {
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EAGAIN) => {
                            guard.clear_ready();
                            break;
                        }
                        Some(libc::EINTR | libc::ECONNABORTED | libc::EPROTO) => {
                            continue;
                        }
                        // Transient resource exhaustion: back off and retry while the connection is
                        // still open so one fd-starved moment never kills a VM's disk for good
                        // (board 14983).
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                            if !stopped() =>
                        {
                            if !failing {
                                log::warn!(
                                    "cladefsd: accepting a guest stream: {err}: trying again"
                                );
                                failing = true;
                            }
                            self.tenant
                                .daemon
                                .stream_accept_retries
                                .fetch_add(1, Ordering::Relaxed);
                            backoff = true;
                            break;
                        }
                        // Shut down by the connection's stop, or a permanent listener error: shut
                        // down so any guest reconnect fails immediately rather than hanging.
                        _ => {
                            match stopped() {
                                true => {
                                    log::info!("cladefsd: no more guest streams accepted: {err}")
                                }
                                false => {
                                    log::warn!("cladefsd: no more guest streams accepted: {err}")
                                }
                            }
                            // SAFETY: Shuts down a listener this holds.
                            unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
                            return;
                        }
                    }
                }
                failing = false;
                // SAFETY: Just accepted, owned here.
                let socket = unsafe { OwnedFd::from_raw_fd(accepted) };
                let (theirs, ours) = (peer_pid(&socket), self.vm_pid());
                if theirs.is_none() || theirs != ours {
                    log::warn!(
                        "cladefsd: refused a guest stream from pid {theirs:?}, not the VM \
                         process's ({ours:?})"
                    );
                    continue;
                }
                let Some(pending) = Pending::new(&self.streams_pending) else {
                    log::warn!(
                        "cladefsd: a guest's stream past the {MAX_PENDING} yet to send their \
                         token: closed"
                    );
                    continue;
                };
                if let Err(err) = set_nonblocking(socket.as_raw_fd()) {
                    log::error!("cladefsd: setting guest stream non-blocking: {err}");
                    continue;
                }
                // SAFETY: `AsyncFd` owns the `UnixStream`, so the descriptor stays open until
                // `AsyncFd` drops and deregisters it from the reactor.
                let afd = match unsafe { AsyncFd::register(UnixStream::from(socket)) } {
                    Ok(afd) => Arc::new(afd),
                    Err(err) => {
                        log::error!("cladefsd: registering guest stream with reactor: {err}");
                        continue;
                    }
                };
                next_accept_seq += 1;
                let reading = Reading {
                    stream: afd,
                    streams: streams.clone(),
                    pending: Some(pending),
                    accept_seq: next_accept_seq,
                };
                self.clone().serve_stream(reading, ordered_only, token);
            }
            drop(guard);
            if backoff {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => {
                        // SAFETY: Shuts down a listener this holds.
                        unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
                        return;
                    }
                    _ = tokio::time::sleep(super::ACCEPT_AGAIN) => {}
                }
            }
        }
    }

    /// Serves the stream `reading` holds as a Tokio task on the daemon runtime; the async replies
    /// writer task is only spawned once `begins()` authenticates the stream and finishes waiting
    /// for prior requests to drain, keeping pending reconnects bounded to `MAX_PENDING` slots
    /// (board 15067).
    fn serve_stream(
        self: Arc<Self>,
        reading: Reading,
        ordered_only: bool,
        token: [u8; STREAM_TOKEN_LEN],
    ) {
        let conn = self.clone();
        self.tenant
            .daemon
            .runtime()
            .spawn(async move { conn.read_requests(reading, ordered_only, token).await });
    }

    /// Whether the stream `reading` holds begins with `token`, the device's: a process of the
    /// guest's but its kernel, which alone reads it, connecting to the port, is not served. Then
    /// it supersedes the streams before it, which are shut down, and waits for every request they
    /// took to be done: none of theirs, its guest sending it again on this one, is applied after
    /// it again. Keeps `reading.pending` held until `wait_idle()` returns so a reconnect storm
    /// while a request is in flight stays bounded by `MAX_PENDING` (board 15067).
    async fn begins(
        &self,
        reading: &mut Reading,
        token: &[u8; STREAM_TOKEN_LEN],
    ) -> Option<(u64, Slot)> {
        let mut said = [0u8; STREAM_TOKEN_LEN];
        match tokio::time::timeout(TOKEN_WAIT, read_exact_async(&reading.stream, &mut said)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                log::info!("cladefsd: a guest's stream ended, or waited, before its token: {err}");
                return None;
            }
            Err(_) => {
                log::info!(
                    "cladefsd: a guest's stream ended, or waited, before its token: timed out"
                );
                return None;
            }
        }
        // Compared whole, in as long whatever its bytes.
        if said.iter().zip(token).fold(0u8, |differ, (a, b)| differ | (a ^ b)) != 0 {
            log::warn!("cladefsd: a guest's stream of another token, not its kernel's: closed");
            return None;
        }
        let generation = {
            let mut open = reading.streams.lock().unwrap_or_else(PoisonError::into_inner);
            // Recorded under the lock the stop takes, or shut down here, the stop past.
            if !matches!(
                self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner).stream,
                GuestStream::Listening { .. }
            ) {
                return None;
            }
            // Advance stream generation before shutting down older streams so no older reader
            // waking from `credit.take()` can drain buffered bytes in `sk_receive_queue` and
            // admit a stale request past `wait_idle()` (board 15315). Reject any socket accepted
            // before an already-active authenticated stream (review 273 #1513).
            let Some(generation) = self.streaming.supersede(reading.accept_seq) else {
                log::info!(
                    "cladefsd: closing stale guest stream (accept_seq {}) older than active stream",
                    reading.accept_seq
                );
                return None;
            };
            for older in open.iter() {
                bucket_cell::buggify::probe("stream_supersede");
                let _ = older.get_ref().shutdown(std::net::Shutdown::Both);
            }
            open.push(reading.stream.clone());
            bucket_cell::buggify::probe("stream_auth_ok");
            generation
        };
        let slot = Slot { stream: reading.stream.clone(), streams: reading.streams.clone() };
        if !self.streaming.wait_idle(generation).await {
            return None;
        }
        // Authenticated and promoted to the sole active stream: release the pending slot now.
        drop(reading.pending.take());
        Some((generation, slot))
    }

    /// Reads the requests of the stream `reading` holds asynchronously, admitting each in the
    /// connection's turns, until it ends or breaks the protocol's bounds; then it is shut down
    /// ([`Reading`]).
    async fn read_requests(
        self: Arc<Self>,
        mut reading: Reading,
        ordered_only: bool,
        token: [u8; STREAM_TOKEN_LEN],
    ) {
        #[cfg(test)]
        let probe = test_hooks::get(&token);
        #[cfg(test)]
        struct ExitMark(Option<Arc<test_hooks::Probe>>);
        #[cfg(test)]
        impl Drop for ExitMark {
            fn drop(&mut self) {
                if let Some(probe) = &self.0 {
                    probe.readers_exited.fetch_add(1, Ordering::Release);
                }
            }
        }
        #[cfg(test)]
        let _exit_mark = ExitMark(probe.clone());
        let Some((generation, slot)) = self.begins(&mut reading, &token).await else {
            return;
        };
        let (sender, queued) = mpsc::unbounded_channel::<Queued>();
        let credit = Arc::new(Credit::new(self.streaming.clone()));
        let writer = Arc::new(Writer { stream: reading.stream.clone(), writing: Mutex::default() });
        let (writing, giving) = (writer.clone(), credit.clone());
        self.tenant.daemon.runtime().spawn(async move {
            write_replies(writing, queued, giving).await;
        });
        let replies = Replies { sender, credit, writer, slot: Arc::default() };
        let _ = replies.slot.set(slot);
        let replies = &replies;
        let stream = reading.stream.clone();
        loop {
            let mut head = StreamRequest::default();
            if let Err(err) = read_exact_async(&stream, head.as_mut_bytes()).await {
                // Its guest's connection closed, or reset as its VM was snapshotted, or the
                // connection's stop shut it down.
                if err.kind() != std::io::ErrorKind::UnexpectedEof {
                    log::info!("cladefsd: a guest's stream ended: {err}");
                }
                return;
            }
            let StreamRequest { tag, readable, writable } = head;
            let (tag, readable, writable) = (
                u64::from_le(tag),
                u32::from_le(readable) as usize,
                u32::from_le(writable) as usize,
            );
            if !(size_of::<RequestHeader>()..=MAX_READABLE).contains(&readable)
                || !(size_of::<Response>()..=MAX_WRITABLE).contains(&writable)
            {
                bucket_cell::buggify::probe("stream_bounds_err");
                log::warn!(
                    "cladefsd: a guest's request of {readable} bytes to read and {writable} to \
                     write, out of the protocol's bounds: its stream closed"
                );
                return;
            }
            // Its room had before its bytes are read, which it holds until its reply is written;
            // given back, no reply owed, if the stream ends within it, which its guest sends
            // again whole. Refused immediately if a newer stream has superseded `generation`
            // (board 15315).
            let held = (readable + writable) as u64;
            #[cfg(test)]
            let took = replies.credit.take(held, generation, probe.as_deref()).await;
            #[cfg(not(test))]
            let took = replies.credit.take(held, generation).await;
            if !took {
                return;
            }
            let mut bytes = vec![0u8; readable];
            if let Err(err) = read_exact_async(&stream, &mut bytes).await {
                log::info!("cladefsd: a guest's stream ended within a request: {err}");
                replies.credit.give(held);
                return;
            }
            if !self.streaming.is_current(generation) {
                replies.credit.give(held);
                return;
            }
            let owed = Owed { tag, bytes: held, replies: Some(replies.clone()), held: None };
            let admitted = Admitted::new(&self.stream_admitted);
            #[cfg(test)]
            if let Some(probe) = &probe {
                probe.admitted.fetch_add(1, Ordering::Release);
            }
            let received = Received { ordered_only, readable: bytes, writable, owed, admitted };
            if let Some(work) = self.admit(Work::Stream(received)) {
                // Its first poll here: a panic in it, which halted the cell and answered it
                // (`StreamAnswer`), ends no more than it, as a task's ends no more than the task,
                // the stream read on, its requests refused by the halted cell.
                let serving = std::panic::AssertUnwindSafe(|| self.clone().serve_in_turn(work));
                if std::panic::catch_unwind(serving).is_err() {
                    log::error!("cladefsd: a panic serving a guest stream's request");
                }
            }
        }
    }

    /// Its VM process's pid: this process's, a test's in-process VM; none once it exited.
    fn vm_pid(&self) -> Option<libc::pid_t> {
        match &self.peer.process {
            None => libc::pid_t::try_from(std::process::id()).ok(),
            Some(process) => process.pid(),
        }
    }

    /// Stops accepting its guest's streams, and reading them, as the connection ends: the requests
    /// they took are served still.
    pub(super) fn stop_guest_stream(&self) {
        let stopped = {
            let mut state = self.guest_stream.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut state.stream, GuestStream::Stopped)
        };
        self.streaming.stop();
        if let GuestStream::Listening { listener, _stop, streams, .. } = stopped {
            // Drop `_stop` first so `accept_streams` wakes immediately on both Linux and macOS.
            drop(_stop);
            // SAFETY: Shuts down a listener this holds.
            unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
            for stream in streams.lock().unwrap_or_else(PoisonError::into_inner).drain(..) {
                let _ = stream.get_ref().shutdown(std::net::Shutdown::Both);
            }
        }
        // Then its streams' requests read from now on admitted none ([`Connection::admit`]):
        // refused once their streams are shut down, none's reply of nothing written reaches its
        // guest, which sends it again as it connects again.
        self.requests.with(Mutex::lock).streams_stopped = true;
    }

    /// Serves `received`, a request its stream read and admitted, in its turn: as a future
    /// ([`serve_future`]) that answers it.
    pub(super) fn serve_stream_in_turn(self: Arc<Self>, received: Received) {
        let turn = Turn::new(self.clone());
        let connection = self.clone();
        serve_future(turn, async move { connection.serve_received(received).await });
    }

    async fn serve_received(self: Arc<Self>, received: Received) {
        let Received { ordered_only, mut readable, writable, owed, admitted } = received;
        let mut answer = StreamAnswer::new(self.clone(), owed);
        // Counted out of its turns' requests as its serving ends, as its turn does just after.
        let _admitted = admitted;
        let header = RequestHeader::read_from_prefix(&readable).ok().map(|(header, _)| header);
        let type_ = header.map_or(0, |header| u32::from_le(header.type_));
        let guest_request = header
            .and_then(|header| std::num::NonZeroU64::new(u64::from_le(header.unique)))
            .map(|guest| cladefs_core::request::RequestId {
                guest,
                open_cell: self.named.get().cloned(),
            });
        answer.named(kind_of(type_), guest_request.as_ref());
        let mut written = vec![0u8; writable];
        // cladefs board 14804: a window's requests within its window ([`Self::window_bounds`]);
        // cladefs board 14870: a disk's guest's, its disk's alone.
        let bounds = match self.is_disk() {
            true => match of_disk(type_) {
                Some(false) => Ok(BOUNDS),
                Some(true) => self.window_bounds(),
                None => Err(Errno::EINVAL),
            },
            false => match (on_stream(type_), of_window(type_)) {
                (true, _) => Ok(BOUNDS),
                (false, true) => self.window_bounds(),
                (false, false) => Err(Errno::EINVAL),
            },
        };
        let bounds = match bounds {
            Ok(bounds) => bounds,
            Err(errno) => {
                // Its response alone, the last bytes of what it writes: the rest zeros.
                let response = Response { status: errno.raw() as u32, reserved: 0 };
                let at = writable - size_of::<Response>();
                written[at..].copy_from_slice(response.as_bytes());
                return answer.complete(written, Err(errno));
            }
        };
        // cladefs: its bytes held in its tenant's bytes in flight, as a socket's request's data is
        // (TASK-149.35): answered with nothing written if the connection ends waiting for room.
        // Tiny fixed-size control requests that wait on the VM wire (`PRIVATE`, `UNMAP`, `RESIZED`)
        // hold no tenant in-flight credit (matching their 0-byte VM-wire equivalents and bounded by
        // `replies.credit`) so they can never deadlock against an oversized `MAPPINGS` reservation
        // blocking the VM-wire receiver (hotbed review 247).
        let skips_in_flight = match type_ {
            protocol::VIRTIO_EXTENT_T_PRIVATE | protocol::VIRTIO_EXTENT_T_UNMAP => {
                readable.len() == size_of::<RequestHeader>() + size_of::<protocol::UnmapArgs>()
                    && writable == size_of::<Response>()
            }
            protocol::VIRTIO_EXTENT_T_RESIZED => {
                readable.len() == size_of::<RequestHeader>() + size_of::<protocol::ResizedArgs>()
                    && writable == size_of::<Response>()
            }
            // An `F_DISK` `COMMIT` carries at most `MAX_COMMIT_DIRTY_DATA` bytes of dirty runs and
            // on macOS waits on VM-wire `DISK_DIRTY_ACK` (hotbed review 270 finding 1491).
            protocol::VIRTIO_EXTENT_T_COMMIT if self.is_disk() => {
                readable.len()
                    <= size_of::<RequestHeader>()
                        + size_of::<protocol::CommitArgs>()
                        + protocol::MAX_COMMIT_DIRTY_DATA
                    && writable == size_of::<Response>()
            }
            _ => false,
        };
        if !skips_in_flight {
            let bytes = (readable.len() + writable) as u64;
            if self.take_in_flight(bytes).await.is_err() {
                return;
            }
            // Held until its reply is written, as its bytes are.
            answer.hold(InFlight { connection: self.clone(), bytes });
        }
        let mut buffers = Buffers::new();
        // SAFETY: The future's own bytes, which outlive the request's serving, below, and which
        // nothing else accesses meanwhile.
        unsafe {
            buffers.push_readable(readable.as_mut_ptr(), readable.len());
            buffers.push_writable(written.as_mut_ptr(), writable).expect("within MAX_WRITABLE");
        }
        let dialect = Guest { notices: &*self, ordered_only };
        let parent = answer.span.parent();
        let served = handle(&*self, &dialect, bounds, buffers);
        let handled = cladefs_core::request::within(guest_request, parent.around(served)).await;
        // What the device wrote: every writable byte, or nothing (`handle`).
        written.truncate(handled.len as usize);
        answer.complete(written, handled.status);
    }

    /// Whether `extent`, an extent of its own cell's, holds the bytes of `buffers` at `offset`:
    /// written there already, as a write sent again finds it (doc-4's stream transport). Only its
    /// cell's own: another's extent, an ancestor's or a public base's, which a write is refused
    /// for whatever it holds, is never taken for written. Read and compared a piece at a time, in
    /// its turn at page-ins, as a `READ`'s are: what it holds of the daemon's memory meanwhile is
    /// two pieces, beside the write's own bytes in flight, so that writes sent again at once, each
    /// holding its own, wait on no more.
    async fn holds(
        &self,
        open_cell: &OpenCell,
        extent: ExtentId,
        offset: u64,
        buffers: &[VolatileSlice<'_>],
    ) -> bool {
        const PIECE: usize = 64 << 10;
        if extent.cell != open_cell.cell().id {
            return false;
        }
        let len = buffers.iter().map(VolatileSlice::len).sum::<usize>();
        let Ok(_turn) = self.page_ins.acquire().await else { return false };
        let (mut held, mut wrote) = (vec![0u8; PIECE.min(len)], vec![0u8; PIECE.min(len)]);
        let mut at = 0;
        while at < len {
            let piece = PIECE.min(len - at);
            let (held, wrote) = (&mut held[..piece], &mut wrote[..piece]);
            let mut into = [VolatileSliceMut::from(&mut *held)];
            if open_cell.read(extent, offset + at as u64, &mut into).await.is_err() {
                return false;
            }
            cladefs_core::memory::gather(buffers, at, wrote);
            if held != wrote {
                return false;
            }
            at += piece;
        }
        true
    }

    /// cladefs board 14804: its guest's pmem window, the VM's memory backend's of the device its
    /// stream named, and its bytes: found as the first of its requests comes, the VM process's
    /// memory backend having registered it as it connected, before its guest ran. `EINVAL` if the
    /// stream named none (a guest of another window's sending them), `ENOSYS` if the backend
    /// serves none of the device's, as a cell with no window's `MAP` is.
    #[cfg(target_os = "linux")]
    fn window(&self) -> Result<(&crate::memory_backend::Window, u64), Errno> {
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        self.window_for(device)
    }

    #[cfg(target_os = "linux")]
    fn window_for(&self, device: &str) -> Result<(&crate::memory_backend::Window, u64), Errno> {
        let window = match self.stream_windows.get() {
            Some(window) => window,
            None => {
                let found = self.vm_windows()?;
                self.stream_windows.get_or_init(|| found)
            }
        };
        let len = window.len(device).ok_or(Errno::ENOSYS)?;
        Ok((window, len))
    }

    /// Its VM process's windows, which its memory backend registered: `ENOSYS` if none.
    #[cfg(target_os = "linux")]
    fn vm_windows(&self) -> Result<crate::memory_backend::Window, Errno> {
        use std::os::fd::AsFd;
        let windows = self.tenant.memory_windows();
        let found = match &self.peer.process {
            Some(super::VmProcess::Pidfd(pidfd)) => windows.of(pidfd.as_fd()),
            // This process's, a test's VM's, whose own pidfd names it as any other would.
            _ => own_pidfd().and_then(|pidfd| windows.of(pidfd.as_fd())),
        };
        let found = found.map_err(|err| {
            log::warn!("cladefsd: finding a guest stream's window: {err}");
            Errno::EIO
        })?;
        found.ok_or(Errno::ENOSYS)
    }

    /// The bounds its guest's window requests keep to: a pmem disk window's, of whole host pages,
    /// if its stream named one ([`Self::window`]); else its cell's own DAX window's, of whole map
    /// units (`F_STREAM_WINDOW`), which the VMM's second stage follows. `EINVAL` if its cell has
    /// no window.
    fn window_bounds(&self) -> Result<Bounds, Errno> {
        if self.stream_window.get().is_some() {
            let len = self.stream_disk_size.load(Ordering::Acquire);
            let map_alignment = cladefs_core::pages::page_size();
            return Ok(Bounds { map_alignment, window: len, ..BOUNDS });
        }
        let len = if self.is_disk() {
            self.stream_disk_size.load(Ordering::Acquire)
        } else {
            self.serving()?.window_len()?.ok_or(Errno::EINVAL)?
        };
        Ok(Bounds { map_alignment: cladefs_core::dax::map_unit(), window: len, ..BOUNDS })
    }

    /// Its cell, to serve a request with: `EBADF` before it opened one, its halting's errno once a
    /// panic halted it (`crate::halt`, TASK-153.16), or once its keys are forgotten (TASK-411.7).
    fn serving(&self) -> Result<&Arc<OpenCell>, Errno> {
        let open_cell = self.cell().ok_or(Errno::EBADF)?;
        match open_cell.halted() {
            Some(errno) => Err(errno),
            None => Ok(open_cell),
        }
    }
}

/// Writes a stream's replies as they come, each whole, giving back its request's credit once
/// written, until every sender is gone. A stream that fails is shut down, its reading with it, and
/// the replies after it go unwritten, their credit given back, so that a reading waiting for room
/// reads on, to the stream's end.
async fn write_replies(
    writer: Arc<Writer>,
    mut queued: mpsc::UnboundedReceiver<Queued>,
    credit: Arc<Credit>,
) {
    while let Some(item) = queued.recv().await {
        let mut next_item = Some(item);
        loop {
            let partial = {
                let mut writing = writer.writing.lock().unwrap_or_else(PoisonError::into_inner);
                writing.in_progress = true;
                writing.partial.take()
            };
            // A reply a serving thread began goes first, whole, before any other.
            if let Some(partial) = partial {
                writer.write_async(partial, &credit).await;
            }
            if let Some(Queued::Reply(reply)) = next_item.take() {
                writer.write_async(reply, &credit).await;
            }
            match queued.try_recv() {
                Ok(next) => {
                    next_item = Some(next);
                    continue;
                }
                Err(_) => {
                    enum NextStep {
                        Partial(Reply),
                        Queued(Queued),
                        Done,
                    }
                    let step = {
                        let mut writing =
                            writer.writing.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(partial) = writing.partial.take() {
                            NextStep::Partial(partial)
                        } else if let Ok(next) = queued.try_recv() {
                            NextStep::Queued(next)
                        } else {
                            writing.in_progress = false;
                            NextStep::Done
                        }
                    };
                    match step {
                        NextStep::Partial(partial) => {
                            writer.write_async(partial, &credit).await;
                            continue;
                        }
                        NextStep::Queued(next) => {
                            next_item = Some(next);
                            continue;
                        }
                        NextStep::Done => break,
                    }
                }
            }
        }
    }
}

/// An integer option of the socket `fd`, if it is one.
fn socket_option(fd: &OwnedFd, name: libc::c_int) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: Reads an integer socket option of `fd` into `value`, `len` its size.
    let got = unsafe {
        libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, name, (&raw mut value).cast(), &mut len)
    };
    (got == 0).then_some(value)
}

/// `fd`, the VM process's listener ([`crate::wire::GUEST_STREAM`]): `EINVAL` unless it is a
/// listening Unix stream socket's, as the VM process may send any descriptor at all.
fn check_listener(fd: OwnedFd) -> Result<OwnedFd, Errno> {
    let is = |name, value| socket_option(&fd, name) == Some(value);
    match is_unix(&fd) && is(libc::SO_TYPE, libc::SOCK_STREAM) && is_listening(&fd) {
        true => Ok(fd),
        false => Err(Errno::EINVAL),
    }
}

/// Whether `fd` listens (`SO_ACCEPTCONN`).
#[cfg(target_os = "linux")]
fn is_listening(fd: &OwnedFd) -> bool {
    socket_option(fd, libc::SO_ACCEPTCONN) == Some(1)
}

/// Whether `fd` listens: macOS's sockets say nothing of it (`SO_ACCEPTCONN` reads `ENOPROTOOPT`),
/// so one that doesn't fails its first accept, which shuts its stream down ([`accept_streams`]):
/// its guest's streams refused, nothing else of the daemon's taken.
#[cfg(target_os = "macos")]
fn is_listening(_: &OwnedFd) -> bool {
    true
}

/// Whether `fd` is a Unix socket's (`SO_DOMAIN`).
#[cfg(target_os = "linux")]
fn is_unix(fd: &OwnedFd) -> bool {
    socket_option(fd, libc::SO_DOMAIN) == Some(libc::AF_UNIX)
}

/// Whether `fd` is a Unix socket's, as its name's family says: macOS has no `SO_DOMAIN`.
#[cfg(target_os = "macos")]
fn is_unix(fd: &OwnedFd) -> bool {
    // SAFETY: Zeroes are an empty name.
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: Fills `name`, of `len` bytes, with the socket's name.
    let got = unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut name).cast(), &mut len) };
    got == 0 && libc::c_int::from(name.ss_family) == libc::AF_UNIX
}

/// Accepts a connection on `listener`, close-on-exec, into a descriptor of its own, or -1.
#[cfg(target_os = "linux")]
fn accept(listener: &OwnedFd) -> libc::c_int {
    // SAFETY: Accepts on a listener this holds, into a descriptor its caller owns.
    unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    }
}

/// Accepts a connection on `listener`, close-on-exec, into a descriptor of its own, or -1: one
/// whose sends to a peer gone fail `EPIPE` rather than raise `SIGPIPE` (`SO_NOSIGPIPE`), as
/// macOS has no `MSG_NOSIGNAL` ([`Reply::write_now`]). macOS has no `accept4`: a fork between the
/// accept and the flag would hand the child the descriptor, which the daemon never does.
#[cfg(target_os = "macos")]
fn accept(listener: &OwnedFd) -> libc::c_int {
    // SAFETY: Accepts on a listener this holds, into a descriptor its caller owns.
    let accepted =
        unsafe { libc::accept(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut()) };
    if accepted < 0 {
        return accepted;
    }
    let one: libc::c_int = 1;
    // SAFETY: Sets flags of the descriptor just accepted, its caller's.
    let set = unsafe {
        libc::fcntl(accepted, libc::F_SETFD, libc::FD_CLOEXEC) == 0
            && libc::setsockopt(
                accepted,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const one).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
    };
    if !set {
        let err = std::io::Error::last_os_error();
        // SAFETY: Closes the descriptor just accepted, which nothing else holds.
        unsafe { libc::close(accepted) };
        log::warn!("cladefsd: a guest stream's socket's flags: {err}");
        return -1;
    }
    accepted
}

/// A pidfd of this process (`pidfd_open`).
#[cfg(target_os = "linux")]
fn own_pidfd() -> std::io::Result<OwnedFd> {
    // SAFETY: Opens a pidfd of this process, owned below.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    if pidfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let pidfd = libc::c_int::try_from(pidfd).map_err(std::io::Error::other)?;
    // SAFETY: Just opened, this process's alone.
    Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
}

/// The pid of the process at the other end of `socket` as it connected (`SO_PEERCRED`).
#[cfg(target_os = "linux")]
fn peer_pid(socket: &OwnedFd) -> Option<libc::pid_t> {
    let mut credentials = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: Reads the peer's credentials into `credentials`, of `len` bytes.
    let read = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &mut len,
        )
    };
    (read == 0 && credentials.pid > 0).then_some(credentials.pid)
}

/// The pid of the process at the other end of `socket` as it connected (`LOCAL_PEERPID`).
#[cfg(target_os = "macos")]
fn peer_pid(socket: &OwnedFd) -> Option<libc::pid_t> {
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: Reads the peer's pid into `pid`, of `len` bytes.
    let read = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &mut len,
        )
    };
    (read == 0 && pid > 0).then_some(pid)
}

/// A request's bytes, held in its tenant's bytes in flight until dropped.
struct InFlight {
    connection: Arc<Connection>,
    bytes: u64,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.connection.tenant.in_flight().sub(self.bytes);
    }
}

/// The wire's kind of a doc-4 request of `type_`, which the daemon's metrics and spans count it as.
fn kind_of(type_: u32) -> Option<u32> {
    Some(match type_ {
        protocol::VIRTIO_EXTENT_T_READ => READ,
        protocol::VIRTIO_EXTENT_T_WRITE => WRITE,
        protocol::VIRTIO_EXTENT_T_FREE => FREE,
        protocol::VIRTIO_EXTENT_T_MAP => MAP,
        protocol::VIRTIO_EXTENT_T_UNMAP => UNMAP,
        protocol::VIRTIO_EXTENT_T_COMMIT => COMMIT,
        protocol::VIRTIO_EXTENT_T_ROOT => ROOT,
        protocol::VIRTIO_EXTENT_T_INFO => INFO,
        protocol::VIRTIO_EXTENT_T_RESIZED => RESIZED,
        protocol::VIRTIO_EXTENT_T_STATS => STATS,
        _ => return None,
    })
}

/// A stream's request's answer, owed until it is sent ([`StreamAnswer::complete`]): its span,
/// ended as it is, and what the daemon's metrics count of it; and, its serving panicking, the cell
/// halted, its reply one of nothing written ([`Owed`]).
struct StreamAnswer {
    connection: Arc<Connection>,
    owed: Option<Owed>,
    kind: Option<u32>,
    started: std::time::Instant,
    span: trace::Span,
}

impl StreamAnswer {
    fn new(connection: Arc<Connection>, owed: Owed) -> Self {
        let started = std::time::Instant::now();
        Self { connection, owed: Some(owed), kind: None, started, span: trace::Span::none() }
    }

    /// Its serving's tenant's bytes in flight, `held`, held until its reply is written.
    fn hold(&mut self, held: InFlight) {
        self.owed.as_mut().expect("a request answered once").held = Some(held);
    }

    /// Its request is of the wire's `kind`, a call for the guest request `guest`: its span begun.
    fn named(&mut self, kind: Option<u32>, guest: Option<&cladefs_core::request::RequestId>) {
        self.kind = kind;
        if let Some(kind) = kind {
            let cell = self.connection.cell().map(|open_cell| open_cell.cell());
            self.span = crate::otel::request_span(&Header::new(kind, 0), cell, guest);
        }
    }

    /// Sends its reply, `written` the bytes the device wrote, its request having come to `status`.
    fn complete(mut self, written: Vec<u8>, status: Result<(), Errno>) {
        if let Err(errno) = status {
            self.span.set(crate::otel::ERRNO, errno.raw() as i64);
            self.span.fail(errno);
        }
        if let Some(kind) = self.kind {
            crate::metrics::served(kind, self.started.elapsed(), status.is_err());
        }
        // Ended before the reply is sent, ready to export.
        drop(std::mem::replace(&mut self.span, trace::Span::none()));
        self.owed.take().expect("a request answered once").send(written);
    }
}

impl Drop for StreamAnswer {
    fn drop(&mut self) {
        if self.owed.is_some()
            && std::thread::panicking()
            && let Some(open_cell) = self.connection.cell()
        {
            let kind = self.kind;
            open_cell.halt(|| format!("a panic serving a guest stream's request {kind:?}"));
        }
        // Unanswered, its reply goes as its owing drops, nothing written.
    }
}

/// A connection's cell, as the backend of its guest's requests on its stream (`extent_requests`):
/// each its cell's call, as the connection's socket's requests of the same are.
impl Backend for Connection {
    fn cell(&self) -> u64 {
        Connection::cell(self).map_or(0, |open_cell| open_cell.cell().id)
    }

    /// A pmem window's guest's stream serves its window's requests, which copies on write: its
    /// `PRIVATE`s and `MAP_ZEROS` (board 14804); a cell's own window's (`F_STREAM_WINDOW`), as that
    /// window does (hotbed review 225). Another's serves none, its VMM's device does.
    fn copies_on_write(&self) -> bool {
        self.stream_window.get().is_some()
            || self.serving().is_ok_and(|open_cell| open_cell.window_copies().unwrap_or(false))
    }

    async fn read(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &mut [VolatileSliceMut<'_>],
    ) -> Result<(), Errno> {
        let open_cell = self.serving()?;
        let began = std::time::Instant::now();
        // cladefs: in its turn, as a fault's, as what it pages in holds memory (TASK-149.34).
        let _turn = self.page_ins.acquire().await.map_err(|_| Errno::EIO)?;
        open_cell.read(extent, offset, buffers).await?;
        let len = buffers.iter().map(|buffer| buffer.len() as u64).sum();
        self.traced(Kind::Read, began, open_cell, extent, offset, len);
        Ok(())
    }

    /// A write again of the bytes a sealed extent holds at its offset, which a write sent again
    /// after its stream's connection was lost is, its first send having written and sealed it
    /// (with `WRITE_COMMIT`, or another sent again with `WRITE_BARRIER` before it), succeeds, as
    /// it changes nothing: doc-4's stream transport. Its commit, if it has one, is made then.
    async fn write(
        &self,
        extent: ExtentId,
        offset: u64,
        buffers: &[VolatileSlice<'_>],
        barriers: WriteBarriers<'_>,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let open_cell = self.serving()?;
        // cladefs: within its disk and its tenant's limits, as its cell admits it (doc-22).
        match open_cell.write_with_barriers(extent, offset, buffers, barriers).await {
            Err(Errno::EPERM) if self.holds(open_cell, extent, offset, buffers).await => {}
            done => return done,
        }
        match barriers.after {
            None => Ok(()),
            Some(Commit::Uploaded) => open_cell.commit(barriers.root).await,
            Some(Commit::Ordered) => open_cell.commit_ordered(barriers.root).await,
        }
    }

    async fn free_many(&self, extents: &[ExtentId]) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let open_cell = self.serving()?;
        extents.iter().try_for_each(|extent| open_cell.free(*extent))
    }

    /// A window's `MAP`: a pmem window's through its VM's memory backend, once its VM process
    /// applied it (board 14804), the extents' checks (sealed, the cell's to read) the backend's,
    /// as it places their pages; else its cell's own window's, as its VMM's queues would have it
    /// (`F_STREAM_WINDOW`), the VMM's second stage following. A guest's asks no warming.
    async fn map_many(&self, mappings: &[WindowMapping], _: bool) -> Result<(), Errno> {
        if self.stream_window.get().is_none() {
            self.serving()?.map_many(mappings).await?;
            self.peer.acks.made_taking().await;
            return Ok(());
        }
        Err(Errno::ENOTSUP)
    }

    /// A window's `UNMAP`, as its `MAP` ([`Backend::map_many`]); a disk's discards (board 14870).
    async fn unmap(&self, at: u64, len: u64) -> Result<(), Errno> {
        if self.is_disk() {
            if self.is_read_only() {
                return Err(Errno::EROFS);
            }
            return self.disk_discard(at, len).await;
        }
        if self.stream_window.get().is_none() {
            self.serving()?.unmap(at, len)?;
            self.peer.acks.made_taking().await;
            return Ok(());
        }
        Err(Errno::ENOTSUP)
    }

    /// A disk's commits what its window was written since its last into its image, of no root
    /// (board 14870): drains any queued async ordered commits, flushes its `BlockDevice`, and when
    /// `Commit::Uploaded` is requested waits for the cell's uploaded/replicated/fast-WAL barrier.
    async fn commit(&self, root: Option<&[u8]>, commit: Commit) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let open_cell = self.serving()?;
        if self.is_disk() {
            if root.is_some() {
                return Err(Errno::EINVAL);
            }
            self.disk_commit(open_cell.clone()).await?;
            if commit == Commit::Uploaded {
                open_cell.commit(None).await?;
            }
            return Ok(());
        }
        match commit {
            Commit::Uploaded => open_cell.commit(root).await,
            Commit::Ordered => open_cell.commit_ordered(root).await,
        }
    }

    async fn commit_dirty(
        &self,
        runs: &[std::ops::Range<u64>],
        commit: Commit,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let open_cell = self.serving()?;
        if !self.is_disk() {
            return Err(Errno::EINVAL);
        }
        let sync = commit == Commit::Uploaded;
        self.disk_commit_dirty(open_cell.clone(), runs.to_vec(), sync).await?;
        if sync {
            open_cell.commit(None).await?;
        }
        Ok(())
    }

    async fn root(&self) -> Result<Vec<u8>, Errno> {
        self.serving()?.root()
    }

    /// A disk's capacity is its current logical size (board 14870), `<= window_len`.
    async fn info(&self) -> Result<ExtentInfo, Errno> {
        let info = self.serving()?.info()?;
        if self.is_disk() {
            return Ok(ExtentInfo {
                capacity: self.stream_disk_size.load(Ordering::Acquire),
                ..info
            });
        }
        Ok(info)
    }
}

/// A pmem disk's operations through its VM's memory backend (board 14870): Linux's alone, whose
/// VMs' memory a memory backend serves.
impl Connection {
    /// cladefs board 14870: serves its guest's window as its cell's block device, through its VM's
    /// memory backend, before the guest runs ([`crate::memory_backend::Window::disk`]). Returns
    /// the attached disk size without mutating connection stream state so `serve_guest_stream`
    /// publishes atomically (board 15314).
    #[cfg(target_os = "linux")]
    async fn attach_disk_on(&self, device: &str) -> Result<u64, Errno> {
        let open_cell = self.serving()?.clone();
        let (window, _) = self.window_for(device)?;
        window.disk_with_mode(device, open_cell, self.is_read_only()).await.inspect_err(|errno| {
            log::error!("cladefsd: extent device {device}'s window as its cell's disk: {errno:?}");
        })
    }

    /// Grows an attached DAX disk (`F_DISK`) online up to its DAX window length: validates bounds,
    /// grows the cell's capacity, resizes and flushes the underlying `BlockDevice` while exposing
    /// the newly grown window tail, updates `stream_disk_size`, and notifies the guest via a
    /// configuration-change interrupt. Online shrinking is refused (`ENOTSUP`).
    #[cfg(target_os = "linux")]
    pub(super) async fn resize_disk_locked(
        &self,
        open_cell: &Arc<OpenCell>,
        capacity: u64,
        _resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let ps = cladefs_core::pages::page_size();
        if capacity == 0 || !capacity.is_multiple_of(ps) {
            return Err(Errno::EINVAL);
        }
        let (window, window_len) = self.window()?;
        if capacity > window_len {
            return Err(Errno::EINVAL);
        }
        let current = self.stream_disk_size.load(Ordering::Acquire);
        if capacity < current {
            return Err(Errno::ENOTSUP);
        }
        let (current_cap, held) = crate::cells::capacity(open_cell)?;
        let target_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(current_cap);
        if target_cap < held {
            return Err(Errno::ENOSPC);
        }
        // Resize and flush the `BlockDevice` (and remap the VM window) BEFORE persisting
        // `open_cell`'s new capacity: `resize_disk_inner` stages in-memory quota headroom up to
        // `target_cap` (including CoW/B-tree headroom above `capacity`, board 15833) so full disks
        // never hit `ENOSPC` during CoW metadata growth and atomically commits both the new
        // `BlockDevice` root and new cell capacity together (board 15661, hotbed review 428
        // #2674/#2676).
        if capacity > current {
            let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
            window.resize_disk_and_capacity(device, open_cell.clone(), capacity).await?;
            self.stream_disk_size.store(capacity, Ordering::Release);
        }
        if open_cell.info()?.capacity < target_cap {
            open_cell.set_capacity(target_cap).await?;
        } else {
            open_cell.flush().await?;
        }
        if capacity > self.notified_disk_size.load(Ordering::Acquire) {
            self.tell_capacity(capacity, false)?;
            self.notified_disk_size.store(capacity, Ordering::Release);
        }
        Ok(())
    }

    /// Commits its guest's disk, `open_cell`'s ([`crate::memory_backend::Window::commit`]).
    #[cfg(target_os = "linux")]
    pub(super) async fn disk_commit(&self, open_cell: Arc<OpenCell>) -> Result<(), Errno> {
        let (window, _) = self.window()?;
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        window.commit(device, open_cell).await
    }

    /// Commits its guest's disk with guest-reported dirty byte runs
    /// ([`crate::memory_backend::Window::commit_dirty`] / `commit_dirty_sync`).
    #[cfg(target_os = "linux")]
    async fn disk_commit_dirty(
        &self,
        open_cell: Arc<OpenCell>,
        runs: Vec<std::ops::Range<u64>>,
        sync: bool,
    ) -> Result<(), Errno> {
        let (window, _) = self.window()?;
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        if sync {
            window.commit_dirty_sync(device, open_cell, runs).await
        } else {
            window.commit_dirty(device, open_cell, runs).await
        }
    }

    /// Detaches an attached pmem-window disk from its VM's memory backend during connection
    /// teardown so no `OpenCell` reference lingers on `release_cell` or close.
    #[cfg(target_os = "linux")]
    pub(super) async fn detach_disk(&self) {
        if let Some(device) = self.stream_window.get() {
            self.detach_disk_on(device).await;
        }
    }

    #[cfg(target_os = "linux")]
    async fn detach_disk_on(&self, device: &str) {
        let Some(open_cell) = self.cell() else {
            return;
        };
        let Ok((window, _)) = self.window_for(device) else {
            return;
        };
        if let Err(errno) = window.detach_disk(device, open_cell.clone()).await
            && errno != Errno::EIO
            && errno != Errno::ENOENT
        {
            log::warn!("cladefsd: detaching disk {device} on teardown: {errno:?}");
        }
    }

    /// Discards its guest's disk's `len` bytes at `at`
    /// ([`crate::memory_backend::Window::discard`]).
    #[cfg(target_os = "linux")]
    async fn disk_discard(&self, at: u64, len: u64) -> Result<(), Errno> {
        let open_cell = self.serving()?.clone();
        let (window, _) = self.window()?;
        let device = self.stream_window.get().ok_or(Errno::EINVAL)?;
        window.discard(device, open_cell, at, len).await
    }

    /// macOS's VMs have no memory backend, so no pmem-window disk.
    #[cfg(not(target_os = "linux"))]
    async fn attach_disk_on(&self, _device: &str) -> Result<u64, Errno> {
        Err(Errno::ENOSYS)
    }

    #[cfg(not(target_os = "linux"))]
    async fn detach_disk_on(&self, _device: &str) {}

    /// Attaches a DAX-window disk (`F_DAX` + `F_DISK`, macOS HVF) if the window already exists,
    /// returning `(logical_size, attached_now)`. When the window has not yet been created,
    /// validates any persisted image against `dax_window_size` and returns
    /// `(dax_disk_initial_capacity, false)` so `serve_guest_stream` authoritatively sends the
    /// initial `CAPACITY` notice only once stream publication succeeds (board 15963, review 536
    /// #3437/#3438, review 554 #3574).
    #[cfg(target_os = "macos")]
    async fn attach_dax_disk_if_windowed(
        &self,
        dax_window_size: u64,
        resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(u64, bool), Errno> {
        let window_size = self.window.with(Mutex::lock).as_ref().map(|w| w.size());
        let open_cell = self.serving()?.clone();
        if let Some(window_size) = window_size {
            let size = self.attach_dax_disk_locked(&open_cell, window_size, resizing).await?;
            return Ok((size, true));
        }
        let unit = cladefs_core::dax::map_unit();
        dax_disk_initial_capacity(&open_cell, dax_window_size, unit).map(|size| (size, false))
    }

    /// Opens and attaches `open_cell`'s `BlockDevice` as the backing image of a `F_DAX` + `F_DISK`
    /// DAX window of `window_len` bytes on macOS HVF (caller holds `disk_resizing`), returning
    /// its logical byte size without publishing size atomics or `CAPACITY` notices yet so callers
    /// can roll back cleanly if window or stream publication fails (review 554 #3574).
    #[cfg(target_os = "macos")]
    pub(super) async fn attach_dax_disk_locked(
        &self,
        open_cell: &Arc<OpenCell>,
        window_len: u64,
        _resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<u64, Errno> {
        let mut guard = self.dax_disk.lock().await;
        if let Some(disk) = guard.as_ref() {
            return Ok(disk.size);
        }
        #[cfg(test)]
        if test_hooks::take_fail_dax_attach() {
            return Err(Errno::EIO);
        }
        if let Some(kind) = open_cell.kind()
            && kind != bucket_cell::cell::Kind::Disk
        {
            log::warn!(
                "cladefsd: refusing F_DISK DAX attach for cell {} of kind {}",
                open_cell.cell(),
                kind.name()
            );
            return Err(Errno::EINVAL);
        }
        let unit = cladefs_core::dax::map_unit();
        let cell_cap = open_cell.info()?.capacity;
        let initial_len = (cell_cap.min(window_len) / unit) * unit;
        let read_only = self.is_read_only();
        let opened =
            cladefs_fs::OpenCellDevice::new_cached(open_cell.clone(), None).and_then(|device| {
            let blocks = if read_only {
                block_device::BlockDevice::open_read_only(
                    storage_device::DeviceHolder::new(device),
                    block_device::Options { max_extent_blocks: 512 },
                )?
            } else {
                let blocks = block_device::BlockDevice::open(
                    storage_device::DeviceHolder::new(device),
                    block_device::Options { max_extent_blocks: 512 },
                )?;
                blocks.set_sparse_denom(8);
                blocks
            };
            let size = blocks.size()?;
            if size == 0 {
                if read_only {
                    return Err(anyhow::Error::new(Errno::EROFS));
                }
                anyhow::ensure!(
                    initial_len > 0,
                    "disk cell capacity {cell_cap} / window {window_len} smaller than unit {unit}"
                );
                let target_cap =
                    cladefs_core::memory::disk_cell_capacity(initial_len).max(cell_cap);
                let _growth = open_cell.stage_capacity_growth(target_cap)?;
                blocks.resize(initial_len)?;
                blocks.flush_with_capacity(target_cap)?;
            } else if !read_only {
                // Validate persisted image size and alignment BEFORE mutating cell quota so a
                // rejected attach never produces a durable commit (review 473 #2981).
                if size <= window_len && size.is_multiple_of(unit) {
                    let target_cap = cladefs_core::memory::disk_cell_capacity(size);
                    if cell_cap < target_cap && !open_cell.is_public() {
                        match open_cell.stage_capacity_growth(target_cap) {
                            Ok(growth) => {
                                let _growth = growth;
                                blocks.flush_with_capacity(target_cap)?;
                            }
                            Err(Errno::EROFS | Errno::EACCES | Errno::EPERM) => {}
                            Err(errno) => return Err(anyhow::Error::new(errno)),
                        }
                    }
                }
            }
            Ok((blocks.size()?, blocks))
        });
        let (size, blocks) = match opened {
            Ok((size, blocks)) if size > 0 && size <= window_len && size.is_multiple_of(unit) => {
                (size, blocks)
            }
            Ok((size, _)) => {
                log::warn!(
                    "cladefsd: a DAX disk's image of {size} bytes, not whole {unit}-byte units \
                     within its window's {window_len}"
                );
                return Err(Errno::EINVAL);
            }
            Err(err) => {
                if let Some(errno) = err.downcast_ref::<Errno>() {
                    return Err(*errno);
                }
                log::error!(
                    "cladefsd: opening cell {:?}'s image as a DAX disk: {err:#}",
                    open_cell.cell()
                );
                return Err(Errno::EIO);
            }
        };
        *guard = Some(DaxDisk {
            blocks,
            window_len,
            size,
            mapped_chunks: std::collections::BTreeMap::new(),
            pending_discards: Vec::new(),
            failed: false,
        });
        Ok(size)
    }

    /// Publishes the attached DAX disk's logical size atomics and queues its initial `CAPACITY`
    /// notice once both `dax_disk` and `Connection::window` are installed (review 554 #3574).
    #[cfg(target_os = "macos")]
    pub(super) fn publish_dax_disk_size(&self, size: u64) {
        self.stream_disk_size.store(size, Ordering::Release);
        self.notified_disk_size.store(size, Ordering::Release);
        if let Err(err) = self.tell_capacity(size, false) {
            log::warn!("cladefsd: sending initial DAX disk capacity {size} after attach: {err}");
        }
    }

    /// Ensures the 2 MiB chunk containing `offset` of an attached `F_DAX` + `F_DISK` disk is
    /// mapped into `open_cell`'s `DaxWindow` before resolving a guest read/write fault there.
    #[cfg(target_os = "macos")]
    pub(super) async fn ensure_dax_disk_chunk(&self, offset: u64) -> Result<(), Errno> {
        const CHUNK: u64 = 2 << 20;
        let open_cell = self.serving()?.clone();
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            return Err(Errno::ENOENT);
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        if offset >= disk.size {
            return Err(Errno::ENOENT);
        }
        let chunk = offset / CHUNK;
        let chunk_start = chunk * CHUNK;
        let chunk_end = (chunk_start + CHUNK).min(disk.size);
        let mapped_end = disk.mapped_chunks.get(&chunk).copied().unwrap_or(chunk_start);
        if mapped_end >= chunk_end {
            return Ok(());
        }
        let runs = disk.blocks.runs(mapped_end, chunk_end - mapped_end).map_err(|err| {
            log::error!("cladefsd: listing DAX disk runs at {mapped_end:#x}: {err:#}");
            Errno::EIO
        })?;
        let mut mappings = Vec::new();
        for (raw_run, raw_contents) in runs {
            for (run, contents) in
                dax_disk_overlay_discards(raw_run, raw_contents, &disk.pending_discards)
            {
                let len = run.end - run.start;
                if len == 0 {
                    continue;
                }
                let mapped = match contents {
                    None | Some(block_device::Contents::Zeros) => {
                        cladefs_core::MappingContents::Zeros
                    }
                    Some(block_device::Contents::Extent { extent, offset: at }) => {
                        cladefs_core::MappingContents::Extent {
                            extent: ExtentId::new(extent.cell, extent.sequence),
                            offset: at,
                        }
                    }
                };
                mappings.push(WindowMapping { window_offset: run.start, len, contents: mapped });
            }
        }
        if !mappings.is_empty() {
            // Keep existing private (`Unit::Private` / `Unit::CleanPrivate`) pages intact when
            // populating or refreshing chunk mappings after `BlockDevice` compaction frees an
            // extent (hotbed review 270 finding 1489).
            open_cell.map_many_keeping_private(&mappings).await?;
        }
        disk.mapped_chunks.insert(chunk, chunk_end);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn pull_and_apply_dirty_disk(&self, disk: &mut DaxDisk) -> Result<(), Errno> {
        let (units, file) = self.request_disk_dirty().await?;
        let unit = cladefs_core::dax::map_unit();
        finish_dirty_disk_transfer(&disk.blocks, &mut disk.failed, disk.size, unit, units, file)
    }

    #[cfg(target_os = "macos")]
    async fn flush_dax_disk(&self, disk: &mut DaxDisk, open_cell: &OpenCell) -> Result<(), Errno> {
        self.flush_dax_disk_with_capacity(disk, open_cell, None, None).await
    }

    #[cfg(target_os = "macos")]
    async fn refresh_dax_disk_ranges(
        &self,
        disk: &DaxDisk,
        open_cell: &OpenCell,
        ranges: &[std::ops::Range<u64>],
    ) -> Result<(), Errno> {
        let mut mappings = Vec::new();
        for range in ranges {
            let len = range.end.saturating_sub(range.start);
            if len == 0 {
                continue;
            }
            let runs = disk.blocks.runs(range.start, len).map_err(|err| {
                log::error!(
                    "cladefsd: listing live DAX disk runs at {:#x}..{:#x}: {err:#}",
                    range.start,
                    range.end
                );
                Errno::EIO
            })?;
            for (run, contents) in runs {
                let run_len = run.end - run.start;
                if run_len == 0 {
                    continue;
                }
                let mapped = match contents {
                    None | Some(block_device::Contents::Zeros) => {
                        cladefs_core::MappingContents::Zeros
                    }
                    Some(block_device::Contents::Extent { extent, offset: at }) => {
                        cladefs_core::MappingContents::Extent {
                            extent: ExtentId::new(extent.cell, extent.sequence),
                            offset: at,
                        }
                    }
                };
                mappings.push(WindowMapping {
                    window_offset: run.start,
                    len: run_len,
                    contents: mapped,
                });
            }
        }
        if !mappings.is_empty() {
            open_cell.map_many_keeping_private(&mappings).await?;
            self.peer.acks.made_taking().await;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn flush_dax_disk_with_capacity(
        &self,
        disk: &mut DaxDisk,
        open_cell: &OpenCell,
        committed_size: Option<u64>,
        capacity: Option<u64>,
    ) -> Result<(), Errno> {
        let freed_before = open_cell.window_freed_seq();
        // Board 16110: hold a `PinnedRuns` lease across `flush()` so `BlockDevice` does not call
        // `OpenCell::free` on compacted or checkpointed extents while `DaxWindow` still maps them.
        // Calling `OpenCell::free` on a mapped extent invokes `Dax::map_zeros_over_extent`, which
        // eagerly maps `zeros_phys` into `HvfSecondStage` over live unmodified (`Unit::Named`)
        // blocks — causing silent all-zero guest reads (XFS `EUCLEAN`) with no subsequent fault to
        // trigger `ensure_dax_disk_chunk`, as well as a concurrent-vCPU zero-page race window.
        let pin = disk.blocks.pin_runs();
        let flushed = match capacity {
            Some(cap) => disk.blocks.flush_with_capacity(cap),
            None => disk.blocks.flush(),
        };
        if let Err(err) = flushed {
            drop(pin);
            log::error!("cladefsd: flushing DAX disk: {err:#}");
            disk.failed = true;
            return Err(Errno::EIO);
        }
        disk.pending_discards.clear();
        // Record the committed disk size immediately after `flush_with_capacity` succeeds so a
        // subsequent remap error cannot leave `disk.size` behind the durably committed root and
        // allow a later resize to shrink it (hotbed review 596 #3791).
        if let Some(size) = committed_size {
            disk.size = size;
            self.stream_disk_size.store(size, Ordering::Release);
        }
        let dying = disk.blocks.ready_dying_extents();
        if !dying.is_empty() {
            let ranges = open_cell.mapped_ranges_of_extents(&dying)?;
            if !ranges.is_empty() {
                self.refresh_dax_disk_ranges(disk, open_cell, &ranges).await?;
            }
            drop(pin);
            let cancel = std::sync::atomic::AtomicBool::new(false);
            disk.blocks.reclaim_deferred_dying(&cancel);
            // Defense in depth: every mapping of `dying` was remapped before `reclaim_deferred_dying`
            // ran, so `OpenCell::free` must never hit a live window mapping. If this invariant is
            // ever violated, mark the disk failed and revoke the entire DAX window with
            // `Private::End` (hotbed review 596 #3793, review 597 #3799) so resident translations
            // — including any corrupt privatized zero pages — cannot keep serving the guest, then
            // fail hard with `EIO`.
            if open_cell.window_freed_seq() != freed_before {
                log::error!(
                    "cladefsd: DAX disk reclaim unexpectedly freed a mapped extent; marking disk \
                     failed and revoking DAX window mappings"
                );
                disk.failed = true;
                if let Err(err) = open_cell.unmap(0, disk.window_len) {
                    log::error!(
                        "cladefsd: revoking DAX window after invariant violation failed: {err}"
                    );
                } else {
                    self.peer.acks.made_taking().await;
                }
                return Err(Errno::EIO);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) async fn resize_disk_locked(
        &self,
        open_cell: &Arc<OpenCell>,
        capacity: u64,
        _resizing: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let unit = cladefs_core::dax::map_unit();
        if capacity == 0 || !capacity.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            return Err(Errno::EINVAL);
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        if capacity > disk.window_len {
            return Err(Errno::EINVAL);
        }
        if capacity < disk.size {
            return Err(Errno::ENOTSUP);
        }
        let (current_cap, held) = crate::cells::capacity(open_cell)?;
        let target_cap = cladefs_core::memory::disk_cell_capacity(capacity).max(current_cap);
        if target_cap < held {
            return Err(Errno::ENOSPC);
        }
        if capacity > disk.size {
            // Stage purely in-memory quota headroom up to `target_cap` (including CoW/B-tree
            // headroom above `capacity`, board 15833) so dirty guest writes and CoW metadata
            // writes during growth never hit `ENOSPC` under the old quota, while `flush_dax_disk`
            // atomically commits both the new `BlockDevice` root and new cell capacity together
            // with zero premature durable quota bump (board 15661, hotbed review 428
            // #2674/#2675/#2676).
            let growth = open_cell.stage_capacity_growth(target_cap)?;
            let res: Result<(), Errno> = async {
                // Pull and apply dirty guest pages coherently before flushing the resize so
                // uncommitted `disk_discard`s are never flushed ahead of dirty rewrites (board
                // 15269, hotbed review 270 finding 1494).
                self.pull_and_apply_dirty_disk(disk).await?;
                if let Err(err) = disk.blocks.resize(capacity) {
                    log::error!("cladefsd: resizing DAX disk to {capacity} bytes: {err:#}");
                    let _ = disk.blocks.abort_staged();
                    disk.failed = true;
                    return Err(Errno::EIO);
                }
                self.flush_dax_disk_with_capacity(
                    disk,
                    open_cell,
                    Some(capacity),
                    growth.as_ref().map(|_| target_cap),
                )
                .await?;
                Ok(())
            }
            .await;
            drop(growth);
            res?;
        }
        if open_cell.info()?.capacity < target_cap {
            open_cell.set_capacity(target_cap).await?;
        } else {
            open_cell.flush().await?;
        }
        if capacity > self.notified_disk_size.load(Ordering::Acquire) {
            self.tell_capacity(capacity, false)?;
            self.notified_disk_size.store(capacity, Ordering::Release);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) async fn disk_commit(&self, open_cell: Arc<OpenCell>) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            // Snapshot/quiesce before the guest activated the DAX window: nothing dirty.
            return Ok(());
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        self.pull_and_apply_dirty_disk(disk).await?;
        self.flush_dax_disk(disk, &open_cell).await?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    async fn disk_commit_dirty(
        &self,
        open_cell: Arc<OpenCell>,
        _runs: Vec<std::ops::Range<u64>>,
        _sync: bool,
    ) -> Result<(), Errno> {
        self.disk_commit(open_cell).await
    }

    #[cfg(target_os = "macos")]
    async fn disk_discard(&self, at: u64, len: u64) -> Result<(), Errno> {
        if self.is_read_only() {
            return Err(Errno::EROFS);
        }
        let open_cell = self.serving()?.clone();
        let unit = cladefs_core::dax::map_unit();
        let mut guard = self.dax_disk.lock().await;
        let Some(disk) = guard.as_mut() else {
            return Err(Errno::EINVAL);
        };
        if disk.failed {
            return Err(Errno::EIO);
        }
        let Some(end) = at.checked_add(len).filter(|&end| end <= disk.size) else {
            return Err(Errno::EINVAL);
        };
        if len == 0 || !at.is_multiple_of(unit) || !len.is_multiple_of(unit) {
            return Err(Errno::EINVAL);
        }
        if let Err(err) = disk.blocks.discard(at, len) {
            log::error!("cladefsd: discarding {len} bytes of DAX disk at {at:#x}: {err:#}");
            return Err(Errno::EIO);
        }
        dax_disk_add_range(&mut disk.pending_discards, at..end);
        // For already-populated chunk ranges `[chunk_start..mapped_end)`, publish `Zeros`
        // (`Private::End`) into `DaxWindow` so live sibling blocks in the same 16 KiB Apple
        // Silicon host page stay mapped while any `Unit::Private` / `Unit::CleanPrivate` within
        // `lo..hi` is dropped.
        //
        // For unpopulated chunk remainders `[mapped_end..chunk_end)`, do NOT publish a sub-page
        // `Zeros` mapping — on 16 KiB host pages a lone 4 KiB `Origin::Zeros` slice would select
        // `HostPagePlan::DirectZeros` and silently zero-out live sibling blocks (hotbed review 596
        // #3790). Instead call `open_cell.unmap(rem_lo, rem_len)` (`Private::End`), which is a
        // no-op on truly cold pages yet revokes any private unit created in the old-EOF 16 KiB host
        // page after growth (hotbed review 597 #3797) or any prefix installed by a failed
        // `ensure_dax_disk_chunk` batch (hotbed review 597 #3798). The discard stays in
        // `disk.pending_discards` and is applied on first fault.
        const CHUNK: u64 = 2 << 20;
        let first_chunk = at / CHUNK;
        let last_chunk = (end - 1) / CHUNK;
        let mut mappings = Vec::new();
        let mut unmaps = Vec::new();
        for chunk in first_chunk..=last_chunk {
            let chunk_start = chunk * CHUNK;
            let chunk_end = (chunk_start + CHUNK).min(disk.size);
            let mapped_end = disk.mapped_chunks.get(&chunk).copied().unwrap_or(chunk_start);
            let lo = at.max(chunk_start);
            let hi = end.min(mapped_end);
            if lo < hi {
                mappings.push(WindowMapping {
                    window_offset: lo,
                    len: hi - lo,
                    contents: cladefs_core::MappingContents::Zeros,
                });
            }
            let rem_lo = at.max(mapped_end);
            let rem_hi = end.min(chunk_end);
            if rem_lo < rem_hi {
                unmaps.push(rem_lo..rem_hi);
            }
        }
        if !mappings.is_empty() {
            open_cell.map_many(&mappings).await?;
        }
        for rem in unmaps {
            open_cell.unmap(rem.start, rem.end - rem.start)?;
        }
        self.peer.acks.made_taking().await;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(super) async fn detach_disk(&self) {
        self.dax_disk.lock().await.take();
    }

    #[cfg(target_os = "linux")]
    fn prefault_pmem(&self, at: u64, len: u64) {
        let (Ok(open_cell), Ok((window, _)), Some(device)) =
            (self.serving(), self.window(), self.stream_window.get())
        else {
            return;
        };
        window.prefault(device, open_cell.clone(), at, len);
    }

    #[cfg(not(target_os = "linux"))]
    fn prefault_pmem(&self, _: u64, _: u64) {}

    /// Faults in the pages its cell's own window maps from `at`, `len` bytes, ahead of the
    /// guest's touches (`MAP_PREFAULT` over the stream, `F_STREAM_WINDOW`), on a task of its own,
    /// as it must not wait: each mapped in its VMM's second stage as a fault of the guest's would
    /// have it, in its turn with the connection's other page-ins (TASK-149.34), so that the
    /// guest's access faults on nothing, as its VMM's prefault had it on the queues. A hint: a
    /// page that fails is left to the guest's access, as are all of one asked while another is
    /// under way, so that hints pile up nothing behind the guest's own faults (hotbed review 225).
    fn prefault_window(&self, at: u64, len: u64) {
        let Some(window) = self.window.with(Mutex::lock).clone() else {
            return;
        };
        if self.prefaulting.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        /// Says the prefault is done as it goes, however it ends.
        struct Done(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        let done = Done(self.prefaulting.clone());
        let page_ins = self.page_ins.clone();
        let peer = self.peer.clone();
        let unit = cladefs_core::dax::map_unit();
        let end = at.saturating_add(len);
        drop(tokio::spawn(async move {
            let _done = done;
            let mut faulted_end = at;
            for offset in (at..end).step_by(unit as usize) {
                let Ok(_turn) = page_ins.acquire().await else {
                    break;
                };
                if window.fault(offset, cladefs_core::Access::Read).await.is_err() {
                    break;
                }
                faulted_end = offset.saturating_add(unit).min(end);
            }
            let faulted_len = faulted_end.saturating_sub(at);
            if faulted_len > 0
                && cladefs_core::protocol::check_window_range(at, faulted_len).is_ok()
            {
                let (header, payload) = Told::Prefault { offset: at, len: faulted_len }.encode();
                if let Err(err) = peer.sender.send(header, payload, &[]) {
                    log::debug!("cladefsd: telling a VM process to prefault its window: {err}");
                }
            }
        }));
    }
}

/// What a guest's requests ask of the cell besides: a pmem window's hints (board 14804). Its
/// `PRIVATE` changes nothing, a store's page copied in the VM process's kernel, with no exit; its
/// `MAP_PREFAULT` has the pages mapped installed ahead of the guest's touches, which then fault
/// on nothing, rather than as each is touched. The rest refused before they are served
/// ([`on_stream`]), its VMM's device's.
impl GuestBackend for Connection {
    /// A pmem window's through its VM's memory backend; a cell's own window's (`F_STREAM_WINDOW`)
    /// faulted in here ([`Connection::prefault_window`]).
    fn prefault(&self, at: u64, len: u64) {
        match self.stream_window.get() {
            Some(_) => self.prefault_pmem(at, len),
            None => self.prefault_window(at, len),
        }
    }

    async fn make_private(&self, window_offset: u64, len: u64) -> Result<(), Errno> {
        cladefs_core::protocol::check_window_range(window_offset, len)?;
        if self.stream_window.get().is_some() {
            return Ok(());
        }
        if self.window.with(Mutex::lock).is_none() {
            return Err(Errno::EINVAL);
        }
        self.request_make_private(window_offset, len).await
    }

    async fn answer_stats(&self, ask: u64, guest: Option<&str>) -> Result<(), Errno> {
        self.report.answered(ask, guest)
    }

    async fn resized(&self, capacity: u64, took: bool) -> Result<(), Errno> {
        if capacity != 0 {
            self.request_resized(capacity, took).await?;
        }
        self.shrinking.answered(capacity, took);
        Ok(())
    }

    /// cladefs: the grant its guest's filesystem budgets against, its cell's (board 14982).
    async fn grant(&self, ceiling: u64) -> Result<(), Errno> {
        self.serving()?.grant(ceiling)
    }
}

/// State of an attached `F_DAX` + `F_DISK` block device on macOS HVF.
#[cfg(target_os = "macos")]
pub(super) struct DaxDisk {
    blocks: Arc<block_device::BlockDevice>,
    window_len: u64,
    size: u64,
    /// Map of 2 MiB chunk index -> exclusive byte offset up to which that chunk has been mapped
    /// into `OpenCell`'s `DaxWindow` (handles online grow inside a partially-mapped tail chunk).
    mapped_chunks: std::collections::BTreeMap<u64, u64>,
    /// Sorted, non-overlapping byte ranges discarded since the last `blocks.flush()`, overlaid
    /// onto `blocks.runs()` so newly faulted chunks never see stale committed extents.
    pending_discards: Vec<std::ops::Range<u64>>,
    failed: bool,
}

#[cfg(target_os = "macos")]
fn dax_disk_add_range(ranges: &mut Vec<std::ops::Range<u64>>, added: std::ops::Range<u64>) {
    if added.is_empty() {
        return;
    }
    ranges.push(added);
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<std::ops::Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges.drain(..) {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    *ranges = merged;
}

#[cfg(target_os = "macos")]
fn dax_disk_overlay_discards(
    run: std::ops::Range<u64>,
    contents: Option<block_device::Contents>,
    discards: &[std::ops::Range<u64>],
) -> Vec<(std::ops::Range<u64>, Option<block_device::Contents>)> {
    if discards.is_empty() || !matches!(contents, Some(block_device::Contents::Extent { .. })) {
        return vec![(run, contents)];
    }
    let Some(block_device::Contents::Extent { extent, offset }) = contents else {
        unreachable!();
    };
    let mut out = Vec::new();
    let mut cursor = run.start;
    for d in discards {
        if d.end <= cursor {
            continue;
        }
        if d.start >= run.end {
            break;
        }
        if d.start > cursor {
            out.push((
                cursor..d.start,
                Some(block_device::Contents::Extent {
                    extent,
                    offset: offset + (cursor - run.start),
                }),
            ));
        }
        let zero_end = d.end.min(run.end);
        out.push((d.start.max(cursor)..zero_end, Some(block_device::Contents::Zeros)));
        cursor = zero_end;
    }
    if cursor < run.end {
        out.push((
            cursor..run.end,
            Some(block_device::Contents::Extent { extent, offset: offset + (cursor - run.start) }),
        ));
    }
    out
}

/// Consumes the VMM's `DISK_DIRTY` transfer once `units > 0`. Because the VMM has already
/// transitioned those dirty units to clean before sending `file`, ANY failure validating or
/// applying the transfer (missing fd, out-of-range unit count, malformed/truncated file, or I/O
/// error) aborts staged writes and marks `*failed = true` so subsequent commits cannot silently
/// succeed on stale disk data (board 16127).
#[cfg(any(target_os = "macos", test))]
fn finish_dirty_disk_transfer(
    blocks: &block_device::BlockDevice,
    failed: &mut bool,
    disk_size: u64,
    unit: u64,
    units: u64,
    file: Option<OwnedFd>,
) -> Result<(), Errno> {
    if units == 0 {
        return Ok(());
    }
    let res = match file {
        None => Err(Errno::EINVAL),
        Some(_) if units > disk_size / unit => Err(Errno::EINVAL),
        Some(file) => apply_dirty_disk_file(blocks, file, units, unit, disk_size),
    };
    if let Err(errno) = res {
        let _ = blocks.abort_staged();
        *failed = true;
        return Err(errno);
    }
    Ok(())
}

/// Reads `units` `(offset: u64, data: [u8; unit])` records from `fd` (untrusted VM process file)
/// and writes or discards each unit in `blocks`. Validates that `fd` is a regular file of exact
/// expected size and that every record's offset is valid before mutating `blocks` (hotbed review
/// 270 finding 1493).
#[cfg(any(target_os = "macos", test))]
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn apply_dirty_disk_file(
    blocks: &block_device::BlockDevice,
    fd: OwnedFd,
    units: u64,
    unit: u64,
    disk_size: u64,
) -> Result<(), Errno> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let unit_len = usize::try_from(unit).map_err(|_| Errno::EINVAL)?;
    let record_len = 8u64.checked_add(unit).ok_or(Errno::EINVAL)?;
    let expected_len = units.checked_mul(record_len).ok_or(Errno::EINVAL)?;
    // outside the simulation: wraps the received SCM_RIGHTS descriptor from the VM process.
    let mut file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|_| Errno::EIO)?;
    if !meta.is_file() || meta.len() != expected_len {
        return Err(Errno::EINVAL);
    }
    file.seek(SeekFrom::Start(0)).map_err(|_| Errno::EIO)?;
    let read_errno = |err: std::io::Error| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof { Errno::EINVAL } else { Errno::EIO }
    };
    // Pass 1: validate every record header and full readability before mutating `blocks`.
    let mut off_buf = [0u8; 8];
    let mut page_buf = vec![0u8; unit_len];
    {
        let mut reader = std::io::BufReader::with_capacity(64 << 10, &mut file);
        let mut checked = 0u64;
        while checked < units {
            reader.read_exact(&mut off_buf).map_err(read_errno)?;
            reader.read_exact(&mut page_buf).map_err(read_errno)?;
            let offset = u64::from_le_bytes(off_buf);
            let end = offset.checked_add(unit).ok_or(Errno::EINVAL)?;
            if !offset.is_multiple_of(unit) || end > disk_size {
                return Err(Errno::EINVAL);
            }
            checked = checked.checked_add(1).ok_or(Errno::EINVAL)?;
        }
    }
    // Pass 2: apply validated records into `blocks`.
    file.seek(SeekFrom::Start(0)).map_err(|_| Errno::EIO)?;
    let mut reader = std::io::BufReader::with_capacity(64 << 10, file);
    let mut done = 0u64;
    while done < units {
        reader.read_exact(&mut off_buf).map_err(read_errno)?;
        reader.read_exact(&mut page_buf).map_err(read_errno)?;
        let offset = u64::from_le_bytes(off_buf);
        let end = offset.checked_add(unit).ok_or(Errno::EINVAL)?;
        if !offset.is_multiple_of(unit) || end > disk_size {
            return Err(Errno::EINVAL);
        }
        let res = if page_buf.iter().all(|&b| b == 0) {
            blocks.discard(offset, unit)
        } else {
            blocks.write(offset, &page_buf)
        };
        if let Err(err) = res {
            log::error!("cladefsd: writing dirty DAX disk unit at {offset:#x}: {err:#}");
            return Err(Errno::EIO);
        }
        done = done.checked_add(1).ok_or(Errno::EINVAL)?;
    }
    Ok(())
}

#[cfg(test)]
mod dax_window_coordination_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn listening(disk: bool) -> GuestStream {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("s.sock")).unwrap();
        let (stop_tx, _stop_rx) = oneshot::channel();
        GuestStream::Listening {
            listener: Arc::new(OwnedFd::from(listener)),
            _stop: stop_tx,
            streams: Arc::new(Mutex::new(Vec::new())),
            disk,
        }
    }

    /// Board 16001: `GuestStreamState` coordinates concurrent `GuestStream(F_DISK)` and
    /// `Request::Window` so neither ordering can skip `dax_disk` attachment.
    #[test]
    fn guest_stream_state_coordinates_dax_disk_window_transitions() {
        let mut state = GuestStreamState::default();
        // Unstarted: fast path publishes window immediately; later GuestStream attaches disk.
        assert!(!state.needs_dax_disk_coordination());
        assert_eq!(state.dax_window_action(false), DaxWindowAction::PublishNow);

        // GuestStream(F_DISK, no stream_window) in Starting: Request::Window must coordinate
        // under `disk_resizing`. If Window beats GuestStream to `disk_resizing`, state is still
        // `Starting` so Window publishes now and GuestStream observes `self.window` when it enters
        // `disk_resizing`.
        state.stream = GuestStream::Starting { disk: true, has_stream_window: false };
        assert!(state.needs_dax_disk_coordination());
        assert_eq!(state.dax_window_action(false), DaxWindowAction::PublishNow);

        // Once GuestStream finishes before Window acquires `disk_resizing`, state is
        // `Listening { disk: true }`, so Window must attach `dax_disk` before publishing.
        state.stream = listening(true);
        assert!(state.needs_dax_disk_coordination());
        assert_eq!(state.dax_window_action(false), DaxWindowAction::AttachDiskThenPublish);

        // If a pmem stream window is present or starting, Window rejects with conflict.
        assert_eq!(state.dax_window_action(true), DaxWindowAction::RejectConflict);
        state.stream = GuestStream::Starting { disk: true, has_stream_window: true };
        assert!(state.has_stream_window());
        assert!(!state.needs_dax_disk_coordination());
        assert_eq!(state.dax_window_action(false), DaxWindowAction::RejectConflict);

        // Non-disk stream or stopped connection needs no DAX disk attach.
        state.stream = listening(false);
        assert!(!state.needs_dax_disk_coordination());
        assert_eq!(state.dax_window_action(false), DaxWindowAction::PublishNow);
        state.stream = GuestStream::Stopped;
        assert!(!state.needs_dax_disk_coordination());
        assert_eq!(state.dax_window_action(false), DaxWindowAction::PublishNow);
    }

    /// Board 16002: dropping a `PreparedDax` after a fallible setup step (such as a failed macOS
    /// DAX disk attach) leaves `OpenCell` clean so retrying `prepare_copying_dax_window` +
    /// `install_prepared_dax` succeeds instead of returning `EEXIST`.
    #[tokio::test]
    async fn prepared_dax_window_rolls_back_cleanly_for_retry() {
        struct NoopStage;
        impl cladefs_core::SecondStage for NoopStage {
            fn map(&self, _: u64, _: cladefs_core::slabs::PhysLocation, _: u64) {}
            fn unmap(&self, _: u64, _: u64, _: cladefs_core::Private) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let unit = cladefs_core::dax::map_unit();
        let window_size = 4 * unit;
        let open_cell =
            cladefs_core::open_cell::OpenCell::create(&dir.path().join("cell"), window_size)
                .await
                .unwrap();

        // First attempt prepares the copying window, then drops it (simulating failed disk attach).
        let (prepared, window) =
            open_cell.prepare_copying_dax_window(window_size, Arc::new(NoopStage)).unwrap();
        assert_eq!(open_cell.window_len().unwrap(), None);
        drop(prepared);
        drop(window);

        // Retry succeeds cleanly and installs the window.
        let (prepared, _window) =
            open_cell.prepare_copying_dax_window(window_size, Arc::new(NoopStage)).unwrap();
        open_cell.install_prepared_dax(prepared).unwrap();
        assert_eq!(open_cell.window_len().unwrap(), Some(window_size));

        // Subsequent Window request now sees EEXIST.
        let dup = open_cell.prepare_copying_dax_window(window_size, Arc::new(NoopStage));
        assert_eq!(dup.err().and_then(|err| err.errno()), Some(Errno::EEXIST));
    }
}

#[cfg(test)]
mod dax_disk_tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn apply_dirty_disk_file_refuses_non_regular_and_partial_without_mutating_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let unit = cladefs_core::dax::map_unit();
        let disk_size = 4 * unit;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cell_dir = dir.path().join("cell");
        let open_cell =
            rt.block_on(cladefs_core::open_cell::OpenCell::create(&cell_dir, disk_size)).unwrap();
        let dev = storage_device::DeviceHolder::new(
            cladefs_fs::OpenCellDevice::new(Arc::new(open_cell), None).unwrap(),
        );
        let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        blocks.resize(disk_size).unwrap();
        let initial = vec![0x42u8; unit as usize];
        blocks.write(0, &initial).unwrap();
        blocks.flush().unwrap();

        // 1. Non-regular fd (/dev/zero) must be refused with EINVAL without mutating `blocks`.
        // outside the simulation: unit test verifying untrusted non-regular fd refusal.
        let dev_zero = std::fs::File::open("/dev/zero").unwrap();
        assert_eq!(
            apply_dirty_disk_file(&blocks, OwnedFd::from(dev_zero), 1, unit, disk_size),
            Err(Errno::EINVAL)
        );

        // 2. Truncated file (exact size mismatch) must be refused with EINVAL.
        let mut trunc = tempfile::tempfile().unwrap();
        trunc.write_all(&0u64.to_le_bytes()).unwrap();
        assert_eq!(
            apply_dirty_disk_file(&blocks, OwnedFd::from(trunc), 1, unit, disk_size),
            Err(Errno::EINVAL)
        );

        // 3. Valid record 0 followed by unaligned record 1 must fail with EINVAL and leave record
        //    0 unapplied in `blocks` (no partial staged mutation).
        let mut bad = tempfile::tempfile().unwrap();
        bad.write_all(&0u64.to_le_bytes()).unwrap();
        bad.write_all(&vec![0x99u8; unit as usize]).unwrap();
        bad.write_all(&123u64.to_le_bytes()).unwrap();
        bad.write_all(&vec![0x77u8; unit as usize]).unwrap();
        bad.flush().unwrap();
        assert_eq!(
            apply_dirty_disk_file(&blocks, OwnedFd::from(bad), 2, unit, disk_size),
            Err(Errno::EINVAL)
        );

        let mut readback = vec![0u8; unit as usize];
        assert_eq!(blocks.read(0, &mut readback).unwrap(), unit as usize);
        assert_eq!(readback, initial, "malformed dirty disk file mutated blocks");
    }

    /// Board 16127: once the VMM returns `units > 0`, any failure in `finish_dirty_disk_transfer`
    /// (including `EINVAL` from missing fd, out-of-range units, truncated/malformed file, or
    /// unreadable fd) must abort staged writes and mark `disk.failed = true` so retries cannot
    /// silently succeed after the VMM already cleared its dirty bits.
    #[test]
    fn finish_dirty_disk_transfer_marks_disk_failed_on_any_error_after_units_sent() {
        let dir = tempfile::tempdir().unwrap();
        let unit = cladefs_core::dax::map_unit();
        let disk_size = 4 * unit;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let open_cell = rt
            .block_on(cladefs_core::open_cell::OpenCell::create(
                &dir.path().join("cell"),
                disk_size,
            ))
            .unwrap();
        let dev = storage_device::DeviceHolder::new(
            cladefs_fs::OpenCellDevice::new(Arc::new(open_cell), None).unwrap(),
        );
        let blocks = block_device::BlockDevice::open(dev, Default::default()).unwrap();
        blocks.resize(disk_size).unwrap();
        blocks.flush().unwrap();

        // 0 units is a no-op and leaves `failed == false`.
        let mut failed = false;
        assert_eq!(
            finish_dirty_disk_transfer(&blocks, &mut failed, disk_size, unit, 0, None),
            Ok(())
        );
        assert!(!failed);

        // Missing fd with units > 0 -> EINVAL and failed == true.
        let mut failed = false;
        assert_eq!(
            finish_dirty_disk_transfer(&blocks, &mut failed, disk_size, unit, 1, None),
            Err(Errno::EINVAL)
        );
        assert!(failed, "missing transfer fd must poison disk.failed");

        // Excess unit count -> EINVAL and failed == true.
        let mut failed = false;
        let dummy = tempfile::tempfile().unwrap();
        assert_eq!(
            finish_dirty_disk_transfer(
                &blocks,
                &mut failed,
                disk_size,
                unit,
                5,
                Some(OwnedFd::from(dummy)),
            ),
            Err(Errno::EINVAL)
        );
        assert!(failed, "excess unit count must poison disk.failed");

        // Truncated transfer file -> EINVAL and failed == true (and aborts staged writes).
        let mut failed = false;
        let mut trunc = tempfile::tempfile().unwrap();
        trunc.write_all(&0u64.to_le_bytes()).unwrap();
        blocks.write(0, &vec![0xAAu8; unit as usize]).unwrap();
        assert_eq!(
            finish_dirty_disk_transfer(
                &blocks,
                &mut failed,
                disk_size,
                unit,
                1,
                Some(OwnedFd::from(trunc)),
            ),
            Err(Errno::EINVAL)
        );
        assert!(failed, "truncated transfer file (EINVAL) must poison disk.failed");
        let mut check = vec![0xFFu8; unit as usize];
        blocks.read(0, &mut check).unwrap();
        assert!(check.iter().all(|&b| b == 0), "staged writes must be aborted on transfer failure");

        // Write-only fd (EBADF on Pass 1 read) -> EIO and failed == true.
        let wo_path = dir.path().join("write-only");
        {
            let mut f = std::fs::File::create(&wo_path).unwrap();
            f.write_all(&0u64.to_le_bytes()).unwrap();
            f.write_all(&vec![0x55u8; unit as usize]).unwrap();
        }
        let wo_fd = std::fs::OpenOptions::new().write(true).open(&wo_path).unwrap();
        let mut failed = false;
        assert_eq!(
            finish_dirty_disk_transfer(
                &blocks,
                &mut failed,
                disk_size,
                unit,
                1,
                Some(OwnedFd::from(wo_fd)),
            ),
            Err(Errno::EIO)
        );
        assert!(failed, "Pass 1 read error must return EIO and poison disk.failed");

        // Valid transfer succeeds and leaves `failed == false`.
        let mut ok_file = tempfile::tempfile().unwrap();
        ok_file.write_all(&0u64.to_le_bytes()).unwrap();
        ok_file.write_all(&vec![0x7Eu8; unit as usize]).unwrap();
        ok_file.flush().unwrap();
        let mut failed = false;
        assert_eq!(
            finish_dirty_disk_transfer(
                &blocks,
                &mut failed,
                disk_size,
                unit,
                1,
                Some(OwnedFd::from(ok_file)),
            ),
            Ok(())
        );
        assert!(!failed);
        blocks.read(0, &mut check).unwrap();
        assert!(check.iter().all(|&b| b == 0x7E));
    }
}
