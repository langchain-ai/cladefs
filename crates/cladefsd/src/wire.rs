// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The extent daemon's asynchronous transport and the protocol it shares with VM processes.

#[cfg(not(madsim))]
use cladefs_wire::scm;
pub use cladefs_wire::wire::*;
use std::io;
#[cfg(not(madsim))]
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(not(madsim))]
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use zerocopy::IntoBytes;

/// cladefs: a VM process's connection in memory, under madsim (doc-24).
#[cfg(madsim)]
mod memory;

/// cladefs: a VM process's connection, as the daemon serves it: a Unix stream; under madsim, which
/// has no Unix sockets, an end of a connection in memory, a simulated guest's at the other
/// ([`memory::Stream::pair`], doc-24's boundary).
#[cfg(not(madsim))]
pub type Stream = UnixStream;
#[cfg(madsim)]
pub use memory::Stream;

/// cladefs: the socket the daemon's async sender and receiver use, the one place they differ
/// under madsim: a [`Stream`] on the runtime's reactor, sending with `sendmsg` and reading with
/// `recvmsg`; or the connection in memory, its calls those of [`memory::Stream`] (doc-24).
pub struct Socket {
    #[cfg(not(madsim))]
    fd: tokio::io::unix::AsyncFd<UnixStream>,
    #[cfg(madsim)]
    stream: memory::Stream,
}

/// cladefs: that a [`Socket`] takes more, until cleared: the reactor's readiness, or, in memory,
/// always, as it takes all it is sent.
pub struct Writable<'a> {
    #[cfg(not(madsim))]
    ready: tokio::io::unix::AsyncFdReadyGuard<'a, UnixStream>,
    #[cfg(madsim)]
    socket: std::marker::PhantomData<&'a Socket>,
}

impl Writable<'_> {
    /// It took what it could: to be waited for again.
    pub fn clear_ready(&mut self) {
        #[cfg(not(madsim))]
        self.ready.clear_ready();
    }
}

impl Socket {
    /// `stream`, the caller's, non-blocking, to write.
    fn writing(stream: Stream) -> io::Result<Self> {
        #[cfg(not(madsim))]
        {
            no_sigpipe(&stream)?;
            // SAFETY: `stream` is moved into `AsyncFd` and owns the socket descriptor, so it stays
            // valid and open until `AsyncFd` drops and deregisters it before closing `stream`.
            let fd = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    stream,
                    tokio::io::Interest::WRITABLE,
                )?
            };
            return Ok(Self { fd });
        }
        #[cfg(madsim)]
        return Ok(Self { stream });
    }

    /// `stream`, made non-blocking, to read.
    fn reading(stream: Stream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        #[cfg(not(madsim))]
        {
            // SAFETY: `stream` is moved into `AsyncFd` and owns the socket descriptor, so it stays
            // valid and open until `AsyncFd` drops and deregisters it before closing `stream`.
            let fd = unsafe { tokio::io::unix::AsyncFd::register(stream)? };
            return Ok(Self { fd });
        }
        #[cfg(madsim)]
        return Ok(Self { stream });
    }

    /// Once it takes more bytes.
    async fn writable(&self) -> io::Result<Writable<'_>> {
        #[cfg(not(madsim))]
        return Ok(Writable { ready: self.fd.writable().await? });
        #[cfg(madsim)]
        return Ok(Writable { socket: std::marker::PhantomData });
    }

    /// Sends what of `parts`, in order, one write does, with `fds`: how many bytes it sent.
    fn send_parts(&self, parts: &[&[u8]], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
        #[cfg(not(madsim))]
        return scm::send(self.fd.get_ref(), parts, fds, false);
        #[cfg(madsim)]
        return self.stream.send_parts(parts, fds);
    }

    /// Reads what of `bytes` it has, once it has any: with the descriptors that came with them,
    /// if `with_fds`.
    async fn read(&self, bytes: &mut [u8], with_fds: bool) -> io::Result<(usize, Vec<OwnedFd>)> {
        #[cfg(not(madsim))]
        loop {
            let mut ready = self.fd.readable().await?;
            let read = ready.try_io(|stream| match with_fds {
                true => scm::recv(stream.get_ref(), bytes, false),
                false => (&*stream.get_ref()).read(bytes).map(|read| (read, Vec::new())),
            });
            match read {
                Ok(read) => return read,
                // Not ready after all: waited for again.
                Err(_) => continue,
            }
        }
        #[cfg(madsim)]
        return self.stream.read(bytes, with_fds).await;
    }

    /// Shuts the connection down both ways.
    fn shutdown(&self) -> io::Result<()> {
        #[cfg(not(madsim))]
        return self.fd.get_ref().shutdown(std::net::Shutdown::Both);
        #[cfg(madsim)]
        return self.stream.shutdown(std::net::Shutdown::Both);
    }

    /// Whether the other end hung up.
    fn hung_up(&self) -> bool {
        #[cfg(not(madsim))]
        return hung_up(self.fd.get_ref().as_fd());
        #[cfg(madsim)]
        return self.stream.hung_up();
    }
}

/// cladefs: the sending half of one of the daemon's connections, which any thread sends whole
/// messages through, in order, none waiting for the VM process to take them (TASK-79.9): the
/// kernel sends its stage operations with its locks held, and a VM process that stops reading
/// would hold them for good. What the socket has no room for waits in a queue, which a task on the
/// runtime it was made on writes as the socket takes it; what is sent meanwhile queues behind.
pub struct AsyncSender {
    stream: Socket,
    queue: Mutex<Queue>,
    /// How many bytes the queue holds, which the socket has not taken (TASK-79.16).
    queued: std::sync::atomic::AtomicU64,
    /// cladefs: where those bytes are counted too, if anywhere: the room its tenant's connections
    /// share (TASK-149.35).
    counted: Option<std::sync::Arc<crate::in_flight::InFlight>>,
    runtime: tokio::runtime::Handle,
}

/// What an [`AsyncSender`]'s socket has not taken yet.
#[derive(Default)]
struct Queue {
    /// The messages, and their descriptors, which they carry with their first bytes.
    messages: std::collections::VecDeque<(Queued, Vec<OwnedFd>)>,
    /// Whether a task writes them.
    draining: bool,
    /// Why the socket takes no more, once it doesn't.
    failed: Option<io::ErrorKind>,
    /// cladefs: when the socket last took any of them, or, if it took none since, the first came:
    /// how long the VM process has read none of what waits for it ([`AsyncSender::stalled`]).
    moved: Option<std::time::Instant>,
}

/// A message, as much of it as the socket has not taken.
struct Queued {
    enqueued: std::time::Instant,
    /// Minimum-rate transfer allowance covering all bytes queued ahead of this message plus this
    /// message itself when it was enqueued (board 17162), so pipelined readers draining at >=
    /// `MIN_RATE` are not evicted while slow-drip readers time out even across queued messages.
    allowance: std::time::Duration,
    header: [u8; size_of::<Header>()],
    payload: Vec<u8>,
    /// How many of its bytes, its header's then its payload's, were sent.
    sent: usize,
}

impl Queued {
    /// How many of its bytes are not sent.
    fn left(&self) -> u64 {
        (self.header.len() + self.payload.len() - self.sent) as u64
    }

    /// What of its header, and of its payload, is not sent.
    fn unsent(&self) -> (&[u8], &[u8]) {
        match self.sent.checked_sub(self.header.len()) {
            None => (&self.header[self.sent..], &self.payload[..]),
            Some(at) => (&[][..], &self.payload[at..]),
        }
    }
}

impl AsyncSender {
    /// Sends through `stream`, which the caller made non-blocking, on the runtime it is made on.
    /// cladefs: and a simulated guest's (`super::guest`).
    #[cfg(any(test, madsim))]
    pub fn new(stream: Stream) -> io::Result<Self> {
        Self::made(stream, None)
    }

    /// cladefs: sends through `stream` as [`AsyncSender::new`] does, the bytes it queues counted in
    /// `counted` too, as long as they are queued (TASK-149.35).
    pub fn counting(
        stream: Stream,
        counted: std::sync::Arc<crate::in_flight::InFlight>,
    ) -> io::Result<Self> {
        Self::made(stream, Some(counted))
    }

    fn made(
        stream: Stream,
        counted: Option<std::sync::Arc<crate::in_flight::InFlight>>,
    ) -> io::Result<Self> {
        let stream = Socket::writing(stream)?;
        let runtime = tokio::runtime::Handle::current();
        let queued = Default::default();
        Ok(Self { stream, queue: Mutex::default(), queued, counted, runtime })
    }

    /// cladefs: `bytes` more queued.
    fn queue_more(&self, bytes: u64) {
        self.queued.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        if let Some(counted) = &self.counted {
            counted.add(bytes);
        }
    }

    /// cladefs: `bytes` fewer queued: all of them, without `bytes`.
    fn queue_less(&self, bytes: Option<u64>) {
        use std::sync::atomic::Ordering::Relaxed;
        let bytes = match bytes {
            Some(bytes) => {
                self.queued.fetch_sub(bytes, Relaxed);
                bytes
            }
            None => self.queued.swap(0, Relaxed),
        };
        if let Some(counted) = &self.counted {
            counted.sub(bytes);
        }
    }

    /// How many bytes of what was sent through it its socket has not taken yet.
    pub fn queued(&self) -> u64 {
        self.queued.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the other end hung up, as a VM process that went does, though the receiving end
    /// may not have read so yet.
    pub fn peer_gone(&self) -> bool {
        self.stream.hung_up()
    }

    /// Sends `header`, with `payload` as its payload, and `fds`, at most [`MAX_FDS`], after what
    /// was sent before: at once, what the socket takes, and the rest as it takes it. Fails once
    /// the socket failed, as the other end gone.
    pub fn send(
        self: &std::sync::Arc<Self>,
        header: Header,
        payload: Vec<u8>,
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<()> {
        self.queue(header, payload, fds)
    }

    /// cladefs: sends `messages` as [`AsyncSender::send`] would one after another, but at once, in
    /// as few writes as the socket takes: the operations of one change to a window (TASK-91.16,
    /// board 11673). `messages` is called with the sender's queue locked, so that what it makes,
    /// such as the IDs it gives, is in the order it is sent in.
    pub fn send_all(
        self: &std::sync::Arc<Self>,
        messages: impl FnOnce() -> Vec<(Header, Vec<u8>)>,
    ) -> io::Result<()> {
        let mut queue = self.queue.lock().unwrap();
        for (header, payload) in messages() {
            self.push(&mut queue, header, payload, Vec::new())?;
        }
        self.flush(&mut queue)
    }

    /// Sends `header`, `payload` and `fds`, as [`AsyncSender::send`] does.
    fn queue(
        self: &std::sync::Arc<Self>,
        header: Header,
        payload: Vec<u8>,
        fds: &[BorrowedFd<'_>],
    ) -> io::Result<()> {
        assert!(fds.len() <= MAX_FDS, "too many descriptors for a message");
        // The descriptors are the queue's until it sends them, with the message's first bytes.
        let fds = fds.iter().map(|fd| fd.try_clone_to_owned()).collect::<io::Result<_>>()?;
        let mut queue = self.queue.lock().unwrap();
        self.push(&mut queue, header, payload, fds)?;
        self.flush(&mut queue)
    }

    /// Puts `header`, `payload` and `fds` at the end of `queue`; fails once the socket failed.
    fn push(
        &self,
        queue: &mut Queue,
        mut header: Header,
        payload: Vec<u8>,
        fds: Vec<OwnedFd>,
    ) -> io::Result<()> {
        header.len = payload.len() as u64;
        header.fds = fds.len() as u32;
        let header = header.as_bytes().try_into().unwrap();
        let bytes_ahead = self.queued();
        let total_for_msg = bytes_ahead
            .saturating_add(size_of::<Header>() as u64)
            .saturating_add(payload.len() as u64);
        let message = Queued {
            enqueued: std::time::Instant::now(),
            allowance: transfer_time(total_for_msg),
            header,
            payload,
            sent: 0,
        };
        if let Some(failed) = queue.failed {
            return Err(failed.into());
        }
        self.queue_more(message.left());
        if queue.messages.is_empty() {
            queue.moved = Some(message.enqueued);
        }
        queue.messages.push_back((message, fds));
        Ok(())
    }

    /// Time without progress, or the oldest queued message's age beyond its
    /// transfer allowance, whichever is longer. The watchdog adds its idle grace.
    pub fn stalled(&self, now: std::time::Instant) -> std::time::Duration {
        let queue = self.queue.lock().unwrap();
        let Some((first, _)) = queue.messages.front() else {
            return std::time::Duration::ZERO;
        };
        let age = now.saturating_duration_since(first.enqueued);
        let idle = now.saturating_duration_since(queue.moved.unwrap_or(first.enqueued));
        idle.max(age.saturating_sub(first.allowance))
    }

    /// Writes what `queue` holds, unless the task draining it does: fails once the socket failed.
    fn flush(self: &std::sync::Arc<Self>, queue: &mut Queue) -> io::Result<()> {
        if !queue.draining && queue.failed.is_none() {
            self.write_queued(queue);
        }
        queue.failed.map_or(Ok(()), |failed| Err(failed.into()))
    }

    /// Writes what of the messages in `queue` the socket takes now, and has a task write the rest
    /// as it takes it; or, the socket failed, fails the queue, which the sends say from now on, as
    /// a VM process gone makes them fail.
    fn write_queued(self: &std::sync::Arc<Self>, queue: &mut Queue) {
        match self.send_queued(queue) {
            Ok(true) => {}
            Ok(false) => {
                queue.draining = true;
                self.runtime.spawn(self.clone().drain());
            }
            Err(err) => {
                queue.failed = Some(err.kind());
                queue.messages.clear();
                self.queue_less(None);
            }
        }
    }

    /// Sends what of the messages in `queue` the socket takes, many in each write: whether it took
    /// them all. A message's descriptors go with its first bytes, which begin a write.
    fn send_queued(&self, queue: &mut Queue) -> io::Result<bool> {
        /// The most messages a write sends: their headers and payloads, each an `iovec`.
        const MOST: usize = 64;
        while !queue.messages.is_empty() {
            let fds: Vec<BorrowedFd<'_>> = match queue.messages.front() {
                Some((message, fds)) if message.sent == 0 => fds.iter().map(AsFd::as_fd).collect(),
                _ => Vec::new(),
            };
            let mut parts: Vec<&[u8]> = Vec::with_capacity(2 * MOST);
            for (at, (message, more_fds)) in queue.messages.iter().take(MOST).enumerate() {
                // Another message's descriptors begin a write of their own.
                if at > 0 && !more_fds.is_empty() {
                    break;
                }
                let (header, payload) = message.unsent();
                parts.extend([header, payload]);
            }
            let sent = match self.stream.send_parts(&parts, &fds) {
                Ok(sent) => sent,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(err),
            };
            drop(parts);
            drop(fds);
            self.queue_less(Some(sent as u64));
            queue.moved = Some(std::time::Instant::now());
            let mut left = sent;
            while left > 0 {
                let (message, _) = queue.messages.front_mut().expect("bytes sent of a message");
                let taken = (message.left() as usize).min(left);
                message.sent += taken;
                left -= taken;
                if message.left() == 0 {
                    queue.messages.pop_front();
                }
            }
        }
        Ok(true)
    }

    /// Writes the messages queued as the socket takes them, until none is left, or it fails.
    async fn drain(self: std::sync::Arc<Self>) {
        loop {
            let mut ready = match self.stream.writable().await {
                Ok(ready) => ready,
                Err(err) => return self.fail(err),
            };
            let mut queue = self.queue.lock().unwrap();
            match self.send_queued(&mut queue) {
                Ok(true) => {
                    queue.draining = false;
                    return;
                }
                Ok(false) => {}
                Err(err) => {
                    drop(queue);
                    return self.fail(err);
                }
            }
            ready.clear_ready();
        }
    }

    /// The socket failed with `err`: what is queued goes, and nothing is sent from now on.
    fn fail(&self, err: io::Error) {
        log::warn!("cladefsd: sending to a VM process: {err}");
        let mut queue = self.queue.lock().unwrap();
        queue.failed = Some(err.kind());
        queue.draining = false;
        let dropped = std::mem::take(&mut queue.messages);
        self.queue_less(None);
        drop(queue);
        drop(dropped);
    }

    /// Shuts the connection down, which ends its receiver's messages: a failure logged, but for
    /// the connection's being gone already (`ENOTCONN`).
    pub fn shutdown(&self) {
        if let Err(err) = self.stream.shutdown()
            && err.kind() != io::ErrorKind::NotConnected
        {
            log::warn!("cladefsd: shutting a VM process's connection down: {err}");
        }
    }
}

/// cladefs: what it has queued, gone with it, is held no more where it was counted (TASK-149.35).
impl Drop for AsyncSender {
    fn drop(&mut self) {
        self.queue_less(None);
    }
}

/// Best-effort, non-blocking write of one small header + payload frame onto `stream` before
/// closing it (used for [`REFUSED`] notices on rejected connections so hostile or stalled peers
/// never block the accept loop; board 13873, review 487 #3075).
pub fn try_send_frame(stream: &Stream, mut header: Header, payload: &[u8]) {
    header.len = payload.len() as u64;
    header.fds = 0;
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    #[cfg(not(madsim))]
    if no_sigpipe(stream).is_err() {
        return;
    }
    let header_bytes = header.as_bytes();
    let parts: &[&[u8]] =
        if payload.is_empty() { &[header_bytes] } else { &[header_bytes, payload] };
    #[cfg(not(madsim))]
    // Final nonblocking notification. Disconnect also signals loss.
    let _ = scm::send(stream, parts, &[], true);
    #[cfg(madsim)]
    // The simulated stream's, as best effort as the socket's above: its peer gone is said by the
    // disconnect, not by this notice's error.
    let _ = stream.send_parts(parts, &[]);
}

/// cladefs: the receiving half of one of the daemon's connections, on a runtime, which receives
/// every connection's messages on a few threads rather than a thread each (TASK-34): its socket
/// non-blocking, read as it is ready.
pub struct AsyncReceiver(Socket);

impl AsyncReceiver {
    /// Receives from `stream`, which it makes non-blocking, as the runtime it is made on is ready
    /// to.
    pub fn new(stream: Stream) -> io::Result<Self> {
        Ok(Self(Socket::reading(stream)?))
    }

    /// The next message, or `None` once the other end has closed the connection, as
    /// [`Receiver::receive`] gives it, a payload of [`MAX_PAYLOAD`] at most: if `admit`, given its
    /// header, admits it, before its payload is read (TASK-79.16), with what admitting it gave, as
    /// what the daemon holds for it counted: which, its payload never read whole, is dropped
    /// with it (TASK-548). Time out both idle and slow payloads (boards 8459, 17162).
    pub async fn receive<A, F: std::future::Future<Output = io::Result<A>>>(
        &mut self,
        admit: impl FnOnce(&Header) -> F,
    ) -> io::Result<Option<(Message, A)>> {
        let mut header = Header::default();
        let mut fds = Vec::new();
        {
            let bytes = header.as_mut_bytes();
            let mut at = 0;
            while at < bytes.len() {
                // The descriptors come with the message's first bytes.
                let (received, mut more) = self.read(&mut bytes[at..], at == 0).await?;
                if received == 0 {
                    if at == 0 {
                        return Ok(None);
                    }
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                fds.append(&mut more);
                at += received;
            }
        }
        // Cover the largest valid protocol payload (`MAX_PAYLOAD + MAX_ROOT + REQUEST_BYTES`,
        // matching `codec::most_payload`; board 15133) before `admit` enforces per-kind limits.
        const MAX_FRAME_PAYLOAD: u64 =
            MAX_PAYLOAD + cladefs_core::protocol::MAX_ROOT as u64 + REQUEST_BYTES as u64;
        if header.len > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a message too large"));
        }
        let admitted = admit(&header).await?;
        let deadline = tokio::time::Instant::now() + STALL + transfer_time(header.len);
        let mut payload = vec![0; header.len as usize];
        let mut at = 0;
        while at < payload.len() {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                let what =
                    format!("payload deadline reached, {at} of {} bytes received", payload.len());
                return Err(io::Error::new(io::ErrorKind::TimedOut, what));
            }
            let Ok(read) =
                tokio::time::timeout(left.min(STALL), self.read(&mut payload[at..], false)).await
            else {
                let what =
                    format!("payload deadline reached, {at} of {} bytes received", payload.len());
                return Err(io::Error::new(io::ErrorKind::TimedOut, what));
            };
            match read? {
                (0, _) => return Err(io::ErrorKind::UnexpectedEof.into()),
                (received, _) => at += received,
            }
        }
        Ok(Some((Message { header, payload, fds }, admitted)))
    }

    /// Reads what of `bytes` the socket has, once it has any: with the descriptors that came with
    /// them, if `with_fds`.
    async fn read(&self, bytes: &mut [u8], with_fds: bool) -> io::Result<(usize, Vec<OwnedFd>)> {
        self.0.read(bytes, with_fds).await
    }
}
