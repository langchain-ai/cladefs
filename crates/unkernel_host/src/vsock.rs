// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host side of `kwvsock` (`net/vmw_vsock/kwvsock.c`): packet pipe + virtio-vsock
//! stream state machine with credit flow control and `poll`-ready [`VsockStream`].

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::wasi::RamSlice;
use std::collections::{HashMap, VecDeque};
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const IRQ_VSOCK: u32 = 6;
pub const VSOCK_HOST_CID: u64 = 2;
pub const VSOCK_GUEST_CID: u64 = 3;
pub const VSOCK_HEADER_SIZE: usize = 44;

pub const VSOCK_TYPE_STREAM: u16 = 1;
pub const VSOCK_OP_REQUEST: u16 = 1;
pub const VSOCK_OP_RESPONSE: u16 = 2;
pub const VSOCK_OP_RST: u16 = 3;
pub const VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VSOCK_OP_RW: u16 = 5;
pub const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VSOCK_OP_CREDIT_REQUEST: u16 = 7;

pub const VSOCK_SHUTDOWN_RCV: u32 = 1;
pub const VSOCK_SHUTDOWN_SEND: u32 = 2;

const ERR_ENODEV: i32 = -19;
const ERR_EINVAL: i32 = -22;
const FIRST_HOST_PORT: u32 = 49152;
pub const DEFAULT_BUF_ALLOC: u32 = 256 << 10;
const MIN_BUF_ALLOC: u32 = 64 << 10;
pub const MAX_BUF_ALLOC: u32 = 2 << 20;
const DEFAULT_MAX_PAYLOAD: usize = 64 << 10;
/// Maximum payload accepted from the guest (`VIRTIO_VSOCK_MAX_PKT_BUF_SIZE` / `kwvsock`'s
/// `tx_bounce`), independent of the guest's receive buffer size (`rx_max`).
const MAX_GUEST_TX_PAYLOAD: usize = DEFAULT_MAX_PAYLOAD;
const MAX_TO_GUEST_PACKETS: usize = 1024;
const MAX_TO_GUEST_BYTES: usize = 4 << 20;
/// Headroom inside `to_guest` reserved for established-connection lifecycle packets
/// (`CREDIT_UPDATE`, `SHUTDOWN`, `RST`) so unsolicited control floods or unread TX bursts cannot
/// drop them (board 17163, review 1094).
const CONTROL_RESERVE_PACKETS: usize = 64;
const CONTROL_RESERVE_BYTES: usize = CONTROL_RESERVE_PACKETS * VSOCK_HEADER_SIZE;
const DATA_TO_GUEST_PACKETS: usize = MAX_TO_GUEST_PACKETS - CONTROL_RESERVE_PACKETS;
const DATA_TO_GUEST_BYTES: usize = MAX_TO_GUEST_BYTES - CONTROL_RESERVE_BYTES;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(8);
const CREDIT_RETRY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockHeader {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub sock_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHeader {
    pub fn decode(pkt: &[u8]) -> Option<Self> {
        if pkt.len() < VSOCK_HEADER_SIZE {
            return None;
        }
        Some(Self {
            // Invalid fields reject the entire vsock header.
            src_cid: u64::from_le_bytes(pkt.get(0..8)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            dst_cid: u64::from_le_bytes(pkt.get(8..16)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            src_port: u32::from_le_bytes(pkt.get(16..20)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            dst_port: u32::from_le_bytes(pkt.get(20..24)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            len: u32::from_le_bytes(pkt.get(24..28)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            sock_type: u16::from_le_bytes(pkt.get(28..30)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            op: u16::from_le_bytes(pkt.get(30..32)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            flags: u32::from_le_bytes(pkt.get(32..36)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            buf_alloc: u32::from_le_bytes(pkt.get(36..40)?.try_into().ok()?),
            // Invalid fields reject the entire vsock header.
            fwd_cnt: u32::from_le_bytes(pkt.get(40..44)?.try_into().ok()?),
        })
    }

    pub fn encode_header(self, payload_len: u32) -> [u8; VSOCK_HEADER_SIZE] {
        let mut hdr = [0u8; VSOCK_HEADER_SIZE];
        let mut write = |range: std::ops::Range<usize>, bytes: &[u8]| {
            if let Some(slot) = hdr.get_mut(range) {
                slot.copy_from_slice(bytes);
            }
        };
        write(0..8, &self.src_cid.to_le_bytes());
        write(8..16, &self.dst_cid.to_le_bytes());
        write(16..20, &self.src_port.to_le_bytes());
        write(20..24, &self.dst_port.to_le_bytes());
        write(24..28, &payload_len.to_le_bytes());
        write(28..30, &self.sock_type.to_le_bytes());
        write(30..32, &self.op.to_le_bytes());
        write(32..36, &self.flags.to_le_bytes());
        write(36..40, &self.buf_alloc.to_le_bytes());
        write(40..44, &self.fwd_cnt.to_le_bytes());
        hdr
    }

    pub fn encode_packet(self, payload: &[u8]) -> Vec<u8> {
        let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let mut pkt = Vec::with_capacity(VSOCK_HEADER_SIZE.saturating_add(payload.len()));
        pkt.extend_from_slice(&self.encode_header(len_u32));
        pkt.extend_from_slice(payload);
        pkt
    }
}

/// Callback used by [`VsockStream`] to notify the VM thread of new TX bytes,
/// consumed RX credit, shutdown, or reset.
pub type VsockNotifyFn = Arc<dyn Fn(VsockAction) + Send + Sync>;

#[derive(Debug)]
pub enum VsockAction {
    WakeTx { local_port: u32, remote_port: u32 },
    Consumed { local_port: u32, remote_port: u32, bytes: u32 },
    ShutdownWrite { local_port: u32, remote_port: u32 },
    Close { local_port: u32, remote_port: u32 },
    Reset { local_port: u32, remote_port: u32 },
}

struct RxState {
    buf: VecDeque<u8>,
    /// Leading bytes pushed back by [`VsockStream::unread_prefix`] whose receive credit was
    /// already reported when they were first read (board 17183).
    uncredited_prefix: usize,
    eof: bool,
    err: Option<io::ErrorKind>,
    #[cfg(target_os = "linux")]
    eventfd: Option<OwnedFd>,
}

impl RxState {
    fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            uncredited_prefix: 0,
            eof: false,
            err: None,
            #[cfg(target_os = "linux")]
            eventfd: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn ensure_eventfd(&mut self) -> Option<RawFd> {
        if self.eventfd.is_none() {
            let init = u32::from(self.is_ready());
            self.eventfd = new_eventfd(init);
        }
        self.eventfd.as_ref().map(AsRawFd::as_raw_fd)
    }

    #[cfg(target_os = "linux")]
    fn is_ready(&self) -> bool {
        !self.buf.is_empty() || self.eof || self.err.is_some()
    }

    fn sync_eventfd(&self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.eventfd {
            if self.is_ready() {
                signal_eventfd(fd.as_raw_fd());
            } else {
                drain_eventfd(fd.as_raw_fd());
            }
        }
    }
}

struct TxState {
    buf: VecDeque<u8>,
    cap: usize,
    shut_write: bool,
    err: Option<io::ErrorKind>,
    #[cfg(target_os = "linux")]
    eventfd: Option<OwnedFd>,
}

impl TxState {
    fn new(cap: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            cap,
            shut_write: false,
            err: None,
            #[cfg(target_os = "linux")]
            eventfd: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn ensure_eventfd(&mut self) -> Option<RawFd> {
        if self.eventfd.is_none() {
            let init = u32::from(self.is_writable());
            self.eventfd = new_eventfd(init);
        }
        self.eventfd.as_ref().map(AsRawFd::as_raw_fd)
    }

    #[cfg(target_os = "linux")]
    fn is_writable(&self) -> bool {
        self.err.is_some() || self.shut_write || self.buf.len() < self.cap
    }

    fn sync_eventfd(&self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.eventfd {
            if self.is_writable() {
                signal_eventfd(fd.as_raw_fd());
            } else {
                drain_eventfd(fd.as_raw_fd());
            }
        }
    }
}

fn deque_drain_into(buf: &mut VecDeque<u8>, out: &mut [u8]) -> usize {
    let n = out.len().min(buf.len());
    if n == 0 {
        return 0;
    }
    let (front, back) = buf.as_slices();
    let first = n.min(front.len());
    if let (Some(dst), Some(src)) = (out.get_mut(..first), front.get(..first)) {
        dst.copy_from_slice(src);
    }
    if first < n {
        let rest = n.saturating_sub(first);
        if let (Some(dst), Some(src)) = (out.get_mut(first..n), back.get(..rest)) {
            dst.copy_from_slice(src);
        }
    }
    buf.drain(..n);
    n
}

fn drain_rx(rx: &mut RxState, out: &mut [u8]) -> (usize, u32) {
    let n = deque_drain_into(&mut rx.buf, out);
    let already_credited = n.min(rx.uncredited_prefix);
    rx.uncredited_prefix = rx.uncredited_prefix.saturating_sub(already_credited);
    let newly_consumed = n.saturating_sub(already_credited);
    rx.sync_eventfd();
    (n, u32::try_from(newly_consumed).unwrap_or(u32::MAX))
}

pub(crate) struct StreamShared {
    rx: Mutex<RxState>,
    rx_cv: Condvar,
    tx: Mutex<TxState>,
    tx_cv: Condvar,
}

impl StreamShared {
    fn new(buf_size: usize) -> Arc<Self> {
        Arc::new(Self {
            rx: Mutex::new(RxState::new()),
            rx_cv: Condvar::new(),
            tx: Mutex::new(TxState::new(buf_size)),
            tx_cv: Condvar::new(),
        })
    }

    fn push_rx(&self, data: &[u8]) {
        let mut rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        rx.buf.extend(data);
        rx.sync_eventfd();
        self.rx_cv.notify_all();
    }

    fn set_rx_eof(&self) {
        let mut rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        rx.eof = true;
        rx.sync_eventfd();
        self.rx_cv.notify_all();
    }

    fn set_error(&self, kind: io::ErrorKind) {
        {
            let mut rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
            if rx.err.is_none() {
                rx.err = Some(kind);
            }
            rx.sync_eventfd();
            self.rx_cv.notify_all();
        }
        {
            let mut tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            if tx.err.is_none() {
                tx.err = Some(kind);
            }
            tx.sync_eventfd();
            self.tx_cv.notify_all();
        }
    }

    fn set_tx_error(&self, kind: io::ErrorKind) {
        let mut tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        if tx.err.is_none() {
            tx.err = Some(kind);
        }
        tx.sync_eventfd();
        self.tx_cv.notify_all();
    }

    fn take_tx_packet(
        &self,
        max: usize,
        encode_hdr: impl FnOnce(usize) -> [u8; VSOCK_HEADER_SIZE],
    ) -> Option<(Vec<u8>, usize)> {
        let mut tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let n = max.min(tx.buf.len());
        if n == 0 {
            return None;
        }
        let total = VSOCK_HEADER_SIZE.checked_add(n)?;
        let mut pkt = vec![0u8; total];
        let hdr = encode_hdr(n);
        if let Some((hdr_dst, body_dst)) = pkt.split_at_mut_checked(VSOCK_HEADER_SIZE) {
            hdr_dst.copy_from_slice(&hdr);
            deque_drain_into(&mut tx.buf, body_dst);
        }
        tx.sync_eventfd();
        self.tx_cv.notify_all();
        Some((pkt, n))
    }

    fn tx_is_empty(&self) -> bool {
        self.tx.lock().unwrap_or_else(|e| e.into_inner()).buf.is_empty()
    }
}

/// Host-side bidirectional stream over `AF_VSOCK` to a guest listener.
///
/// Supports both blocking `Read`/`Write` and non-blocking `try_read`/`try_write`
/// with Linux `eventfd` poll descriptors (`rx_poll_fd` / `tx_poll_fd`) so callers
/// like `cladefsd::export` can multiplex TCP/mTLS sockets and guest vsock streams
/// directly inside `libc::poll` without any intermediate Unix bridge socket.
pub struct VsockStream {
    local_port: u32,
    remote_port: u32,
    shared: Arc<StreamShared>,
    notify: VsockNotifyFn,
    closed: bool,
}

impl VsockStream {
    pub fn local_port(&self) -> u32 {
        self.local_port
    }

    pub fn remote_port(&self) -> u32 {
        self.remote_port
    }

    /// Returns a Linux `eventfd` that is readable (`POLLIN`) whenever `try_read`
    /// will not return `WouldBlock` (data buffered, EOF, or error).
    #[cfg(target_os = "linux")]
    pub fn rx_poll_fd(&self) -> Option<RawFd> {
        self.shared.rx.lock().unwrap_or_else(|e| e.into_inner()).ensure_eventfd()
    }

    /// Returns a Linux `eventfd` that is readable (`POLLIN`) whenever `try_write`
    /// has room (or the connection has closed/errored).
    #[cfg(target_os = "linux")]
    pub fn tx_poll_fd(&self) -> Option<RawFd> {
        self.shared.tx.lock().unwrap_or_else(|e| e.into_inner()).ensure_eventfd()
    }

    /// Pushes bytes back onto the front of the RX queue (used by `kwtty`
    /// `CONNECT` to preserve any trailing bytes received in the same chunk as `OPENED`).
    pub fn unread_prefix(&self, prefix: &[u8]) {
        if prefix.is_empty() {
            return;
        }
        let mut rx = self.shared.rx.lock().unwrap_or_else(|e| e.into_inner());
        for &b in prefix.iter().rev() {
            rx.buf.push_front(b);
        }
        rx.uncredited_prefix = rx.uncredited_prefix.saturating_add(prefix.len());
        rx.sync_eventfd();
        self.shared.rx_cv.notify_all();
    }

    /// Non-blocking read: returns `Ok(n)` (`0` on EOF), `Err(WouldBlock)` if empty.
    pub fn try_read(&self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut rx = self.shared.rx.lock().unwrap_or_else(|e| e.into_inner());
        if !rx.buf.is_empty() {
            let (n, consumed) = drain_rx(&mut rx, out);
            drop(rx);
            if consumed > 0 {
                (self.notify)(VsockAction::Consumed {
                    local_port: self.local_port,
                    remote_port: self.remote_port,
                    bytes: consumed,
                });
            }
            return Ok(n);
        }
        if rx.eof {
            return Ok(0);
        }
        if let Some(kind) = rx.err {
            return Err(io::Error::new(kind, "vsock connection reset"));
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    /// Blocking read with an optional deadline.
    pub fn read_timeout(&self, out: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut rx = self.shared.rx.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !rx.buf.is_empty() {
                let (n, consumed) = drain_rx(&mut rx, out);
                drop(rx);
                if consumed > 0 {
                    (self.notify)(VsockAction::Consumed {
                        local_port: self.local_port,
                        remote_port: self.remote_port,
                        bytes: consumed,
                    });
                }
                return Ok(n);
            }
            if rx.eof {
                return Ok(0);
            }
            if let Some(kind) = rx.err {
                return Err(io::Error::new(kind, "vsock connection reset"));
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    let (g, _) = self
                        .shared
                        .rx_cv
                        .wait_timeout(rx, dl.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner());
                    rx = g;
                }
                None => {
                    rx = self.shared.rx_cv.wait(rx).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    /// Non-blocking write: returns `Ok(n)` or `Err(WouldBlock)` when TX queue is full.
    pub fn try_write(&self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut tx = self.shared.tx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(kind) = tx.err {
            return Err(io::Error::new(kind, "vsock write failed"));
        }
        if tx.shut_write {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vsock write side already shut down",
            ));
        }
        let avail = tx.cap.saturating_sub(tx.buf.len());
        if avail == 0 {
            tx.sync_eventfd();
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let n = avail.min(data.len());
        if let Some(chunk) = data.get(..n) {
            tx.buf.extend(chunk);
        }
        tx.sync_eventfd();
        drop(tx);
        (self.notify)(VsockAction::WakeTx {
            local_port: self.local_port,
            remote_port: self.remote_port,
        });
        Ok(n)
    }

    /// Blocking write-all with an optional deadline.
    pub fn write_all_timeout(&self, mut data: &[u8], deadline: Option<Instant>) -> io::Result<()> {
        while !data.is_empty() {
            let mut tx = self.shared.tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(kind) = tx.err {
                return Err(io::Error::new(kind, "vsock write failed"));
            }
            if tx.shut_write {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock write side already shut down",
                ));
            }
            let avail = tx.cap.saturating_sub(tx.buf.len());
            if avail > 0 {
                let n = avail.min(data.len());
                if let Some(chunk) = data.get(..n) {
                    tx.buf.extend(chunk);
                }
                tx.sync_eventfd();
                drop(tx);
                (self.notify)(VsockAction::WakeTx {
                    local_port: self.local_port,
                    remote_port: self.remote_port,
                });
                data = data.get(n..).unwrap_or(&[]);
                continue;
            }
            match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    let (g, _) = self
                        .shared
                        .tx_cv
                        .wait_timeout(tx, dl.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner());
                    drop(g);
                }
                None => {
                    drop(self.shared.tx_cv.wait(tx).unwrap_or_else(|e| e.into_inner()));
                }
            }
        }
        Ok(())
    }

    /// Half-closes the host's write side (`VSOCK_SHUTDOWN_SEND`) once queued TX bytes drain.
    pub fn shutdown_write(&self) {
        {
            let mut tx = self.shared.tx.lock().unwrap_or_else(|e| e.into_inner());
            tx.shut_write = true;
            tx.sync_eventfd();
            self.shared.tx_cv.notify_all();
        }
        (self.notify)(VsockAction::ShutdownWrite {
            local_port: self.local_port,
            remote_port: self.remote_port,
        });
    }

    /// Resets the connection immediately (`VSOCK_OP_RST`).
    pub fn reset(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        (self.notify)(VsockAction::Reset {
            local_port: self.local_port,
            remote_port: self.remote_port,
        });
    }

    /// Orderly close of both directions.
    pub fn close(mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        (self.notify)(VsockAction::Close {
            local_port: self.local_port,
            remote_port: self.remote_port,
        });
    }
}

impl io::Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_timeout(buf, None)
    }
}

impl io::Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut tx = self.shared.tx.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(kind) = tx.err {
                return Err(io::Error::new(kind, "vsock write failed"));
            }
            if tx.shut_write {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock write side already shut down",
                ));
            }
            let avail = tx.cap.saturating_sub(tx.buf.len());
            if avail > 0 {
                let n = avail.min(buf.len());
                if let Some(chunk) = buf.get(..n) {
                    tx.buf.extend(chunk);
                }
                tx.sync_eventfd();
                drop(tx);
                (self.notify)(VsockAction::WakeTx {
                    local_port: self.local_port,
                    remote_port: self.remote_port,
                });
                return Ok(n);
            }
            tx = self.shared.tx_cv.wait(tx).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for VsockStream {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            (self.notify)(VsockAction::Close {
                local_port: self.local_port,
                remote_port: self.remote_port,
            });
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnState {
    Connecting,
    Established,
    Closing,
    Closed,
}

type ConnectReply = std::sync::mpsc::Sender<io::Result<VsockStream>>;

struct Conn {
    local_port: u32,
    remote_port: u32,
    state: ConnState,
    shared: Arc<StreamShared>,
    rx_cnt: u32,
    fwd_cnt: u32,
    sent_fwd: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    peer_shut_send: bool,
    peer_shut_rcv: bool,
    shut_sent: u32,
    shut_write_wanted: bool,
    close_wanted: bool,
    credit_update_pending: bool,
    credit_retry_at: Option<Instant>,
    close_timeout_at: Option<Instant>,
    connect_reply: Option<ConnectReply>,
    connect_deadline: Option<Instant>,
}

impl Conn {
    fn credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    fn header(&mut self, guest_cid: u64, buf_alloc: u32, op: u16, flags: u32) -> VsockHeader {
        self.sent_fwd = self.fwd_cnt;
        self.credit_update_pending = false;
        VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid: guest_cid,
            src_port: self.local_port,
            dst_port: self.remote_port,
            len: 0,
            sock_type: VSOCK_TYPE_STREAM,
            op,
            flags,
            buf_alloc,
            fwd_cnt: self.fwd_cnt,
        }
    }
}

/// Bounded host -> guest packet queue: enforces both packet-count and total-byte caps in one
/// place so neither unsolicited RST/credit floods nor unread TX bursts can grow host memory
/// unboundedly (board 17163), while keeping reserved headroom for established-connection lifecycle
/// packets (`CREDIT_UPDATE`, `SHUTDOWN`, `RST`).
#[derive(Default)]
struct GuestQueue {
    packets: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl GuestQueue {
    fn len(&self) -> usize {
        self.packets.len()
    }

    fn front_len(&self) -> i32 {
        self.packets.front().map_or(0, |p| i32::try_from(p.len()).unwrap_or(i32::MAX))
    }

    fn can_queue_normal(&self, len: usize) -> bool {
        self.packets.len() < DATA_TO_GUEST_PACKETS
            && self.bytes.saturating_add(len) <= DATA_TO_GUEST_BYTES
    }

    fn can_queue_priority(&self, len: usize) -> bool {
        self.packets.len() < MAX_TO_GUEST_PACKETS
            && self.bytes.saturating_add(len) <= MAX_TO_GUEST_BYTES
    }

    /// Remaining payload bytes that can fit in one queued TX data packet (header excluded), or
    /// `None` if the normal data/unsolicited tier is at its packet or byte limit.
    fn room_for_payload(&self) -> Option<usize> {
        if self.packets.len() >= DATA_TO_GUEST_PACKETS {
            return None;
        }
        let rem = DATA_TO_GUEST_BYTES.saturating_sub(self.bytes);
        let payload = rem.checked_sub(VSOCK_HEADER_SIZE)?;
        (payload > 0).then_some(payload)
    }

    fn push_normal(&mut self, pkt: Vec<u8>) -> bool {
        if !self.can_queue_normal(pkt.len()) {
            return false;
        }
        self.bytes = self.bytes.saturating_add(pkt.len());
        self.packets.push_back(pkt);
        true
    }

    fn push_priority(&mut self, pkt: Vec<u8>) -> bool {
        if !self.can_queue_priority(pkt.len()) {
            return false;
        }
        self.bytes = self.bytes.saturating_add(pkt.len());
        self.packets.push_back(pkt);
        true
    }

    /// Pushes an unsolicited control packet, coalescing an identical packet already at the tail
    /// and dropping when the normal tier is full.
    fn push_control(&mut self, pkt: Vec<u8>) -> bool {
        if self.packets.back().is_some_and(|back| back == &pkt) {
            return false;
        }
        self.push_normal(pkt)
    }

    // A failed guest write leaves the packet and its budget in place for retry.
    // A null destination explicitly consumes the packet without copying.
    fn recv(&mut self, ram: &RamSlice, buf_ptr: usize, max: usize) -> Option<usize> {
        if buf_ptr != 0 {
            let pkt = self.packets.front()?;
            ram.write_bytes(buf_ptr, pkt.get(..pkt.len().min(max))?)?;
        }
        let pkt = self.packets.pop_front()?;
        self.bytes = self.bytes.saturating_sub(pkt.len());
        Some(pkt.len())
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let pkt = self.packets.pop_front()?;
        self.bytes = self.bytes.saturating_sub(pkt.len());
        Some(pkt)
    }

    fn clear(&mut self) {
        self.packets.clear();
        self.bytes = 0;
    }
}

/// VM-thread-owned vsock device + host connection table.
pub struct VsockHost {
    enabled: bool,
    pub guest_cid: u64,
    pub rx_max: usize,
    buf_alloc: u32,
    next_local_port: u32,
    to_guest: GuestQueue,
    conns: HashMap<(u32, u32), Conn>,
    notify: VsockNotifyFn,
    closed: bool,
}

impl VsockHost {
    pub fn new(enabled: bool, notify: VsockNotifyFn) -> Self {
        Self {
            enabled,
            guest_cid: VSOCK_GUEST_CID,
            rx_max: DEFAULT_MAX_PAYLOAD.saturating_add(VSOCK_HEADER_SIZE),
            buf_alloc: DEFAULT_BUF_ALLOC,
            next_local_port: FIRST_HOST_PORT,
            to_guest: GuestQueue::default(),
            conns: HashMap::new(),
            notify,
            closed: false,
        }
    }

    /// Configures the per-connection vsock receive/transmit buffer window advertised to the guest,
    /// clamped to `[64 KiB, MAX_BUF_ALLOC]`.
    pub fn with_buf_alloc(mut self, buf_alloc: u32) -> Self {
        self.buf_alloc = buf_alloc.clamp(MIN_BUF_ALLOC, MAX_BUF_ALLOC);
        self
    }

    /// Largest host -> guest payload the guest's RX buffer (`rx_max`) can receive in one packet.
    fn max_tx_to_guest_payload(&self) -> usize {
        self.rx_max.saturating_sub(VSOCK_HEADER_SIZE).clamp(4096, DEFAULT_MAX_PAYLOAD)
    }

    pub fn driver_init(&mut self, guest_cid: u32, rx_max: u32) -> i32 {
        if !self.enabled {
            return ERR_ENODEV;
        }
        self.guest_cid = u64::from(guest_cid);
        if rx_max as usize > VSOCK_HEADER_SIZE {
            self.rx_max = rx_max as usize;
        }
        0
    }

    pub fn driver_rx_len(&self) -> i32 {
        self.to_guest.front_len()
    }

    pub fn driver_recv(&mut self, ram: &RamSlice, buf_ptr: usize, max: usize) -> i32 {
        let len = self.to_guest.recv(ram, buf_ptr, max).unwrap_or(0);
        i32::try_from(len).unwrap_or(i32::MAX)
    }

    /// Peeks the next queued host -> guest virtio-vsock packet (`44-byte header + payload`)
    /// without removing it, so transports can apply backpressure before popping.
    pub fn peek_to_guest_packet(&self) -> Option<&[u8]> {
        self.to_guest.packets.front().map(Vec::as_slice)
    }

    /// Pops the next queued host -> guest virtio-vsock packet (`44-byte header + payload`) for
    /// transports that deliver raw packets directly (such as `wasm2c` `--vsock-fd` or
    /// `kw_w2c_vsock_deliver`).
    pub fn pop_to_guest_packet(&mut self) -> Option<Vec<u8>> {
        self.to_guest.pop()
    }

    /// Processes a raw guest -> host virtio-vsock packet (`hdr44` + `payload`) without reading
    /// from Wasm linear memory. Enforces the same trust-boundary bounds as [`Self::driver_send`].
    pub fn handle_raw_guest_packet(&mut self, hdr44: &[u8], payload: &[u8]) -> (i32, bool) {
        if hdr44.len() != VSOCK_HEADER_SIZE {
            return (ERR_EINVAL, false);
        }
        let Some(h) = VsockHeader::decode(hdr44) else {
            return (ERR_EINVAL, false);
        };
        if payload.len() > MAX_GUEST_TX_PAYLOAD || usize::try_from(h.len) != Ok(payload.len()) {
            return (ERR_EINVAL, false);
        }
        let before = self.to_guest.len();
        self.on_guest_packet(h, payload);
        (0, self.to_guest.len() > before)
    }

    /// Processes a packet sent from the guest (`wasm_driver_vsock_send`).
    /// Returns `true` if one or more reply packets were queued for the guest (IRQ needed).
    pub fn driver_send(
        &mut self,
        ram: &RamSlice,
        hdr_ptr: usize,
        data_ptr: usize,
        len: usize,
    ) -> (i32, bool) {
        let Some(hdr_bytes) = ram.get(hdr_ptr, VSOCK_HEADER_SIZE) else {
            return (ERR_EINVAL, false);
        };
        let Some(h) = VsockHeader::decode(hdr_bytes) else {
            return (ERR_EINVAL, false);
        };
        if len > MAX_GUEST_TX_PAYLOAD || usize::try_from(h.len) != Ok(len) {
            return (ERR_EINVAL, false);
        }
        let payload: &[u8] = if len > 0 {
            let Some(p) = ram.get(data_ptr, len) else {
                return (ERR_EINVAL, false);
            };
            p
        } else {
            &[]
        };
        self.handle_raw_guest_packet(hdr_bytes, payload)
    }

    /// Starts a host -> guest vsock connection to `remote_port`.
    /// Returns `true` if an IRQ should be raised.
    pub fn start_connect(
        &mut self,
        remote_port: u32,
        timeout: Duration,
        reply: ConnectReply,
    ) -> bool {
        if self.closed || !self.enabled {
            // A closed channel means the receiver has gone.
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "vsock host is closed",
            )));
            return false;
        }
        if !self.to_guest.can_queue_normal(VSOCK_HEADER_SIZE) {
            // The caller may have abandoned the connection before receiving the refusal.
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "vsock guest RX queue is full",
            )));
            return false;
        }
        let local_port = self.alloc_local_port(remote_port);
        let shared = StreamShared::new(self.buf_alloc as usize);
        let mut conn = Conn {
            local_port,
            remote_port,
            state: ConnState::Connecting,
            shared,
            rx_cnt: 0,
            fwd_cnt: 0,
            sent_fwd: 0,
            peer_buf_alloc: 0,
            peer_fwd_cnt: 0,
            tx_cnt: 0,
            peer_shut_send: false,
            peer_shut_rcv: false,
            shut_sent: 0,
            shut_write_wanted: false,
            close_wanted: false,
            credit_update_pending: false,
            credit_retry_at: None,
            close_timeout_at: None,
            connect_reply: Some(reply),
            connect_deadline: Instant::now().checked_add(timeout),
        };
        let pkt =
            conn.header(self.guest_cid, self.buf_alloc, VSOCK_OP_REQUEST, 0).encode_packet(&[]);
        self.conns.insert((local_port, remote_port), conn);
        self.to_guest.push_normal(pkt)
    }

    /// Handles a host-side stream action (`WakeTx`, `Consumed`, `ShutdownWrite`, `Close`, `Reset`).
    /// Returns `true` if any packet was queued for the guest.
    pub fn handle_action(&mut self, action: VsockAction) -> bool {
        let before = self.to_guest.len();
        match action {
            VsockAction::WakeTx { local_port, remote_port } => {
                self.flush_conn((local_port, remote_port));
            }
            VsockAction::Consumed { local_port, remote_port, bytes } => {
                let key = (local_port, remote_port);
                if let Some(c) = self.conns.get_mut(&key) {
                    let unread_in_flight = c.rx_cnt.wrapping_sub(c.fwd_cnt);
                    c.fwd_cnt = c.fwd_cnt.wrapping_add(bytes.min(unread_in_flight));
                    if c.state == ConnState::Established {
                        let buf = if c.peer_buf_alloc > 0 {
                            self.buf_alloc.min(c.peer_buf_alloc)
                        } else {
                            self.buf_alloc
                        };
                        let in_flight = c.rx_cnt.wrapping_sub(c.sent_fwd);
                        let peer_free = buf.saturating_sub(in_flight);
                        if peer_free < buf / 2 && c.fwd_cnt != c.sent_fwd {
                            if self.to_guest.can_queue_priority(VSOCK_HEADER_SIZE) {
                                let pkt = c
                                    .header(
                                        self.guest_cid,
                                        self.buf_alloc,
                                        VSOCK_OP_CREDIT_UPDATE,
                                        0,
                                    )
                                    .encode_packet(&[]);
                                self.to_guest.push_priority(pkt);
                            } else {
                                c.credit_update_pending = true;
                                if c.credit_retry_at.is_none() {
                                    c.credit_retry_at = Instant::now().checked_add(CREDIT_RETRY);
                                }
                            }
                        }
                    }
                }
            }
            VsockAction::ShutdownWrite { local_port, remote_port } => {
                let key = (local_port, remote_port);
                if let Some(c) = self.conns.get_mut(&key) {
                    c.shut_write_wanted = true;
                }
                self.flush_conn(key);
            }
            VsockAction::Close { local_port, remote_port } => {
                let key = (local_port, remote_port);
                if let Some(c) = self.conns.get_mut(&key) {
                    c.close_wanted = true;
                    c.shut_write_wanted = true;
                }
                self.flush_conn(key);
            }
            VsockAction::Reset { local_port, remote_port } => {
                self.reset_conn((local_port, remote_port), io::ErrorKind::ConnectionReset);
            }
        }
        self.to_guest.len() > before
    }

    /// Processes credit retry, connect, and close timers. Returns `(queued_packets, next_deadline)`.
    pub fn poll_timers(&mut self, now: Instant) -> (bool, Option<Instant>) {
        let before = self.to_guest.len();
        let mut timed_out_connects = Vec::new();
        let mut timed_out_closes = Vec::new();
        let mut credit_retries = Vec::new();
        let mut next: Option<Instant> = None;

        for (&key, c) in &self.conns {
            if c.state == ConnState::Connecting {
                if let Some(dl) = c.connect_deadline {
                    if now >= dl {
                        timed_out_connects.push(key);
                    } else {
                        next = Some(next.map_or(dl, |p| p.min(dl)));
                    }
                }
            }
            if let Some(at) = c.credit_retry_at {
                if now >= at {
                    credit_retries.push(key);
                } else {
                    next = Some(next.map_or(at, |p| p.min(at)));
                }
            }
            if let Some(at) = c.close_timeout_at {
                if now >= at {
                    timed_out_closes.push(key);
                } else {
                    next = Some(next.map_or(at, |p| p.min(at)));
                }
            }
        }

        for key in timed_out_connects {
            self.reset_conn(key, io::ErrorKind::TimedOut);
        }
        for key in timed_out_closes {
            self.reset_conn(key, io::ErrorKind::ConnectionReset);
        }
        for key in credit_retries {
            if let Some(c) = self.conns.get_mut(&key) {
                c.credit_retry_at = None;
            }
            self.flush_conn(key);
        }

        // Recompute next deadline after flushing.
        for c in self.conns.values() {
            for dl in
                [c.connect_deadline, c.credit_retry_at, c.close_timeout_at].into_iter().flatten()
            {
                next = Some(next.map_or(dl, |p| p.min(dl)));
            }
        }

        (self.to_guest.len() > before, next)
    }

    /// Aborts every open connection when the kernel exits.
    pub fn abort_all(&mut self) {
        self.closed = true;
        self.to_guest.clear();
        for (_, mut c) in self.conns.drain() {
            if let Some(reply) = c.connect_reply.take() {
                // A closed channel means the receiver has gone.
                let _ = reply
                    .send(Err(io::Error::new(io::ErrorKind::ConnectionAborted, "unkernel exited")));
            }
            c.shared.set_error(io::ErrorKind::ConnectionAborted);
        }
    }

    fn alloc_local_port(&mut self, remote_port: u32) -> u32 {
        for _ in 0..16384 {
            let p = self.next_local_port;
            self.next_local_port = p.checked_add(1).unwrap_or(FIRST_HOST_PORT);
            if !self.conns.contains_key(&(p, remote_port)) {
                return p;
            }
        }
        FIRST_HOST_PORT
    }

    fn on_guest_packet(&mut self, h: VsockHeader, payload: &[u8]) {
        if h.sock_type != VSOCK_TYPE_STREAM {
            return;
        }
        let key = (h.dst_port, h.src_port);
        if h.op == VSOCK_OP_REQUEST {
            // Host does not accept unsolicited guest-initiated connections; send RST.
            let rst = VsockHeader {
                src_cid: VSOCK_HOST_CID,
                dst_cid: self.guest_cid,
                src_port: h.dst_port,
                dst_port: h.src_port,
                len: 0,
                sock_type: VSOCK_TYPE_STREAM,
                op: VSOCK_OP_RST,
                flags: 0,
                buf_alloc: 0,
                fwd_cnt: 0,
            }
            .encode_packet(&[]);
            self.to_guest.push_control(rst);
            return;
        }

        let Some(c) = self.conns.get_mut(&key) else {
            if h.op != VSOCK_OP_RST {
                let rst = VsockHeader {
                    src_cid: VSOCK_HOST_CID,
                    dst_cid: self.guest_cid,
                    src_port: h.dst_port,
                    dst_port: h.src_port,
                    len: 0,
                    sock_type: VSOCK_TYPE_STREAM,
                    op: VSOCK_OP_RST,
                    flags: 0,
                    buf_alloc: 0,
                    fwd_cnt: 0,
                }
                .encode_packet(&[]);
                self.to_guest.push_control(rst);
            }
            return;
        };

        let before_credit = c.credit();
        c.peer_buf_alloc = h.buf_alloc;
        c.peer_fwd_cnt = h.fwd_cnt;

        match h.op {
            VSOCK_OP_RESPONSE => {
                if c.state == ConnState::Connecting {
                    c.state = ConnState::Established;
                    c.connect_deadline = None;
                    if let Some(reply) = c.connect_reply.take() {
                        let stream = VsockStream {
                            local_port: c.local_port,
                            remote_port: c.remote_port,
                            shared: Arc::clone(&c.shared),
                            notify: Arc::clone(&self.notify),
                            closed: false,
                        };
                        if let Err(std::sync::mpsc::SendError(Ok(mut stream))) =
                            reply.send(Ok(stream))
                        {
                            // Caller timed out and dropped `rx`: disarm `Drop` so releasing
                            // `stream` never re-entrantly invokes `notify(Close)` while
                            // `self` is borrowed; `reset_conn` below handles teardown.
                            stream.closed = true;
                            drop(stream);
                            self.reset_conn(key, io::ErrorKind::ConnectionAborted);
                            return;
                        }
                    }
                } else {
                    self.reset_conn(key, io::ErrorKind::InvalidData);
                    return;
                }
            }
            VSOCK_OP_RW => {
                if !payload.is_empty()
                    && matches!(c.state, ConnState::Established | ConnState::Closing)
                {
                    let in_flight = c.rx_cnt.wrapping_sub(c.fwd_cnt);
                    let remaining =
                        usize::try_from(self.buf_alloc.saturating_sub(in_flight)).unwrap_or(0);
                    if payload.len() > remaining {
                        self.reset_conn(key, io::ErrorKind::ConnectionReset);
                        return;
                    }
                    let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
                    c.rx_cnt = c.rx_cnt.wrapping_add(len_u32);
                    c.shared.push_rx(payload);
                }
            }
            VSOCK_OP_SHUTDOWN => {
                if (h.flags & VSOCK_SHUTDOWN_SEND) != 0 {
                    c.peer_shut_send = true;
                    c.shared.set_rx_eof();
                }
                if (h.flags & VSOCK_SHUTDOWN_RCV) != 0 && !c.peer_shut_rcv {
                    c.peer_shut_rcv = true;
                    c.shared.set_tx_error(io::ErrorKind::BrokenPipe);
                }
                if c.peer_shut_send && c.peer_shut_rcv {
                    let pkt = c
                        .header(self.guest_cid, self.buf_alloc, VSOCK_OP_RST, 0)
                        .encode_packet(&[]);
                    self.to_guest.push_priority(pkt);
                    c.state = ConnState::Closed;
                    c.shared.set_rx_eof();
                    self.conns.remove(&key);
                    return;
                }
            }
            VSOCK_OP_RST => {
                if let Some(mut removed) = self.conns.remove(&key) {
                    let was_connecting = removed.state == ConnState::Connecting;
                    let orderly = (removed.peer_shut_send
                        && (removed.shut_sent & VSOCK_SHUTDOWN_SEND) != 0)
                        || removed.state == ConnState::Closing;
                    removed.state = ConnState::Closed;
                    if was_connecting {
                        if let Some(reply) = removed.connect_reply.take() {
                            // A closed channel means the receiver has gone.
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("vsock port {} refused by guest", removed.remote_port),
                            )));
                        }
                    } else if orderly {
                        removed.shared.set_rx_eof();
                        removed.shared.set_tx_error(io::ErrorKind::BrokenPipe);
                    } else {
                        removed.shared.set_error(io::ErrorKind::ConnectionReset);
                    }
                }
                return;
            }
            VSOCK_OP_CREDIT_REQUEST => {
                if self.to_guest.can_queue_normal(VSOCK_HEADER_SIZE) {
                    let pkt = c
                        .header(self.guest_cid, self.buf_alloc, VSOCK_OP_CREDIT_UPDATE, 0)
                        .encode_packet(&[]);
                    self.to_guest.push_control(pkt);
                }
            }
            VSOCK_OP_CREDIT_UPDATE => {}
            _ => {
                self.reset_conn(key, io::ErrorKind::InvalidData);
                return;
            }
        }

        if let Some(c) = self.conns.get_mut(&key) {
            if c.credit() > before_credit && !c.credit_update_pending {
                c.credit_retry_at = None;
            }
        }
        self.flush_conn(key);
    }

    fn flush_conn(&mut self, key: (u32, u32)) {
        let max_payload = self.max_tx_to_guest_payload();
        let guest_cid = self.guest_cid;
        let buf_alloc = self.buf_alloc;

        let Some(c) = self.conns.get_mut(&key) else {
            return;
        };
        if c.state == ConnState::Connecting {
            if c.close_wanted {
                self.reset_conn(key, io::ErrorKind::ConnectionAborted);
            }
            return;
        }
        if c.state != ConnState::Established {
            return;
        }

        while !c.shared.tx_is_empty() && !c.peer_shut_rcv {
            let credit = c.credit() as usize;
            if credit == 0 {
                if c.credit_retry_at.is_none() {
                    if self.to_guest.can_queue_normal(VSOCK_HEADER_SIZE) {
                        let pkt = c
                            .header(guest_cid, buf_alloc, VSOCK_OP_CREDIT_REQUEST, 0)
                            .encode_packet(&[]);
                        self.to_guest.push_normal(pkt);
                    }
                    c.credit_retry_at = Instant::now().checked_add(CREDIT_RETRY);
                }
                break;
            }
            let Some(room) = self.to_guest.room_for_payload() else {
                if c.credit_retry_at.is_none() {
                    c.credit_retry_at = Instant::now().checked_add(CREDIT_RETRY);
                }
                break;
            };
            let take = credit.min(max_payload).min(room);
            let hdr_template = c.header(guest_cid, buf_alloc, VSOCK_OP_RW, 0);
            let Some((pkt, n)) = c.shared.take_tx_packet(take, |len| {
                hdr_template.encode_header(u32::try_from(len).unwrap_or(u32::MAX))
            }) else {
                break;
            };
            let len_u32 = u32::try_from(n).unwrap_or(u32::MAX);
            c.tx_cnt = c.tx_cnt.wrapping_add(len_u32);
            self.to_guest.push_normal(pkt);
        }

        if c.credit_update_pending && c.fwd_cnt != c.sent_fwd {
            if self.to_guest.can_queue_priority(VSOCK_HEADER_SIZE) {
                let pkt =
                    c.header(guest_cid, buf_alloc, VSOCK_OP_CREDIT_UPDATE, 0).encode_packet(&[]);
                self.to_guest.push_priority(pkt);
            } else if c.credit_retry_at.is_none() {
                c.credit_retry_at = Instant::now().checked_add(CREDIT_RETRY);
            }
        }

        // Send SHUTDOWN_SEND / SHUTDOWN_RCV once pending TX has drained.
        let mut want_flags = 0u32;
        if c.shut_write_wanted && (c.shared.tx_is_empty() || c.peer_shut_rcv) {
            want_flags |= VSOCK_SHUTDOWN_SEND;
        }
        if c.close_wanted && (c.shared.tx_is_empty() || c.peer_shut_rcv) {
            want_flags |= VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND;
        }
        let add = want_flags & !c.shut_sent;
        if add != 0 {
            if !self.to_guest.can_queue_priority(VSOCK_HEADER_SIZE) {
                if c.credit_retry_at.is_none() {
                    c.credit_retry_at = Instant::now().checked_add(CREDIT_RETRY);
                }
                return;
            }
            c.shut_sent |= add;
            let pkt =
                c.header(guest_cid, buf_alloc, VSOCK_OP_SHUTDOWN, c.shut_sent).encode_packet(&[]);
            self.to_guest.push_priority(pkt);
        }

        let both_done = ((c.shut_sent & VSOCK_SHUTDOWN_SEND) != 0 || c.peer_shut_rcv)
            && (c.peer_shut_send || c.close_wanted);
        if both_done {
            if c.shut_sent != (VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND) {
                if !self.to_guest.can_queue_priority(VSOCK_HEADER_SIZE) {
                    if c.credit_retry_at.is_none() {
                        c.credit_retry_at = Instant::now().checked_add(CREDIT_RETRY);
                    }
                    return;
                }
                c.shut_sent = VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND;
                let pkt = c
                    .header(guest_cid, buf_alloc, VSOCK_OP_SHUTDOWN, c.shut_sent)
                    .encode_packet(&[]);
                self.to_guest.push_priority(pkt);
            }
            c.state = ConnState::Closing;
            c.close_timeout_at = Instant::now().checked_add(CLOSE_TIMEOUT);
        }
    }

    fn reset_conn(&mut self, key: (u32, u32), err_kind: io::ErrorKind) {
        let Some(mut c) = self.conns.remove(&key) else {
            return;
        };
        if c.state != ConnState::Closed {
            let pkt = c.header(self.guest_cid, self.buf_alloc, VSOCK_OP_RST, 0).encode_packet(&[]);
            self.to_guest.push_priority(pkt);
            c.state = ConnState::Closed;
        }
        if let Some(reply) = c.connect_reply.take() {
            // A closed channel means the receiver has gone.
            let _ = reply.send(Err(io::Error::new(
                err_kind,
                format!("vsock connect to port {} failed", c.remote_port),
            )));
        }
        c.shared.set_error(err_kind);
    }
}

#[cfg(target_os = "linux")]
fn new_eventfd(init: u32) -> Option<OwnedFd> {
    // SAFETY: Linux `eventfd` syscall with valid flags.
    let fd = unsafe { libc::eventfd(init, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        None
    } else {
        // SAFETY: `fd` is a freshly created valid descriptor.
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(target_os = "linux")]
fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    // SAFETY: Writing an 8-byte counter to a valid non-blocking eventfd.
    let _ = unsafe { libc::write(fd, (&raw const val).cast(), std::mem::size_of::<u64>()) };
}

#[cfg(target_os = "linux")]
fn drain_eventfd(fd: RawFd) {
    let mut val: u64 = 0;
    // SAFETY: Reading an 8-byte counter from a valid non-blocking eventfd.
    let _ = unsafe { libc::read(fd, (&raw mut val).cast(), std::mem::size_of::<u64>()) };
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn late_connect_response_after_dropped_rx_does_not_reenter_notify() {
        let reentered = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reentered);
        let mut host = VsockHost::new(
            true,
            Arc::new(move |_| {
                flag.store(true, Ordering::SeqCst);
            }),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(host.start_connect(5641, Duration::from_secs(5), tx));
        let req_pkt = host.pop_to_guest_packet().expect("OP_REQUEST");
        let req_hdr = VsockHeader::decode(&req_pkt).expect("decode OP_REQUEST");
        // Simulate caller timing out and dropping `rx` before the guest responds.
        drop(rx);

        let resp_pkt = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: req_hdr.dst_port,
            dst_port: req_hdr.src_port,
            len: 0,
            sock_type: VSOCK_TYPE_STREAM,
            op: VSOCK_OP_RESPONSE,
            flags: 0,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt: 0,
        }
        .encode_packet(&[]);

        let (rc, queued) = host.handle_raw_guest_packet(&resp_pkt[..VSOCK_HEADER_SIZE], &[]);
        assert_eq!(rc, 0);
        assert!(queued);
        assert!(
            !reentered.load(Ordering::SeqCst),
            "dropping undelivered VsockStream must not re-entrantly invoke notify"
        );
        let rst_pkt = host.peek_to_guest_packet().expect("OP_RST queued");
        let rst_hdr = VsockHeader::decode(rst_pkt).expect("decode OP_RST");
        assert_eq!(rst_hdr.op, VSOCK_OP_RST);
    }
}
