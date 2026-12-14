// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side gVisor LISAFS Unix-socket + `flipcall` transport (board 16864).
//!
//! Speaks upstream `gvisor.dev/gvisor/pkg/lisafs` on a Unix domain socket (`sockHeader` +
//! `SCM_RIGHTS`) and spawns `flipcall` shared-memory channels on `MID_CHANNEL` (supporting
//! channel creation over both the main UDS and existing `flipcall` channels via `fdchannel`).

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use crate::flipcall::{
    Endpoint, FlipcallError, PACKET_HEADER_BYTES, PacketWindowAllocator, ShutdownHandle,
    new_fd_channel_pair,
};
use cladefs_lisafs_guest::wire::{
    CHANNEL_HEADER_LEN, ChannelHeader, ChannelResp, Cursor, DEFAULT_MAX_MESSAGE_SIZE, ErrorResp,
    MAX_ALLOWED_MESSAGE_SIZE, MID_CHANNEL, MID_ERROR, MID_INTERNAL_FIEMAP, MID_INTERNAL_PREAD_SHM,
    MID_INTERNAL_PWRITE_SHM, MID_INTERNAL_SHM_INIT, MID_INTERNAL_SHUTDOWN, MID_INTERNAL_SYNCFS,
    MID_MOUNT, Mid, MountResp, SOCK_HEADER_LEN, SockHeader, Writer,
};
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

/// Maximum concurrent `flipcall` channels per LISAFS connection (matches gVisor `maxChannels()`).
pub const MAX_CHANNELS: usize = 4;

/// Backend RPC channel to the filesystem server (e.g. an `AF_VSOCK` stream to `cladefs-lisafsd`
/// inside `unkernel`, or an in-process `cladefs_lisafs_guest::server::Session` in tests).
pub trait RpcChannel: Send {
    fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)>;
}

/// Connection-scoped RPC channel factory: all channels opened from one [`RpcConnection`] (the
/// main LISAFS UDS and its `flipcall` channels) share a single mounted LISAFS `Session`.
pub trait RpcConnection: Send + Sync + 'static {
    type Channel: RpcChannel;
    fn open_channel(&self) -> io::Result<Self::Channel>;
}

/// Factory creating an isolated [`RpcConnection`] per accepted LISAFS client socket.
pub trait RpcBackend: Send + Sync + 'static {
    type Connection: RpcConnection;
    fn open_connection(&self) -> io::Result<Self::Connection>;
}

/// In-process [`RpcBackend`] backed by an [`cladefs_lisafs_guest::server::ExportRoot`], creating a
/// fresh isolated [`cladefs_lisafs_guest::server::Session`] for each accepted LISAFS client
/// connection (shared across that connection's main UDS and `flipcall` channels only).
pub struct InProcessRpcBackend {
    export: Arc<cladefs_lisafs_guest::server::ExportRoot>,
}

impl InProcessRpcBackend {
    pub fn new(export: Arc<cladefs_lisafs_guest::server::ExportRoot>) -> Self {
        Self { export }
    }
}

pub struct InProcessRpcConnection {
    session: Arc<cladefs_lisafs_guest::server::Session>,
}

pub struct InProcessRpcChannel {
    session: Arc<cladefs_lisafs_guest::server::Session>,
}

impl RpcChannel for InProcessRpcChannel {
    fn call(&mut self, mid: Mid, payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
        Ok(self.session.dispatch(mid, payload))
    }
}

impl RpcConnection for InProcessRpcConnection {
    type Channel = InProcessRpcChannel;

    fn open_channel(&self) -> io::Result<Self::Channel> {
        Ok(InProcessRpcChannel { session: Arc::clone(&self.session) })
    }
}

impl RpcBackend for InProcessRpcBackend {
    type Connection = InProcessRpcConnection;

    fn open_connection(&self) -> io::Result<Self::Connection> {
        Ok(InProcessRpcConnection {
            session: Arc::new(cladefs_lisafs_guest::server::Session::new(Arc::clone(&self.export))),
        })
    }
}

struct LiveChannel {
    shutdown: Arc<ShutdownHandle>,
    _fd_sock: OwnedFd,
    handle: JoinHandle<()>,
}

struct ChannelManagerState {
    closed: bool,
    allocator: PacketWindowAllocator,
    channels: Vec<LiveChannel>,
}

/// Shared state for creating and tearing down `flipcall` channels belonging to one LISAFS client.
struct ChannelManager<C: RpcConnection> {
    conn: Arc<C>,
    max_message_size: AtomicU32,
    state: Mutex<ChannelManagerState>,
}

impl<C: RpcConnection> ChannelManager<C> {
    fn new(conn: Arc<C>) -> io::Result<Self> {
        Ok(Self {
            conn,
            max_message_size: AtomicU32::new(DEFAULT_MAX_MESSAGE_SIZE),
            state: Mutex::new(ChannelManagerState {
                closed: false,
                allocator: PacketWindowAllocator::new()?,
                channels: Vec::new(),
            }),
        })
    }

    fn set_max_message_size(&self, size: u32) {
        let clamped = size.clamp(4096, MAX_ALLOWED_MESSAGE_SIZE);
        self.max_message_size.store(clamped, Ordering::Release);
    }

    fn max_message_size(&self) -> u32 {
        self.max_message_size.load(Ordering::Acquire)
    }

    /// Creates a new `flipcall` channel + `fdchannel` pair, spawns its worker thread, and returns
    /// `(ChannelResp, client_memfd, client_fd_sock)`.
    fn create_channel(self: &Arc<Self>) -> Result<(ChannelResp, OwnedFd, OwnedFd), i32> {
        let max_msg = self.max_message_size() as usize;
        let window_need = PACKET_HEADER_BYTES
            .checked_add(CHANNEL_HEADER_LEN)
            .and_then(|v| v.checked_add(max_msg))
            .ok_or(libc::ENOMEM)?;

        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.closed {
            return Err(libc::ENOSYS);
        }
        if st.channels.len() >= MAX_CHANNELS {
            return Err(libc::ENOMEM);
        }

        let desc = st.allocator.allocate(window_need).map_err(errno_of)?;
        let server_memfd = st.allocator.dup_fd().map_err(errno_of)?;
        let client_memfd = st.allocator.dup_fd().map_err(errno_of)?;
        let (server_fd_sock, client_fd_sock) = new_fd_channel_pair().map_err(errno_of)?;
        let endpoint = Endpoint::new_server(server_memfd.as_raw_fd(), desc).map_err(errno_of)?;
        drop(server_memfd); // Endpoint holds its mmap; memfd stays alive in `allocator`.

        let rpc_ch = self.conn.open_channel().map_err(errno_of)?;
        let shutdown = endpoint.shutdown_handle();
        let mgr = Arc::clone(self);
        let fd_sock_raw = server_fd_sock.as_raw_fd();
        let handle = std::thread::spawn(move || {
            run_flipcall_channel(endpoint, fd_sock_raw, rpc_ch, mgr);
        });
        st.channels.push(LiveChannel { shutdown, _fd_sock: server_fd_sock, handle });

        let resp = ChannelResp { data_offset: desc.offset, data_length: desc.length as u64 };
        Ok((resp, client_memfd, client_fd_sock))
    }

    fn shutdown_and_join(&self) {
        let channels = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.closed = true;
            for ch in &st.channels {
                ch.shutdown.shutdown();
            }
            std::mem::take(&mut st.channels)
        };
        for ch in channels {
            // Worker threads handle their own errors; ignore join panic during teardown.
            let _ = ch.handle.join();
        }
    }
}

/// Dispatches one RPC `(mid, payload)` on either the main UDS or a `flipcall` channel, returning
/// `(resp_mid, resp_payload, donated_fds)`.
fn dispatch_rpc<C: RpcConnection>(
    mid: Mid,
    payload: &[u8],
    rpc: &mut C::Channel,
    mgr: &Arc<ChannelManager<C>>,
) -> (Mid, Vec<u8>, Vec<OwnedFd>) {
    match mid {
        // Private host↔guest opcodes are never accepted from untrusted Sentry clients.
        MID_INTERNAL_FIEMAP
        | MID_INTERNAL_SHUTDOWN
        | MID_INTERNAL_SYNCFS
        | MID_INTERNAL_SHM_INIT
        | MID_INTERNAL_PREAD_SHM
        | MID_INTERNAL_PWRITE_SHM => {
            let (m, b) = encode_error(libc::EOPNOTSUPP);
            (m, b, Vec::new())
        }
        MID_CHANNEL => match mgr.create_channel() {
            Ok((resp, memfd, fd_sock)) => {
                let mut w = Writer::with_capacity(16);
                resp.encode(&mut w);
                (MID_CHANNEL, w.into_vec(), vec![memfd, fd_sock])
            }
            Err(errno) => {
                let (m, b) = encode_error(errno);
                (m, b, Vec::new())
            }
        },
        MID_MOUNT => match rpc.call(mid, payload) {
            Ok((MID_MOUNT, body)) => match MountResp::decode(&mut Cursor::new(&body)) {
                Ok(mut mount) => {
                    if !mount.supported_ms.contains(&MID_CHANNEL) {
                        mount.supported_ms.push(MID_CHANNEL);
                    }
                    mgr.set_max_message_size(mount.max_message_size);
                    let mut w = Writer::with_capacity(body.len().saturating_add(2));
                    match mount.encode(&mut w) {
                        Ok(()) => (MID_MOUNT, w.into_vec(), Vec::new()),
                        // Encode the failure as an EIO reply.
                        Err(_) => {
                            let (m, b) = encode_error(libc::EIO);
                            (m, b, Vec::new())
                        }
                    }
                }
                // Encode the failure as an EIO reply.
                Err(_) => {
                    let (m, b) = encode_error(libc::EIO);
                    (m, b, Vec::new())
                }
            },
            Ok((other_mid, body)) => (other_mid, body, Vec::new()),
            Err(err) => {
                let (m, b) = encode_error(errno_of(err));
                (m, b, Vec::new())
            }
        },
        _ => match rpc.call(mid, payload) {
            Ok((resp_mid, body)) => (resp_mid, body, Vec::new()),
            Err(err) => {
                let (m, b) = encode_error(errno_of(err));
                (m, b, Vec::new())
            }
        },
    }
}

fn run_flipcall_channel<C: RpcConnection>(
    endpoint: Endpoint,
    fd_sock_raw: RawFd,
    mut rpc: C::Channel,
    mgr: Arc<ChannelManager<C>>,
) {
    let mut recv_len = match endpoint.recv_first() {
        Ok(n) => n,
        Err(FlipcallError::Shutdown) => return,
        Err(err) => {
            log::warn!("cladefs-gofer: flipcall recv_first failed: {err}");
            return;
        }
    };

    let mut tx_frame: Vec<u8> = Vec::with_capacity(4096);
    loop {
        let req_bytes = match endpoint.read_data(recv_len) {
            Ok(b) => b,
            Err(err) => {
                log::warn!("cladefs-gofer: flipcall read_data failed: {err}");
                return;
            }
        };
        let (resp_mid, resp_payload, donated_fds) =
            if let Some((header, payload)) = req_bytes.split_first_chunk::<CHANNEL_HEADER_LEN>() {
                let hdr = ChannelHeader::decode(header);
                dispatch_rpc(hdr.mid, payload, &mut rpc, &mgr)
            } else {
                let (m, b) = encode_error(libc::EIO);
                (m, b, Vec::new())
            };

        // Donate any supplementary FDs (e.g. nested `MID_CHANNEL` requests) over `fdchannel`
        // BEFORE handing control back over `flipcall` (matches gVisor `channel.sendFDs`).
        let mut sent_fds: u8 = 0;
        for fd in &donated_fds {
            if send_fd_seqpacket(fd_sock_raw, fd.as_raw_fd()).is_ok() {
                sent_fds = sent_fds.saturating_add(1);
            } else {
                break;
            }
        }
        drop(donated_fds);

        tx_frame.clear();
        tx_frame.reserve(CHANNEL_HEADER_LEN.saturating_add(resp_payload.len()));
        tx_frame.extend_from_slice(&ChannelHeader { mid: resp_mid, num_fds: sent_fds }.encode());
        tx_frame.extend_from_slice(&resp_payload);

        let send_len = match endpoint.write_data(&tx_frame) {
            Ok(n) => n,
            Err(err) => {
                log::warn!("cladefs-gofer: flipcall write_data failed: {err}");
                return;
            }
        };
        match endpoint.send_recv(send_len) {
            Ok(next) => recv_len = next,
            Err(FlipcallError::Shutdown) => return,
            Err(err) => {
                log::warn!("cladefs-gofer: flipcall send_recv failed: {err}");
                return;
            }
        }
    }
}

/// Serves one connected gVisor LISAFS Unix domain socket (`sock_fd`) until EOF or `stop`.
pub fn serve_connection<B: RpcBackend>(
    sock_fd: OwnedFd,
    backend: Arc<B>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    serve_connection_shared(Arc::new(sock_fd), backend, stop)
}

/// Decodes and validates an untrusted LISAFS Unix-socket frame header against `limit`.
pub fn frame_header(bytes: &[u8; SOCK_HEADER_LEN], limit: u32) -> io::Result<SockHeader> {
    let hdr = SockHeader::decode(bytes);
    if hdr.payload_len > limit {
        return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
    }
    Ok(hdr)
}

fn serve_connection_shared<B: RpcBackend>(
    sock_fd: Arc<OwnedFd>,
    backend: Arc<B>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let raw = sock_fd.as_raw_fd();
    let conn = Arc::new(backend.open_connection()?);
    let mgr = Arc::new(ChannelManager::new(Arc::clone(&conn))?);
    let mut main_rpc = conn.open_channel()?;
    let mut hdr_buf = [0u8; SOCK_HEADER_LEN];
    let mut payload_buf = Vec::new();

    let res = (|| -> io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            if !read_exact_fd_or_eof(raw, &mut hdr_buf, &stop)? {
                return Ok(());
            }
            let hdr = frame_header(&hdr_buf, mgr.max_message_size()).inspect_err(|_| {
                let (m, b) = encode_error(libc::EIO);
                // Closing the connection regardless, preserve the framing error.
                let _ = write_sock_msg(raw, m, &b, &[], &stop);
            })?;
            let payload_len = hdr.payload_len as usize;
            payload_buf.resize(payload_len, 0);
            if payload_len > 0 && !read_exact_fd_or_eof(raw, &mut payload_buf, &stop)? {
                if stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated LISAFS socket payload",
                ));
            }

            let (resp_mid, resp_body, donated_fds) =
                dispatch_rpc(hdr.mid, &payload_buf, &mut main_rpc, &mgr);
            let raw_fds: Vec<RawFd> = donated_fds.iter().map(|f| f.as_raw_fd()).collect();
            write_sock_msg(raw, resp_mid, &resp_body, &raw_fds, &stop)?;
            drop(donated_fds);
        }
        Ok(())
    })();

    mgr.shutdown_and_join();
    drop(main_rpc);
    drop(mgr);
    drop(conn);
    res
}

/// Accepts LISAFS connections on a listening Unix socket until `stop` becomes `true`.
pub fn serve_unix_listener<B: RpcBackend>(
    listener_fd: OwnedFd,
    backend: Arc<B>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut workers: Vec<(Arc<AtomicBool>, Arc<OwnedFd>, JoinHandle<()>)> = Vec::new();

    while !stop.load(Ordering::Acquire) {
        let mut i = 0usize;
        while let Some(worker) = workers.get(i) {
            if worker.0.load(Ordering::Acquire) {
                let (_, _, h) = workers.swap_remove(i);
                // Worker logs its own error; ignore join panic during cleanup.
                let _ = h.join();
            } else {
                i = i.saturating_add(1);
            }
        }
        if !poll_events(listener_fd.as_raw_fd(), libc::POLLIN, 200)? {
            continue;
        }
        // SAFETY: `listener_fd` is a valid listening Unix socket.
        let client_fd = unsafe {
            libc::accept4(
                listener_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) {
                continue;
            }
            return Err(e);
        }
        // SAFETY: `client_fd` is a newly accepted valid file descriptor.
        let sock = Arc::new(unsafe { std::os::fd::FromRawFd::from_raw_fd(client_fd) });
        let sock_w = Arc::clone(&sock);
        let b = Arc::clone(&backend);
        let s = Arc::clone(&stop);
        let done = Arc::new(AtomicBool::new(false));
        let done_w = Arc::clone(&done);
        let h = std::thread::spawn(move || {
            if let Err(err) = serve_connection_shared(sock_w, b, s) {
                log::warn!("cladefs-gofer: LISAFS connection ended with error: {err}");
            }
            done_w.store(true, Ordering::Release);
        });
        workers.push((done, sock, h));
    }

    // Wake any worker blocked in socket I/O immediately on shutdown before joining.
    for (_, sock, _) in &workers {
        // SAFETY: `sock` is kept open by the `Arc<OwnedFd>` until after join.
        unsafe {
            libc::shutdown(sock.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
    for (_, _, h) in workers {
        // Worker logs its own error; ignore join panic during shutdown drain.
        let _ = h.join();
    }
    Ok(())
}

fn encode_error(errno: i32) -> (Mid, Vec<u8>) {
    let mut w = Writer::with_capacity(4);
    ErrorResp { errno: errno.max(1) as u32 }.encode(&mut w);
    (MID_ERROR, w.into_vec())
}

fn errno_of(err: io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}

fn poll_events(fd: RawFd, events: libc::c_short, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: `pfd` points to a valid `pollfd`.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    Ok(rc > 0)
}

fn read_exact_fd_or_eof(fd: RawFd, buf: &mut [u8], stop: &AtomicBool) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        if !poll_events(fd, libc::POLLIN, 200)? {
            continue;
        }
        let rest = buf.get_mut(got..).ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
        // SAFETY: `fd` is a valid socket and `buf[got..]` is writable.
        let n = unsafe { libc::recv(fd, rest.as_mut_ptr().cast(), rest.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) {
                continue;
            }
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            return Err(e);
        }
        if n == 0 {
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            return if got == 0 {
                Ok(false)
            } else {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read on LISAFS socket"))
            };
        }
        got = got.checked_add(n as usize).ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
    }
    Ok(true)
}

/// Sends a single FD as a zero-length datagram over an `AF_UNIX` `SOCK_SEQPACKET` socket
/// (matches `gvisor.dev/gvisor/pkg/fdchannel.Endpoint.SendFD`).
fn send_fd_seqpacket(sock_fd: RawFd, donate_fd: RawFd) -> io::Result<()> {
    let fds = [donate_fd as libc::c_int];
    let data_len = std::mem::size_of_val(&fds);
    // SAFETY: `CMSG_SPACE` / `CMSG_LEN` compute standard alignment sizes for `data_len`.
    let cmsg_space = unsafe { libc::CMSG_SPACE(data_len as libc::c_uint) } as usize;
    let cmsg_len = unsafe { libc::CMSG_LEN(data_len as libc::c_uint) };
    let mut cmsg_buf = vec![0u8; cmsg_space];

    // SAFETY: zero-initializing `msghdr` and populating `msg_control` from `cmsg_buf`.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space;

        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(cmsg), data_len);
        msg.msg_controllen = cmsg_len as _;

        loop {
            let n = libc::sendmsg(sock_fd, &raw const msg, libc::MSG_NOSIGNAL);
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Ok(());
        }
    }
}

/// Writes a sock-framed LISAFS message on `sock_fd`, attaching `fds` via `SCM_RIGHTS` on the
/// first `sendmsg` call (matches `gvisor.dev/gvisor/pkg/lisafs/sock.go:writeTo`).
fn write_sock_msg(
    sock_fd: RawFd,
    mid: Mid,
    payload: &[u8],
    fds: &[RawFd],
    stop: &AtomicBool,
) -> io::Result<()> {
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| io::Error::from_raw_os_error(libc::EMSGSIZE))?;
    let hdr = SockHeader { payload_len, mid }.encode();
    let mut frame = Vec::with_capacity(SOCK_HEADER_LEN.saturating_add(payload.len()));
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(payload);

    let mut sent = 0usize;
    let mut fds_sent = fds.is_empty();
    while sent < frame.len() {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "server stopping"));
        }
        if !poll_events(sock_fd, libc::POLLOUT, 200)? {
            continue;
        }
        let chunk = frame.get(sent..).ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
        let mut iov =
            libc::iovec { iov_base: chunk.as_ptr().cast_mut().cast(), iov_len: chunk.len() };
        let cmsg_fds: Vec<libc::c_int> =
            if !fds_sent { fds.iter().map(|&f| f as libc::c_int).collect() } else { Vec::new() };
        let data_len = std::mem::size_of_val(cmsg_fds.as_slice());
        let mut cmsg_buf = if !cmsg_fds.is_empty() {
            // SAFETY: `CMSG_SPACE` computes standard control buffer size.
            vec![0u8; unsafe { libc::CMSG_SPACE(data_len as libc::c_uint) } as usize]
        } else {
            Vec::new()
        };

        // SAFETY: `iov` and `cmsg_buf` outlive the `sendmsg` call.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            if !cmsg_fds.is_empty() {
                msg.msg_control = cmsg_buf.as_mut_ptr().cast();
                msg.msg_controllen = cmsg_buf.len();
                let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                let cmsg_len = libc::CMSG_LEN(data_len as libc::c_uint);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = cmsg_len as _;
                std::ptr::copy_nonoverlapping(
                    cmsg_fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    data_len,
                );
                msg.msg_controllen = cmsg_len as _;
            }
            libc::sendmsg(sock_fd, &raw const msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT)
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "zero-byte sendmsg on LISAFS UDS",
            ));
        }
        sent =
            sent.checked_add(n as usize).ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?;
        fds_sent = true;
    }
    Ok(())
}

#[cfg(test)]
mod bounds {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn negotiated_frame_limit(limit in 4096..=MAX_ALLOWED_MESSAGE_SIZE, random in any::<u32>()) {
            for payload_len in [0,1,limit.saturating_sub(1),limit,limit.saturating_add(1),u32::MAX,random] {
                let header = SockHeader { mid: MID_MOUNT, payload_len };
                let got = frame_header(&header.encode(), limit).map_err(|err|err.raw_os_error());
                let expected = if payload_len <= limit {Ok(header)} else {Err(Some(libc::EMSGSIZE))};
                prop_assert_eq!(got, expected);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PanicChannel;
    impl RpcChannel for PanicChannel {
        fn call(&mut self, mid: Mid, _payload: &[u8]) -> io::Result<(Mid, Vec<u8>)> {
            panic!("internal mid {mid:#x} must never be forwarded to guest");
        }
    }

    struct PanicConn;
    impl RpcConnection for PanicConn {
        type Channel = PanicChannel;
        fn open_channel(&self) -> io::Result<Self::Channel> {
            Ok(PanicChannel)
        }
    }

    #[test]
    fn dispatch_rpc_refuses_all_internal_mids_from_untrusted_sentry() {
        let mgr = Arc::new(ChannelManager::new(Arc::new(PanicConn)).unwrap());
        let mut ch = PanicChannel;
        for internal_mid in [
            MID_INTERNAL_FIEMAP,
            MID_INTERNAL_SHUTDOWN,
            MID_INTERNAL_SYNCFS,
            MID_INTERNAL_SHM_INIT,
            MID_INTERNAL_PREAD_SHM,
            MID_INTERNAL_PWRITE_SHM,
        ] {
            let (resp_mid, body, fds) = dispatch_rpc(internal_mid, &[], &mut ch, &mgr);
            assert_eq!(resp_mid, MID_ERROR, "mid {internal_mid:#x} must fail");
            assert!(fds.is_empty());
            let err = ErrorResp::decode(&mut Cursor::new(&body)).unwrap();
            assert_eq!(err.errno, libc::EOPNOTSUPP as u32);
        }
    }
}
