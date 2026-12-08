// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux `flipcall` shared-memory futex IPC compatible with `gvisor.dev/gvisor/pkg/flipcall`
//! (board 16864).
//!
//! Wire layout of a packet window (`pkg/flipcall/flipcall_unsafe.go`):
//! - `[0..4]`  native-endian `AtomicU32` connection state (`0 = client active`,
//!             `1 = server active`, `2 = shutdown`).
//! - `[4..8]`  native-endian `AtomicU32` datagram length in bytes.
//! - `[8..16]` reserved (zeroed).
//! - `[16..]`  datagram payload buffer (`data_cap = window_len - 16`).

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Size of the `flipcall` packet header in bytes (`flipcall.PacketHeaderBytes`).
pub const PACKET_HEADER_BYTES: usize = 16;

const CS_CLIENT_ACTIVE: u32 = 0;
const CS_SERVER_ACTIVE: u32 = 1;
const CS_SHUTDOWN: u32 = 2;

/// Descriptor of an allocated packet window inside a [`PacketWindowAllocator`]'s `memfd`.
#[derive(Debug, Clone, Copy)]
pub struct PacketWindowDescriptor {
    pub offset: i64,
    pub length: usize,
}

/// Returns the host OS page size in bytes.
pub fn host_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

/// Rounds `size` up to the next multiple of the host OS page size.
pub fn round_up_to_page(size: usize) -> Option<usize> {
    let ps = host_page_size();
    size.checked_add(ps.checked_sub(1)?).map(|v| v & !(ps - 1))
}

/// Owns a `memfd` sealed with `F_SEAL_SHRINK | F_SEAL_SEAL` from which `flipcall` packet windows
/// are carved (matching `flipcall.PacketWindowAllocator`).
pub struct PacketWindowAllocator {
    fd: OwnedFd,
    next_alloc: i64,
    file_size: i64,
}

impl PacketWindowAllocator {
    pub fn new() -> io::Result<Self> {
        // SAFETY: `memfd_create` with NUL-terminated name and standard flags.
        let raw = unsafe {
            libc::memfd_create(
                c"flipcall_packet_windows".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid memfd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // Prevent either peer from shrinking the mapping (SIGBUS) or adding further seals.
        // SAFETY: `fd` is a valid memfd created with `MFD_ALLOW_SEALING`.
        if unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, next_alloc: 0, file_size: 0 })
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Duplicates the underlying `memfd` with `FD_CLOEXEC` for donating to a client via `SCM_RIGHTS`.
    pub fn dup_fd(&self) -> io::Result<OwnedFd> {
        // SAFETY: `self.fd` is a valid open file descriptor.
        let dup = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a newly created valid file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(dup) })
    }

    /// Allocates a page-aligned packet window of at least `size` bytes.
    pub fn allocate(&mut self, size: usize) -> io::Result<PacketWindowDescriptor> {
        if size == 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let aligned =
            round_up_to_page(size).ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let aligned_i64 =
            i64::try_from(aligned).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        let end = self
            .next_alloc
            .checked_add(aligned_i64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;
        self.ensure_file_size(end)?;
        let offset = self.next_alloc;
        self.next_alloc = end;
        Ok(PacketWindowDescriptor { offset, length: aligned })
    }

    fn ensure_file_size(&mut self, min_size: i64) -> io::Result<()> {
        if self.file_size >= min_size {
            return Ok(());
        }
        let mut new_size = if self.file_size == 0 {
            host_page_size() as i64
        } else {
            self.file_size
                .checked_mul(2)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?
        };
        while new_size < min_size {
            new_size = new_size
                .checked_mul(2)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;
        }
        // SAFETY: `self.fd` is a valid memfd and `new_size > 0`.
        if unsafe { libc::ftruncate(self.fd.as_raw_fd(), new_size) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.file_size = new_size;
        Ok(())
    }
}

/// Creates a connected `AF_UNIX` `SOCK_SEQPACKET` pair matching `gvisor.dev/gvisor/pkg/fdchannel`.
pub fn new_fd_channel_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array for `socketpair`.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socketpair` succeeded and returned two newly opened valid fds.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Error returned by `flipcall` operations.
#[derive(Debug)]
pub enum FlipcallError {
    Shutdown,
    Protocol(String),
    Io(io::Error),
}

impl std::fmt::Display for FlipcallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shutdown => write!(f, "flipcall connection shutdown"),
            Self::Protocol(msg) => write!(f, "flipcall protocol error: {msg}"),
            Self::Io(err) => write!(f, "flipcall I/O error: {err}"),
        }
    }
}

impl std::error::Error for FlipcallError {}

struct MappedWindow {
    packet: *mut u8,
    window_len: usize,
}

// SAFETY: `MappedWindow` owns an `mmap` region and releases it on final `Arc` drop.
unsafe impl Send for MappedWindow {}
// SAFETY: Concurrent access is synchronized through the `flipcall` atomic state word.
unsafe impl Sync for MappedWindow {}

impl Drop for MappedWindow {
    fn drop(&mut self) {
        // SAFETY: `self.packet` and `self.window_len` were mapped in `Endpoint::map`.
        unsafe {
            libc::munmap(self.packet.cast::<c_void>(), self.window_len);
        }
    }
}

/// Shared handle allowing any thread to wake and shut down a blocked [`Endpoint`].
pub struct ShutdownHandle {
    mapping: std::sync::Arc<MappedWindow>,
    local_shutdown: AtomicBool,
}

impl ShutdownHandle {
    /// Signals shutdown to both local and remote `flipcall` endpoints and wakes any futex waiter.
    pub fn shutdown(&self) {
        if self.local_shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        // SAFETY: `packet` is page-aligned and holds the 4-byte `conn_state` at offset 0.
        let cs = unsafe { &*(self.mapping.packet.cast::<AtomicU32>()) };
        cs.store(CS_SHUTDOWN, Ordering::Release);
        let _ = futex_wake(self.mapping.packet.cast::<u32>(), i32::MAX);
    }
}

/// One side (`Server` or `Client`) of a mapped `flipcall` packet window.
pub struct Endpoint {
    mapping: std::sync::Arc<MappedWindow>,
    data_cap: u32,
    active_state: u32,
    inactive_state: u32,
    shutdown: std::sync::Arc<ShutdownHandle>,
}

impl Endpoint {
    pub fn new_server(fd: RawFd, desc: PacketWindowDescriptor) -> io::Result<Self> {
        Self::map(fd, desc, CS_SERVER_ACTIVE, CS_CLIENT_ACTIVE)
    }

    #[cfg(test)]
    pub fn new_client(fd: RawFd, desc: PacketWindowDescriptor) -> io::Result<Self> {
        Self::map(fd, desc, CS_CLIENT_ACTIVE, CS_SERVER_ACTIVE)
    }

    fn map(
        fd: RawFd,
        desc: PacketWindowDescriptor,
        active_state: u32,
        inactive_state: u32,
    ) -> io::Result<Self> {
        let ps = host_page_size();
        if desc.length < ps || desc.length > u32::MAX as usize {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: `fd` is a valid sealed memfd and `[desc.offset..desc.offset+desc.length]` is in bounds.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                desc.length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                desc.offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let packet = ptr.cast::<u8>();
        let data_cap = (desc.length - PACKET_HEADER_BYTES) as u32;
        let mapping = std::sync::Arc::new(MappedWindow { packet, window_len: desc.length });
        let shutdown = std::sync::Arc::new(ShutdownHandle {
            mapping: std::sync::Arc::clone(&mapping),
            local_shutdown: AtomicBool::new(false),
        });
        Ok(Self { mapping, data_cap, active_state, inactive_state, shutdown })
    }

    pub fn shutdown_handle(&self) -> std::sync::Arc<ShutdownHandle> {
        std::sync::Arc::clone(&self.shutdown)
    }

    pub fn shutdown(&self) {
        self.shutdown.shutdown();
    }

    pub fn data_cap(&self) -> u32 {
        self.data_cap
    }

    fn conn_state(&self) -> &AtomicU32 {
        // SAFETY: `packet` is page-aligned and `window_len >= page_size >= 16`.
        unsafe { &*(self.mapping.packet.cast::<AtomicU32>()) }
    }

    fn data_len(&self) -> &AtomicU32 {
        // SAFETY: `packet + 4` is 4-byte aligned and within the 16-byte header.
        unsafe { &*(self.mapping.packet.add(4).cast::<AtomicU32>()) }
    }

    /// Reads `len` bytes from the shared datagram buffer into a fresh `Vec<u8>` (single read per
    /// byte so a concurrent untrusted peer cannot cause TOCTOU during parsing).
    pub fn read_data(&self, len: u32) -> Result<Vec<u8>, FlipcallError> {
        if len > self.data_cap {
            return Err(FlipcallError::Protocol(format!(
                "datagram length {len} exceeds capacity {}",
                self.data_cap
            )));
        }
        let mut out = vec![0u8; len as usize];
        if len > 0 {
            // SAFETY: `[PACKET_HEADER_BYTES..PACKET_HEADER_BYTES + len]` is within the mapped window.
            unsafe {
                ptr::copy_nonoverlapping(
                    self.mapping.packet.add(PACKET_HEADER_BYTES),
                    out.as_mut_ptr(),
                    len as usize,
                );
            }
        }
        Ok(out)
    }

    /// Writes `bytes` into the shared datagram buffer starting at offset 0.
    pub fn write_data(&self, bytes: &[u8]) -> Result<u32, FlipcallError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| FlipcallError::Protocol("response exceeds u32".into()))?;
        if len > self.data_cap {
            return Err(FlipcallError::Protocol(format!(
                "response length {len} exceeds capacity {}",
                self.data_cap
            )));
        }
        if !bytes.is_empty() {
            // SAFETY: `[PACKET_HEADER_BYTES..PACKET_HEADER_BYTES + bytes.len()]` is within the mapped window.
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.mapping.packet.add(PACKET_HEADER_BYTES),
                    bytes.len(),
                );
            }
        }
        Ok(len)
    }

    /// Server-side `RecvFirst` (`pkg/flipcall/ctrl_futex.go:ctrlWaitFirst`):
    /// completes the `{}\n` JSON connection handshake and returns the first RPC datagram length.
    pub fn recv_first(&self) -> Result<u32, FlipcallError> {
        // 1. Wait for client's JSON connection request (`{}`).
        self.futex_wait_until_active()?;
        let req_len = self.data_len().load(Ordering::Acquire);
        let req = self.read_data(req_len)?;
        validate_empty_json_object(&req)?;

        // 2. Write `{}\n` JSON connection response and hand control back to client.
        let resp_len = self.write_data(b"{}\n")?;
        self.data_len().store(resp_len, Ordering::Release);
        self.futex_set_peer_active()?;
        self.futex_wake_peer()?;

        // 3. Wait for the first real RPC message.
        self.futex_wait_until_active()?;
        let first_len = self.data_len().load(Ordering::Acquire);
        if first_len > self.data_cap {
            return Err(FlipcallError::Protocol(format!(
                "first datagram length {first_len} exceeds capacity {}",
                self.data_cap
            )));
        }
        Ok(first_len)
    }

    /// Transfers control to the peer with a datagram of `send_len` bytes, then waits for the next
    /// datagram from the peer and returns its length.
    pub fn send_recv(&self, send_len: u32) -> Result<u32, FlipcallError> {
        if send_len > self.data_cap {
            return Err(FlipcallError::Protocol(format!(
                "send length {send_len} exceeds capacity {}",
                self.data_cap
            )));
        }
        self.data_len().store(send_len, Ordering::Release);
        self.futex_set_peer_active()?;
        self.futex_wake_peer()?;
        self.futex_wait_until_active()?;
        let recv_len = self.data_len().load(Ordering::Acquire);
        if recv_len > self.data_cap {
            return Err(FlipcallError::Protocol(format!(
                "received datagram length {recv_len} exceeds capacity {}",
                self.data_cap
            )));
        }
        Ok(recv_len)
    }

    /// Client-side `Connect` (`pkg/flipcall/ctrl_futex.go:ctrlConnect`), used in tests.
    #[cfg(test)]
    pub fn connect(&self) -> Result<(), FlipcallError> {
        let req_len = self.write_data(b"{}\n")?;
        self.data_len().store(req_len, Ordering::Release);
        self.futex_set_peer_active()?;
        self.futex_wake_peer()?;
        self.futex_wait_until_active()?;
        let resp_len = self.data_len().load(Ordering::Acquire);
        let resp = self.read_data(resp_len)?;
        validate_empty_json_object(&resp)
    }

    fn futex_set_peer_active(&self) -> Result<(), FlipcallError> {
        match self.conn_state().compare_exchange(
            self.active_state,
            self.inactive_state,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(CS_SHUTDOWN) => Err(FlipcallError::Shutdown),
            Err(other) => Err(FlipcallError::Protocol(format!(
                "unexpected connection state {other} before FUTEX_WAKE"
            ))),
        }
    }

    fn futex_wake_peer(&self) -> Result<(), FlipcallError> {
        futex_wake(self.mapping.packet.cast::<u32>(), 1).map_err(FlipcallError::Io)
    }

    fn futex_wait_until_active(&self) -> Result<(), FlipcallError> {
        loop {
            match self.conn_state().load(Ordering::Acquire) {
                cs if cs == self.active_state => return Ok(()),
                cs if cs == self.inactive_state => {
                    if self.shutdown.local_shutdown.load(Ordering::Acquire) {
                        return Err(FlipcallError::Shutdown);
                    }
                    futex_wait(self.mapping.packet.cast::<u32>(), self.inactive_state)
                        .map_err(FlipcallError::Io)?;
                }
                CS_SHUTDOWN => return Err(FlipcallError::Shutdown),
                other => {
                    return Err(FlipcallError::Protocol(format!(
                        "unexpected connection state {other} before FUTEX_WAIT"
                    )));
                }
            }
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn validate_empty_json_object(bytes: &[u8]) -> Result<(), FlipcallError> {
    let trimmed = std::str::from_utf8(bytes)
        .map_err(|_| FlipcallError::Protocol("non-UTF-8 handshake payload".into()))?
        .trim();
    if trimmed == "{}" {
        Ok(())
    } else {
        Err(FlipcallError::Protocol(format!("unexpected handshake payload {trimmed:?}")))
    }
}

fn futex_wake(addr: *const u32, count: i32) -> io::Result<()> {
    // SAFETY: `addr` points to a 4-byte aligned futex word in our shared mapping.
    let rc = unsafe {
        libc::syscall(libc::SYS_futex, addr, libc::FUTEX_WAKE, count, 0usize, 0usize, 0usize)
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn futex_wait(addr: *const u32, expected: u32) -> io::Result<()> {
    // SAFETY: `addr` points to a 4-byte aligned futex word in our shared mapping.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr,
            libc::FUTEX_WAIT,
            expected,
            ptr::null::<libc::timespec>(),
            0usize,
            0usize,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flipcall_handshake_roundtrip_and_shutdown() {
        let mut alloc = PacketWindowAllocator::new().unwrap();
        let desc = alloc.allocate(65536).unwrap();
        let server_fd = alloc.dup_fd().unwrap();
        let client_fd = alloc.dup_fd().unwrap();

        let server = Endpoint::new_server(server_fd.as_raw_fd(), desc).unwrap();
        let client = Endpoint::new_client(client_fd.as_raw_fd(), desc).unwrap();

        let t = std::thread::spawn(move || {
            let mut n = server.recv_first().unwrap();
            loop {
                let req = server.read_data(n).unwrap();
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&req);
                let out_len = server.write_data(&reply).unwrap();
                match server.send_recv(out_len) {
                    Ok(next) => n = next,
                    Err(FlipcallError::Shutdown) => break,
                    Err(e) => panic!("unexpected server error: {e}"),
                }
            }
        });

        client.connect().unwrap();
        for msg in [b"alpha".as_slice(), b"beta-1234", b""] {
            let len = client.write_data(msg).unwrap();
            let rn = client.send_recv(len).unwrap();
            let got = client.read_data(rn).unwrap();
            let mut expected = b"echo:".to_vec();
            expected.extend_from_slice(msg);
            assert_eq!(got, expected);
        }
        client.shutdown();
        t.join().unwrap();
    }
}
