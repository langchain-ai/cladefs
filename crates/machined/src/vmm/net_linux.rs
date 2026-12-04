// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux isolated-netns TAP + `AF_PACKET` userspace network driver over [`machine_net::Stack`].
//!
//! Each networked Firecracker VM runs in its own anonymous Linux network namespace
//! (`CLONE_NEWNET`) containing only a single point-to-point TAP interface (`tap0`, no host IP, no
//! routes, no bridge, no nftables/iptables mutation). `machined` binds an `AF_PACKET` socket to
//! `tap0` inside that namespace and pumps frames from one Tokio async task in `machined`'s host
//! network namespace (`AsyncFd` over a per-VM `epoll` fd watching both the `AF_PACKET` socket and
//! every relayed host `TcpStream`).
//!
//! - **Host network stack isolation**: guest frames never enter the host network namespace; all
//!   outbound TCP/DNS traffic originates from `machined` strictly through
//!   [`machine_net::EgressPolicy`].
//! - **Kernel-owned lifetime**: when Firecracker exits and `machined` closes `packet_fd` /
//!   `netns_fd` (including on `SIGKILL`), the kernel automatically destroys the network namespace
//!   and `tap0`, leaving zero orphaned persistent TAPs behind.
//! - **Zero extra long-lived OS threads per networked VM**.
//! - **Identical `10.0.2.2/30` guest IP, `10.0.2.1` gateway/DNS/loopback, and `EgressPolicy`
//!   enforcement** as macOS `libmachine`.
//! - **Snapshot/restore safe**: many VMs restored from one snapshot each run in their own netns
//!   with `tap0` and `10.0.2.2` without IP, MAC, or interface collisions.

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use machine_net::{
    ConnectionRequest, Decider, GUEST_MAC, HostNet, LookupError, MAX_FRAME, NetworkConfig, Options,
    Ready, Shared, Stack, StackInstant,
};
use socket2::{Domain, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
const TUNSETGROUP: libc::c_ulong = 0x4004_54ce;
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;

/// Fixed TAP name inside each VM's private `CLONE_NEWNET` network namespace.
const ISOLATED_TAP_NAME: &str = "tap0";

/// Maximum TAP frames read per pump iteration (counting both accepted and discarded frames) so
/// sustained guest bursts cannot monopolize a Tokio worker thread.
const MAX_TAP_RX_BATCH: usize = 64;

const TAP_TOKEN: u64 = 1;
const CONN_BASE: u64 = 16;

/// A live isolated-netns TAP device and its Tokio userspace network pump task. Dropping stops the
/// pump, closes `packet_fd` and `netns_fd`, and lets the kernel destroy the network namespace and
/// `tap0` once Firecracker exits.
pub(crate) struct LinuxNetwork {
    tap_name: String,
    guest_mac: String,
    netns_fd: Arc<OwnedFd>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl LinuxNetwork {
    /// Creates an isolated per-VM network namespace with `tap0` owned by `(owner_uid, owner_gid)`
    /// (so an unprivileged jailed Firecracker process can attach without `CAP_NET_ADMIN`), binds
    /// an `AF_PACKET` socket to it, and starts the async `machine_net` pump task in `machined`'s
    /// host network namespace.
    pub(crate) fn start(config: NetworkConfig, owner_uid: u32, owner_gid: u32) -> io::Result<Self> {
        let shared =
            Shared::new(config).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let tap_name = ISOLATED_TAP_NAME.to_owned();
        let (packet_fd, netns_fd) = create_isolated_netns_tap(&tap_name, owner_uid, owner_gid)?;
        let epoll_fd = create_epoll()?;
        epoll_add(epoll_fd.as_raw_fd(), packet_fd.as_raw_fd(), libc::EPOLLIN, TAP_TOKEN)?;
        // SAFETY: `epoll_fd` is an exclusively owned `OwnedFd` that remains open until `AsyncFd`
        // is dropped.
        let async_epoll = unsafe { AsyncFd::register_with_interest(epoll_fd, Interest::READABLE) }
            .map_err(io::Error::from)?;

        let (stop, stop_rx) = watch::channel(false);
        let guest_mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            GUEST_MAC[0], GUEST_MAC[1], GUEST_MAC[2], GUEST_MAC[3], GUEST_MAC[4], GUEST_MAC[5]
        );
        let tap_for_log = tap_name.clone();
        let task = tokio::spawn(async move {
            run_pump(tap_for_log, shared, packet_fd, async_epoll, stop_rx).await;
        });

        Ok(Self { tap_name, guest_mac, netns_fd: Arc::new(netns_fd), stop, task: Some(task) })
    }

    pub(crate) fn tap_name(&self) -> &str {
        &self.tap_name
    }

    pub(crate) fn guest_mac(&self) -> &str {
        &self.guest_mac
    }

    /// File descriptor referencing this VM's private `CLONE_NEWNET` network namespace (for
    /// `setns(fd, CLONE_NEWNET)` in Firecracker's `pre_exec`).
    pub(crate) fn netns_fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.netns_fd)
    }
}

impl Drop for LinuxNetwork {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
        // `netns_fd` and `packet_fd` close on drop; once Firecracker also exits, the kernel
        // destroys the network namespace and `tap0` automatically.
    }
}

/// Spawns a tiny short-lived helper thread that enters a fresh `CLONE_NEWNET` namespace, creates
/// `tap_name` inside it, brings it UP (`IFF_UP | IFF_NOARP`, IPv6 disabled), binds an `AF_PACKET`
/// socket to it, opens `/proc/thread-self/ns/net`, and exits immediately.
fn create_isolated_netns_tap(
    tap_name: &str,
    owner_uid: u32,
    owner_gid: u32,
) -> io::Result<(OwnedFd, OwnedFd)> {
    let name = tap_name.to_owned();
    let handle = std::thread::Builder::new()
        .name("machined-netns".into())
        .spawn(move || -> io::Result<(OwnedFd, OwnedFd)> {
            // SAFETY: `unshare(CLONE_NEWNET)` isolates only this short-lived helper thread.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } < 0 {
                return Err(io::Error::last_os_error());
            }
            create_persistent_tap(&name, owner_uid, owner_gid)?;
            bring_tap_up(&name)?;
            let packet_fd = open_packet_socket(&name)?;
            // SAFETY: constant NUL-terminated path to this thread's new netns.
            let ns_raw = unsafe {
                libc::open(c"/proc/thread-self/ns/net".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC)
            };
            if ns_raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: valid newly opened descriptor.
            let netns_fd = unsafe { OwnedFd::from_raw_fd(ns_raw) };
            Ok((packet_fd, netns_fd))
        })
        .map_err(|e| io::Error::other(format!("spawning netns setup thread: {e}")))?;
    handle.join().map_err(|_| io::Error::other("netns setup thread panicked"))?
}

type DnsResult = (u64, Result<Vec<Ipv4Addr>, LookupError>);

struct TokioHostNet {
    epoll_raw: RawFd,
    dns_tx: mpsc::UnboundedSender<DnsResult>,
}

impl HostNet for TokioHostNet {
    type Stream = TcpStream;

    fn connect(&mut self, id: u64, to: SocketAddrV4) -> io::Result<TcpStream> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        socket.set_tcp_nodelay(true)?;
        match socket.connect(&to.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) => return Err(e),
        }
        let stream = TcpStream::from(socket);
        let events = libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLET | libc::EPOLLRDHUP;
        epoll_add(self.epoll_raw, stream.as_raw_fd(), events, CONN_BASE + id)?;
        Ok(stream)
    }

    fn resolve(&mut self, id: u64, name: String) {
        let tx = self.dns_tx.clone();
        tokio::task::spawn_blocking(move || {
            let result = machine_net::lookup_ipv4(&name);
            let _ = tx.send((id, result));
        });
    }

    fn decide(&mut self, _id: u64, _request: ConnectionRequest, _decider: Decider) {
        // machined's gRPC Network spec only expresses Allow/Deny rules, never Ask callbacks.
    }
}

async fn run_pump(
    tap_name: String,
    shared: Arc<Shared>,
    packet_fd: OwnedFd,
    async_epoll: AsyncFd<OwnedFd>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let (dns_tx, mut dns_rx) = mpsc::unbounded_channel();
    let epoll_raw = async_epoll.get_ref().as_raw_fd();
    let packet_raw = packet_fd.as_raw_fd();
    let host = TokioHostNet { epoll_raw, dns_tx };
    let start = StdInstant::now();
    let now = || StackInstant::from_micros(start.elapsed().as_micros() as i64);
    // Firecracker's virtio-net enables TX checksum offload (VIRTIO_NET_F_CSUM); ignoring RX
    // checksums while still computing full TX checksums lets smoltcp accept partial-checksummed
    // guest frames cleanly.
    let options = Options { verify_checksums: false, ..Options::default() };
    let mut stack = Stack::new(shared, host, random_seed(), options, StackInstant::from_micros(0));
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    let mut rx_buf = vec![0u8; MAX_FRAME + 64];
    let mut tap_armed = true;

    loop {
        if *stop_rx.borrow() {
            return;
        }
        // Flush any pending frames to the TAP first.
        drain_to_tap(packet_raw, &mut stack);

        // Apply backpressure cleanly: `packet_fd` is level-triggered in epoll, so disarm it while
        // `stack.rx_room() == 0` and re-arm as soon as `stack.poll` drains RX room. This prevents
        // spinning when a guest burst fills the stack's RX queue.
        let want_tap = stack.rx_room() > 0;
        if want_tap != tap_armed {
            let mask = if want_tap { libc::EPOLLIN } else { 0 };
            if let Err(e) = epoll_mod(epoll_raw, packet_raw, mask, TAP_TOKEN) {
                log::warn!("machined: epoll_mod on {tap_name}: {e}");
                return;
            }
            tap_armed = want_tap;
        }

        let delay = stack.poll_delay(now()).map(|d| Duration::from_micros(d.total_micros().max(1)));

        let sleep = async {
            match delay {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    return;
                }
            }
            Some((id, res)) = dns_rx.recv() => {
                stack.set_now(now());
                stack.resolved(id, res);
                while let Ok((id, res)) = dns_rx.try_recv() {
                    stack.resolved(id, res);
                }
            }
            guard = async_epoll.readable() => {
                let mut guard = match guard {
                    Ok(g) => g,
                    Err(e) => {
                        log::warn!("machined: net epoll error on {tap_name}: {e}");
                        return;
                    }
                };
                // Process one bounded epoll batch per iteration, then immediately fall through to
                // `stack.poll(now)` + `drain_to_tap` so RX backpressure clears and Tokio yields.
                // Only clear AsyncFd's edge-triggered readiness once `epoll_wait(0)` actually
                // returns 0, so pending descriptors (full batch, TAP frame budget, or a new event
                // arriving during `drain_from_tap`) can never stall.
                let n = epoll_wait_nonblocking(epoll_raw, &mut events);
                if n > 0 {
                    stack.set_now(now());
                    let mut tap_readable = false;
                    for ev in &events[..n as usize] {
                        let token = ev.u64;
                        if token == TAP_TOKEN {
                            tap_readable = true;
                        } else if token >= CONN_BASE {
                            let flags = ev.events as libc::c_int;
                            stack.host_event(
                                token - CONN_BASE,
                                Ready {
                                    readable: flags & libc::EPOLLIN != 0,
                                    writable: flags & libc::EPOLLOUT != 0,
                                    closed: flags
                                        & (libc::EPOLLHUP | libc::EPOLLERR | libc::EPOLLRDHUP)
                                        != 0,
                                },
                            );
                        }
                    }
                    if tap_readable {
                        drain_from_tap(packet_raw, &mut stack, &mut rx_buf);
                    }
                    guard.retain_ready();
                } else {
                    guard.clear_ready();
                }
            }
            () = sleep => {}
        }

        stack.set_now(now());
        stack.poll(now());
        drain_to_tap(packet_raw, &mut stack);
        if stack.has_tx_room() && stack.has_pending_rx() {
            stack.poll(now());
            drain_to_tap(packet_raw, &mut stack);
        }
        // Yield cooperatively so high-rate TAP traffic never starves other VM tasks or shutdown.
        tokio::task::yield_now().await;
    }
}

/// Reads up to [`MAX_TAP_RX_BATCH`] frames from `packet_fd` while `stack.rx_room() > 0`.
fn drain_from_tap(packet_fd: RawFd, stack: &mut Stack<TokioHostNet>, rx_buf: &mut [u8]) {
    let mut read_frames = 0usize;
    while stack.rx_room() > 0 && read_frames < MAX_TAP_RX_BATCH {
        // SAFETY: zeroed sockaddr_ll is valid to pass to recvfrom.
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        // SAFETY: valid fd, valid buffer slice, valid sockaddr_ll storage.
        let n = unsafe {
            libc::recvfrom(
                packet_fd,
                rx_buf.as_mut_ptr().cast(),
                rx_buf.len(),
                libc::MSG_DONTWAIT,
                (&raw mut addr).cast(),
                &raw mut addr_len,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        read_frames += 1;
        // Ignore frames we ourselves injected onto the TAP.
        if addr.sll_pkttype == libc::PACKET_OUTGOING {
            continue;
        }
        stack.guest_frame(rx_buf[..n as usize].to_vec());
    }
}

fn drain_to_tap(packet_fd: RawFd, stack: &mut Stack<TokioHostNet>) {
    while let Some(frame) = stack.take_frame() {
        // SAFETY: valid AF_PACKET fd and slice pointer/length.
        let rc = unsafe {
            libc::send(packet_fd, frame.as_ptr().cast(), frame.len(), libc::MSG_DONTWAIT)
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                log::debug!("machined: TAP send failed: {err}");
            }
            break;
        }
    }
}

fn build_ifreq(name: &str, flags: libc::c_short) -> io::Result<libc::ifreq> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TAP name {name:?} exceeds IFNAMSIZ"),
        ));
    }
    // SAFETY: zeroed ifreq is valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(name.as_bytes()) {
        *dst = src as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = flags;
    Ok(ifr)
}

fn create_persistent_tap(name: &str, owner_uid: u32, owner_gid: u32) -> io::Result<()> {
    // SAFETY: constant C string path to /dev/net/tun.
    let raw = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid newly opened descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut ifr = build_ifreq(name, IFF_TAP | IFF_NO_PI | IFF_VNET_HDR)?;
    // SAFETY: valid tun fd and ifreq pointer.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Grant ownership of this per-VM TAP device exclusively to the VM's isolated UID/GID so the
    // unprivileged jailed Firecracker process can attach without `CAP_NET_ADMIN`.
    // SAFETY: valid tun fd and unsigned-long uid/gid values (matches kernel `TUNSETOWNER`/`TUNSETGROUP`).
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOWNER as _, libc::c_ulong::from(owner_uid)) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid tun fd and unsigned-long gid value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETGROUP as _, libc::c_ulong::from(owner_gid)) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid tun fd and integer persist flag. Because the TAP lives inside an anonymous
    // per-VM `CLONE_NEWNET` namespace, the kernel destroys it automatically when the namespace
    // goes away.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, 1 as libc::c_int) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bring_tap_up(name: &str) -> io::Result<()> {
    // Suppress IPv6 router solicitations inside the VM's netns (best effort).
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), b"1\n");
    // SAFETY: plain socket syscall.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid newly opened descriptor.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut ifr = build_ifreq(name, 0)?;
    // SAFETY: valid AF_INET socket and ifreq pointer.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: reading union field written by SIOCGIFFLAGS.
    let flags = unsafe { ifr.ifr_ifru.ifru_flags };
    ifr.ifr_ifru.ifru_flags =
        flags | (libc::IFF_UP as libc::c_short) | (libc::IFF_NOARP as libc::c_short);
    // SAFETY: valid AF_INET socket and ifreq pointer.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_packet_socket(tap_name: &str) -> io::Result<OwnedFd> {
    let cname = CString::new(tap_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in TAP name"))?;
    // SAFETY: valid NUL-terminated interface name.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::last_os_error());
    }
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: plain AF_PACKET socket syscall.
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::c_int::from(proto),
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid newly opened descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // Best-effort kernel filter to drop our own transmitted frames before copying to userspace.
    let one: libc::c_int = 1;
    // SAFETY: valid fd and stack integer option value.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            PACKET_IGNORE_OUTGOING,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    // SAFETY: zeroed sockaddr_ll is valid.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = proto;
    addr.sll_ifindex = ifindex as libc::c_int;
    // SAFETY: valid AF_PACKET fd and sockaddr_ll pointer/length.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn create_epoll() -> io::Result<OwnedFd> {
    // SAFETY: plain epoll_create1 syscall.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid newly opened epoll fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn epoll_add(epoll_fd: RawFd, fd: RawFd, events: libc::c_int, token: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events: events as u32, u64: token };
    // SAFETY: valid epoll fd, target fd, and stack epoll_event.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &raw mut ev) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn epoll_mod(epoll_fd: RawFd, fd: RawFd, events: libc::c_int, token: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events: events as u32, u64: token };
    // SAFETY: valid epoll fd, target fd, and stack epoll_event.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_MOD, fd, &raw mut ev) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn epoll_wait_nonblocking(epoll_fd: RawFd, events: &mut [libc::epoll_event]) -> libc::c_int {
    // SAFETY: valid epoll fd and live events slice.
    unsafe { libc::epoll_wait(epoll_fd, events.as_mut_ptr(), events.len() as libc::c_int, 0) }
}

fn random_seed() -> u64 {
    let mut seed = [0u8; 8];
    // SAFETY: getrandom fills an 8-byte stack buffer.
    let rc = unsafe { libc::getrandom(seed.as_mut_ptr().cast(), seed.len(), 0) };
    if rc == 8 {
        u64::from_ne_bytes(seed)
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    /// Regression test for review #445 #2825 and review #447 #2850/#2851: sustained bursts of
    /// both malformed (discarded) frames and valid Ethernet/IPv4 frames stay bounded per turn,
    /// retain epoll readiness without stalling, and cancel promptly.
    #[tokio::test]
    async fn backpressure_and_discarded_burst_yield_without_livelock() {
        let (peer, pump_side) = UnixDatagram::pair().unwrap();
        pump_side.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let packet_fd: OwnedFd = pump_side.into();

        // Build a minimal Ethernet + IPv4 frame addressed to gateway 10.0.2.1 so `Stack::inspect`
        // accepts it into the RX queue (not discarded), plus send malformed frames too.
        let mut valid_frame = [0u8; 64];
        valid_frame[0..6].copy_from_slice(&machine_net::GATEWAY_MAC);
        valid_frame[6..12].copy_from_slice(&GUEST_MAC);
        valid_frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        valid_frame[14] = 0x45; // IPv4, IHL=5
        valid_frame[16..18].copy_from_slice(&40u16.to_be_bytes());
        valid_frame[23] = 17; // UDP
        valid_frame[26..30].copy_from_slice(&[10, 0, 2, 2]);
        valid_frame[30..34].copy_from_slice(&[10, 0, 2, 1]);

        let garbage = [0u8; 64];
        for i in 0..300 {
            let f = if i % 2 == 0 { &valid_frame } else { &garbage };
            if peer.send(f).is_err() {
                break;
            }
        }

        let epoll_fd = create_epoll().unwrap();
        epoll_add(epoll_fd.as_raw_fd(), packet_fd.as_raw_fd(), libc::EPOLLIN, TAP_TOKEN).unwrap();
        // SAFETY: `epoll_fd` is an exclusively owned `OwnedFd`.
        let async_epoll =
            unsafe { AsyncFd::register_with_interest(epoll_fd, Interest::READABLE) }.unwrap();
        let shared = Shared::new(NetworkConfig::default()).unwrap();
        let (stop, stop_rx) = watch::channel(false);

        let task =
            tokio::spawn(run_pump("test-tap".into(), shared, packet_fd, async_epoll, stop_rx));
        for _ in 0..10 {
            for _ in 0..80 {
                let _ = peer.send(&garbage);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = stop.send(true);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("pump must not livelock under RX backpressure or discarded-frame burst")
            .unwrap();
    }
}
