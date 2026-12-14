// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The guest's network as the VMM sees it: a smoltcp interface that is the
//! guest's gateway, terminating the guest's TCP connections and relaying
//! each to a host socket the VMM opens on the guest's behalf, and answering
//! its DNS queries.
//!
//! The stack does no I/O of its own: frames come in through
//! [`guest_frame`](Stack::guest_frame) and go out through
//! [`take_frame`](Stack::take_frame), host sockets are opened through a
//! [`HostNet`] whose readiness comes back through
//! [`host_event`](Stack::host_event), and the network thread (or a test, or
//! the fuzzer) drives it all with [`poll`](Stack::poll).
//!
//! A guest connection, from its SYN: the SYN is checked against the egress
//! policy and held while the host connection is made; once that succeeds, a
//! smoltcp socket listening on exactly that destination is created and the
//! SYN replayed into it, so the guest's handshake completes only when the
//! host's did. A denied or failed connection has its SYN replayed with no
//! socket listening, and smoltcp answers it with a RST: the guest's
//! `connect` fails at once with "connection refused". A SYN an ask rule
//! matches waits first for the caller's decider (on its own thread, through
//! [`HostNet::decide`]) or its deadline, whichever comes first.
//!
//! Every connection is logged when it ends (a denied one at once), with
//! what decided it and the bytes it moved.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Checksum, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr,
    IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
};

use super::decide::{ConnectionRequest, Decider};
use super::dns::{self, Rcode};
use super::log::{ConnectionRecord, DecidedBy, bump};
use super::policy::{Action, Destination, Verdict};
use super::{GATEWAY_ADDR, GUEST_ADDR, MTU, PREFIX_LEN, Shared};

/// The gateway's MAC address, and the guest's (locally administered).
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
pub const GUEST_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
/// The largest Ethernet frame: the MTU and the Ethernet header (no FCS).
pub const MAX_FRAME: usize = MTU as usize + 14;
/// The most guest connections (open, or waiting for their host connection)
/// at once; a SYN past it is refused. Each holds two TCP_BUFFERs.
pub const MAX_CONNECTIONS: usize = 128;
/// Each direction's buffer of a relayed TCP connection: what is in flight
/// between the guest and the host socket.
pub const TCP_BUFFER: usize = 256 << 10;
/// The most DNS lookups in flight; a query past it gets SERVFAIL.
const MAX_LOOKUPS: usize = 32;
/// How many addresses the stack remembers names for.
const MAX_NAMED_ADDRS: usize = 4096;
const MAX_NAMES_PER_ADDR: usize = 8;
/// The most frames the stack holds for the guest before smoltcp waits.
const OUT_FRAMES: usize = 256;
/// The most DNS replies waiting to go out; past it, a reply is dropped and
/// the guest asks again.
const DNS_OUT: usize = 32;
/// Rounds of polling and relaying per call to `poll`, while data moves
/// (each sends at most a packet per socket); the network thread polls again
/// at once if more is due.
const POLL_ROUNDS: usize = 64;

/// A host socket's readiness, as epoll reports it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ready {
    pub readable: bool,
    pub writable: bool,
    /// An error or hang-up: reading and writing will say which.
    pub closed: bool,
}

/// A host connection the stack relays a guest connection to.
pub trait HostStream: Read + Write {
    /// Once the non-blocking connect is done (the socket became writable
    /// or failed): whether it succeeded.
    fn connect_result(&self) -> io::Result<()>;
    /// Sends FIN: the guest will write no more.
    fn shutdown_write(&self);
    /// Makes dropping the stream send RST: the guest reset its end.
    fn reset_on_drop(&self);
}

/// Why a name did not resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// The name does not exist (or has no IPv4 address).
    NoName,
    /// The resolver failed; the guest may ask again.
    Failed,
}

/// The host side: sockets and name resolution.
pub trait HostNet {
    type Stream: HostStream;
    /// Starts a non-blocking connection to `to`; its readiness comes back
    /// through [`Stack::host_event`] with `id`.
    fn connect(&mut self, id: u64, to: SocketAddrV4) -> io::Result<Self::Stream>;
    /// Starts resolving `name`; the answer comes back through
    /// [`Stack::resolved`] with `id`.
    fn resolve(&mut self, id: u64, name: String);
    /// Asks `decider` about `request`, elsewhere than on this thread; the
    /// answer (None: the callback panicked or gave none) comes back through
    /// [`Stack::decided`] with `id`, unless its deadline passed first.
    fn decide(&mut self, id: u64, request: ConnectionRequest, decider: Decider);
}

/// What a guest frame is, to the stack.
enum Disposition {
    /// smoltcp handles it.
    Pass,
    Drop,
    /// A connection request from `guest` to `dst`.
    Syn {
        guest: SocketAddrV4,
        dst: SocketAddrV4,
    },
}

enum Phase {
    /// The host connection is being made; the guest's SYN waits.
    Connecting { syn: Vec<u8> },
    /// The host connection succeeded; its SYN waits to be replayed into its
    /// own smoltcp listening socket in isolation on the next poll.
    Ready { syn: Vec<u8> },
    /// Relaying through this smoltcp socket.
    Open(SocketHandle),
}

/// What the log will say about a connection.
struct Meta {
    guest_port: u16,
    /// The host address and port.
    addr: Ipv4Addr,
    port: u16,
    names: Vec<String>,
    verdict: Verdict,
    decided_by: DecidedBy,
    /// When its SYN came.
    started: Instant,
    connected: bool,
    to_host: u64,
    to_guest: u64,
}

/// A connection waiting for the decider.
struct Pending {
    guest: SocketAddrV4,
    dst: SocketAddrV4,
    syn: Vec<u8>,
    deadline: Instant,
    default: Verdict,
    meta: Meta,
}

struct Conn<S> {
    meta: Meta,
    stream: S,
    guest: SocketAddrV4,
    dst: SocketAddrV4,
    phase: Phase,
    /// The host socket may have data, or room, since it last said not.
    readable: bool,
    writable: bool,
    /// The host closed its end; FIN passed on to the guest.
    host_eof: bool,
    /// The guest sent an orderly FIN (socket reached `CloseWait`/`LastAck`/`Closing`/`TimeWait`),
    /// tracked independently of `recv_queue()` so an accepted RST with buffered data is never
    /// mistaken for a graceful close (board 16089).
    guest_fin: bool,
    /// smoltcp transitioned this socket to `Closed` upon accepting a guest `RST` (including from
    /// `LastAck`; board 16089, review 595 #3772).
    guest_reset: bool,
    /// The guest closed its end; FIN passed on to the host.
    host_shut: bool,
    /// Remove once smoltcp has sent what it owes (the RST after an abort).
    remove: bool,
}

/// The names the guest resolved through the VMM, by address, for the
/// policy's name rules, each until its DNS answer's TTL runs out. Bounded:
/// past [`MAX_NAMED_ADDRS`] addresses, expired ones go first, then the one
/// whose names expire soonest.
#[derive(Default)]
struct Names {
    by_addr: HashMap<Ipv4Addr, Vec<(String, Instant)>>,
}

impl Names {
    /// The names `addr` has at `now` (expired ones are forgotten).
    fn get(&mut self, addr: Ipv4Addr, now: Instant) -> Vec<String> {
        let Some(names) = self.by_addr.get_mut(&addr) else {
            return Vec::new();
        };
        names.retain(|(_, expires)| *expires > now);
        let out = names.iter().map(|(n, _)| n.clone()).collect();
        if names.is_empty() {
            self.by_addr.remove(&addr);
        }
        out
    }

    /// `addr` has the name `name` until `expires` (or later, if it had it
    /// longer already).
    fn add(&mut self, addr: Ipv4Addr, name: &str, expires: Instant, now: Instant) {
        let names = self.by_addr.entry(addr).or_default();
        names.retain(|(_, e)| *e > now);
        if let Some((_, e)) = names.iter_mut().find(|(n, _)| n == name) {
            *e = (*e).max(expires);
            return;
        }
        if names.len() == MAX_NAMES_PER_ADDR {
            let soonest = (0..names.len()).min_by_key(|&i| names[i].1).unwrap_or(0);
            names.remove(soonest);
        }
        names.push((name.to_owned(), expires));
        if self.by_addr.len() > MAX_NAMED_ADDRS {
            self.by_addr.retain(|_, names| {
                names.retain(|(_, e)| *e > now);
                !names.is_empty()
            });
            while self.by_addr.len() > MAX_NAMED_ADDRS {
                let soonest = self
                    .by_addr
                    .iter()
                    .filter(|(a, _)| **a != addr)
                    .min_by_key(|(_, names)| names.iter().map(|(_, e)| *e).max())
                    .map(|(a, _)| *a);
                match soonest {
                    Some(a) => self.by_addr.remove(&a),
                    None => break,
                };
            }
        }
    }
}

/// smoltcp's view of the link: frames from the guest to take, frames for
/// the guest it made.
struct Phy {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    checksum: ChecksumCapabilities,
    /// Optional per-poll cap on ingress frames handed to smoltcp (`Some(1)`
    /// while any half-open socket could revert to `Listen` on a RST).
    rx_budget: Option<usize>,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        self.0.push_back(frame);
        r
    }
}

impl phy::Device for Phy {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken, TxToken<'_>)> {
        if self.tx.len() >= OUT_FRAMES {
            return None;
        }
        if let Some(budget) = &mut self.rx_budget {
            if *budget == 0 {
                return None;
            }
            let frame = self.rx.pop_front()?;
            *budget -= 1;
            return Some((RxToken(frame), TxToken(&mut self.tx)));
        }
        let frame = self.rx.pop_front()?;
        Some((RxToken(frame), TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        (self.tx.len() < OUT_FRAMES).then_some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MAX_FRAME;
        caps.checksum = self.checksum.clone();
        caps
    }
}

/// How a stack is set up; the defaults are production's.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Off only for the fuzzer, so that its mutated frames get past the
    /// checksums.
    pub verify_checksums: bool,
    /// Each direction's buffer of a relayed connection.
    pub tcp_buffer: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self { verify_checksums: true, tcp_buffer: TCP_BUFFER }
    }
}

/// The guest's network stack.
pub struct Stack<H: HostNet> {
    iface: Interface,
    phy: Phy,
    sockets: SocketSet<'static>,
    dns: SocketHandle,
    conns: HashMap<u64, Conn<H::Stream>>,
    /// Succeeded host connections waiting for isolated SYN replay, in FIFO order.
    ready_conns: VecDeque<u64>,
    /// Connections waiting for the decider.
    deciding: HashMap<u64, Pending>,
    /// Each connection, connecting or waiting for the decider, by (guest
    /// end, destination).
    tuples: HashMap<(SocketAddrV4, SocketAddrV4), u64>,
    /// Each DNS lookup in flight: who asked, and the query.
    lookups: HashMap<u64, (IpEndpoint, dns::Query)>,
    /// DNS replies to send, in order. The first is in the DNS socket when
    /// `dns_in_socket`: smoltcp holds at most one at a time.
    dns_out: VecDeque<(IpEndpoint, Vec<u8>)>,
    dns_in_socket: bool,
    names: Names,
    shared: Arc<Shared>,
    host: H,
    next_id: u64,
    options: Options,
    /// The time of the last poll or [`set_now`](Self::set_now).
    now: Instant,
    /// The wall clock at `epoch`, in microseconds since the Unix epoch, for
    /// the log's start times.
    wall_epoch: i64,
    epoch: Instant,
}

impl<H: HostNet> Stack<H> {
    /// A stack applying `shared`'s policy, host entries and decider, and
    /// logging to it; its TCP sequence numbers and ports from `seed`.
    pub fn new(shared: Arc<Shared>, host: H, seed: u64, options: Options, now: Instant) -> Self {
        let checksum = if options.verify_checksums {
            ChecksumCapabilities::default()
        } else {
            let mut c = ChecksumCapabilities::ignored();
            c.ipv4 = Checksum::Tx;
            c.udp = Checksum::Tx;
            c.tcp = Checksum::Tx;
            c.icmpv4 = Checksum::Tx;
            c
        };
        let mut phy = Phy { rx: VecDeque::new(), tx: VecDeque::new(), checksum, rx_budget: None };
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut phy, now);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(GATEWAY_ADDR), PREFIX_LEN))
                .expect("one address");
        });
        // AnyIP with a default route through our own address: the
        // interface takes packets for every destination, which is what
        // lets it terminate the guest's connections to any host.
        iface.set_any_ip(true);
        iface.routes_mut().add_default_ipv4_route(GATEWAY_ADDR).expect("one route");

        let mut sockets = SocketSet::new(Vec::new());
        let mut dns = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16 << 10]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16 << 10]),
        );
        dns.bind(IpListenEndpoint { addr: Some(IpAddress::Ipv4(GATEWAY_ADDR)), port: 53 })
            .expect("bind the DNS server");
        let dns = sockets.add(dns);
        Self {
            iface,
            phy,
            sockets,
            dns,
            conns: HashMap::new(),
            ready_conns: VecDeque::new(),
            deciding: HashMap::new(),
            tuples: HashMap::new(),
            lookups: HashMap::new(),
            dns_out: VecDeque::new(),
            dns_in_socket: false,
            names: Names::default(),
            shared,
            host,
            next_id: 0,
            options,
            now,
            wall_epoch: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_micros() as i64),
            epoch: now,
        }
    }

    /// `at`, by the wall clock, in microseconds since the Unix epoch.
    fn wall_micros(&self, at: Instant) -> i64 {
        self.wall_epoch + (at.total_micros() - self.epoch.total_micros())
    }

    /// Sets the stack's clock, for what happens before the next poll
    /// (frames from the guest, answers): the network thread calls it when
    /// it wakes, so that a SYN after a long idle sees the real time.
    pub fn set_now(&mut self, now: Instant) {
        self.now = self.now.max(now);
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// The connections' IDs, for tests and the fuzzer.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn connection_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.conns.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The IDs of the connections waiting for the decider.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn deciding_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.deciding.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The connection (connecting, open or waiting for the decider) from
    /// `guest` to `dst`, if any.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn connection_id(&self, guest: SocketAddrV4, dst: SocketAddrV4) -> Option<u64> {
        self.tuples.get(&(guest, dst)).copied()
    }

    /// Queues a frame for smoltcp while its ingress queue stays bounded.
    fn push_rx(&mut self, frame: Vec<u8>) {
        if self.phy.rx.len() < OUT_FRAMES {
            self.phy.rx.push_back(frame);
        }
    }

    /// A frame from the guest.
    pub fn guest_frame(&mut self, frame: Vec<u8>) {
        match self.inspect(&frame) {
            Disposition::Pass => self.push_rx(frame),
            Disposition::Drop => {}
            Disposition::Syn { guest, dst } => self.syn(guest, dst, frame),
        }
    }

    /// The next frame for the guest.
    pub fn take_frame(&mut self) -> Option<Vec<u8>> {
        self.phy.tx.pop_front()
    }

    /// Whether frames for the guest are waiting.
    pub fn has_frames(&self) -> bool {
        !self.phy.tx.is_empty()
    }

    /// How many guest frames the stack can accept without exceeding its queue
    /// bounds or piling up ingress while its egress queue is full.
    pub fn rx_room(&self) -> usize {
        if self.phy.tx.len() >= OUT_FRAMES {
            0
        } else {
            OUT_FRAMES.saturating_sub(self.phy.rx.len())
        }
    }

    /// Whether smoltcp has output queue room for more frames.
    pub fn has_tx_room(&self) -> bool {
        self.phy.tx.len() < OUT_FRAMES
    }

    /// Whether queued ingress frames or settled SYNs are waiting to be polled.
    pub fn has_pending_rx(&self) -> bool {
        !self.phy.rx.is_empty() || !self.ready_conns.is_empty()
    }

    /// Looks at a guest frame before smoltcp does: what only the VMM
    /// decides (connections, spoofing, pings to elsewhere) is taken out.
    fn inspect(&self, frame: &[u8]) -> Disposition {
        let Ok(eth) = EthernetFrame::new_checked(frame) else {
            return Disposition::Drop;
        };
        match eth.ethertype() {
            EthernetProtocol::Arp => return Disposition::Pass,
            EthernetProtocol::Ipv4 => {}
            // IPv6 and anything else: the guest's link is IPv4 only.
            _ => return Disposition::Drop,
        }
        if eth.dst_addr() != EthernetAddress(GATEWAY_MAC) {
            return Disposition::Drop;
        }
        let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
            return Disposition::Drop;
        };
        let Ok(ip_repr) = Ipv4Repr::parse(&ip, &self.phy.checksum) else {
            return Disposition::Drop;
        };
        // Only the guest's address, unfragmented (smoltcp is built
        // without reassembly; the guest's MTU fits any packet anyway).
        if ip_repr.src_addr != GUEST_ADDR || ip.more_frags() || ip.frag_offset() != 0 {
            return Disposition::Drop;
        }
        let dst = ip_repr.dst_addr;
        match ip_repr.next_header {
            // Echo replies from elsewhere would claim the internet answers.
            IpProtocol::Icmp if dst != GATEWAY_ADDR => Disposition::Drop,
            IpProtocol::Tcp => {
                let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                    return Disposition::Drop;
                };
                let Ok(tcp_repr) =
                    TcpRepr::parse(&tcp, &ip_repr.src_addr.into(), &dst.into(), &self.phy.checksum)
                else {
                    return Disposition::Drop;
                };
                if !tcp.syn() || tcp.ack() {
                    return Disposition::Pass;
                }
                if tcp_repr.control != TcpControl::Syn
                    || tcp.rst()
                    || tcp.fin()
                    || tcp_repr.src_port == 0
                    || tcp_repr.max_seg_size == Some(0)
                {
                    return Disposition::Drop;
                }
                // Not a host to connect to: smoltcp drops or refuses it.
                let subnet = IpCidr::new(IpAddress::Ipv4(GATEWAY_ADDR), PREFIX_LEN);
                if dst.is_broadcast()
                    || dst.is_multicast()
                    || dst.is_unspecified()
                    || (subnet.contains_addr(&IpAddress::Ipv4(dst)) && dst != GATEWAY_ADDR)
                    || tcp_repr.dst_port == 0
                {
                    return Disposition::Pass;
                }
                Disposition::Syn {
                    guest: SocketAddrV4::new(ip_repr.src_addr, tcp_repr.src_port),
                    dst: SocketAddrV4::new(dst, tcp_repr.dst_port),
                }
            }
            _ => Disposition::Pass,
        }
    }

    /// A connection request: the host connection starts if the policy
    /// allows it, and the SYN waits for it; if an ask rule matches, the SYN
    /// waits for the decider first.
    fn syn(&mut self, guest: SocketAddrV4, dst: SocketAddrV4, frame: Vec<u8>) {
        if let Some(id) = self.tuples.get(&(guest, dst)) {
            // A retransmission: dropped while deciding, connecting, or awaiting
            // replay (the replay will come), else smoltcp's to answer.
            if let Some(Phase::Open(_)) = self.conns.get(id).map(|c| &c.phase) {
                self.push_rx(frame);
            }
            return;
        }
        let host = host_addr(*dst.ip());
        let learnt = self.names.get(host, self.now);
        let mut names = self.shared.hosts().names_for(host);
        let (matched, rule) = {
            let policy = self.shared.policy();
            let matched = policy.check(&Destination {
                addr: host.into(),
                port: dst.port(),
                names: &learnt,
                host_names: &names,
            });
            let rule = matched.rule.map(|i| (i, policy.rules()[i].clone()));
            (matched, rule)
        };
        for name in learnt {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let by_rule = match rule {
            Some((index, rule)) => DecidedBy::Rule { index, rule },
            None => DecidedBy::NoRule,
        };
        let meta = Meta {
            guest_port: guest.port(),
            addr: host,
            port: dst.port(),
            names,
            verdict: Verdict::Deny,
            decided_by: DecidedBy::NoRule,
            started: self.now,
            connected: false,
            to_host: 0,
            to_guest: 0,
        };
        if matched.action == Action::Deny {
            return self.refuse(frame, meta, by_rule);
        }
        if self.tuples.len() >= MAX_CONNECTIONS {
            return self.refuse(frame, meta, DecidedBy::ConnectionLimit);
        }
        if matched.action == Action::Allow {
            return self.connect(guest, dst, frame, meta, by_rule);
        }
        let Some(decider) = self.shared.decider() else {
            return self.refuse(frame, meta, DecidedBy::NoCallback);
        };
        let id = self.next_id();
        bump(&self.shared.counters.decisions);
        let request = ConnectionRequest {
            guest_port: guest.port(),
            addr: host,
            port: dst.port(),
            names: meta.names.clone(),
            rule: matched.rule.unwrap_or(0),
        };
        let deadline = self.now + Duration::from_micros(decider.timeout().as_micros() as u64);
        let default = decider.default_verdict();
        self.deciding.insert(id, Pending { guest, dst, syn: frame, deadline, default, meta });
        self.tuples.insert((guest, dst), id);
        self.host.decide(id, request, decider);
    }

    /// Refuses a connection: its SYN goes to smoltcp, which no socket
    /// listens for, so it answers RST.
    fn refuse(&mut self, syn: Vec<u8>, mut meta: Meta, by: DecidedBy) {
        self.push_rx(syn);
        meta.verdict = Verdict::Deny;
        meta.decided_by = by;
        bump(&self.shared.counters.connections_denied);
        self.log(meta);
    }

    /// Starts the host connection for an allowed connection.
    fn connect(
        &mut self,
        guest: SocketAddrV4,
        dst: SocketAddrV4,
        syn: Vec<u8>,
        mut meta: Meta,
        by: DecidedBy,
    ) {
        meta.verdict = Verdict::Allow;
        meta.decided_by = by;
        bump(&self.shared.counters.connections_allowed);
        let id = self.next_id();
        match self.host.connect(id, SocketAddrV4::new(meta.addr, meta.port)) {
            Ok(stream) => {
                self.conns.insert(
                    id,
                    Conn {
                        meta,
                        stream,
                        guest,
                        dst,
                        phase: Phase::Connecting { syn },
                        readable: false,
                        writable: false,
                        host_eof: false,
                        guest_fin: false,
                        guest_reset: false,
                        host_shut: false,
                        remove: false,
                    },
                );
                self.tuples.insert((guest, dst), id);
                self.count_open();
            }
            // Fail this connection and keep serving the rest.
            Err(_) => {
                self.push_rx(syn);
                bump(&self.shared.counters.connections_failed);
                self.log(meta);
            }
        }
    }

    /// The decider's answer about connection `id` (None: it panicked or
    /// gave none, and the default applies). Ignored if the connection's
    /// deadline passed first.
    pub fn decided(&mut self, id: u64, answer: Option<Verdict>) {
        let Some(pending) = self.deciding.remove(&id) else {
            return;
        };
        self.tuples.remove(&(pending.guest, pending.dst));
        match answer {
            Some(verdict) => self.settle(pending, verdict, DecidedBy::Callback),
            None => {
                bump(&self.shared.counters.decisions_failed);
                let default = pending.default;
                self.settle(pending, default, DecidedBy::CallbackFailed);
            }
        }
    }

    fn settle(&mut self, p: Pending, verdict: Verdict, by: DecidedBy) {
        match verdict {
            Verdict::Allow => self.connect(p.guest, p.dst, p.syn, p.meta, by),
            Verdict::Deny => self.refuse(p.syn, p.meta, by),
        }
    }

    /// Applies the default to the connections whose decider ran out of
    /// time.
    fn expire_decisions(&mut self) {
        let now = self.now;
        let mut due: Vec<u64> =
            self.deciding.iter().filter(|(_, p)| p.deadline <= now).map(|(&id, _)| id).collect();
        due.sort_unstable();
        for id in due {
            if let Some(p) = self.deciding.remove(&id) {
                self.tuples.remove(&(p.guest, p.dst));
                bump(&self.shared.counters.decisions_timed_out);
                let default = p.default;
                self.settle(p, default, DecidedBy::CallbackTimeout);
            }
        }
    }

    /// When the next decider deadline is, from `now`.
    pub fn decision_delay(&self, now: Instant) -> Option<Duration> {
        self.deciding
            .values()
            .map(|p| if p.deadline > now { p.deadline - now } else { Duration::ZERO })
            .min()
    }

    fn count_open(&self) {
        self.shared.counters.connections_open.store(self.conns.len() as u64, Ordering::Relaxed);
    }

    /// Logs a connection that ended.
    fn log(&self, meta: Meta) {
        let wall = self.wall_micros(meta.started);
        let started = if wall >= 0 {
            UNIX_EPOCH + std::time::Duration::from_micros(wall as u64)
        } else {
            UNIX_EPOCH
        };
        let lasted = (self.now.total_micros() - meta.started.total_micros()).max(0);
        self.shared.record(ConnectionRecord {
            guest_port: meta.guest_port,
            addr: meta.addr,
            port: meta.port,
            names: meta.names,
            verdict: meta.verdict,
            decided_by: meta.decided_by,
            connected: meta.connected,
            bytes_to_host: meta.to_host,
            bytes_to_guest: meta.to_guest,
            started,
            duration: std::time::Duration::from_micros(lasted as u64),
        });
    }

    /// A host socket's readiness changed.
    pub fn host_event(&mut self, id: u64, ready: Ready) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        conn.readable |= ready.readable || ready.closed;
        conn.writable |= ready.writable || ready.closed;
        let done = ready.writable || ready.closed;
        let Phase::Connecting { syn } = &mut conn.phase else {
            return;
        };
        if !done {
            return;
        }
        let syn = std::mem::take(syn);
        let connected = conn.stream.connect_result().is_ok();
        conn.meta.connected = connected;
        if !connected {
            // With no socket listening, smoltcp refuses the replayed SYN.
            bump(&self.shared.counters.connections_failed);
            self.forget(id);
            self.push_rx(syn);
            return;
        }
        conn.phase = Phase::Ready { syn };
        self.ready_conns.push_back(id);
    }

    /// Replays each succeeded connection's SYN into its own smoltcp listening
    /// socket in isolation, so neither a denied/failed SYN nor another
    /// concurrent connection to the same destination can claim or swap it.
    fn settle_ready(&mut self, now: Instant) {
        while self.phy.tx.len() < OUT_FRAMES {
            let Some(id) = self.ready_conns.pop_front() else {
                break;
            };
            let Some(conn) = self.conns.get_mut(&id) else {
                continue;
            };
            let Phase::Ready { syn } = &mut conn.phase else {
                continue;
            };
            let syn = std::mem::take(syn);
            let guest = conn.guest;
            let dst = conn.dst;
            let mut socket = self.new_socket();
            let listen =
                IpListenEndpoint { addr: Some(IpAddress::Ipv4(*dst.ip())), port: dst.port() };
            if socket.listen(listen).is_err() {
                self.forget(id);
                continue;
            }
            let handle = self.sockets.add(socket);
            let saved_rx = std::mem::replace(&mut self.phy.rx, VecDeque::from([syn]));
            self.phy.rx_budget = None;
            self.poll_iface(now);
            let unconsumed = self.phy.rx.pop_front();
            self.phy.rx = saved_rx;
            if let Some(syn) = unconsumed {
                // `phy.tx` filled before smoltcp took the SYN; retry once it drains.
                self.sockets.remove(handle);
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.phase = Phase::Ready { syn };
                }
                self.ready_conns.push_front(id);
                break;
            }
            let expected = IpEndpoint::new(IpAddress::Ipv4(*guest.ip()), guest.port());
            let socket = self.sockets.get::<tcp::Socket>(handle);
            let accepted =
                socket.state() != tcp::State::Listen && socket.remote_endpoint() == Some(expected);
            if accepted {
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.phase = Phase::Open(handle);
                }
            } else {
                self.sockets.remove(handle);
                self.forget(id);
            }
        }
    }

    /// Whether any open relay socket is still in `SynReceived` (a passive
    /// smoltcp 0.12 socket in `SynReceived` returns to `Listen` on an accepted
    /// RST, which must be pruned before dispatching the next ingress frame).
    fn has_half_open(&self) -> bool {
        self.conns.values().any(|conn| {
            matches!(
                conn.phase,
                Phase::Open(h) if self.sockets.get::<tcp::Socket>(h).state() == tcp::State::SynReceived
            )
        })
    }

    /// Removes any open relay socket that reverted to `Listen` or whose remote
    /// endpoint no longer matches its authorized guest tuple.
    fn prune_listeners(&mut self) {
        let reverted: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, conn)| {
                let Phase::Open(handle) = conn.phase else {
                    return None;
                };
                let socket = self.sockets.get::<tcp::Socket>(handle);
                let expected =
                    IpEndpoint::new(IpAddress::Ipv4(*conn.guest.ip()), conn.guest.port());
                let reverted_to_listen = socket.state() == tcp::State::Listen;
                let wrong_peer = socket.remote_endpoint().is_some_and(|ep| ep != expected);
                (reverted_to_listen || wrong_peer).then_some(id)
            })
            .collect();
        for id in reverted {
            self.forget(id);
        }
    }

    /// A smoltcp socket for a relayed connection.
    fn new_socket(&self) -> tcp::Socket<'static> {
        let buffer = self.options.tcp_buffer;
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; buffer]),
            tcp::SocketBuffer::new(vec![0; buffer]),
        );
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket
    }

    /// The answer to DNS lookup `id`.
    pub fn resolved(&mut self, id: u64, result: Result<Vec<Ipv4Addr>, LookupError>) {
        let Some((endpoint, query)) = self.lookups.remove(&id) else {
            return;
        };
        let ttl = self.dns_ttl();
        let reply = match result {
            Ok(addrs) => {
                let expires = self.now + Duration::from_secs(u64::from(ttl));
                for addr in &addrs {
                    self.names.add(*addr, &query.name, expires, self.now);
                }
                dns::reply(&query, Rcode::NoError, &addrs, ttl)
            }
            Err(LookupError::NoName) => dns::reply(&query, Rcode::NxDomain, &[], 0),
            Err(LookupError::Failed) => dns::reply(&query, Rcode::ServFail, &[], 0),
        };
        self.send_dns(&reply, endpoint);
    }

    /// The TTL of the DNS server's answers, in seconds.
    fn dns_ttl(&self) -> u32 {
        u32::try_from(self.shared.dns_ttl.as_secs()).unwrap_or(u32::MAX)
    }

    /// When the stack next needs [`poll`](Self::poll), if nothing else
    /// happens first: smoltcp's timers, and the decider's deadlines.
    pub fn poll_delay(&mut self, now: Instant) -> Option<Duration> {
        if !self.ready_conns.is_empty() && self.phy.tx.len() < OUT_FRAMES {
            return Some(Duration::ZERO);
        }
        let smoltcp = self.iface.poll_delay(now, &self.sockets);
        match (smoltcp, self.decision_delay(now)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Polls smoltcp once and marks any open connection whose buffered guest `rx_buffer` was
    /// discarded on transition to `Closed` (such as TIME-WAIT or retransmit timeout calling
    /// `Socket::reset()`, review 605 #3834) as `guest_reset = true` so the relay never reports
    /// truncated guest data as orderly EOF.
    fn poll_iface(&mut self, now: Instant) {
        let had_rx_queued: Vec<(u64, SocketHandle)> = self
            .conns
            .iter()
            .filter_map(|(&id, conn)| {
                let Phase::Open(handle) = conn.phase else {
                    return None;
                };
                let socket = self.sockets.get::<tcp::Socket>(handle);
                (socket.state() != tcp::State::Closed && socket.recv_queue() > 0)
                    .then_some((id, handle))
            })
            .collect();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        for (id, handle) in had_rx_queued {
            let socket = self.sockets.get::<tcp::Socket>(handle);
            if socket.state() == tcp::State::Closed
                && socket.recv_queue() == 0
                && let Some(conn) = self.conns.get_mut(&id)
            {
                conn.guest_reset = true;
            }
        }
    }

    /// Lets smoltcp take the guest's frames and make its own, answers DNS
    /// queries, and relays data between guest and host connections, until
    /// nothing moves (or a few rounds have passed).
    pub fn poll(&mut self, now: Instant) {
        self.set_now(now);
        let now = self.now;
        self.expire_decisions();
        self.settle_ready(now);
        self.prune_listeners();
        for _ in 0..POLL_ROUNDS {
            let needs_single_step =
                self.has_half_open() || self.phy.rx.iter().any(|f| rst_tuple(f).is_some());
            if needs_single_step && !self.phy.rx.is_empty() {
                while !self.phy.rx.is_empty() && self.phy.tx.len() < OUT_FRAMES {
                    let before = self.phy.rx.len();
                    let rst_target = self.phy.rx.front().and_then(|frame| {
                        let tuple = rst_tuple(frame)?;
                        let &id = self.tuples.get(&tuple)?;
                        let conn = self.conns.get(&id)?;
                        let Phase::Open(handle) = conn.phase else { return None };
                        (self.sockets.get::<tcp::Socket>(handle).state() != tcp::State::Closed)
                            .then_some((id, handle))
                    });
                    self.phy.rx_budget = Some(1);
                    self.poll_iface(now);
                    self.phy.rx_budget = None;
                    if let Some((id, handle)) = rst_target
                        && self.phy.rx.len() < before
                        && self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Closed
                        && let Some(conn) = self.conns.get_mut(&id)
                    {
                        conn.guest_reset = true;
                    }
                    self.prune_listeners();
                    if self.phy.rx.len() == before
                        || (!self.has_half_open()
                            && !self.phy.rx.iter().any(|f| rst_tuple(f).is_some()))
                    {
                        break;
                    }
                }
                if !self.phy.rx.is_empty() && self.phy.tx.len() < OUT_FRAMES {
                    self.poll_iface(now);
                    self.prune_listeners();
                }
            } else {
                self.poll_iface(now);
                self.prune_listeners();
            }
            self.flow_dns();
            // What these queue (replies, relayed data, closes) goes out on
            // the next round's poll; and smoltcp sends one packet per socket
            // a round, so go on while it has more to send at once.
            let answered = self.serve_dns();
            let relayed = self.relay();
            let sending = self.phy.tx.len() < OUT_FRAMES
                && self.iface.poll_delay(now, &self.sockets) == Some(Duration::ZERO);
            if !answered && !relayed && !sending {
                break;
            }
        }
    }

    /// Answers the DNS queries received; returns whether there were any.
    fn serve_dns(&mut self) -> bool {
        let mut any = false;
        loop {
            let socket = self.sockets.get_mut::<udp::Socket>(self.dns);
            let Ok((data, meta)) = socket.recv() else {
                return any;
            };
            let (data, endpoint) = (data.to_vec(), meta.endpoint);
            self.dns_query(&data, endpoint);
            any = true;
        }
    }

    fn dns_query(&mut self, data: &[u8], from: IpEndpoint) {
        let query = match dns::parse_query(data) {
            Ok(q) => q,
            Err(invalid) => {
                if let Some(reply) = dns::error_reply(invalid) {
                    self.send_dns(&reply, from);
                }
                return;
            }
        };
        bump(&self.shared.counters.dns_queries);
        let resolves = self.shared.policy().resolves(&query.name);
        let ttl = self.dns_ttl();
        let reply = if !resolves {
            bump(&self.shared.counters.dns_refused);
            dns::reply(&query, Rcode::NxDomain, &[], 0)
        } else if query.qclass != dns::CLASS_IN {
            dns::reply(&query, Rcode::NotImp, &[], 0)
        } else if query.qtype != dns::TYPE_A {
            // The guest's network is IPv4 only: other types (AAAA, ...)
            // have no data, so resolvers move on to A at once.
            dns::reply(&query, Rcode::NoError, &[], ttl)
        } else if let Some(addrs) = self.shared.hosts().guest_addrs(&query.name) {
            // The caller's entry, never the host's resolver; the policy
            // matches its names through the entries, not as learnt names.
            dns::reply(&query, Rcode::NoError, &addrs, ttl)
        } else if self.lookups.len() >= MAX_LOOKUPS {
            dns::reply(&query, Rcode::ServFail, &[], 0)
        } else {
            let id = self.next_id();
            let name = query.name.clone();
            self.lookups.insert(id, (from, query));
            self.host.resolve(id, name);
            return;
        };
        self.send_dns(&reply, from);
    }

    fn send_dns(&mut self, reply: &[u8], to: IpEndpoint) {
        // A full queue drops the reply; the guest asks again.
        if self.dns_out.len() < DNS_OUT {
            self.dns_out.push_back((to, reply.to_vec()));
            self.flow_dns();
        }
    }

    /// Moves the next DNS reply into the DNS socket once smoltcp has sent
    /// the one before.
    fn flow_dns(&mut self) {
        let socket = self.sockets.get_mut::<udp::Socket>(self.dns);
        if socket.send_queue() != 0 {
            return;
        }
        if std::mem::take(&mut self.dns_in_socket) {
            self.dns_out.pop_front();
        }
        while let Some((to, reply)) = self.dns_out.front() {
            if socket.send_slice(reply, *to).is_ok() {
                self.dns_in_socket = true;
                return;
            }
            // Cannot be sent (larger than the socket's buffer): dropped.
            self.dns_out.pop_front();
        }
    }

    /// Moves data between each open connection's smoltcp socket and its
    /// host socket, passes closes on, and removes finished connections.
    /// Returns whether anything moved.
    fn relay(&mut self) -> bool {
        let mut progress = false;
        let mut finished = Vec::new();
        for (&id, conn) in &mut self.conns {
            let Phase::Open(handle) = conn.phase else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if conn.remove {
                // Aborted: removed once its RST has gone out (smoltcp then
                // forgets the remote end), not before: a full queue for the
                // guest holds the RST back, and removing the socket would
                // leave the guest's end open for good.
                if socket.remote_endpoint().is_none() {
                    finished.push(id);
                }
                continue;
            }
            if matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
            ) {
                conn.guest_fin = true;
            }
            match socket.state() {
                // The replayed SYN did not reach the socket: never use a
                // listener another connection's SYN could reach.
                tcp::State::Listen => {
                    finished.push(id);
                    continue;
                }
                // Orderly close (not a reset, which leaves buffered bytes in
                // smoltcp's receive queue while transitioning directly to
                // `Closed`; board 16089): drain the guest's remaining data and
                // pass its FIN on to the host before retiring the connection.
                // In TIME-WAIT, smoltcp's timer bounds the wait for a host that
                // never takes it; in CLOSED (after LAST-ACK or TIME-WAIT), both
                // `guest_fin` and `host_eof` must have been observed.
                tcp::State::TimeWait if !conn.host_shut => {
                    progress |= relay_one(conn, socket, &self.shared);
                    if conn.host_shut {
                        finished.push(id);
                    }
                    continue;
                }
                tcp::State::Closed
                    if !conn.host_shut && !conn.guest_reset && conn.guest_fin && conn.host_eof =>
                {
                    progress |= relay_one(conn, socket, &self.shared);
                    if conn.host_shut {
                        finished.push(id);
                    }
                    continue;
                }
                tcp::State::Closed | tcp::State::TimeWait => {
                    if conn.guest_reset || !(conn.host_eof && conn.host_shut) {
                        // The guest reset the connection: so do we.
                        conn.stream.reset_on_drop();
                    }
                    finished.push(id);
                    continue;
                }
                _ => {}
            }
            progress |= relay_one(conn, socket, &self.shared);
        }
        for id in finished {
            self.forget(id);
            progress = true;
        }
        progress
    }

    /// Removes connection `id` and its smoltcp socket, closing the host
    /// socket.
    fn forget(&mut self, id: u64) {
        if let Some(conn) = self.conns.remove(&id) {
            self.tuples.remove(&(conn.guest, conn.dst));
            if let Phase::Open(handle) = conn.phase {
                self.sockets.remove(handle);
            }
            self.count_open();
            self.log(conn.meta);
        }
    }

    /// Checks the stack's bookkeeping, for tests and the fuzzer.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn check_invariants(&self) {
        assert!(self.conns.len() + self.deciding.len() <= MAX_CONNECTIONS);
        assert_eq!(self.conns.len() + self.deciding.len(), self.tuples.len());
        for (key, id) in &self.tuples {
            match (self.conns.get(id), self.deciding.get(id)) {
                (Some(conn), None) => assert_eq!((conn.guest, conn.dst), *key),
                (None, Some(p)) => assert_eq!((p.guest, p.dst), *key),
                _ => panic!("connection {id} is in neither table, or in both"),
            }
        }
        let counters = self.shared.counters.snapshot();
        assert_eq!(counters.connections_open, self.conns.len() as u64);
        assert!(counters.decisions_timed_out + counters.decisions_failed <= counters.decisions);
        let log = self.shared.log();
        assert!(log.len() <= log.capacity());
        drop(log);
        assert!(self.lookups.len() <= MAX_LOOKUPS);
        assert!(self.names.by_addr.len() <= MAX_NAMED_ADDRS);
        assert!(self.dns_out.len() <= DNS_OUT);
        let dns = self.sockets.get::<udp::Socket>(self.dns);
        assert!(!self.dns_in_socket || !self.dns_out.is_empty());
        assert!(dns.send_queue() == 0 || self.dns_in_socket);
        let open = self.conns.values().filter(|c| matches!(c.phase, Phase::Open(_))).count();
        // The DNS socket, and one per open connection.
        assert_eq!(self.sockets.iter().count(), open + 1);
        for conn in self.conns.values() {
            if let Phase::Open(handle) = conn.phase {
                let socket = self.sockets.get::<tcp::Socket>(handle);
                assert_ne!(socket.state(), tcp::State::Listen);
                if let Some(ep) = socket.remote_endpoint() {
                    let expected =
                        IpEndpoint::new(IpAddress::Ipv4(*conn.guest.ip()), conn.guest.port());
                    assert_eq!(ep, expected);
                }
            }
        }
        let ready = self.conns.values().filter(|c| matches!(c.phase, Phase::Ready { .. })).count();
        assert_eq!(self.ready_conns.len(), ready);
        for id in &self.ready_conns {
            assert!(matches!(self.conns.get(id).map(|c| &c.phase), Some(Phase::Ready { .. })));
        }
        assert!(self.phy.tx.len() <= OUT_FRAMES);
        assert!(self.phy.rx.len() <= OUT_FRAMES);
        for frame in &self.phy.tx {
            assert!(frame.len() <= MAX_FRAME, "{} byte frame", frame.len());
        }
    }
}

/// Extracts `(guest, dst)` if `frame` is an IPv4 TCP segment carrying the `RST` flag (board 16089,
/// review 595 #3772).
fn rst_tuple(frame: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4)> {
    // Malformed packets have no parsed representation.
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    // Malformed packets have no parsed representation.
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    // Malformed packets have no parsed representation.
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    tcp.rst().then(|| {
        (
            SocketAddrV4::new(ip.src_addr(), tcp.src_port()),
            SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()),
        )
    })
}

/// The host address a guest destination stands for: the gateway is the
/// host's loopback; anything else is itself.
fn host_addr(dst: Ipv4Addr) -> Ipv4Addr {
    if dst == GATEWAY_ADDR { Ipv4Addr::LOCALHOST } else { dst }
}

/// Moves what can move between one connection's sockets, counting the
/// bytes; returns whether anything did.
fn relay_one<S: HostStream>(
    conn: &mut Conn<S>,
    socket: &mut tcp::Socket<'_>,
    shared: &Shared,
) -> bool {
    let (to_host, to_guest) = (conn.meta.to_host, conn.meta.to_guest);
    let progress = relay_data(conn, socket);
    let counters = &shared.counters;
    counters.bytes_to_host.fetch_add(conn.meta.to_host - to_host, Ordering::Relaxed);
    counters.bytes_to_guest.fetch_add(conn.meta.to_guest - to_guest, Ordering::Relaxed);
    progress
}

fn relay_data<S: HostStream>(conn: &mut Conn<S>, socket: &mut tcp::Socket<'_>) -> bool {
    let stream = &mut conn.stream;
    let mut progress = false;
    // Host to guest.
    while conn.readable && !conn.host_eof && socket.can_send() {
        let read = socket.send(|buf| match stream.read(buf) {
            Ok(n) => (n, Ok(n)),
            Err(e) => (0, Err(e)),
        });
        match read {
            Ok(Ok(0)) => {
                conn.host_eof = true;
                socket.close();
                progress = true;
            }
            Ok(Ok(n)) => {
                conn.meta.to_guest += n as u64;
                progress = true;
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => conn.readable = false,
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            // Fail this connection and keep serving the rest.
            Ok(Err(_)) => {
                socket.abort();
                conn.remove = true;
                return true;
            }
            // The loop ends when the channel no longer supplies work.
            Err(_) => break,
        }
    }
    // Data the host sends while the guest cannot take it yet (its handshake
    // is not finished, or the buffer is full) stays in the host socket: the
    // readable flag stays set until a read would block. A guest that resets
    // the connection closes the socket (state Closed, in `relay`).
    // Guest to host.
    while conn.writable && socket.can_recv() {
        let written = socket.recv(|buf| match stream.write(buf) {
            Ok(n) => (n, Ok(n)),
            Err(e) => (0, Err(e)),
        });
        match written {
            Ok(Ok(0)) => {
                socket.abort();
                conn.remove = true;
                return true;
            }
            Ok(Ok(n)) => {
                conn.meta.to_host += n as u64;
                progress = true;
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => conn.writable = false,
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            // Fail this connection and keep serving the rest.
            Ok(Err(_)) => {
                socket.abort();
                conn.remove = true;
                return true;
            }
            // The loop ends when the channel no longer supplies work.
            Err(_) => break,
        }
    }
    // The guest sent FIN and everything before it went to the host.
    if conn.guest_fin && !conn.host_shut && socket.recv_queue() == 0 {
        stream.shutdown_write();
        conn.host_shut = true;
        progress = true;
    }
    progress
}
