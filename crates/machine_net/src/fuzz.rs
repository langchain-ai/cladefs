// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Fuzzing the guest-facing network code (doc-30: guest-facing parsers are
//! fuzzed): the whole path a guest frame takes into the VMM, through the
//! stack's own inspection, smoltcp, the DNS server and the relay, with a
//! fake host so that no real socket or thread is involved.
//!
//! The decider's questions are answered (or left to time out) by the fuzz
//! input, the caller's host entries are set, and time jumps far enough for
//! learnt names to expire.
//!
//! Beside raw frames, the input drives guest connections that follow TCP
//! ([`TcpGuest`]), so that data moves both ways; every byte that reaches
//! either end is checked against what the other sent.
//!
//! The cargo-fuzz targets in `crates/libmachine/fuzz` call
//! [`guest_frames`] and [`dns_query`] (with the `fuzzing` feature); the
//! tests below run the same harness over seeds and their mutations, so
//! that every `cargo test` exercises it.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, Icmpv4Packet, Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl,
    TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};

use super::decide::{ConnectionRequest, Decider};
use super::hosts::Hosts;
use super::policy::{EgressPolicy, HostPattern, Verdict};
use super::stack::{
    GATEWAY_MAC, GUEST_MAC, HostNet, HostStream, LookupError, MAX_FRAME, Options, Ready, Stack,
};
use super::{GATEWAY_ADDR, GUEST_ADDR, NetworkConfig, Shared};

/// A host whose connections and lookups the test or fuzzer completes.
#[derive(Debug, Default)]
pub(crate) struct FakeHost {
    /// Every connection asked for, in order.
    pub(crate) connects: Vec<SocketAddrV4>,
    /// Lookups not yet answered: (id, name).
    pub(crate) lookups: Vec<(u64, String)>,
    /// Every question for the decider, in order: (id, request).
    pub(crate) decisions: Vec<(u64, ConnectionRequest)>,
    /// Connections fail.
    pub(crate) refuse: bool,
    /// What the far end of each connection's stream saw, by connection ID.
    ends: HashMap<u64, Arc<Mutex<HostEnd>>>,
}

impl FakeHost {
    /// What the far end of connection `id`'s stream saw, once it connected.
    pub(crate) fn end(&self, id: u64) -> Option<MutexGuard<'_, HostEnd>> {
        self.ends.get(&id).map(|end| lock(end))
    }
}

/// A host end, locked: a check that fails while it is held (the fuzzer goes
/// on after a panic, and streams are dropped as it unwinds) leaves it as is.
fn lock(end: &Mutex<HostEnd>) -> MutexGuard<'_, HostEnd> {
    end.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the far end of a host connection saw: the bytes written to it, and
/// how the stream ended.
#[derive(Debug)]
pub(crate) struct HostEnd {
    pub(crate) written: Vec<u8>,
    /// The stack passed a FIN on (`shutdown_write`).
    pub(crate) shut: bool,
    /// The stack asked for the stream to be reset when closed.
    pub(crate) reset: bool,
    /// The stream is closed: with a FIN, unless reset.
    pub(crate) dropped: bool,
    /// The host has taken nothing since its last write would have blocked
    /// (or since it connected). Only a write it takes clears it, not the
    /// stack being told it can take more: smoltcp's timers run before the
    /// relay writes, so TIME-WAIT can run out in that poll.
    pub(crate) blocked: bool,
}

/// The byte a fake host stream sends at `offset`.
pub(crate) fn host_byte(offset: usize) -> u8 {
    (offset % 251) as u8
}

/// The byte a [`TcpGuest`] sends at `offset`.
pub(crate) fn guest_byte(offset: usize) -> u8 {
    (offset * 7 % 253) as u8
}

/// A fake host connection: it sends `pending` bytes ([`host_byte`] at each
/// offset), then EOF; it takes everything written to it (and logs it), but
/// says "would block" every third write, so that both paths run.
#[derive(Debug)]
pub(crate) struct FakeStream {
    fail: bool,
    pending: usize,
    sent: usize,
    writes: usize,
    end: Arc<Mutex<HostEnd>>,
}

impl Read for FakeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.pending).min(3000);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = host_byte(self.sent + i);
        }
        self.pending -= n;
        self.sent += n;
        Ok(n)
    }
}

impl Write for FakeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        let mut end = lock(&self.end);
        if self.writes.is_multiple_of(3) {
            end.blocked = true;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        end.written.extend_from_slice(buf);
        end.blocked = false;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl HostStream for FakeStream {
    fn connect_result(&self) -> io::Result<()> {
        if self.fail { Err(io::ErrorKind::ConnectionRefused.into()) } else { Ok(()) }
    }

    fn shutdown_write(&self) {
        lock(&self.end).shut = true;
    }

    fn reset_on_drop(&self) {
        lock(&self.end).reset = true;
    }
}

impl Drop for FakeStream {
    fn drop(&mut self) {
        lock(&self.end).dropped = true;
    }
}

impl HostNet for FakeHost {
    type Stream = FakeStream;

    fn connect(&mut self, id: u64, to: SocketAddrV4) -> io::Result<FakeStream> {
        self.connects.push(to);
        let end = Arc::new(Mutex::new(HostEnd {
            written: Vec::new(),
            shut: false,
            reset: false,
            dropped: false,
            blocked: true,
        }));
        self.ends.insert(id, end.clone());
        Ok(FakeStream {
            fail: self.refuse || to.port().is_multiple_of(7),
            pending: usize::from(to.port() % 5) * 10_000,
            sent: 0,
            writes: 0,
            end,
        })
    }

    fn resolve(&mut self, id: u64, name: String) {
        self.lookups.push((id, name));
    }

    fn decide(&mut self, id: u64, request: ConnectionRequest, _decider: Decider) {
        self.decisions.push((id, request));
    }
}

/// Builds the frames a guest sends, and reads the ones it gets.
pub(crate) mod frames {
    use super::*;

    fn eth(ethertype: EthernetProtocol, len: usize, fill: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let repr = EthernetRepr {
            src_addr: EthernetAddress(GUEST_MAC),
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype,
        };
        let mut buf = vec![0; repr.buffer_len() + len];
        let mut frame = EthernetFrame::new_unchecked(&mut buf[..]);
        repr.emit(&mut frame);
        fill(frame.payload_mut());
        buf
    }

    pub(crate) fn arp(repr: ArpRepr) -> Vec<u8> {
        eth(EthernetProtocol::Arp, repr.buffer_len(), |b| {
            repr.emit(&mut ArpPacket::new_unchecked(b))
        })
    }

    /// An IPv4 frame from `src` to `dst` whose payload `fill` writes.
    pub(crate) fn ip(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        next_header: IpProtocol,
        len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> Vec<u8> {
        let repr =
            Ipv4Repr { src_addr: src, dst_addr: dst, next_header, payload_len: len, hop_limit: 64 };
        eth(EthernetProtocol::Ipv4, repr.buffer_len() + len, |b| {
            let mut packet = Ipv4Packet::new_unchecked(b);
            repr.emit(&mut packet, &ChecksumCapabilities::default());
            fill(packet.payload_mut());
        })
    }

    pub(crate) fn tcp(src: Ipv4Addr, dst: Ipv4Addr, repr: TcpRepr<'_>) -> Vec<u8> {
        ip(src, dst, IpProtocol::Tcp, repr.buffer_len(), |b| {
            repr.emit(
                &mut TcpPacket::new_unchecked(b),
                &src.into(),
                &dst.into(),
                &ChecksumCapabilities::default(),
            )
        })
    }

    pub(crate) fn udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let repr = UdpRepr { src_port: sport, dst_port: dport };
        ip(src, dst, IpProtocol::Udp, repr.header_len() + data.len(), |b| {
            repr.emit(
                &mut UdpPacket::new_unchecked(b),
                &src.into(),
                &dst.into(),
                data.len(),
                |p| p.copy_from_slice(data),
                &ChecksumCapabilities::default(),
            )
        })
    }

    pub(crate) fn icmp(src: Ipv4Addr, dst: Ipv4Addr, repr: Icmpv4Repr<'_>) -> Vec<u8> {
        ip(src, dst, IpProtocol::Icmp, repr.buffer_len(), |b| {
            repr.emit(&mut Icmpv4Packet::new_unchecked(b), &ChecksumCapabilities::default())
        })
    }

    fn ipv4(frame: &[u8]) -> Option<Ipv4Packet<&[u8]>> {
        // Malformed packets have no parsed representation.
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        // Malformed packets have no parsed representation.
        Ipv4Packet::new_checked(eth.payload()).ok()
    }

    /// A TCP segment for the guest: its source address, header (payload left out), and payload.
    /// Checks the checksums the stack wrote.
    pub(crate) fn parse_tcp_from(frame: &[u8]) -> Option<(Ipv4Addr, TcpRepr<'static>, Vec<u8>)> {
        let ip = ipv4(frame)?;
        assert!(ip.verify_checksum());
        if ip.next_header() != IpProtocol::Tcp {
            return None;
        }
        // Malformed packets have no parsed representation.
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        let src = ip.src_addr().into();
        let dst = ip.dst_addr().into();
        // Malformed packets have no parsed representation.
        let repr = TcpRepr::parse(&tcp, &src, &dst, &ChecksumCapabilities::default()).ok()?;
        let payload = repr.payload.to_vec();
        Some((ip.src_addr(), TcpRepr { payload: &[], ..repr }, payload))
    }

    /// The guest's ARP request for the gateway.
    pub(crate) fn arp_request() -> Vec<u8> {
        arp(ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: EthernetAddress(GUEST_MAC),
            source_protocol_addr: GUEST_ADDR,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: GATEWAY_ADDR,
        })
    }
}

/// What a [`TcpGuest`] segment does besides carrying data.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Flags {
    /// The guest closes its end after the data.
    pub(crate) fin: bool,
    /// The guest resets the connection.
    pub(crate) rst: bool,
    /// The guest's window is closed.
    pub(crate) zero_window: bool,
}

/// A guest connection a [`TcpGuest`] drives.
#[derive(Debug)]
pub(crate) struct GuestConn {
    pub(crate) port: u16,
    pub(crate) dst: SocketAddrV4,
    isn: TcpSeqNumber,
    stack_isn: Option<TcpSeqNumber>,
    /// The host's data received in order.
    pub(crate) received: usize,
    /// The stack's FIN came, after all its data.
    pub(crate) received_fin: bool,
    /// The guest's data the stack acknowledged.
    pub(crate) acked: usize,
    /// The guest closed its end after this many bytes.
    pub(crate) fin_at: Option<usize>,
    /// The guest's FIN came in order, within the window the stack last
    /// gave, and after every byte it had sent: as a guest following TCP
    /// sends it.
    fin_in_window: bool,
    /// The end of the furthest data the guest sent.
    sent_end: usize,
    /// Where the window the stack last gave ends, as an offset of the
    /// guest's data (the stack does not scale its window: the guest's SYN
    /// asks for no scaling).
    window_end: usize,
    pub(crate) fin_acked: bool,
    /// The stack reset the connection, or the guest did.
    pub(crate) reset: bool,
    /// The guest acknowledged the stack's FIN: once its own FIN is
    /// acknowledged too, the connection is over, and the guest sends
    /// nothing more.
    fin_ack_sent: bool,
    /// The stack's ID for it, from when it was first seen until its host
    /// stream closed.
    id: Option<u64>,
    /// Its host stream closed, and was checked.
    settled: bool,
}

impl GuestConn {
    pub(crate) fn guest(&self) -> SocketAddrV4 {
        SocketAddrV4::new(GUEST_ADDR, self.port)
    }

    /// The handshake completed, and the stack has not reset it.
    pub(crate) fn open(&self) -> bool {
        self.stack_isn.is_some() && !self.reset
    }
}

/// Guest connections that follow TCP: a guest that sends [`guest_byte`] at
/// each offset (going back to what the stack acknowledged, so nothing is
/// ever missing), acknowledges what it received, and checks that every byte
/// of the host's data is [`host_byte`] at its offset: so a byte lost,
/// duplicated at another offset or damaged anywhere between the two ends
/// is caught.
#[derive(Debug, Default)]
pub(crate) struct TcpGuest {
    pub(crate) conns: Vec<GuestConn>,
    /// Connections a new one with the same ends replaced, until their host
    /// streams close: the stack may still be relaying them.
    retired: Vec<GuestConn>,
    /// Host streams reset, short of the guest's data, by a stack that gave
    /// up on a host that stopped taking it.
    pub(crate) gave_up: usize,
}

fn seq_offset(seq: TcpSeqNumber, base: TcpSeqNumber) -> i64 {
    i64::from(seq.0.wrapping_sub(base.0))
}

impl TcpGuest {
    /// A SYN for a new connection from `port` to `dst`, and the
    /// connection's index (a connection with the same ends is replaced).
    pub(crate) fn connect(&mut self, port: u16, dst: SocketAddrV4) -> (usize, Vec<u8>) {
        let isn = TcpSeqNumber(0x1000_0000_i32.wrapping_add(i32::from(port).wrapping_mul(4099)));
        let conn = GuestConn {
            port,
            dst,
            isn,
            stack_isn: None,
            received: 0,
            received_fin: false,
            acked: 0,
            fin_at: None,
            fin_in_window: false,
            sent_end: 0,
            window_end: 0,
            fin_acked: false,
            reset: false,
            fin_ack_sent: false,
            id: None,
            settled: false,
        };
        let i = match self.conns.iter().position(|c| c.port == port && c.dst == dst) {
            Some(i) => {
                let old = std::mem::replace(&mut self.conns[i], conn);
                if old.id.is_some() {
                    self.retired.push(old);
                }
                i
            }
            None => {
                self.conns.push(conn);
                self.conns.len() - 1
            }
        };
        let syn = frames::tcp(
            GUEST_ADDR,
            *dst.ip(),
            TcpRepr {
                src_port: port,
                dst_port: dst.port(),
                control: TcpControl::Syn,
                seq_number: isn,
                ack_number: None,
                window_len: 65535,
                window_scale: None,
                max_seg_size: Some(1460),
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &[],
            },
        );
        (i, syn)
    }

    /// A segment on connection `i` with `len` bytes of the guest's data
    /// from what the stack acknowledged, acknowledging everything received:
    /// None before the stack's SYN-ACK, or once it reset the connection.
    pub(crate) fn segment(&mut self, i: usize, len: usize, flags: Flags) -> Option<Vec<u8>> {
        let start = self.conns.get(i)?.acked;
        self.segment_at(i, start, len, flags)
    }

    /// [`segment`](Self::segment), with the data from offset `start`
    /// (past what was acknowledged: out of order).
    pub(crate) fn segment_at(
        &mut self,
        i: usize,
        start: usize,
        len: usize,
        flags: Flags,
    ) -> Option<Vec<u8>> {
        let c = self.conns.get_mut(i)?;
        let stack_isn = c.stack_isn?;
        if c.reset || (c.fin_acked && c.fin_ack_sent) {
            return None;
        }
        // After its FIN, the guest only sends the FIN again, or an ACK.
        let (start, len) = match c.fin_at {
            Some(n) => (n + usize::from(c.fin_acked), 0),
            None => (start, len),
        };
        if flags.fin && c.fin_at.is_none() {
            c.fin_at = Some(start + len);
            c.fin_in_window =
                start == c.acked && start + len <= c.window_end && start + len >= c.sent_end;
        }
        c.sent_end = c.sent_end.max(start + len);
        let control = if flags.rst {
            TcpControl::Rst
        } else if c.fin_at.is_some() && !c.fin_acked {
            TcpControl::Fin
        } else if len > 0 {
            TcpControl::Psh
        } else {
            TcpControl::None
        };
        let payload: Vec<u8> = (start..start + len).map(guest_byte).collect();
        let ack = stack_isn + 1 + c.received + usize::from(c.received_fin);
        c.reset |= flags.rst;
        c.fin_ack_sent |= c.received_fin;
        Some(frames::tcp(
            GUEST_ADDR,
            *c.dst.ip(),
            TcpRepr {
                src_port: c.port,
                dst_port: c.dst.port(),
                control,
                seq_number: c.isn + 1 + start,
                ack_number: Some(ack),
                window_len: if flags.zero_window { 0 } else { 65535 },
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None; 3],
                timestamp: None,
                payload: &payload,
            },
        ))
    }

    /// Takes a frame the stack sent the guest; returns whether it was for
    /// one of the connections. Panics on a byte of host data that is not
    /// [`host_byte`] at its offset.
    pub(crate) fn take(&mut self, frame: &[u8]) -> bool {
        let Some((src, repr, payload)) = frames::parse_tcp_from(frame) else {
            return false;
        };
        let from = SocketAddrV4::new(src, repr.src_port);
        let Some(c) =
            self.conns.iter_mut().rev().find(|c| c.port == repr.dst_port && c.dst == from)
        else {
            return false;
        };
        if repr.control == TcpControl::Rst {
            c.reset = true;
            return true;
        }
        if repr.control == TcpControl::Syn && c.stack_isn.is_none() {
            c.stack_isn = Some(repr.seq_number);
        }
        if let Some(ack) = repr.ack_number {
            let acked = seq_offset(ack, c.isn + 1);
            if acked >= 0 {
                let acked = acked as usize;
                c.window_end = acked + usize::from(repr.window_len);
                match c.fin_at {
                    Some(n) => {
                        c.fin_acked |= acked > n;
                        c.acked = c.acked.max(acked.min(n));
                    }
                    None => c.acked = c.acked.max(acked),
                }
            }
        }
        let Some(isn) = c.stack_isn else {
            return true;
        };
        if repr.control == TcpControl::Syn {
            return true;
        }
        let at = seq_offset(repr.seq_number, isn + 1);
        if at < 0 {
            return true;
        }
        let at = at as usize;
        for (i, b) in payload.iter().enumerate() {
            assert_eq!(
                *b,
                host_byte(at + i),
                "host byte {} on guest port {} from {}",
                at + i,
                c.port,
                c.dst
            );
        }
        let end = at + payload.len();
        if at <= c.received && end > c.received {
            c.received = end;
        }
        if repr.control == TcpControl::Fin && end == c.received {
            c.received_fin = true;
        }
        true
    }

    /// Checks what each connection's host stream saw against what the
    /// guest sent, and returns how many bytes the streams of the stack's
    /// connections hold. The host gets the guest's bytes in order, and is
    /// never told of an end the guest did not make: a FIN only once it has
    /// every byte before the guest's (so never a truncated stream that
    /// looks whole), no close without a FIN or a reset once the guest's
    /// data was taken. A connection both ends closed cleanly passes the
    /// guest's FIN on, unless the stack gave up on a host that stopped
    /// taking data and reset it (smoltcp's TIME-WAIT bounds the wait).
    pub(crate) fn check_host_side(&mut self, stack: &Stack<FakeHost>) -> usize {
        let claimed: Vec<u64> =
            self.conns.iter().chain(&self.retired).filter_map(|c| c.id).collect();
        for c in self.conns.iter_mut().filter(|c| c.id.is_none() && !c.settled) {
            c.id = stack.connection_id(c.guest(), c.dst).filter(|id| !claimed.contains(id));
        }
        let mut total = 0;
        for c in self.conns.iter_mut().chain(self.retired.iter_mut()) {
            let Some(id) = c.id else {
                continue;
            };
            let Some(end) = stack.host().end(id) else {
                // Waiting for the decider, with no host stream yet; once it
                // answers, the connection (if any) has an ID of its own.
                if stack.connection_id(c.guest(), c.dst) != Some(id) {
                    c.id = None;
                }
                continue;
            };
            let port = c.port;
            for (i, b) in end.written.iter().enumerate() {
                assert_eq!(
                    *b,
                    guest_byte(i),
                    "guest byte {i} on connection {id} (guest port {port})"
                );
            }
            // smoltcp 0.12 takes a FIN that comes out of order, or past its
            // window, at once, cutting the guest's data before it short
            // (board 17514); and a guest that sent data past its own FIN
            // has no one stream. Both are the guest's own loss, which one
            // following TCP never makes.
            if end.shut && c.fin_in_window {
                assert_eq!(
                    Some(end.written.len()),
                    c.fin_at,
                    "connection {id} (guest port {port}) passed a FIN to the host after {} bytes, \
                     not after the guest's",
                    end.written.len()
                );
            }
            if !end.dropped {
                total += end.written.len();
                continue;
            }
            if !end.shut && !end.reset {
                assert!(
                    end.written.is_empty() && c.acked == 0,
                    "connection {id} (guest port {port}) closed toward the host with no FIN or \
                     reset after the stack took {} of the guest's bytes",
                    c.acked
                );
            }
            if c.open() && c.fin_acked && c.received_fin {
                assert!(
                    end.shut || (end.reset && end.blocked),
                    "connection {id} (guest port {port}) both ends closed was reset toward a \
                     host that was taking its data, with {} of the guest's {:?} bytes written",
                    end.written.len(),
                    c.fin_at
                );
                self.gave_up += usize::from(!end.shut && Some(end.written.len()) != c.fin_at);
            }
            drop(end);
            c.id = None;
            c.settled = true;
        }
        self.retired.retain(|c| c.id.is_some());
        total
    }
}

/// Where the fuzzer's TCP guest connects: allowed by a name rule through a
/// host entry, allowed with host data, asking the decider, a host entry
/// through the gateway, allowed with more host data, and refused by the
/// host (port 14: `FakeHost` fails ports divisible by 7).
const GUEST_DSTS: [(Ipv4Addr, u16); 6] = [
    (Ipv4Addr::new(1, 2, 3, 4), 443),
    (Ipv4Addr::new(9, 9, 9, 9), 4),
    (Ipv4Addr::new(1, 2, 3, 4), 45000),
    (GATEWAY_ADDR, 8081),
    (Ipv4Addr::new(9, 9, 9, 9), 13),
    (Ipv4Addr::new(9, 9, 9, 9), 14),
];

/// The fuzzer's policy: some of everything, so that every path runs.
fn fuzz_policy() -> EgressPolicy {
    EgressPolicy::deny_all()
        .deny(HostPattern::Any, 25)
        .allow(HostPattern::name("*.test").unwrap(), 443)
        .allow(HostPattern::name("mock.svc").unwrap(), 8000..=9000)
        .allow(Ipv4Addr::LOCALHOST, 1..=1024)
        .ask(Ipv4Addr::new(1, 2, 3, 4), 40001..=50000)
        .allow(HostPattern::Any, 1..=40000)
}

/// The fuzzer's network: its policy, host entries, a decider the input
/// answers for (FakeHost never calls it), and a small log.
fn fuzz_shared() -> Arc<Shared> {
    let config = NetworkConfig::new(fuzz_policy())
        .with_hosts(
            Hosts::new()
                .with("mock.svc", Ipv4Addr::LOCALHOST)
                .unwrap()
                .with("one.test", Ipv4Addr::new(1, 2, 3, 4))
                .unwrap(),
        )
        .with_dns_ttl(std::time::Duration::from_secs(5))
        .with_log_capacity(16)
        .with_decider(Decider::new(|_| None).with_timeout(std::time::Duration::from_millis(300)));
    Shared::new(config).expect("a valid configuration")
}

/// What each record of a fuzz input does, by its first byte.
const OP_FRAME: u8 = 0;
const OP_IP: u8 = 1;
const OP_HOST: u8 = 2;
const OP_TIME: u8 = 3;
const OP_LOOKUP: u8 = 4;
const OP_DECIDE: u8 = 5;
const OP_CONNECT: u8 = 6;
const OP_SEGMENT: u8 = 7;
const OPS: u8 = 8;

/// Runs a fuzz input through a fresh stack. The input is records of an
/// operation byte, a 16-bit length and that many bytes: a raw guest frame;
/// an IPv4 payload from the guest (to the gateway or elsewhere, by its
/// first byte; protocol by its second); a host connection becoming ready;
/// time passing; a DNS lookup answered; the decider answering a question;
/// a [`TcpGuest`] connection opened, or a segment on one (data, FIN, RST,
/// a closed window, out of order). Checks the stack's invariants after
/// each, and every byte that reached either end.
pub fn guest_frames(data: &[u8]) {
    run(data);
}

/// What a run reached, for the tests that check the seeds do.
#[derive(Debug, Default)]
struct Reach {
    /// The most host data the guest's connections had received in order.
    to_guest: usize,
    /// The most guest data their host streams had been written.
    to_host: usize,
    /// Host streams the stack reset as their host stopped taking data.
    gave_up: usize,
}

fn run(data: &[u8]) -> Reach {
    let mut reach = Reach::default();
    let policy = fuzz_shared();
    let options = Options { verify_checksums: false, tcp_buffer: 8 << 10 };
    let mut now = Instant::from_millis(0);
    let mut stack = Stack::new(policy.clone(), FakeHost::default(), 0, options, now);
    let mut guest = TcpGuest::default();
    stack.guest_frame(frames::arp_request());
    let mut rest = data;
    while rest.len() >= 3 {
        let op = rest[0] % OPS;
        let len = usize::from(u16::from_le_bytes([rest[1], rest[2]])).min(rest.len() - 3);
        let body = &rest[3..3 + len];
        rest = &rest[3 + len..];
        match op {
            OP_FRAME => stack.guest_frame(body.to_vec()),
            OP_IP if body.len() >= 2 => {
                let dst = match body[0] % 4 {
                    0 => GATEWAY_ADDR,
                    1 => Ipv4Addr::new(1, 2, 3, 4),
                    2 => Ipv4Addr::new(10, 0, 2, 3),
                    _ => Ipv4Addr::new(192, 168, 0, 1),
                };
                let proto = match body[1] % 4 {
                    0 => IpProtocol::Tcp,
                    1 => IpProtocol::Udp,
                    2 => IpProtocol::Icmp,
                    _ => IpProtocol::Unknown(body[1]),
                };
                let payload = &body[2..];
                stack.guest_frame(frames::ip(GUEST_ADDR, dst, proto, payload.len(), |b| {
                    b.copy_from_slice(payload)
                }));
            }
            OP_HOST => {
                let ids = stack.connection_ids();
                if !ids.is_empty() {
                    let id = ids[len % ids.len()];
                    let bits = body.first().copied().unwrap_or(0xff);
                    let ready = Ready {
                        readable: bits & 1 != 0,
                        writable: bits & 2 != 0,
                        closed: bits & 4 != 0,
                    };
                    stack.host_event(id, ready);
                }
            }
            OP_TIME => now += Duration::from_millis(len as u64 * 10),
            OP_LOOKUP => {
                if let Some((id, _)) = stack.host_mut().lookups.pop() {
                    let result = match body.first().map(|b| b % 3) {
                        Some(0) => Err(LookupError::NoName),
                        Some(1) => Err(LookupError::Failed),
                        _ => {
                            Ok(body.as_chunks::<4>().0.iter().map(|&c| Ipv4Addr::from(c)).collect())
                        }
                    };
                    stack.resolved(id, result);
                }
            }
            OP_DECIDE => {
                let ids = stack.deciding_ids();
                if !ids.is_empty() {
                    let id = ids[len % ids.len()];
                    let answer = match body.first().map(|b| b % 3) {
                        Some(0) => None,
                        Some(1) => Some(Verdict::Deny),
                        _ => Some(Verdict::Allow),
                    };
                    stack.decided(id, answer);
                }
            }
            OP_CONNECT => {
                let (addr, port) =
                    GUEST_DSTS[usize::from(body.first().copied().unwrap_or(0)) % GUEST_DSTS.len()];
                let guest_port = 50000 + (len % 64) as u16;
                let (_, syn) = guest.connect(guest_port, SocketAddrV4::new(addr, port));
                stack.guest_frame(syn);
            }
            OP_SEGMENT if !guest.conns.is_empty() => {
                let i = usize::from(body.first().copied().unwrap_or(0)) % guest.conns.len();
                let bits = body.get(1).copied().unwrap_or(0);
                let size = usize::from(u16::from_le_bytes([
                    body.get(2).copied().unwrap_or(0),
                    body.get(3).copied().unwrap_or(0),
                ])) % 9000;
                let flags =
                    Flags { fin: bits & 1 != 0, rst: bits & 2 != 0, zero_window: bits & 4 != 0 };
                let segment = if bits & 8 != 0 {
                    // Out of order: past a gap the guest fills later.
                    let start = guest.conns[i].acked + 1 + usize::from(bits >> 4) * 97;
                    guest.segment_at(i, start, size, flags)
                } else {
                    guest.segment(i, size, flags)
                };
                if let Some(frame) = segment {
                    stack.guest_frame(frame);
                }
            }
            _ => {}
        }
        now += Duration::from_millis(1);
        stack.poll(now);
        stack.check_invariants();
        while let Some(frame) = stack.take_frame() {
            assert!(frame.len() <= MAX_FRAME);
            guest.take(&frame);
        }
        let to_host = guest.check_host_side(&stack);
        let to_guest = guest.conns.iter().map(|c| c.received).sum();
        reach.to_host = reach.to_host.max(to_host);
        reach.to_guest = reach.to_guest.max(to_guest);
    }
    reach.gave_up = guest.gave_up;
    reach
}

/// Runs a fuzz input through the DNS query parser, and the replies built
/// from what it parsed.
pub fn dns_query(data: &[u8]) {
    match super::dns::parse_query(data) {
        Ok(q) => {
            let addrs = [Ipv4Addr::new(1, 2, 3, 4); 40];
            let reply = super::dns::reply(&q, super::dns::Rcode::NoError, &addrs, 60);
            assert!(reply.len() <= 512);
            // The fuzz oracle checks the reply or rejection.
            assert_eq!(super::policy::normalize_name(&q.name).ok().as_deref(), Some(&*q.name));
        }
        Err(invalid) => {
            // The fuzz oracle checks the reply or rejection.
            let _ = super::dns::error_reply(invalid);
        }
    }
}

/// Seed inputs for [`guest_frames`]: a session the fuzzer can mutate from.
pub fn seeds() -> Vec<Vec<u8>> {
    use smoltcp::wire::{TcpControl, TcpSeqNumber};
    let record = |op: u8, body: &[u8]| {
        let mut r = vec![op];
        r.extend_from_slice(&(body.len() as u16).to_le_bytes());
        r.extend_from_slice(body);
        r
    };
    let tcp = |dst: Ipv4Addr, port: u16, control, seq: i32, ack: Option<u32>, payload: &[u8]| {
        frames::tcp(
            GUEST_ADDR,
            dst,
            TcpRepr {
                src_port: 40000,
                dst_port: port,
                control,
                seq_number: TcpSeqNumber(seq),
                ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
                window_len: 1024,
                window_scale: Some(2),
                max_seg_size: Some(1400),
                sack_permitted: true,
                sack_ranges: [None; 3],
                timestamp: None,
                payload,
            },
        )
    };
    let remote = Ipv4Addr::new(1, 2, 3, 4);
    let session = [
        record(OP_FRAME, &tcp(remote, 443, TcpControl::Syn, 0, None, b"")),
        record(OP_HOST, &[7]),
        record(OP_FRAME, &tcp(remote, 443, TcpControl::None, 1, Some(0), b"")),
        record(OP_FRAME, &tcp(remote, 443, TcpControl::Psh, 1, Some(0), b"GET / HTTP/1.0\r\n\r\n")),
        record(OP_HOST, &[1]),
        record(OP_TIME, &[]),
        record(OP_FRAME, &tcp(remote, 443, TcpControl::Fin, 19, Some(1), b"")),
        record(OP_FRAME, &tcp(GATEWAY_ADDR, 25, TcpControl::Syn, 0, None, b"")),
        record(
            OP_FRAME,
            &frames::udp(
                GUEST_ADDR,
                GATEWAY_ADDR,
                5353,
                53,
                &super::dns::query_bytes(1, "a.test", 1),
            ),
        ),
        record(OP_LOOKUP, &[2, 1, 2, 3, 4]),
        record(
            OP_FRAME,
            &frames::icmp(
                GUEST_ADDR,
                GATEWAY_ADDR,
                Icmpv4Repr::EchoRequest { ident: 1, seq_no: 1, data: b"x" },
            ),
        ),
        record(OP_IP, &[1, 0, 0x9c, 0x40, 0x01, 0xbb]),
        // A connection the decider is asked about, and its answer.
        record(OP_FRAME, &tcp(remote, 45000, TcpControl::Syn, 0, None, b"")),
        record(OP_DECIDE, &[2]),
        record(OP_HOST, &[3]),
        // A host entry's name, then a connection to it through the gateway.
        record(
            OP_FRAME,
            &frames::udp(
                GUEST_ADDR,
                GATEWAY_ADDR,
                5353,
                53,
                &super::dns::query_bytes(2, "mock.svc", 1),
            ),
        ),
        record(OP_FRAME, &tcp(GATEWAY_ADDR, 8080, TcpControl::Syn, 0, None, b"")),
        // Long enough for learnt names and the decider to run out.
        record(OP_TIME, &[0; 600]),
        record(OP_FRAME, &tcp(remote, 443, TcpControl::Syn, 0, None, b"")),
    ];
    // A TCP guest's connections: data both ways, with data out of order,
    // half-closed, waiting for the decider.
    let segment = |conn: u8, bits: u8, len: u16| {
        let [lo, hi] = len.to_le_bytes();
        record(OP_SEGMENT, &[conn, bits, lo, hi])
    };
    let guest = [
        record(OP_CONNECT, &[1]),
        record(OP_HOST, &[3]),
        segment(0, 0, 1000),
        record(OP_HOST, &[3]),
        segment(0, 0, 1000),
        segment(0, 0x18, 100),
        segment(0, 0, 2000),
        record(OP_HOST, &[3]),
        segment(0, 0, 0),
        record(OP_CONNECT, &[4]),
        record(OP_HOST, &[3]),
        segment(1, 0, 500),
        segment(0, 1, 16),
        record(OP_HOST, &[3]),
        segment(0, 0, 0),
        segment(1, 0, 0),
        record(OP_CONNECT, &[2]),
        record(OP_DECIDE, &[2]),
        record(OP_HOST, &[3]),
        segment(1, 4, 0),
        segment(0, 0, 0),
        segment(1, 0, 10),
    ];
    // A guest that sends its last data and FIN after the host's FIN, while
    // its host stops taking data (its third write would block), until
    // TIME-WAIT runs out: the stack resets the host stream.
    let stalled = [
        record(OP_CONNECT, &[0]),
        record(OP_HOST, &[3]),
        segment(0, 0, 768),
        segment(0, 0, 0),
        segment(0, 0, 1792),
        record(OP_SEGMENT, &[]),
        segment(0, 1, 16),
        record(OP_TIME, &[0; 1000]),
    ];
    vec![
        session.concat(),
        session[..3].concat(),
        session[7..10].concat(),
        session[12..].concat(),
        guest.concat(),
        guest[..12].concat(),
        stalled.concat(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic generator, so that a failure reproduces.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// The seeds, then mutations of them (bytes flipped, inserted,
    /// removed, ranges duplicated), then plain random inputs.
    #[test]
    fn harness_survives_mutated_and_random_inputs() {
        let seeds = seeds();
        for seed in &seeds {
            guest_frames(seed);
        }
        let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
        for _ in 0..1500 {
            let mut input = seeds[rng.below(seeds.len())].clone();
            for _ in 0..1 + rng.below(8) {
                if input.is_empty() {
                    break;
                }
                let at = rng.below(input.len());
                match rng.below(4) {
                    0 => input[at] ^= 1 << rng.below(8),
                    1 => input.insert(at, rng.next() as u8),
                    2 => {
                        input.remove(at);
                    }
                    _ => {
                        let end = (at + rng.below(64)).min(input.len());
                        let copy = input[at..end].to_vec();
                        input.splice(at..at, copy);
                    }
                }
            }
            guest_frames(&input);
        }
        for _ in 0..300 {
            let len = rng.below(600);
            let input: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            guest_frames(&input);
            dns_query(&input);
        }
    }

    #[test]
    fn dns_harness_survives_mutated_queries() {
        let mut rng = XorShift(7);
        let base = super::super::dns::query_bytes(9, "www.example.test", 1);
        dns_query(&base);
        for _ in 0..3000 {
            let mut q = base.clone();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(q.len());
                q[at] = rng.next() as u8;
            }
            q.truncate(rng.below(q.len() + 1));
            dns_query(&q);
        }
    }

    /// The seeds reach the paths they are for: a host connection made and
    /// a lookup asked for.
    #[test]
    fn seeds_reach_connections_and_lookups() {
        let policy = fuzz_shared();
        assert!(policy.policy().rules().len() > 1);
        let mut stack =
            Stack::new(policy, FakeHost::default(), 0, Options::default(), Instant::from_millis(0));
        stack.guest_frame(frames::arp_request());
        let session = &seeds()[0];
        // The session's first record is the SYN.
        let len = usize::from(u16::from_le_bytes([session[1], session[2]]));
        stack.guest_frame(session[3..3 + len].to_vec());
        stack.poll(Instant::from_millis(1));
        assert_eq!(stack.host().connects.len(), 1);
    }

    /// The TCP guest's seed moves data both ways (so that the fuzzer
    /// starts from transfers, not only from handshakes).
    #[test]
    fn the_guest_seed_moves_data() {
        let seeds = seeds();
        let reach = run(&seeds[4]);
        assert!(reach.to_guest > 10_000, "{reach:?}");
        assert!(reach.to_host >= 4_000, "{reach:?}");
    }

    /// The stalled host's seed runs TIME-WAIT out with the guest's data
    /// still for the host, so that the fuzzer starts from the stack giving
    /// up on a host.
    #[test]
    fn the_stalled_host_seed_gives_up() {
        let seeds = seeds();
        let reach = run(&seeds[6]);
        assert_eq!(reach.gave_up, 1, "{reach:?}");
    }

    /// The host says it can take more at each moment around the one
    /// TIME-WAIT runs out at: before, it takes the guest's data and gets
    /// its FIN; at it or after, smoltcp's timer runs before the relay
    /// writes, and the stack resets a host that took nothing more (review
    /// 1151).
    #[test]
    fn the_host_ready_as_time_wait_runs_out() {
        let stalled = &seeds()[6];
        // Its last record lets 10 s pass.
        let prefix = &stalled[..stalled.len() - 3 - 1000];
        let mut gave_up = Vec::new();
        for waits in 0..20 {
            let mut input = prefix.to_vec();
            input.extend_from_slice(&[OP_TIME, 0xe7, 0x03]);
            input.resize(input.len() + 999, 0);
            input.extend((0..waits).flat_map(|_| [OP_TIME, 0, 0]));
            input.extend_from_slice(&[OP_HOST, 1, 0, 3]);
            gave_up.push(run(&input).gave_up);
        }
        assert!(gave_up.contains(&0) && gave_up.contains(&1), "{gave_up:?}");
    }

    /// Decodes the hex of a fuzz crash report.
    fn from_hex(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> =
            hex.bytes().map(|b| (b as char).to_digit(16).unwrap() as u8).collect();
        digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
    }

    /// The Hunt's coverage-guided fuzzer's finds of 2026-12-15 (board
    /// 17465), as it reported them.
    #[test]
    fn hunt_fuzz_crashes_2026_12_15() {
        // A name of 254 bytes (256 in wire format) the DNS parser took: it
        // counted the name's wire bytes without the root label's.
        dns_query(&from_hex(
            "0000000000010000000000003f6c2d2d2d6c5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f\
             5f5f5f5f6c5f5f5f5f5f5f5f5f5f5f5f5f735f5f5f5f5f5f5f5f5f5f5f5f5f6573740171046d6f636b01\
             6b0165046d6f636b016b017104746573710474657374016b046d6f636b017104746573740174016b046d\
             6f636b01710474657374016b046d6f636b016b016b0474657374016b016b047465737401710474657374\
             0171046d6f636b016b017104746573740171046d6f636b016b04746573710474657374016b046d6f636b\
             01710474657774016b046d6f636b016b016b0474657374016b016b047465737401710474657374017104\
             6d6f636b016b0171047465737401710000000000",
        ));
        // The stalled host's seed, with noise frames: the stack reset the
        // host stream, which the fake host took for a clean close.
        let mut input = from_hex(
            "060100000001000000040000000000020100030704000000000307040000000000070400000000070700\
             000000000004000000000007040000011000000000000100006b0063",
        );
        // The rest is the last record's, time passing: only its length counts.
        input.resize(1070, 0);
        guest_frames(&input);
        // A FIN with data past the stack's window, which smoltcp takes
        // (board 17514): the host is shut after the window's data.
        guest_frames(&from_hex("06000000010000000400000000000201007fff0004000100f4"));
        // Data out of order past where the guest then puts its FIN.
        guest_frames(&from_hex(
            "06000000020000000201000307040000080002000000060100000001000000040000000000070400000110",
        ));
    }

    /// The new seeds reach the decider, the host entries and expiry: run
    /// the session by hand and look at the log.
    #[test]
    fn seeds_reach_the_decider_and_host_entries() {
        let shared = fuzz_shared();
        let mut stack = Stack::new(
            shared.clone(),
            FakeHost::default(),
            0,
            Options::default(),
            Instant::from_millis(0),
        );
        stack.guest_frame(frames::arp_request());
        let mut rest = &seeds()[0][..];
        let mut now = Instant::from_millis(0);
        let mut decided = false;
        while rest.len() >= 3 {
            let (op, len) = (rest[0], usize::from(u16::from_le_bytes([rest[1], rest[2]])));
            let body = &rest[3..3 + len];
            rest = &rest[3 + len..];
            match op {
                OP_FRAME => stack.guest_frame(body.to_vec()),
                OP_DECIDE => {
                    for id in stack.deciding_ids() {
                        stack.decided(id, Some(Verdict::Allow));
                        decided = true;
                    }
                }
                OP_TIME => now += Duration::from_millis(len as u64 * 10),
                _ => {}
            }
            now += Duration::from_millis(1);
            stack.poll(now);
            stack.check_invariants();
        }
        assert!(decided, "the decider was asked");
        let connects = &stack.host().connects;
        assert!(connects.contains(&SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 45000)));
        assert!(
            connects.contains(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)),
            "the host entry's name allowed the gateway: {connects:?}"
        );
    }
}
