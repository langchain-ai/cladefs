// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A hostile guest's rx buffers: what the device holds of them stays bounded by its queue.

use std::io::Write;
use std::time::Duration;

use super::packet::{Op, TYPE_STREAM};
use super::state::HOST_CID;
use super::*;
use crate::devices::virtio::test_driver::Driver;

/// While data is owed, a guest posts rx buffers with room for a header only, which the device
/// holds for a packet without data (board 13149), over and over, reusing the descriptors of the
/// buffers the device holds, as a broken or hostile driver may. The device holds no more buffers
/// than its queue has entries: a driver has no more to give. Holding every one, its held buffers
/// grow by a ring's worth each time the guest notifies, without end (each up to 64 Ki segments
/// through an indirect table).
#[test]
fn held_rx_buffers_stay_within_the_queue() {
    let (mut dev, vsock) = VsockDevice::new(GUEST_CID).unwrap();
    dev.activate(0);
    let mut d = Driver::new(3, false);
    let listener = vsock.listen(7000).unwrap();
    let request = Header {
        src_cid: GUEST_CID,
        dst_cid: HOST_CID,
        src_port: 4000,
        dst_port: 7000,
        len: 0,
        socket_type: TYPE_STREAM,
        op: Op::Request,
        flags: 0,
        buf_alloc: 256 << 10,
        fwd_cnt: 0,
    };
    d.post(TX, &[(request.encode().to_vec(), false)]);
    dev.process_queue(TX, &mut d.queues, &d.mem);
    let s = listener.accept(Some(Duration::from_secs(1))).unwrap();
    // The response, in a buffer of 4 KiB.
    d.post(RX, &[(vec![0; 4096], true)]);
    dev.process_queue(RX, &mut d.queues, &d.mem);
    assert_eq!(d.used(RX).len(), 1);
    // Data owed, which no buffer of a header's room takes.
    (&s).write_all(b"data").unwrap();
    for _ in 0..4 {
        for _ in 0..Driver::SIZE {
            d.post(RX, &[(vec![0; HEADER_LEN], true)]);
        }
        dev.process_queue(RX, &mut d.queues, &d.mem);
    }
    assert!(d.used(RX).is_empty());
    assert!(
        dev.held.len() <= usize::from(Driver::SIZE),
        "{} buffers held on a queue of {}",
        dev.held.len(),
        Driver::SIZE
    );
}

/// `Vsock::listen(u32::MAX)` must reject `VMADDR_PORT_ANY` (`u32::MAX`) instead of silently
/// registering the internal `PORT_ANY` wildcard listener, which otherwise accepts guest
/// connections to arbitrary unlisted host ports and bypasses `GuestPorts::Listed` /
/// `vsock_listen_ports`.
#[test]
fn listen_port_any_is_refused_and_never_acts_as_wildcard() {
    let (mut dev, vsock) = VsockDevice::new(GUEST_CID).unwrap();
    dev.activate(0);
    let mut d = Driver::new(3, false);
    let res = vsock.listen(u32::MAX);
    if let Ok(listener) = &res {
        let request = Header {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 4000,
            dst_port: 1234, // unlisted port
            len: 0,
            socket_type: TYPE_STREAM,
            op: Op::Request,
            flags: 0,
            buf_alloc: 256 << 10,
            fwd_cnt: 0,
        };
        d.post(TX, &[(request.encode().to_vec(), false)]);
        dev.process_queue(TX, &mut d.queues, &d.mem);
        let accepted = listener.accept(Some(Duration::from_millis(10)));
        assert!(
            accepted.is_err(),
            "Vsock::listen(u32::MAX) accepted a guest connection to unlisted port 1234: {accepted:?}"
        );
    }
    assert!(res.is_err(), "Vsock::listen(u32::MAX) must refuse VMADDR_PORT_ANY");
}

/// Guest resets while unaccepted connections sit in a listener backlog must release those
/// connections from `State::conns` instead of permanently leaking them until `MAX_CONNECTIONS`
/// wedges every future host or guest vsock connection (and leaking up to 256 MiB of rx buffers).
#[test]
fn driver_reset_with_unaccepted_backlog_does_not_leak_conns_or_wedge_vsock() {
    use super::state::{MAX_BACKLOG, MAX_CONNECTIONS};

    let (mut dev, vsock) = VsockDevice::new(GUEST_CID).unwrap();
    let listener = vsock.listen(7000).unwrap();

    // 8 rounds * 128 backlog entries = 1024 = MAX_CONNECTIONS.
    let rounds = MAX_CONNECTIONS.div_ceil(MAX_BACKLOG);
    for round in 0..rounds {
        dev.activate(0);
        let mut d = Driver::new(3, false);
        let mut posted = 0usize;
        for i in 0..MAX_BACKLOG {
            let req = Header {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 10_000 + (round * MAX_BACKLOG + i) as u32,
                dst_port: 7000,
                len: 0,
                socket_type: TYPE_STREAM,
                op: Op::Request,
                flags: 0,
                buf_alloc: 256 << 10,
                fwd_cnt: 0,
            };
            d.post(TX, &[(req.encode().to_vec(), false)]);
            posted += 1;
            if posted == usize::from(Driver::SIZE) {
                dev.process_queue(TX, &mut d.queues, &d.mem);
                let _ = d.used(TX);
                posted = 0;
            }
        }
        if posted > 0 {
            dev.process_queue(TX, &mut d.queues, &d.mem);
            let _ = d.used(TX);
        }
        dev.reset();
    }

    drop(listener);
    dev.activate(0);

    let res = dev.shared.lock().connect(8000);
    assert!(
        res.is_ok(),
        "host vsock connect permanently wedged after {rounds} guest resets with unaccepted backlog: {res:?}"
    );
}

/// Restoring a vsock snapshot validates held RX buffer count, head range against the negotiated
/// ring size, head uniqueness, and header room, using a valid ephemeral `next_port` so the control
/// case restores cleanly (board 14779, review 381 #2285, #2286, #2291).
#[test]
fn restore_refuses_excess_duplicate_undersized_or_out_of_range_held_rx_buffers() {
    const VALID_PORT: u32 = 0x8000_0000;
    let encode_state = |bufs: &[(u16, u64)]| {
        let mut e = Encoder::default();
        e.count(bufs.len());
        for &(head, room) in bufs {
            e.u16(head);
            e.count(1);
            e.u64(0x1000);
            e.u64(room);
        }
        e.u32(VALID_PORT);
        DeviceState { version: STATE_VERSION, data: e.finish() }
    };

    let (mut dev, _vsock) = VsockDevice::new(GUEST_CID).unwrap();
    let d = Driver::new(3, false); // negotiated RX ring size = Driver::SIZE (16 < QUEUE_SIZES[RX])

    // Control case: valid header-sized buffer within negotiated ring size and valid ephemeral port.
    let valid = encode_state(&[(0, HEADER_LEN as u64), (15, HEADER_LEN as u64)]);
    dev.restore_with_queues(&valid, &d.queues).unwrap();
    assert_eq!(dev.held.len(), 2);

    // 1. Excess count over negotiated ring size (17 distinct heads > 16).
    let over_bufs: Vec<(u16, u64)> = (0..=Driver::SIZE).map(|h| (h, HEADER_LEN as u64)).collect();
    let err = dev.restore_with_queues(&encode_state(&over_bufs), &d.queues).unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("at most 16")), "got {err:?}");

    // 2. Out-of-range head against negotiated ring size (head 16 < max 256, but >= 16).
    let err = dev
        .restore_with_queues(&encode_state(&[(Driver::SIZE, HEADER_LEN as u64)]), &d.queues)
        .unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("out of range")), "got {err:?}");

    // 3. Duplicate descriptor head.
    let err = dev
        .restore_with_queues(
            &encode_state(&[(3, HEADER_LEN as u64), (3, HEADER_LEN as u64)]),
            &d.queues,
        )
        .unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("duplicate")), "got {err:?}");

    // 4. Undersized held buffer (< HEADER_LEN; review 381 #2291).
    let err = dev
        .restore_with_queues(&encode_state(&[(2, (HEADER_LEN - 1) as u64)]), &d.queues)
        .unwrap_err();
    assert!(matches!(&err, Error::Snapshot(m) if m.contains("header")), "got {err:?}");
}

/// If a hostile driver posts a duplicate descriptor head that `VsockDevice` already holds (whether
/// undersized or large enough for a packet), `fill_rx` stops immediately without completing the
/// reused head or consuming owed packets (review 381 #2287).
#[test]
fn duplicate_rx_head_is_never_completed_while_still_held() {
    use vm_memory::{Bytes as _, GuestAddress};

    let (mut dev, vsock) = VsockDevice::new(GUEST_CID).unwrap();
    dev.activate(0);
    let mut d = Driver::new(3, false);
    let listener = vsock.listen(7000).unwrap();
    let request = Header {
        src_cid: GUEST_CID,
        dst_cid: HOST_CID,
        src_port: 4000,
        dst_port: 7000,
        len: 0,
        socket_type: TYPE_STREAM,
        op: Op::Request,
        flags: 0,
        buf_alloc: 256 << 10,
        fwd_cnt: 0,
    };
    d.post(TX, &[(request.encode().to_vec(), false)]);
    dev.process_queue(TX, &mut d.queues, &d.mem);
    let s = listener.accept(Some(Duration::from_secs(1))).unwrap();
    // Consume the Response with descriptor 0.
    d.post(RX, &[(vec![0; 4096], true)]);
    dev.process_queue(RX, &mut d.queues, &d.mem);
    assert_eq!(d.used(RX).len(), 1);

    // Queue data so descriptor 1 (header-only) is held.
    (&s).write_all(b"data").unwrap();
    d.post(RX, &[(vec![0; HEADER_LEN], true)]);
    dev.process_queue(RX, &mut d.queues, &d.mem);
    assert_eq!(dev.held.len(), 1);
    let held_head = dev.held[0].head;

    // Hostile driver mutates descriptor `held_head` to 4096 bytes and re-posts `held_head` on the
    // avail ring: must NOT complete `held_head` or consume the owed data packet.
    let desc_addr = Driver::ring_base(RX) + 16 * u64::from(held_head);
    d.mem.write_obj(4096u32, GuestAddress(desc_addr + 8)).unwrap();
    let avail = Driver::ring_base(RX) + 0x1000;
    let cur_avail: u16 = d.mem.read_obj(GuestAddress(avail + 2)).unwrap();
    d.mem
        .write_obj(held_head, GuestAddress(avail + 4 + 2 * u64::from(cur_avail % Driver::SIZE)))
        .unwrap();
    d.mem.write_obj(cur_avail.wrapping_add(1), GuestAddress(avail + 2)).unwrap();

    dev.process_queue(RX, &mut d.queues, &d.mem);
    assert!(d.used(RX).is_empty(), "reused held head must not be completed");
    assert_eq!(dev.held.len(), 1, "original held buffer stays intact");
    assert!(dev.shared.lock().has_packet(), "owed data packet must not be consumed");
}
