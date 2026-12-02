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

/// Restoring a vsock snapshot that claims more held RX buffers than `QUEUE_SIZES[RX]`, or
/// duplicate/out-of-range descriptor heads, is refused as a damaged snapshot (board 14779).
#[test]
fn restore_refuses_excess_or_duplicate_held_rx_buffers() {
    let (mut dev, _vsock) = VsockDevice::new(GUEST_CID).unwrap();

    // More held buffers than QUEUE_SIZES[RX].
    let mut e = Encoder::default();
    let count = usize::from(QUEUE_SIZES[RX]) + 1;
    e.count(count);
    for i in 0..count {
        e.u16((i % usize::from(QUEUE_SIZES[RX])) as u16);
        e.count(0);
    }
    e.u32(1024);
    let over = DeviceState { version: STATE_VERSION, data: e.finish() };
    assert!(matches!(dev.restore(&over), Err(Error::Snapshot(_))));

    // Duplicate descriptor head.
    let mut e = Encoder::default();
    e.count(2);
    for _ in 0..2 {
        e.u16(3);
        e.count(0);
    }
    e.u32(1024);
    let dup = DeviceState { version: STATE_VERSION, data: e.finish() };
    assert!(matches!(dev.restore(&dup), Err(Error::Snapshot(_))));
}
