// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Exercise the export guest's actual driver boundary, including guest RAM.
use proptest::prelude::*;
use std::sync::{Arc, mpsc};
use std::time::Duration;
use unkernel_host::vsock::*;
use unkernel_host::wasi::RamSlice;

const PAYLOAD: usize = 64 << 10;
const CREDIT: usize = 256 << 10;
const PACKETS: usize = 1024;
const BYTES: usize = 4 << 20;

fn packet(op: u16, len: u32) -> VsockHeader {
    VsockHeader {
        src_cid: VSOCK_GUEST_CID,
        dst_cid: VSOCK_HOST_CID,
        src_port: 9,
        dst_port: 49152,
        len,
        sock_type: VSOCK_TYPE_STREAM,
        op,
        flags: 0,
        buf_alloc: u32::MAX,
        fwd_cnt: 0,
    }
}

fn send(host: &mut VsockHost, ram: &RamSlice, h: VsockHeader, n: usize) -> (i32, bool) {
    ram.write_bytes(0, &h.encode_packet(&[])).unwrap();
    ram.write_bytes(24, &h.len.to_le_bytes()).unwrap();
    host.driver_send(ram, 0, VSOCK_HEADER_SIZE, n)
}

fn connect(host: &mut VsockHost, ram: &RamSlice) -> VsockStream {
    let (tx, rx) = mpsc::channel();
    assert!(host.start_connect(9, Duration::from_secs(1), tx));
    assert_eq!(host.driver_recv(ram, 0, 0), VSOCK_HEADER_SIZE as i32);
    assert_eq!(send(host, ram, packet(VSOCK_OP_RESPONSE, 0), 0), (0, false));
    rx.recv().unwrap().unwrap()
}

fn length() -> impl Strategy<Value = u32> {
    prop_oneof![
        8 => prop::sample::select(vec![0, 1, 4095, 4096, 4097, 65535, 65536, 65537,
            262143, 262144, 262145, u32::MAX]),
        1 => any::<u32>(),
    ]
}

proptest! {
    #[test]
    fn guest_lengths_are_checked_before_delivery(
        n in length(),
        declared in length(),
        same in any::<bool>(),
        rx_max in prop::sample::select(vec![
            4096 + VSOCK_HEADER_SIZE as u32,
            // Realistic KWVSOCK_RX_MAX on 4 KiB-page Wasm kernel (~32.4 KiB): guest TX up to
            // 64 KiB (VIRTIO_VSOCK_MAX_PKT_BUF_SIZE) must still be accepted (review 1094).
            32_400u32,
            (PAYLOAD + VSOCK_HEADER_SIZE) as u32,
        ]),
    ) {
        let mut memory = vec![0u8; CREDIT + 128];
        // SAFETY: memory stays allocated and exclusively accessed through ram for this case.
        let ram = unsafe { RamSlice::new(memory.as_mut_ptr(), memory.len()) };
        let mut host = VsockHost::new(true, Arc::new(|_| {}));
        host.driver_init(3, rx_max);
        let stream = connect(&mut host, &ram);
        let declared = if same { n } else { declared };
        let accepted = n == declared && n as usize <= PAYLOAD;
        let (status, irq) = send(&mut host, &ram, packet(VSOCK_OP_RW, declared), n as usize);
        prop_assert_eq!(status, if accepted { 0 } else { -22 });
        prop_assert!(!irq);
        let mut out = vec![0; CREDIT + 1];
        let read = stream.try_read(&mut out);
        if accepted && n != 0 {
            prop_assert_eq!(read.unwrap(), n as usize);
        } else {
            prop_assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn guest_receive_credit_is_a_hard_limit(tail in 1usize..=PAYLOAD, excess in 0usize..=1, peer in length()) {
        let mut memory = vec![0u8; PAYLOAD + VSOCK_HEADER_SIZE];
        // SAFETY: memory outlives the guest RAM view, which has exclusive access.
        let ram = unsafe { RamSlice::new(memory.as_mut_ptr(), memory.len()) };
        let mut host = VsockHost::new(true, Arc::new(|_| {}));
        let stream = connect(&mut host, &ram);
        let mut left = CREDIT - tail + excess;
        while left != 0 {
            let n = left.min(PAYLOAD);
            prop_assert_eq!(send(&mut host, &ram, packet(VSOCK_OP_RW, n as u32), n), (0, false));
            left -= n;
        }
        let mut h = packet(VSOCK_OP_RW, tail as u32);
        h.fwd_cnt = peer;
        let (status, irq) = send(&mut host, &ram, h, tail);
        prop_assert_eq!(status, 0);
        prop_assert_eq!(irq, excess != 0);
        let mut out = vec![0; CREDIT + 1];
        let delivered = stream.try_read(&mut out).unwrap();
        prop_assert_eq!(delivered, if excess == 0 { CREDIT } else { CREDIT - tail + excess });
        if excess != 0 {
            prop_assert_eq!(stream.try_read(&mut out).unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
            prop_assert_eq!(host.driver_recv(&ram, 1, VSOCK_HEADER_SIZE), VSOCK_HEADER_SIZE as i32);
            prop_assert_eq!(VsockHeader::decode(ram.get(1, VSOCK_HEADER_SIZE).unwrap()).unwrap().op, VSOCK_OP_RST);
        }
    }
}

#[test]
fn guest_queue_bounds_apply_to_resets_credit_and_data() {
    let mut memory = vec![0u8; PAYLOAD + VSOCK_HEADER_SIZE];
    // SAFETY: memory outlives the guest RAM view, which has exclusive access.
    let ram = unsafe { RamSlice::new(memory.as_mut_ptr(), memory.len()) };
    for op in [VSOCK_OP_REQUEST, VSOCK_OP_CREDIT_REQUEST, VSOCK_OP_RW] {
        let mut host = VsockHost::new(true, Arc::new(|_| {}));
        let stream = connect(&mut host, &ram);
        for i in 0..PACKETS * 2 {
            if op == VSOCK_OP_RW {
                if stream.try_write(&[0; PAYLOAD]).is_err() {
                    break;
                }
                host.handle_action(VsockAction::WakeTx {
                    local_port: stream.local_port(),
                    remote_port: 9,
                });
            } else {
                let mut h = packet(op, 0);
                if op == VSOCK_OP_REQUEST {
                    // Vary src_port so distinct unsolicited RSTs cannot coalesce and must hit
                    // the hard queue packet limit.
                    h.src_port = 100 + i as u32;
                }
                send(&mut host, &ram, h, 0);
            }
        }
        // An invalid destination must neither consume the head nor report a delivery.
        let head = host.driver_rx_len();
        assert!(head > 0);
        assert_eq!(host.driver_recv(&ram, usize::MAX, VSOCK_HEADER_SIZE), 0);
        assert_eq!(host.driver_rx_len(), head);
        let mut count = 1;
        let mut bytes = host.driver_recv(&ram, 1, VSOCK_HEADER_SIZE) as usize;
        assert_eq!(bytes, head as usize);
        while host.driver_rx_len() > 0 {
            count += 1;
            bytes += host.driver_recv(&ram, 0, 0) as usize;
        }
        assert!(
            count > 0 && count <= PACKETS && bytes <= BYTES,
            "{op}: {count} packets, {bytes} bytes"
        );
    }
}

#[test]
fn unread_prefix_does_not_double_credit_receive_window() {
    let mut memory = vec![0u8; PAYLOAD + VSOCK_HEADER_SIZE];
    // SAFETY: memory outlives the guest RAM view, which has exclusive access.
    let ram = unsafe { RamSlice::new(memory.as_mut_ptr(), memory.len()) };
    let (action_tx, action_rx) = mpsc::channel();
    let mut host = VsockHost::new(
        true,
        Arc::new(move |action| {
            let _ = action_tx.send(action);
        }),
    );
    let stream = connect(&mut host, &ram);

    // Guest sends 1024 bytes; host reads them (consuming 1024) and pushes 512 trailing bytes back.
    assert_eq!(send(&mut host, &ram, packet(VSOCK_OP_RW, 1024), 1024), (0, false));
    let mut out = vec![0u8; CREDIT + 1];
    assert_eq!(stream.try_read(&mut out[..1024]).unwrap(), 1024);
    for action in action_rx.try_iter() {
        host.handle_action(action);
    }
    stream.unread_prefix(&out[..512]);

    // Reading the pushed-back prefix must NOT emit another Consumed action.
    assert_eq!(stream.try_read(&mut out[..512]).unwrap(), 512);
    assert!(
        action_rx.try_iter().next().is_none(),
        "unread_prefix bytes must not re-credit receive window"
    );

    // Now fill the full CREDIT window; one extra byte must still reset the connection.
    let mut left = CREDIT;
    while left != 0 {
        let n = left.min(PAYLOAD);
        assert_eq!(send(&mut host, &ram, packet(VSOCK_OP_RW, n as u32), n), (0, false));
        left -= n;
    }
    assert_eq!(send(&mut host, &ram, packet(VSOCK_OP_RW, 1), 1), (0, true));
    assert_eq!(stream.try_read(&mut out).unwrap(), CREDIT);
    assert_eq!(stream.try_read(&mut out).unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
}

#[test]
fn full_queue_preserves_credit_update_and_reset_for_established_conn() {
    let mut memory = vec![0u8; PAYLOAD + VSOCK_HEADER_SIZE];
    // SAFETY: memory outlives the guest RAM view, which has exclusive access.
    let ram = unsafe { RamSlice::new(memory.as_mut_ptr(), memory.len()) };
    let mut host = VsockHost::new(true, Arc::new(|_| {}));
    let stream = connect(&mut host, &ram);

    // Fill the receive window past half so Consumed must emit VSOCK_OP_CREDIT_UPDATE.
    for _ in 0..3 {
        assert_eq!(send(&mut host, &ram, packet(VSOCK_OP_RW, PAYLOAD as u32), PAYLOAD), (0, false));
    }
    let mut out = vec![0u8; 3 * PAYLOAD];
    assert_eq!(stream.try_read(&mut out).unwrap(), 3 * PAYLOAD);

    // Saturate the normal tier of to_guest with distinct unsolicited VSOCK_OP_REQUEST floods.
    for i in 0..PACKETS * 2 {
        let mut h = packet(VSOCK_OP_REQUEST, 0);
        h.src_port = 1000 + i as u32;
        send(&mut host, &ram, h, 0);
    }

    // Established-connection CREDIT_UPDATE and RST must still fit in reserved control headroom.
    assert!(host.handle_action(VsockAction::Consumed {
        local_port: stream.local_port(),
        remote_port: 9,
        bytes: (3 * PAYLOAD) as u32,
    }));
    assert!(
        host.handle_action(VsockAction::Reset { local_port: stream.local_port(), remote_port: 9 })
    );

    let mut count = 0;
    let mut bytes = 0;
    let mut saw_credit_update = false;
    let mut saw_conn_rst = false;
    while host.driver_rx_len() > 0 {
        let n = host.driver_recv(&ram, 1, VSOCK_HEADER_SIZE) as usize;
        count += 1;
        bytes += n;
        let h = VsockHeader::decode(ram.get(1, VSOCK_HEADER_SIZE).unwrap()).unwrap();
        if h.src_port == stream.local_port() && h.dst_port == 9 {
            if h.op == VSOCK_OP_CREDIT_UPDATE {
                saw_credit_update = true;
            } else if h.op == VSOCK_OP_RST {
                saw_conn_rst = true;
            }
        }
    }
    assert!(saw_credit_update, "CREDIT_UPDATE was lost under unsolicited RST flood");
    assert!(saw_conn_rst, "established-connection RST was lost under unsolicited RST flood");
    assert!(count <= PACKETS && bytes <= BYTES, "{count} packets, {bytes} bytes");
}

#[test]
fn deferred_credit_update_flushes_even_when_host_tx_has_zero_credit() {
    let mut memory = vec![0u8; PAYLOAD + VSOCK_HEADER_SIZE];
    // SAFETY: memory outlives the guest RAM view, which has exclusive access.
    let ram = unsafe { RamSlice::new(memory.as_mut_ptr(), memory.len()) };
    let mut host = VsockHost::new(true, Arc::new(|_| {}));
    let stream = connect(&mut host, &ram);

    // Pre-open 64 auxiliary connections whose resets will later fill the 64 priority slots.
    let aux: Vec<VsockStream> = (0..64)
        .map(|i| {
            let port = 200 + i as u32;
            let (tx, rx) = mpsc::channel();
            assert!(host.start_connect(port, Duration::from_secs(1), tx));
            assert_eq!(host.driver_recv(&ram, 1, VSOCK_HEADER_SIZE), VSOCK_HEADER_SIZE as i32);
            let req = VsockHeader::decode(ram.get(1, VSOCK_HEADER_SIZE).unwrap()).unwrap();
            let mut resp = packet(VSOCK_OP_RESPONSE, 0);
            resp.src_port = port;
            resp.dst_port = req.src_port;
            assert_eq!(send(&mut host, &ram, resp, 0), (0, false));
            rx.recv().unwrap().unwrap()
        })
        .collect();

    // Guest fills host RX past half and advertises zero peer credit while host has TX queued.
    for _ in 0..3 {
        let mut h = packet(VSOCK_OP_RW, PAYLOAD as u32);
        h.buf_alloc = 0;
        assert_eq!(send(&mut host, &ram, h, PAYLOAD), (0, false));
    }
    let mut out = vec![0u8; 3 * PAYLOAD];
    assert_eq!(stream.try_read(&mut out).unwrap(), 3 * PAYLOAD);
    assert_eq!(stream.try_write(&[42; 64]).unwrap(), 64);

    // Saturate the 960 normal slots with unsolicited RSTs, then the 64 priority slots with resets.
    for i in 0..PACKETS * 2 {
        let mut h = packet(VSOCK_OP_REQUEST, 0);
        h.src_port = 1000 + i as u32;
        send(&mut host, &ram, h, 0);
    }
    for s in &aux {
        assert!(host.handle_action(VsockAction::Reset {
            local_port: s.local_port(),
            remote_port: s.remote_port(),
        }));
    }

    // Queue is now 1024/1024 full: Consumed must defer CREDIT_UPDATE and arm retry timer.
    assert!(!host.handle_action(VsockAction::Consumed {
        local_port: stream.local_port(),
        remote_port: 9,
        bytes: (3 * PAYLOAD) as u32,
    }));

    // Pop 1 packet so normal tier stays full (1023 >= 960) while 1 priority slot opens.
    assert!(host.driver_recv(&ram, 0, 0) > 0);
    let (queued, _) = host.poll_timers(std::time::Instant::now() + Duration::from_secs(1));
    assert!(queued, "deferred CREDIT_UPDATE was skipped while host TX had zero credit");

    let mut saw_credit_update = false;
    while host.driver_rx_len() > 0 {
        host.driver_recv(&ram, 1, VSOCK_HEADER_SIZE);
        let h = VsockHeader::decode(ram.get(1, VSOCK_HEADER_SIZE).unwrap()).unwrap();
        if h.src_port == stream.local_port()
            && h.dst_port == 9
            && h.op == VSOCK_OP_CREDIT_UPDATE
            && h.fwd_cnt == (3 * PAYLOAD) as u32
        {
            saw_credit_update = true;
        }
    }
    assert!(saw_credit_update, "CREDIT_UPDATE with updated fwd_cnt was never emitted");
}
