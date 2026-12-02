// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A damaged snapshot's held buffers (a snapshot's state is untrusted: AGENTS.md, Trust
//! boundaries): refused, never wrapped.

use super::*;

/// A held buffer whose segments' lengths total past a u64 (u64::MAX and 1) is refused as a
/// damaged snapshot. Summing them unchecked panics (debug) or wraps to a room of 0 (release),
/// which the vsock device then fills as a buffer it is not.
#[test]
fn a_held_buffer_whose_lengths_pass_a_u64_is_refused() {
    let mut e = Encoder::default();
    e.u16(0);
    e.count(2);
    for (addr, len) in [(0x1000u64, u64::MAX), (0x2000, 1)] {
        e.u64(addr);
        e.u64(len);
    }
    let bytes = e.finish();
    let restored = WritableBuffer::restore(&mut Decoder::new(&bytes));
    assert!(matches!(restored, Err(Error::Snapshot(_))), "{:?}", restored.map(|b| b.room));
}

/// Segment lengths past `u32::MAX`, sums past `u32::MAX`, and overflowing `addr + len` are all
/// refused while an exact `u32::MAX` segment is accepted (board 14780).
#[test]
fn held_buffer_restore_enforces_u32_segment_and_total_bounds() {
    let encode = |segs: &[(u64, u64)]| {
        let mut e = Encoder::default();
        e.u16(0);
        e.count(segs.len());
        for &(addr, len) in segs {
            e.u64(addr);
            e.u64(len);
        }
        e.finish()
    };
    // Single segment > u32::MAX.
    let over_u32 = encode(&[(0x1000, u64::from(u32::MAX) + 1)]);
    assert!(matches!(
        WritableBuffer::restore(&mut Decoder::new(&over_u32)),
        Err(Error::Snapshot(_))
    ));
    // Two valid u32 segments whose total exceeds u32::MAX.
    let sum_over_u32 = encode(&[(0x1000, u64::from(u32::MAX)), (0x2000, 1)]);
    assert!(matches!(
        WritableBuffer::restore(&mut Decoder::new(&sum_over_u32)),
        Err(Error::Snapshot(_))
    ));
    // Segment whose addr + len overflows u64.
    let addr_overflow = encode(&[(u64::MAX, 1)]);
    assert!(matches!(
        WritableBuffer::restore(&mut Decoder::new(&addr_overflow)),
        Err(Error::Snapshot(_))
    ));
    // Exact u32::MAX single segment is accepted.
    let exact = encode(&[(0x1000, u64::from(u32::MAX))]);
    let ok = WritableBuffer::restore(&mut Decoder::new(&exact)).unwrap();
    assert_eq!(ok.room, u32::MAX as usize);
}

/// Live descriptor chains with an overflowing segment end (`addr + len > u64::MAX`) or total room
/// past `u32::MAX` are rejected by `WritableBuffer::from_chain` so devices never hold a buffer
/// their own snapshot restore would reject (review 381 #2289).
#[test]
fn live_chain_with_overflowing_segment_end_is_rejected_at_construction() {
    use vm_memory::Bytes as _;

    use crate::devices::virtio::test_driver::Driver;

    const DESC_F_WRITE: u16 = 2;
    let mut d = Driver::new(1, false);
    let table = Driver::ring_base(0);
    let mut desc = Vec::with_capacity(16);
    desc.extend_from_slice(&u64::MAX.to_le_bytes());
    desc.extend_from_slice(&64u32.to_le_bytes());
    desc.extend_from_slice(&DESC_F_WRITE.to_le_bytes());
    desc.extend_from_slice(&0u16.to_le_bytes());
    d.mem.write_slice(&desc, GuestAddress(table)).unwrap();
    d.mem.write_obj(0u16, GuestAddress(table + 0x1000 + 4)).unwrap();
    d.mem.write_obj(1u16, GuestAddress(table + 0x1000 + 2)).unwrap();

    let chain = d.queues[0].pop(&d.mem).unwrap();
    assert!(
        WritableBuffer::from_chain(chain).is_none(),
        "overflowing live segment must be refused before holding"
    );
}

/// A live two-descriptor chain whose aggregate length exceeds `u32::MAX` (`u32::MAX` + `1`) causes
/// `virtio-queue`'s `DescriptorChain::next()` to stop early before the second descriptor;
/// `WritableBuffer::from_chain` detects the premature termination (`last_had_next == true`) and
/// rejects the chain rather than accepting its prefix (review 382 #2312).
#[test]
fn live_overlength_chain_is_rejected_instead_of_accepting_prefix() {
    use vm_memory::Bytes as _;

    use crate::devices::virtio::test_driver::Driver;

    const DESC_F_NEXT: u16 = 1;
    const DESC_F_WRITE: u16 = 2;
    let mut d = Driver::new(1, false);
    let table = Driver::ring_base(0);
    // Descriptor 0: addr=0x1000, len=u32::MAX, flags=NEXT|WRITE, next=1.
    let mut d0 = Vec::with_capacity(16);
    d0.extend_from_slice(&0x1000u64.to_le_bytes());
    d0.extend_from_slice(&u32::MAX.to_le_bytes());
    d0.extend_from_slice(&(DESC_F_NEXT | DESC_F_WRITE).to_le_bytes());
    d0.extend_from_slice(&1u16.to_le_bytes());
    // Descriptor 1: addr=0x2000, len=1, flags=WRITE, next=0.
    let mut d1 = Vec::with_capacity(16);
    d1.extend_from_slice(&0x2000u64.to_le_bytes());
    d1.extend_from_slice(&1u32.to_le_bytes());
    d1.extend_from_slice(&DESC_F_WRITE.to_le_bytes());
    d1.extend_from_slice(&0u16.to_le_bytes());
    d.mem.write_slice(&d0, GuestAddress(table)).unwrap();
    d.mem.write_slice(&d1, GuestAddress(table + 16)).unwrap();
    d.mem.write_obj(0u16, GuestAddress(table + 0x1000 + 4)).unwrap();
    d.mem.write_obj(1u16, GuestAddress(table + 0x1000 + 2)).unwrap();

    let chain = d.queues[0].pop(&d.mem).unwrap();
    assert!(
        WritableBuffer::from_chain(chain).is_none(),
        "overlength chain must not be accepted as a valid prefix"
    );
}

/// Skipping an out-of-range avail-ring head in `DeviceQueue::pop` delivers a valid descriptor
/// behind it and still re-arms notifications when the ring empties (review 383 #2314).
#[test]
fn skipping_out_of_range_head_drains_following_valid_entry_and_rearms_notifications() {
    use vm_memory::Bytes as _;

    use crate::devices::virtio::test_driver::Driver;

    for event_idx in [false, true] {
        // 1. Out-of-range head followed by a valid descriptor: `pop` skips invalid and yields valid.
        let mut d = Driver::new(1, event_idx);
        let avail = Driver::ring_base(0) + 0x1000;
        // Post valid descriptor 0 first via Driver, then rewrite avail[0] = invalid and avail[1] = 0.
        d.post(0, &[(vec![0; 64], true)]);
        d.mem.write_obj(Driver::SIZE, GuestAddress(avail + 4)).unwrap();
        d.mem.write_obj(0u16, GuestAddress(avail + 6)).unwrap();
        d.mem.write_obj(2u16, GuestAddress(avail + 2)).unwrap();
        d.queues[0].quiet(&d.mem);
        let chain = d.queues[0].pop(&d.mem).expect("valid descriptor behind invalid head");
        assert_eq!(chain.head_index(), 0);
        assert!(d.queues[0].pop(&d.mem).is_none());
        if event_idx {
            assert_eq!(d.avail_event(0), 2, "avail_event must arm at next avail index 2");
        } else {
            assert_eq!(d.used_flags(0) & 1, 0, "NO_NOTIFY flag must be cleared");
        }

        // 2. Out-of-range head alone after `quiet`: `pop` returns None with notifications armed.
        let mut d2 = Driver::new(1, event_idx);
        let avail2 = Driver::ring_base(0) + 0x1000;
        d2.mem.write_obj(Driver::SIZE, GuestAddress(avail2 + 4)).unwrap();
        d2.mem.write_obj(1u16, GuestAddress(avail2 + 2)).unwrap();
        d2.queues[0].quiet(&d2.mem);
        assert!(d2.queues[0].pop(&d2.mem).is_none());
        if event_idx {
            assert_eq!(d2.avail_event(0), 1, "avail_event must arm at next avail index 1");
        } else {
            assert_eq!(d2.used_flags(0) & 1, 0, "NO_NOTIFY flag must be cleared");
        }
    }
}
