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
