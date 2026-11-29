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
#[ignore = "board 14780: WritableBuffer::restore sums snapshot segment lengths unchecked"]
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
