// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Instrumented test target verifying LLVM SanCov + CmpLog solving under `--config=fuzz`.

/// Multi-stage puzzle that random mutation would almost never solve, but SanCov edge coverage
/// + CmpLog comparison tracing solves in milliseconds.
#[inline(never)]
pub fn evaluate_puzzle(data: &[u8]) -> u8 {
    if data.len() < 12 {
        return 0;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != 0x434c_4446 {
        return 1;
    }
    let tag = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if tag != 0x1337_cafe {
        return 2;
    }
    let version = u16::from_le_bytes([data[8], data[9]]);
    if version != 0x002a {
        return 3;
    }
    let flags = u16::from_le_bytes([data[10], data[11]]);
    if flags != 0xbeef {
        return 4;
    }
    5
}
