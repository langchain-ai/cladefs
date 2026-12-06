// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![no_main]

use libfuzzer_sys::fuzz_target;

// A checkpoint as the keyless collector reads it, its CRCs checked alone; of a cell of either
// layout's keys (doc-33, Keys), the first byte saying which.
fuzz_target!(|bytes: &[u8]| {
    let (paths, bytes) = match bytes.split_first() {
        Some((&layout, rest)) if layout & 1 == 1 => (bucket_cell::layout::Paths::NEW, rest),
        Some((_, rest)) => (bucket_cell::layout::Paths::FLAT, rest),
        None => (bucket_cell::layout::Paths::FLAT, bytes),
    };
    let _ = bucket_cell::checkpoint::decode(bytes, paths);
});
