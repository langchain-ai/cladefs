// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![no_main]

use libfuzzer_sys::fuzz_target;

// A checkpoint as the keyless collector reads it, its CRCs checked alone.
fuzz_target!(|bytes: &[u8]| {
    let _ = bucket_cell::checkpoint::decode(bytes);
});
