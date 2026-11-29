// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![no_main]

use libfuzzer_sys::fuzz_target;

// The tail of a segment as a fetch reads it: its footer and table, checked against their CRCs.
fuzz_target!(|bytes: Vec<u8>| {
    let _ = bucket_cell::object::Tail::of("cells/0000000000001/segments/0000000000002", bytes);
});
