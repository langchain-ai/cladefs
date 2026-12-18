// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![no_main]

use bucket_cell::layout::{self, CellId};
use libfuzzer_sys::fuzz_target;

// The bucket's small objects, the first byte choosing which decoder reads the rest.
fuzz_target!(|input: &[u8]| {
    let Some((&which, bytes)) = input.split_first() else { return };
    let cell = CellId { tenant: 1, id: 2 << 48 | 5 };
    let _ = match which % 7 {
        0 => layout::Record::decode(cell, bytes).map(drop),
        1 => layout::Reference::decode(bytes).map(drop),
        2 => layout::Mirror::decode(bytes).map(drop),
        3 => layout::Retired::decode(bytes).map(drop),
        4 => bucket_cell::passed::CollectorLease::decode(cell, bytes).map(drop),
        5 => bucket_cell::identity::parse(bytes).map(drop),
        _ => bucket_cell::events::decode(bytes).map(drop),
    };
});
