// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![no_main]

use cladefs_wire::codec::{Forked, Info, Made, Opened, Request, Stage, Told};
use cladefs_wire::wire::{Header, Message};
use libfuzzer_sys::fuzz_target;
use zerocopy::FromBytes as _;

// A message as a connection's receiver hands it on, carrying no descriptors: its header, its
// payload the bytes after it, decoded as each kind a daemon or a VM process reads.
fuzz_target!(|bytes: &[u8]| {
    let Ok((header, payload)) = Header::read_from_prefix(bytes) else { return };
    let message = Message { header, payload: payload.to_vec(), fds: Vec::new() };
    let _ = Request::decode(&message).map(drop);
    let _ = Made::decode(&message).map(drop);
    let _ = Told::decode(&header, payload).map(drop);
    let _ = Stage::decode(&header, payload).map(drop);
    let _ = Opened::decode(&header, payload).map(drop);
    let _ = Info::decode(&header).map(drop);
    let _ = Forked::decode(&header).map(drop);
});
