// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The guest's network: re-exports the shared userspace TCP/IP, DNS, and egress-policy stack from
//! [`machine_net`], plus libmachine's macOS `kqueue` network thread ([`host`]).

pub(crate) mod host;

pub use machine_net::*;
