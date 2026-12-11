// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-sandbox gVisor LISAFS/flipcall gofer (`cladefs-gofer`, board 16864).
//!
//! Architecture (Phase 1):
//! - Connects to `cladefsd`'s existing tenant VM socket via `cladefs_wire::CellClient` and
//!   [`external_dax::ExternalDaxDisk`] (zero changes to `cladefsd`, zero `unkernel`/V8 inside
//!   `cladefsd`).
//! - Boots `unkernel` (`unkernel_host::UnkernelVm`), mounts the XFS cell on `/dev/kwdax0`, and
//!   launches `cladefs-lisafsd` inside the guest over `AF_VSOCK` ([`runtime::GoferVm`]).
//! - Serves upstream gVisor's LISAFS Unix-socket + `flipcall` shared-memory channel protocol
//!   directly to gVisor's Sentry ([`flipcall`], [`transport`]).

#![cfg(all(target_os = "linux", not(madsim)))]

pub mod external_dax;
pub mod fiemap_cache;
pub mod flipcall;
pub mod runtime;
pub mod transport;
