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
mod message_limit;
pub mod runtime;
pub mod transport;

/// Process-wide test `libcladefs::Daemon` singleton exposing its tenant VM socket path.
///
/// `libcladefs::Daemon::start` enforces one embedded daemon per OS process, so E2E tests in this
/// crate share a single daemon instance and create isolated `Kind::Disk` cells per test.
#[cfg(test)]
pub(crate) fn test_vm_socket() -> &'static std::path::Path {
    struct SharedTestDaemon {
        _dir: tempfile::TempDir,
        _daemon: libcladefs::Daemon,
        vm_sock: std::path::PathBuf,
    }

    // Test-only process singleton matching `libcladefs`'s one-daemon-per-process rule (outside madsim).
    static SHARED: std::sync::OnceLock<SharedTestDaemon> = std::sync::OnceLock::new();
    &SHARED
        .get_or_init(|| {
            let dir = tempfile::tempdir().expect("tempdir for test cladefsd");
            let key_path = dir.path().join("master.key");
            std::fs::write(&key_path, [0x42u8; 32]).expect("write test master key");
            let cfg = libcladefs::Config::local(dir.path().join("daemon"))
                .memory(128 << 20)
                .master_key_file(key_path);
            let daemon =
                futures::executor::block_on(libcladefs::Daemon::start(cfg)).expect("start daemon");
            let vm_sock = dir.path().join("vm.sock");
            daemon.serve_vm_processes(&vm_sock).expect("serve vm socket");
            SharedTestDaemon { _dir: dir, _daemon: daemon, vm_sock }
        })
        .vm_sock
}
