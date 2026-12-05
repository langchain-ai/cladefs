// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cross-platform (Linux + macOS) request-level regressions for `Request::Window`,
//! `Request::Fault`, and `Request::GuestStream` coordination (boards 16001 & 16002, review 554
//! #3576, review 556 #3586/#3587).

use super::{connect, host};
use cladefs_core::Errno;
use cladefs_core::extent_requests::protocol as doc4;
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::sync::Arc;

const TOKEN: [u8; doc4::STREAM_TOKEN_LEN] = *b"sixteen byte key";

/// Minimal cross-platform [`crate::client::CustomStage`] for request-level `Request::Window` +
/// `Request::Fault` + `Request::GuestStream` tests (review 554 #3576).
struct NoopCustomStage {
    size: u64,
}

impl crate::client::CustomStage for NoopCustomStage {
    fn size(&self) -> u64 {
        self.size
    }

    fn map(&self, _: u64, _: cladefs_core::slabs::PhysLocation, _: u64) -> std::io::Result<()> {
        Ok(())
    }

    fn unmap(&self, _: u64, _: u64, _: cladefs_core::Private) -> std::io::Result<()> {
        Ok(())
    }

    fn remap(
        &self,
        _: u64,
        _: u64,
        _: cladefs_core::Private,
        _: &[cladefs_core::dax::Anew],
    ) -> std::io::Result<()> {
        Ok(())
    }
}

/// Request-level regression for `Request::Window` (`prepare_copying_dax_window` +
/// `install_prepared_dax`) interacting with `GuestStream`, same-connection retries after a
/// rejected `Request::Window` (review 556 #3587), and `Request::Fault` (review 554 #3576).
#[test]
fn request_window_prepare_install_and_stream_conflict() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let unit = cladefs_core::dax::map_unit();
    let window_size = 4 * unit;
    let (cell, served) = connect(&dir.path().join("store"), 64 << 20);

    // Invalid (unaligned) window fails in `prepare_copying_dax_window` with `EINVAL` and rolls
    // back the client's staged slot so a subsequent valid `Request::Window` on the SAME connection
    // succeeds cleanly (review 556 #3587).
    let bad = cell.attach_custom_window(Arc::new(NoopCustomStage { size: 1 }));
    assert_eq!(bad.err().and_then(|err| err.errno()), Some(Errno::EINVAL));

    cell.attach_custom_window(Arc::new(NoopCustomStage { size: window_size })).unwrap();
    futures::executor::block_on(cell.map_zeros_async(0, unit)).unwrap();
    cell.fault_in(0).unwrap();

    // A pmem `GuestStream` conflicts with the installed DAX window (`EEXIST`).
    let bound = UnixListener::bind(dir.path().join("vsock.sock_5000")).unwrap();
    assert_eq!(
        cell.guest_stream(false, false, TOKEN, Some("pmem0"), true, false, bound.as_fd()),
        Err(Errno::EEXIST)
    );

    drop(bound);
    drop(cell);
    served.join().unwrap();
}

#[cfg(target_os = "macos")]
struct NoopGuestMemory;

#[cfg(target_os = "macos")]
impl cladefs_core::dax::hvf::GuestMemory for NoopGuestMemory {
    unsafe fn map(&self, _: u64, _: std::ptr::NonNull<u8>, _: u64, _: bool) -> std::io::Result<()> {
        Ok(())
    }

    fn unmap(&self, _: u64, _: u64) -> std::io::Result<()> {
        Ok(())
    }
}

/// Boards 16001 & 16002 / review 554 #3576 / review 556 #3586/#3587: request-level macOS
/// regression exercising the real VM client entry point (`CellClient::create_dax_window_in_guest`):
/// 1. Same-connection `Request::Window` retry after a transient `EIO` DAX disk attach failure
///    followed by `Request::Fault` succeeding (board 16002, review 554 #3574, review 556 #3587).
/// 2. Concurrent `GuestStream(F_DISK)` and `Request::Window` in both `disk_resizing` acquisition
///    orders (`Window` first and `GuestStream` first) followed by `Request::Fault` succeeding
///    (board 16001).
#[cfg(target_os = "macos")]
#[test]
fn macos_dax_disk_window_retry_and_concurrent_race() {
    use crate::client::CellClient;
    use bucket_cell::cell::Kind;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    host();
    let dir = tempfile::tempdir().unwrap();
    let logical_size = 4 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(logical_size);

    let init_disk_cell = |path: &std::path::Path| {
        let daemon = crate::Daemon::process();
        daemon.block_on(async {
            crate::cells::create(
                daemon,
                path.to_path_buf(),
                padded_cap,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, Kind::Disk, None, None, true),
            )
            .await
            .unwrap();
            let open = Arc::new(
                cladefs_core::OpenCell::open_with(
                    path,
                    cladefs_core::Opening::here_on(daemon.host.clone()).unwrap(),
                )
                .await
                .unwrap(),
            );
            let open_bg = Arc::clone(&open);
            tokio::task::spawn_blocking(move || {
                let dev = cladefs_fs::OpenCellDevice::new(open_bg, None).unwrap();
                let blocks = block_device::BlockDevice::open(
                    storage_device::DeviceHolder::new(dev),
                    Default::default(),
                )
                .unwrap();
                blocks.resize(logical_size).unwrap();
                blocks.flush().unwrap();
            })
            .await
            .unwrap();
            cladefs_core::open_cell::release(open).await;
        });
    };

    // --- 1. Board 16002 / review 556 #3587: failed DAX disk attach leaves HVF Window retryable ---
    let retry_path = dir.path().join("retry-disk");
    init_disk_cell(&retry_path);
    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        super::serve_connection(server, super::default_tenant().unwrap())
    });
    let client = CellClient::over(stream, &retry_path, crate::client::Opening::Existing).unwrap();
    let bound = UnixListener::bind(dir.path().join("retry.sock")).unwrap();
    client
        .guest_stream_with_dax_window(
            false,
            false,
            *b"retry-dax-token1",
            None,
            true,
            false,
            8 << 20,
            bound.as_fd(),
        )
        .unwrap();

    // Simulate a transient storage error inside `attach_dax_disk_locked` (`EIO`).
    crate::server::stream::test_hooks::fail_next_dax_attach();
    let failed = client.create_dax_window_in_guest(8 << 20, Arc::new(NoopGuestMemory), 16);
    assert_eq!(failed.err().and_then(|err| err.errno()), Some(Errno::EIO));

    // Once the transient error clears, retrying `create_dax_window_in_guest` on the SAME
    // connection must succeed (not `EEXIST` from `Client::stage` or `Connection::window`) and
    // serve a disk fault at offset 0 (not `ENOENT`).
    let _stage = client.create_dax_window_in_guest(8 << 20, Arc::new(NoopGuestMemory), 16).unwrap();
    client.fault_in(0).unwrap();
    drop(bound);
    drop(client);
    served.join().unwrap();

    // --- 2. Board 16001: concurrent GuestStream + Request::Window in both lock orders ---
    for (idx, pause_before_resizing) in [(0u8, true), (1u8, false)] {
        let race_path = dir.path().join(format!("race-disk-{idx}"));
        init_disk_cell(&race_path);
        let token = [b'r' + idx; doc4::STREAM_TOKEN_LEN];
        let probe = crate::server::stream::test_hooks::register(token);
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let held = Arc::new(tokio::sync::Notify::new());
        if pause_before_resizing {
            *probe.hold_before_resizing.lock().unwrap() =
                Some((Arc::clone(&gate), Arc::clone(&held)));
        } else {
            *probe.hold_before_listening.lock().unwrap() =
                Some((Arc::clone(&gate), Arc::clone(&held)));
        }

        let (stream, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || {
            super::serve_connection(server, super::default_tenant().unwrap())
        });
        let client = Arc::new(
            CellClient::over(stream, &race_path, crate::client::Opening::Existing).unwrap(),
        );
        let bound = UnixListener::bind(dir.path().join(format!("race-{idx}.sock"))).unwrap();

        let gs_client = Arc::clone(&client);
        let gs_thread = std::thread::spawn(move || {
            gs_client.guest_stream_with_dax_window(
                false,
                false,
                token,
                None,
                true,
                false,
                8 << 20,
                bound.as_fd(),
            )
        });

        // Wait until `serve_guest_stream` reaches the targeted interleaving point.
        // Construct `tokio::time::timeout` inside `async` so the timer registers on the daemon
        // runtime rather than panicking on the synchronous test thread (review 556 #3586).
        crate::Daemon::process()
            .block_on(async { tokio::time::timeout(Duration::from_secs(5), held.notified()).await })
            .unwrap();

        let win_client = Arc::clone(&client);
        let win_thread = std::thread::spawn(move || {
            win_client
                .create_dax_window_in_guest(8 << 20, Arc::new(NoopGuestMemory), 16)
                .map(|_| ())
        });
        if pause_before_resizing {
            // Order 1: `Request::Window` acquires `disk_resizing` before `serve_guest_stream`,
            // publishes `self.window`, and returns `Ok(())` while `serve_guest_stream` is still
            // paused; releasing `gate` lets `serve_guest_stream` observe `self.window` and attach
            // `dax_disk`.
            win_thread.join().unwrap().unwrap();
            gate.add_permits(1);
            gs_thread.join().unwrap().unwrap();
        } else {
            // Order 2: `serve_guest_stream` holds `disk_resizing` (having seen no window); wait
            // until `Request::Window` enters `window_attaching` coordination, then release
            // `serve_guest_stream` so it publishes `Listening` and hands off attachment to
            // `Request::Window`.
            crate::Daemon::process()
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), probe.window_attaching.notified())
                        .await
                })
                .unwrap();
            gate.add_permits(1);
            gs_thread.join().unwrap().unwrap();
            win_thread.join().unwrap().unwrap();
        }
        client.fault_in(0).unwrap();

        drop(client);
        served.join().unwrap();
        crate::server::stream::test_hooks::unregister(token);
    }
}
