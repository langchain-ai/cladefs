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

/// Board 16110 (Hotbed board 16094): on macOS `F_DAX` + `F_DISK`, when `BlockDevice::flush()`
/// compacts a sparse extent `E0` (copying an unmodified live block 0 to `E_new`) and reclaims
/// dying extents once `DYING_KEPT` is reached, `flush_dax_disk_with_capacity` must remap live
/// `DaxWindow` ranges BEFORE `OpenCell::free(E0)` runs. Otherwise `OpenCell::free(E0)` calls
/// `Dax::map_zeros_over_extent(E0)`, which eagerly maps `zeros_phys` into `HvfSecondStage` over
/// unmodified (`Unit::Named`) live blocks — causing silent all-zero reads (XFS `EUCLEAN`) with no
/// subsequent fault.
#[cfg(target_os = "macos")]
#[test]
fn macos_dax_disk_compaction_preserves_live_unmodified_blocks_in_stage2() {
    use crate::client::CellClient;
    use bucket_cell::cell::Kind;
    use cladefs_core::Access;
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use zerocopy::{FromBytes as _, IntoBytes as _};

    /// Models HVF stage-2 mappings in host memory: records every live 4 KiB unit's `(host_ptr,
    /// writable)` mapping so the test reads bytes straight from stage-2 without faulting when
    /// mapped (exposing any silent `zeros_phys` remap), and asserts that the protected unmodified
    /// sentinel block is NEVER mapped to all-zero bytes at any instant during `map()`.
    struct LiveGuestMemory {
        unit: u64,
        sentinel_offset: u64,
        sentinel_maps: std::sync::atomic::AtomicUsize,
        sentinel_zero_maps: std::sync::atomic::AtomicUsize,
        units: Mutex<BTreeMap<u64, (usize, bool)>>,
    }

    impl LiveGuestMemory {
        fn new(unit: u64, sentinel_offset: u64) -> Self {
            Self {
                unit,
                sentinel_offset,
                sentinel_maps: std::sync::atomic::AtomicUsize::new(0),
                sentinel_zero_maps: std::sync::atomic::AtomicUsize::new(0),
                units: Mutex::new(BTreeMap::new()),
            }
        }

        fn read_if_mapped(&self, offset: u64) -> Option<Vec<u8>> {
            let guard = self.units.lock().unwrap();
            let &(ptr, _) = guard.get(&offset)?;
            // SAFETY: `HvfSecondStage` keeps every mapped `HostRun` / `PrivateMemory` alive until
            // `GuestMemory::unmap` removes `offset` from `self.units`.
            let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, self.unit as usize) };
            Some(slice.to_vec())
        }

        fn write_mapped(&self, offset: u64, data: &[u8]) {
            assert_eq!(data.len(), self.unit as usize);
            let guard = self.units.lock().unwrap();
            let &(ptr, writable) = guard.get(&offset).expect("unit must be mapped writable");
            assert!(writable, "unit at {offset:#x} must be writable");
            // SAFETY: Private writable unit owned by `HvfSecondStage::PrivateMemory`.
            let slice =
                unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, self.unit as usize) };
            slice.copy_from_slice(data);
        }
    }

    impl cladefs_core::dax::hvf::GuestMemory for LiveGuestMemory {
        unsafe fn map(
            &self,
            offset: u64,
            host: std::ptr::NonNull<u8>,
            len: u64,
            write: bool,
        ) -> std::io::Result<()> {
            let mut guard = self.units.lock().unwrap();
            for delta in (0..len).step_by(self.unit as usize) {
                let unit_off = offset + delta;
                let ptr = host.as_ptr() as usize + delta as usize;
                if unit_off == self.sentinel_offset {
                    self.sentinel_maps.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // SAFETY: Caller promises `[host, host + len)` is readable.
                    let slice =
                        unsafe { std::slice::from_raw_parts(ptr as *const u8, self.unit as usize) };
                    if slice.iter().all(|&b| b == 0) {
                        self.sentinel_zero_maps.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                guard.insert(unit_off, (ptr, write));
            }
            Ok(())
        }

        fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
            let mut guard = self.units.lock().unwrap();
            for delta in (0..len).step_by(self.unit as usize) {
                guard.remove(&(offset + delta));
            }
            Ok(())
        }
    }

    fn send_disk_commit(stream: &mut UnixStream) {
        let header = doc4::RequestHeader {
            type_: doc4::VIRTIO_EXTENT_T_COMMIT.to_le(),
            flags: 0,
            unique: 7,
        };
        let args = doc4::CommitArgs::default();
        let mut req = header.as_bytes().to_vec();
        req.extend_from_slice(args.as_bytes());
        let resp_len = size_of::<doc4::Response>();
        let head = doc4::StreamRequest {
            tag: 1u64.to_le(),
            readable: (req.len() as u32).to_le(),
            writable: (resp_len as u32).to_le(),
        };
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&req).unwrap();
        let mut reply = doc4::StreamReply::default();
        stream.read_exact(reply.as_mut_bytes()).unwrap();
        let mut written = vec![0u8; u32::from_le(reply.written) as usize];
        stream.read_exact(&mut written).unwrap();
        let response = doc4::Response::read_from_bytes(&written).unwrap();
        assert_eq!(u32::from_le(response.status), 0, "F_DISK COMMIT failed");
    }

    host();
    let dir = tempfile::tempdir().unwrap();
    let unit = cladefs_core::dax::map_unit();
    let logical_size: u64 = 4 << 20;
    let window_size: u64 = 4 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(logical_size);
    let cell_path = dir.path().join("compact-disk");

    // Seed a disk cell with a 16-block extent `E0` where block 0 is an unmodified sentinel
    // (simulating an XFS V5 inode/directory block) and blocks 1..16 will be overwritten so `E0`
    // drops to 1/16 live (< 1/8 `sparse_denom`) and gets compacted + freed.
    let mut sentinel = vec![0u8; unit as usize];
    for (i, b) in sentinel.iter_mut().enumerate() {
        *b = ((i % 251) as u8).wrapping_add(1);
    }
    sentinel[..4].copy_from_slice(b"XFSB");

    {
        let daemon = crate::Daemon::process();
        let cell_path = cell_path.clone();
        let sentinel_init = sentinel.clone();
        daemon.block_on(async move {
            crate::cells::create(
                daemon,
                cell_path.clone(),
                padded_cap,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, Kind::Disk, None, None, true),
            )
            .await
            .unwrap();
            let open = Arc::new(
                cladefs_core::OpenCell::open_with(
                    &cell_path,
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
                    block_device::Options { max_extent_blocks: 512 },
                )
                .unwrap();
                blocks.resize(logical_size).unwrap();
                let mut initial = vec![0x11u8; (16 * unit) as usize];
                initial[..unit as usize].copy_from_slice(&sentinel_init);
                blocks.write(0, &initial).unwrap();
                blocks.flush().unwrap();
            })
            .await
            .unwrap();
            cladefs_core::open_cell::release(open).await;
        });
    }

    // Boot a fresh VM session on the seeded disk cell.
    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        super::serve_connection(server, super::default_tenant().unwrap())
    });
    let client = CellClient::over(stream, &cell_path, crate::client::Opening::Existing).unwrap();
    let guest_mem = Arc::new(LiveGuestMemory::new(unit, 0));
    let stage = client
        .create_dax_window_in_guest(
            window_size,
            Arc::clone(&guest_mem) as Arc<dyn cladefs_core::dax::hvf::GuestMemory>,
            512,
        )
        .unwrap();
    let sock_path = dir.path().join("guest-disk.sock");
    let bound = UnixListener::bind(&sock_path).unwrap();
    let token = *b"compact-dax-tok1";
    client
        .guest_stream_with_dax_window(
            false,
            false,
            token,
            None,
            true,
            false,
            window_size,
            bound.as_fd(),
        )
        .unwrap();
    drop(bound);

    let mut guest_stream = UnixStream::connect(&sock_path).unwrap();
    guest_stream.write_all(&token).unwrap();

    // Helper mimicking a real guest vCPU load: reads directly from HVF stage-2 if mapped,
    // faulting ONLY when the IPA is unmapped.
    let guest_read = |offset: u64| -> Vec<u8> {
        if let Some(bytes) = guest_mem.read_if_mapped(offset) {
            return bytes;
        }
        stage.fault(offset, Access::Read).unwrap();
        guest_mem.read_if_mapped(offset).expect("mapped after read fault")
    };
    let guest_write = |offset: u64, byte: u8| {
        stage.fault(offset, Access::Write).unwrap();
        guest_mem.write_mapped(offset, &vec![byte; unit as usize]);
    };

    // 1. Read block 0 (unmodified `Unit::Named` in `E0`).
    assert_eq!(guest_read(0), sentinel, "initial read of block 0");

    // 2. Overwrite blocks 1..16 (leaving only block 0 live in `E0`: 1/16 < 1/8) and commit,
    //    then drive enough commits on a scratch block so `E0` is compacted AND `reclaim.dying`
    //    reaches `DYING_KEPT` (64) and calls `OpenCell::free(E0)`.
    for blk in 1..16u64 {
        guest_write(blk * unit, 0x22);
    }
    send_disk_commit(&mut guest_stream);
    assert_eq!(guest_read(0), sentinel, "block 0 after making E0 sparse");

    // Each commit with a dirty scratch page at 2 MiB + 0 advances `reclaim.dying` (both
    // delta-journal checkpoints and radix-tree nodes), guaranteeing `E0` is compacted AND freed.
    let scratch_off = 2 << 20;
    for round in 0..90u32 {
        let byte = ((round % 250) + 1) as u8;
        guest_write(scratch_off, byte);
        // Periodically write 20 blocks to force radix-tree checkpoint commits past journal cap.
        if round % 3 == 0 {
            for k in 1..20u64 {
                guest_write(scratch_off + k * unit, byte);
            }
        }
        send_disk_commit(&mut guest_stream);
        assert_eq!(
            guest_read(0),
            sentinel,
            "block 0 corrupted (read zeros/wrong bytes) after commit round {round}"
        );
    }

    assert_eq!(
        guest_mem.sentinel_zero_maps.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "live unmodified block 0 was mapped to all-zero bytes during compaction/reclaim"
    );
    assert!(
        guest_mem.sentinel_maps.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "expected block 0 to be remapped when its original sparse extent E0 became dying and was reclaimed"
    );

    drop(guest_stream);
    drop(stage);
    drop(client);
    served.join().unwrap();
}
