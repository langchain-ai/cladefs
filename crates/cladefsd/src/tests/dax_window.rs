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

/// Board 16949: dropping a `CellClient` with an attached `CustomStage` window automatically
/// detaches and unmaps the window on `cladefsd` before closing the socket, so `Peer::gone` sees
/// no mapped pages (`closed_reaching_pages() == 0`) even without an explicit
/// `detach_custom_window()` call.
#[test]
fn custom_stage_drop_unmaps_window_cleanly() {
    host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("custom.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let daemon = crate::Daemon::new();
    let serving = Arc::clone(&daemon);
    let server = std::thread::spawn(move || serving.serve(listener));

    let unit = cladefs_core::dax::map_unit();
    let cell =
        crate::client::CellClient::connect(&socket, dir.path().join("store"), 64 << 20).unwrap();
    cell.attach_custom_window(Arc::new(NoopCustomStage { size: 4 * unit })).unwrap();
    futures::executor::block_on(cell.map_zeros_async(0, unit)).unwrap();
    cell.fault_in(0).unwrap();
    // Drop without calling `detach_custom_window()` explicitly.
    drop(cell);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(daemon.drain(std::time::Duration::from_secs(5))).unwrap();
    server.join().unwrap();
    assert_eq!(daemon.closed_reaching_pages(), 0);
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
                (None, Kind::Disk, None, true),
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

#[cfg(target_os = "macos")]
mod macos_stage2_helpers {
    use cladefs_core::extent_requests::protocol as doc4;
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use zerocopy::{FromBytes as _, IntoBytes as _};

    /// Models HVF stage-2 mappings in host memory: records every live 4 KiB unit's `(host_ptr,
    /// writable)` mapping so tests read bytes straight from stage-2 without faulting when mapped
    /// (exposing any silent `zeros_phys` remap), and tracks `(total_maps, zero_maps)` per watched
    /// sentinel offset.
    pub(super) struct LiveGuestMemory {
        unit: u64,
        watched: Mutex<BTreeMap<u64, (usize, usize)>>,
        units: Mutex<BTreeMap<u64, (usize, bool)>>,
    }

    impl LiveGuestMemory {
        pub(super) fn new(unit: u64, watched_offsets: &[u64]) -> Self {
            let watched = watched_offsets.iter().map(|&off| (off, (0, 0))).collect();
            Self { unit, watched: Mutex::new(watched), units: Mutex::new(BTreeMap::new()) }
        }

        pub(super) fn maps(&self, offset: u64) -> usize {
            self.watched.lock().unwrap().get(&offset).copied().unwrap_or((0, 0)).0
        }

        pub(super) fn zero_maps(&self, offset: u64) -> usize {
            self.watched.lock().unwrap().get(&offset).copied().unwrap_or((0, 0)).1
        }

        pub(super) fn read_if_mapped(&self, offset: u64) -> Option<Vec<u8>> {
            let guard = self.units.lock().unwrap();
            let &(ptr, _) = guard.get(&offset)?;
            // SAFETY: `HvfSecondStage` keeps every mapped `HostRun` / `PrivateMemory` alive until
            // `GuestMemory::unmap` removes `offset` from `self.units`.
            let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, self.unit as usize) };
            Some(slice.to_vec())
        }

        pub(super) fn write_mapped(&self, offset: u64, data: &[u8]) {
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
            let mut units = self.units.lock().unwrap();
            let mut watched = self.watched.lock().unwrap();
            for delta in (0..len).step_by(self.unit as usize) {
                let unit_off = offset + delta;
                let ptr = host.as_ptr() as usize + delta as usize;
                if let Some((maps, zero_maps)) = watched.get_mut(&unit_off) {
                    *maps += 1;
                    // SAFETY: Caller promises `[host, host + len)` is readable.
                    let slice =
                        unsafe { std::slice::from_raw_parts(ptr as *const u8, self.unit as usize) };
                    if slice.iter().all(|&b| b == 0) {
                        *zero_maps += 1;
                    }
                }
                units.insert(unit_off, (ptr, write));
            }
            Ok(())
        }

        fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
            let mut units = self.units.lock().unwrap();
            for delta in (0..len).step_by(self.unit as usize) {
                units.remove(&(offset + delta));
            }
            Ok(())
        }
    }

    fn send_disk_request(stream: &mut UnixStream, req: &[u8], label: &str) {
        let resp_len = size_of::<doc4::Response>();
        let head = doc4::StreamRequest {
            tag: 1u64.to_le(),
            readable: (req.len() as u32).to_le(),
            writable: (resp_len as u32).to_le(),
        };
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(req).unwrap();
        let mut reply = doc4::StreamReply::default();
        stream.read_exact(reply.as_mut_bytes()).unwrap();
        let mut written = vec![0u8; u32::from_le(reply.written) as usize];
        stream.read_exact(&mut written).unwrap();
        let response = doc4::Response::read_from_bytes(&written).unwrap();
        assert_eq!(u32::from_le(response.status), 0, "{label} failed");
    }

    pub(super) fn send_disk_commit(stream: &mut UnixStream) {
        let header = doc4::RequestHeader {
            type_: doc4::VIRTIO_EXTENT_T_COMMIT.to_le(),
            flags: 0,
            unique: 7,
        };
        let args = doc4::CommitArgs::default();
        let mut req = header.as_bytes().to_vec();
        req.extend_from_slice(args.as_bytes());
        send_disk_request(stream, &req, "F_DISK COMMIT");
    }

    pub(super) fn send_disk_discard(stream: &mut UnixStream, window_offset: u64, len: u64) {
        let header =
            doc4::RequestHeader { type_: doc4::VIRTIO_EXTENT_T_UNMAP.to_le(), flags: 0, unique: 8 };
        let args = doc4::UnmapArgs { window_offset: window_offset.to_le(), len: len.to_le() };
        let mut req = header.as_bytes().to_vec();
        req.extend_from_slice(args.as_bytes());
        send_disk_request(stream, &req, "F_DISK UNMAP/DISCARD");
    }
}

/// Board 16110 (Hotbed board 16094, review 596 #3796): on macOS `F_DAX` + `F_DISK`, when
/// `BlockDevice::flush()` compacts a sparse tree extent `E0` OR checkpoints a delta-journal extent
/// `E_journal` and reclaims dying extents once `DYING_KEPT` is reached,
/// `flush_dax_disk_with_capacity` must remap live `DaxWindow` ranges BEFORE `OpenCell::free` runs.
#[cfg(target_os = "macos")]
#[test]
fn macos_dax_disk_compaction_preserves_live_unmodified_blocks_in_stage2() {
    use crate::client::CellClient;
    use bucket_cell::cell::Kind;
    use cladefs_core::Access;
    use macos_stage2_helpers::{LiveGuestMemory, send_disk_commit};
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    host();
    let dir = tempfile::tempdir().unwrap();
    let unit = cladefs_core::dax::map_unit();
    let logical_size: u64 = 4 << 20;
    let window_size: u64 = 4 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(logical_size);
    let cell_path = dir.path().join("compact-disk");
    let journal_off: u64 = 1 << 20;

    // 1. Tree-backed sentinel at offset 0 inside a 16-block extent `E0`; overwriting blocks 1..16
    //    drops `E0` to 1/16 live (< 1/8 `sparse_denom`) so `E0` is compacted + freed.
    let mut sentinel = vec![0u8; unit as usize];
    for (i, b) in sentinel.iter_mut().enumerate() {
        *b = ((i % 251) as u8).wrapping_add(1);
    }
    sentinel[..4].copy_from_slice(b"XFSB");

    // 2. Delta-journal-backed sentinel at `1 MiB` written in a subsequent small flush without
    //    resize/discard so `pages::try_journal` stores it in a v3 delta-journal extent `E_journal`
    //    that gets checkpointed + reclaimed during the test's commit loop (hotbed review 596 #3796).
    let mut journal_sentinel = vec![0u8; unit as usize];
    for (i, b) in journal_sentinel.iter_mut().enumerate() {
        *b = ((i % 239) as u8).wrapping_add(7);
    }
    journal_sentinel[..4].copy_from_slice(b"XFSJ");

    {
        let daemon = crate::Daemon::process();
        let cell_path = cell_path.clone();
        let sentinel_init = sentinel.clone();
        let journal_init = journal_sentinel.clone();
        daemon.block_on(async move {
            crate::cells::create(
                daemon,
                cell_path.clone(),
                padded_cap,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, Kind::Disk, None, true),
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
                // Separate small flush (no resize/discard): lands in v3 delta journal.
                blocks.write(journal_off, &journal_init).unwrap();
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
    let guest_mem = Arc::new(LiveGuestMemory::new(unit, &[0, journal_off]));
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

    // 1. Read both sentinels (unmodified `Unit::Named`: tree-backed `E0` and journal-backed `E_journal`).
    assert_eq!(guest_read(0), sentinel, "initial read of tree-backed block 0");
    assert_eq!(
        guest_read(journal_off),
        journal_sentinel,
        "initial read of journal-backed block at 1 MiB"
    );

    // 2. Overwrite blocks 1..16 (leaving only block 0 live in `E0`: 1/16 < 1/8) and commit,
    //    then drive enough commits on a scratch block so `E0` is compacted, `E_journal` is
    //    checkpointed, and `reclaim.dying` reaches `DYING_KEPT` (64) freeing both.
    for blk in 1..16u64 {
        guest_write(blk * unit, 0x22);
    }
    send_disk_commit(&mut guest_stream);
    assert_eq!(guest_read(0), sentinel, "block 0 after making E0 sparse");
    assert_eq!(guest_read(journal_off), journal_sentinel, "journal sentinel after first commit");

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
            "tree-backed block 0 corrupted (read zeros/wrong bytes) after commit round {round}"
        );
        assert_eq!(
            guest_read(journal_off),
            journal_sentinel,
            "journal-backed block at 1 MiB corrupted (read zeros/wrong bytes) after commit round {round}"
        );
    }

    assert_eq!(
        guest_mem.zero_maps(0),
        0,
        "live unmodified tree-backed block 0 was mapped to all-zero bytes during compaction/reclaim"
    );
    assert!(
        guest_mem.maps(0) >= 2,
        "expected tree-backed block 0 to be remapped when E0 became dying and was reclaimed"
    );
    assert_eq!(
        guest_mem.zero_maps(journal_off),
        0,
        "live unmodified journal-backed block was mapped to all-zero bytes during checkpoint/reclaim"
    );
    assert!(
        guest_mem.maps(journal_off) >= 2,
        "expected journal-backed block to be remapped when E_journal was checkpointed and reclaimed"
    );

    drop(guest_stream);
    drop(stage);
    drop(client);
    served.join().unwrap();
}

/// Hotbed review 596 #3790: on Apple Silicon (16 KiB host pages, 4 KiB blocks), discarding one
/// 4 KiB block in a cold (unpopulated) 2 MiB chunk must NOT map `zeros_phys` over the whole 16 KiB
/// host page and silently zero-out adjacent live unmodified sibling blocks.
#[cfg(target_os = "macos")]
#[test]
fn macos_dax_disk_cold_discard_preserves_live_sibling_blocks() {
    use crate::client::CellClient;
    use bucket_cell::cell::Kind;
    use cladefs_core::Access;
    use macos_stage2_helpers::{LiveGuestMemory, send_disk_commit, send_disk_discard};
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    host();
    let dir = tempfile::tempdir().unwrap();
    let unit = cladefs_core::dax::map_unit();
    let logical_size: u64 = 4 << 20;
    let window_size: u64 = 4 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(logical_size);
    let cell_path = dir.path().join("cold-discard-disk");

    // Block 0 (offset 0) will be discarded while chunk 0 is completely cold; sibling block 1
    // (offset `unit`, inside the same 16 KiB host page) holds live unmodified metadata.
    let mut sibling = vec![0u8; unit as usize];
    for (i, b) in sibling.iter_mut().enumerate() {
        *b = ((i % 251) as u8).wrapping_add(3);
    }
    sibling[..4].copy_from_slice(b"XFSB");

    {
        let daemon = crate::Daemon::process();
        let cell_path = cell_path.clone();
        let sibling_init = sibling.clone();
        daemon.block_on(async move {
            crate::cells::create(
                daemon,
                cell_path.clone(),
                padded_cap,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, Kind::Disk, None, true),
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
                let mut page0 = vec![0x55u8; (4 * unit) as usize];
                page0[unit as usize..(2 * unit) as usize].copy_from_slice(&sibling_init);
                blocks.write(0, &page0).unwrap();
                blocks.flush().unwrap();
            })
            .await
            .unwrap();
            cladefs_core::open_cell::release(open).await;
        });
    }

    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        super::serve_connection(server, super::default_tenant().unwrap())
    });
    let client = CellClient::over(stream, &cell_path, crate::client::Opening::Existing).unwrap();
    let guest_mem = Arc::new(LiveGuestMemory::new(unit, &[unit]));
    let stage = client
        .create_dax_window_in_guest(
            window_size,
            Arc::clone(&guest_mem) as Arc<dyn cladefs_core::dax::hvf::GuestMemory>,
            512,
        )
        .unwrap();
    let sock_path = dir.path().join("cold-discard.sock");
    let bound = UnixListener::bind(&sock_path).unwrap();
    let token = *b"discard-dax-tok1";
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

    // 1. Chunk 0 is completely cold: discard block 0 (`0..unit`). Sibling block 1 must NOT be
    //    mapped to zeros in stage-2.
    send_disk_discard(&mut guest_stream, 0, unit);
    assert_eq!(
        guest_mem.zero_maps(unit),
        0,
        "cold discard of block 0 mapped zeros over live sibling block 1 in the same 16 KiB page"
    );
    assert_eq!(
        guest_read(unit),
        sibling,
        "sibling block 1 must return live committed bytes after cold discard of block 0"
    );
    assert_eq!(guest_read(0), vec![0u8; unit as usize], "discarded block 0 must read as zeros");

    // 2. Now chunk 0 is populated: dirty block 2 (offset `2*unit`), discard block 2, and verify
    //    discard drops the private copy to zeros while keeping sibling block 1 intact.
    guest_write(2 * unit, 0xEE);
    assert_eq!(guest_read(2 * unit), vec![0xEEu8; unit as usize]);
    send_disk_discard(&mut guest_stream, 2 * unit, unit);
    assert_eq!(guest_read(2 * unit), vec![0u8; unit as usize]);
    assert_eq!(guest_read(unit), sibling);
    send_disk_commit(&mut guest_stream);
    assert_eq!(guest_read(0), vec![0u8; unit as usize]);
    assert_eq!(guest_read(unit), sibling);
    assert_eq!(guest_read(2 * unit), vec![0u8; unit as usize]);
    assert_eq!(guest_mem.zero_maps(unit), 0);

    drop(guest_stream);
    drop(stage);
    drop(client);
    served.join().unwrap();
}

/// Hotbed review 597 #3797: when a disk's initial EOF sits 4 KiB into a 16 KiB Apple Silicon host
/// page (`mapped_end == unit`), faulting block 0 maps the full 16 KiB host page in `HvfSecondStage`.
/// After growing the disk into that host page's padding, writing block 1 (`unit..2*unit`) can
/// privatize it locally in HVF without advancing `mapped_end`; discarding block 1 must STILL revoke
/// that private copy so reads return zeros and a subsequent `COMMIT` cannot resurrect the discarded
/// write.
#[cfg(target_os = "macos")]
#[test]
fn macos_dax_disk_grow_and_discard_in_old_eof_host_page() {
    use crate::client::CellClient;
    use bucket_cell::cell::Kind;
    use cladefs_core::Access;
    use macos_stage2_helpers::{LiveGuestMemory, send_disk_commit, send_disk_discard};
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    host();
    let dir = tempfile::tempdir().unwrap();
    let unit = cladefs_core::dax::map_unit();
    let initial_size: u64 = unit; // 4 KiB: 1 unit into a 16 KiB host page
    let grown_size: u64 = 8 * unit;
    let window_size: u64 = 2 << 20;
    let padded_cap = cladefs_core::memory::disk_cell_capacity(grown_size);
    let cell_path = dir.path().join("old-eof-discard-disk");

    let block0 = vec![0xAAu8; unit as usize];
    {
        let daemon = crate::Daemon::process();
        let cell_path = cell_path.clone();
        let block0_init = block0.clone();
        daemon.block_on(async move {
            crate::cells::create(
                daemon,
                cell_path.clone(),
                padded_cap,
                cladefs_core::CellId { tenant: 0, id: 0 },
                (None, Kind::Disk, None, true),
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
                blocks.resize(initial_size).unwrap();
                blocks.write(0, &block0_init).unwrap();
                blocks.flush().unwrap();
            })
            .await
            .unwrap();
            cladefs_core::open_cell::release(open).await;
        });
    }

    let (stream, server) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || {
        super::serve_connection(server, super::default_tenant().unwrap())
    });
    let client = CellClient::over(stream, &cell_path, crate::client::Opening::Existing).unwrap();
    let guest_mem = Arc::new(LiveGuestMemory::new(unit, &[0]));
    let stage = client
        .create_dax_window_in_guest(
            window_size,
            Arc::clone(&guest_mem) as Arc<dyn cladefs_core::dax::hvf::GuestMemory>,
            512,
        )
        .unwrap();
    let sock_path = dir.path().join("old-eof-discard.sock");
    let bound = UnixListener::bind(&sock_path).unwrap();
    let token = *b"oldeof-dax-tok01";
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

    // 1. Fault block 0 (maps the entire 16 KiB host page 0..4*unit in HvfSecondStage, with
    //    `mapped_end == unit`).
    assert_eq!(guest_read(0), block0);

    // 2. Grow the live disk past the old EOF into the 16 KiB host page's padding.
    super::resize(&cell_path, grown_size).unwrap();

    // 3. Write block 1 (`unit..2*unit`): HVF privatizes it locally without advancing `mapped_end`.
    guest_write(unit, 0xCC);
    assert_eq!(guest_read(unit), vec![0xCCu8; unit as usize]);

    // 4. Discard block 1, verify it reads zeros immediately, COMMIT, and verify zeros persist
    //    while block 0 stays intact.
    send_disk_discard(&mut guest_stream, unit, unit);
    assert_eq!(
        guest_read(unit),
        vec![0u8; unit as usize],
        "discard in grown old-EOF host page must revoke the private copy"
    );
    assert_eq!(guest_read(0), block0, "block 0 must stay intact");
    send_disk_commit(&mut guest_stream);
    assert_eq!(
        guest_read(unit),
        vec![0u8; unit as usize],
        "COMMIT must not resurrect discarded private bytes from old-EOF host page"
    );
    assert_eq!(guest_read(0), block0);

    drop(guest_stream);
    drop(stage);
    drop(client);
    served.join().unwrap();
}
