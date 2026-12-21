// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! VM snapshots, forks, and live migration of `F_DISK` DAX block-device VMs (`/dev/vext0`):
//!
//! 1. **`dax-disk-snapshot`**:
//!    - Boots a VM with a 1 GiB DAX window and a 320 MiB `F_DISK` cell (`XFS`, `-o dax=always`).
//!    - Writes `before-grow` (8 MiB, synced), grows the cell online via `ResizeCell` to 768 MiB,
//!      runs `xfs_growfs`, writes `after-grow` (8 MiB, synced) plus `dirty-at-snap` (1 MiB,
//!      **not** `fsync`ed, still dirty in the DAX window!).
//!    - Pauses the VM (no `fsfreeze`!) and takes a versioned snapshot (`persist_memory`): the
//!      extent daemon commits dirty disk pages into the disk cell's `BlockDevice` and makes a
//!      consistent disk cell version alongside the memory cell version, saving the grown capacity.
//!    - Resumes the original VM and verifies it can keep writing and `xfs_repair -n` passes.
//!    - Forks two independent VMs from the snapshot: verifies both see `/dev/vext0` at 768 MiB,
//!      DAX reads all three files (`before-grow`, `after-grow`, `dirty-at-snap`), independent writes
//!      stay isolated, and `xfs_repair -n` passes on both forks.
//!
//! 2. **`dax-disk-live-migration`**:
//!    - Boots a VM on daemon A with an `F_DISK` cell (`XFS`, `-o dax=always`), takes a base
//!      memory-backend snapshot, and loads `src` with `track_dirty_pages: true`.
//!    - Writes `round1` (4 MiB, synced) plus `dirty-abort` (1 MiB, unsynced).
//!    - Pauses `src`, takes `Diff` snapshot `diff1` with `for_migration: true` (verifies 0 cell
//!      versions created), exercises abort-safe `PATCH /cladefs/extents Released` (verifies
//!      `Resume` and `CreateSnapshot` are refused while released), then `Open` + `Resumed`!
//!    - Verifies `src` continues running, reads `round1` and `dirty-abort`, and writes `round2`.
//!    - Pauses `src`, takes `Diff` snapshot `diff2` with `for_migration: true`, releases the disk
//!      cell (`Released`), `SyncCell` on daemon A, `CreateCell` + `PlaceCell(token=2)` on daemon B,
//!      `PUT /snapshot/load` on `dst` with `serve_forked_memory_with_diffs(&[diff1, diff2])`,
//!      resumes `dst`, `DropCell` on daemon A.
//!    - Verifies `dst` sees all files with DAX, writes `after-migration`, unmounts, and passes
//!      `xfs_repair -n`, with 0 cell versions created on the migrated disk cell.

use macros::{guest, host};

pub struct TestDaxDiskSnapshot;
pub struct TestDaxDiskVersion;
pub struct TestDaxDiskLiveMigration {
    pub post_copy: bool,
}

const MIB: u64 = 1 << 20;
#[cfg(feature = "host")]
const WINDOW: u64 = 1024 * MIB;
const INITIAL: u64 = 320 * MIB;
const GROWN: u64 = 768 * MIB;
const SNAP_PORT: u32 = 5071;
const MIG_PORT: u32 = 5072;

#[cfg_attr(feature = "host", allow(dead_code))]
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed ^ ((i % 251) as u8)).collect()
}

#[host]
mod host {
    use super::*;
    use crate::common::{
        cladefs_guest_should_run, control, create_disk_cell, memory_socket, serve_forked_memory,
        serve_forked_memory_with_diffs, setup_rootfs, spawn_host_daemon,
    };
    use crate::vm::{Firecracker, Vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use cladefs::cladefsd::control::proto::{
        AllowCellPreCopyRequest, CellHandover, CreateCellRequest, DropCellRequest,
        DropVersionsRequest, EndMemoryPostCopyRequest, FinishHostMigrationRequest,
        FinishVmMigrationRequest, GetStatsRequest, HandoverCell, ListCellsRequest,
        ListVersionsRequest, MakeVersionRequest, PlaceCellRequest, PreCopyCellHandoverRequest,
        QuiesceCellHandoverRequest, ReceiveCellHandoverRequest, ResizeCellRequest,
        ServeMemoryRequest, ServePostCopyMemoryRequest, StartCellHandoverRequest,
        StartMemoryPostCopyRequest, SyncCellRequest, WaitMemoryPostCopyRequest,
    };
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs xfsprogs-extra util-linux
";

    const RAM_MIB: u32 = 512;

    fn uds(tag: &str, name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cladefs-{tag}-{}-{name}.vsock", std::process::id()))
    }

    fn listen(uds: &Path, port: u32) -> anyhow::Result<UnixListener> {
        let path = format!("{}_{port}", uds.display());
        let _ = std::fs::remove_file(&path);
        UnixListener::bind(&path).with_context(|| format!("binding {path}"))
    }

    fn hear(reader: &mut BufReader<UnixStream>, expected: &str) -> anyhow::Result<()> {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        ensure!(line.trim() == expected, "guest said {line:?}, expected {expected:?}");
        Ok(())
    }

    type Hosts = (tempfile::TempDir, PathBuf, PathBuf, std::process::Child, std::process::Child);
    fn hosts(test_setup: &TestSetup, peers: Option<&[String; 2]>) -> anyhow::Result<Hosts> {
        let dir = &test_setup.tmp_dir;
        let bucket_dir = dir.join("shared-bucket");
        std::fs::create_dir_all(&bucket_dir)?;
        let bucket_url = format!("file://{}/", bucket_dir.display());
        let src_roots = dir.join("src-cells");
        let dst_roots = dir.join("dst-cells");
        std::fs::create_dir_all(&src_roots)?;
        std::fs::create_dir_all(&dst_roots)?;

        let sockets = tempfile::Builder::new().prefix("cladefs-daxmig").tempdir()?;
        let src_sock = sockets.path().join("src.sock");
        let dst_sock = sockets.path().join("dst.sock");
        let mut env = vec![
            ("CLADEFSD_BUCKET", std::ffi::OsStr::new(&bucket_url)),
            ("CLADEFSD_TOKEN", std::ffi::OsStr::new("1")),
            ("CLADEFSD_ROOTS", src_roots.as_os_str()),
            ("CLADEFSD_UPLOAD_INTERVAL", std::ffi::OsStr::new("3600")),
        ];
        if let Some(peers) = peers {
            env.push(("CLADEFSD_PEER_ADDRESS", std::ffi::OsStr::new(&peers[0])));
            env.push(("CLADEFSD_PEER_LOOPBACK", std::ffi::OsStr::new("1")));
        }
        let _src_daemon = spawn_host_daemon(test_setup, &src_sock, "src", &env, 2 << 30)?;
        let mut env = vec![
            ("CLADEFSD_BUCKET", std::ffi::OsStr::new(&bucket_url)),
            ("CLADEFSD_TOKEN", std::ffi::OsStr::new("1")),
            ("CLADEFSD_ROOTS", dst_roots.as_os_str()),
        ];
        if let Some(peers) = peers {
            env.push(("CLADEFSD_PEER_ADDRESS", std::ffi::OsStr::new(&peers[1])));
            env.push(("CLADEFSD_PEER_LOOPBACK", std::ffi::OsStr::new("1")));
        }
        let _dst_daemon = spawn_host_daemon(test_setup, &dst_sock, "dst", &env, 2 << 30)?;
        Ok((sockets, src_sock, dst_sock, _src_daemon, _dst_daemon))
    }

    impl TestDaxDiskVersion {
        fn run(&self, setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(setup)?;
            let (_sockets, src, dst, _writer_host, _reader_host) = hosts(setup, None)?;
            let cell = create_disk_cell(&src, INITIAL)?;
            let ctrl = control(&src)?;
            let boot = |name: &str, socket: &Path, target: &str| -> anyhow::Result<_> {
                let uds = uds("disk-version", name);
                let listener = listen(&uds, SNAP_PORT)?;
                let mut vm = Vm::new(1, 256)?;
                vm.memory_backend_ephemeral(socket);
                vm.guest_kernel()?;
                vm.cell_served("disk", Path::new(target), INITIAL, 0, socket);
                vm.disk_window(WINDOW);
                vm.read_only_root();
                vm.vsock(&uds);
                let mut fc = vm.spawn_api(&root, &setup.test_case, name, &Vm::api_socket(name))?;
                let stream = fc.accept_within(&listener, Some(Duration::from_secs(90)))?;
                stream.set_read_timeout(Some(Duration::from_secs(60)))?;
                Ok((fc, BufReader::new(stream)))
            };
            let make = |writer: &mut Firecracker| -> anyhow::Result<u64> {
                // The guest's Ordered flush may still be queued. VerifyDiskDax
                // drains it before comparing the paused VM with committed blocks.
                writer.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
                crate::dax_oracle::assert_clean_disk_dax(&src, cell, "before MakeVersion")?;
                let made = ctrl.call(async |c| {
                    c.make_version(MakeVersionRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        keep_last: 0,
                    })
                    .await
                })?;
                ctrl.call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }).await
                })?;
                writer.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
                Ok(made.version)
            };
            let (mut writer, mut live) = boot("writer", &src, &cell.to_string())?;
            hear(&mut live, "written")?;
            let first = make(&mut writer)?;
            let target = format!("{cell}@{first}");
            let (one, mut a) = boot("one", &dst, &target)?;
            hear(&mut a, "pinned")?;
            let (two, mut b) = boot("two", &dst, &target)?;
            hear(&mut b, "pinned")?;
            writeln!(live.get_mut(), "overwrite")?;
            hear(&mut live, "changed")?;
            ensure!(make(&mut writer)? != first, "writer did not advance");
            ctrl.call(async |c| {
                c.drop_versions(DropVersionsRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    versions: vec![first],
                })
                .await
            })?;
            for (vm, mut reader) in [(one, a), (two, b)] {
                writeln!(reader.get_mut(), "verify")?;
                hear(&mut reader, "unchanged")?;
                vm.kill()?;
            }
            writer.kill()?;
            println!("OK dax-disk-version");
            Ok(())
        }
    }

    impl Test for TestDaxDiskVersion {
        fn linux_only(&self) -> Option<&'static str> {
            Some("Firecracker KVM read-only pmem slots")
        }
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }
        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }
        fn timeout_secs(&self) -> u64 {
            420
        }
        fn start_vm(self: Box<Self>, setup: TestSetup) -> anyhow::Result<()> {
            self.run(&setup)?;
            std::process::exit(0);
        }
        fn check(self: Box<Self>, stdout: Vec<u8>, _: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if output.contains("OK dax-disk-version") {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(output.into_owned())
            }
        }
    }

    impl TestDaxDiskSnapshot {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let migrate_phase = std::env::var("CLADEFS_MIGRATE_PHASE").ok();
            let migrate_bundle = std::env::var_os("CLADEFS_MIGRATE_BUNDLE").map(PathBuf::from);
            if migrate_phase.as_deref() == Some("target") {
                let bundle =
                    migrate_bundle.context("CLADEFS_MIGRATE_BUNDLE required for target phase")?;
                let meta: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(bundle.join("meta.json"))
                        .context("reading migration bundle meta.json")?,
                )?;
                let persisted = crate::common::PersistedMemory {
                    tenant: meta["tenant"].as_u64().context("meta.tenant")?,
                    cell: meta["cell"].as_u64().context("meta.cell")?,
                    version: meta["version"].as_u64().context("meta.version")?,
                    ephemeral: false,
                };
                // Stage the snapshot file inside the target VM's case directory so jailed
                // Firecracker can access it and target-run cleanup removes it cleanly
                // (hotbed review 301 findings 1768 & 1769).
                let snapshot = dir.join("disk-boot.state");
                std::fs::copy(bundle.join("disk-boot.state"), &snapshot)
                    .context("staging migration snapshot in target case directory")?;
                let uds_fork = uds("daxdisk-snap", "migrated");
                let listen_fork = listen(&uds_fork, SNAP_PORT)?;
                let mem_sock = memory_socket("migrated");
                let fork_mem = serve_forked_memory(&cladefsd, persisted, &mem_sock)?;
                let overrides = serde_json::json!([{
                    "id": "disk",
                    "path_on_host": "0/0",
                    "cladefsd_socket": cladefsd,
                }]);
                let overrides = Vm::streamed_overrides(overrides, &["disk"], &uds_fork)?;
                let mut forked =
                    Firecracker::spawn(dir, "migrated", &Vm::api_socket("migrated"), None, &[])?;
                forked.memory = Some(fork_mem);
                forked.request(
                    "PUT",
                    "/snapshot/load",
                    &serde_json::json!({
                        "snapshot_path": snapshot,
                        "mem_backend": { "backend_type": "Mappings", "backend_path": mem_sock },
                        "resume_vm": true,
                        "vsock_override": { "uds_path": uds_fork },
                        "cladefs_overrides": overrides,
                    }),
                )?;
                let mut stream =
                    forked.accept_within(&listen_fork, Some(Duration::from_secs(120)))?;
                writeln!(stream, "fork-a")?;
                hear(&mut BufReader::new(stream), "done-fork-a")?;
                forked.kill()?;
                println!("OK dax-disk-snapshot");
                return Ok(());
            }
            let cell = create_disk_cell(&cladefsd, INITIAL)?;

            // 1. Boot, format XFS + DAX, grow online 320 -> 768 MiB, write dirty data, snapshot.
            let uds_boot = uds("daxdisk-snap", "boot");
            let listen_boot = listen(&uds_boot, SNAP_PORT)?;
            let mut vm = Vm::new(2, RAM_MIB)?;
            vm.memory_backend(&cladefsd);
            vm.guest_kernel()?;
            vm.cell_id_served("disk", cell, INITIAL, 0, &cladefsd);
            vm.disk_window(WINDOW);
            if migrate_phase.is_some() {
                // Cross-host migration boots from an initrd root so the snapshot embeds no
                // source-host rootfs.ext4 path (works jailed and leaves no source paths behind).
                vm.initrd_root();
            } else {
                vm.read_only_root();
            }
            vm.vsock(&uds_boot);
            let mut boot =
                vm.spawn_api(&root, &test_setup.test_case, "boot", &Vm::api_socket("boot"))?;
            let mut guest_stream =
                boot.accept_within(&listen_boot, Some(Duration::from_secs(120)))?;
            let mut reader = BufReader::new(guest_stream.try_clone()?);
            hear(&mut reader, "ready-for-grow")?;

            // The driver is active and XFS supplies no stats text. Its empty STATS reply
            // must still identify an answering guest, even before the first resize.
            let daemon = control(&cladefsd)?;
            let stats =
                daemon.call(async |client| client.get_stats(GetStatsRequest::default()).await)?;
            let disk = stats
                .vms
                .iter()
                .find(|vm| vm.tenant == cell.tenant && vm.cell == cell.id)
                .context("GetStats omitted the active disk")?;
            ensure!(
                disk.answered && disk.guest.is_some(),
                "disk guest did not answer GetStats: {disk:?}"
            );

            daemon.call(async |client| {
                client
                    .resize_cell(ResizeCellRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        capacity: GROWN,
                    })
                    .await
            })?;
            writeln!(guest_stream, "grown")?;
            hear(&mut reader, "ready-for-snapshot")?;

            // Pause without fsfreeze and take a versioned snapshot inside the VM's accessible
            // case directory (jailed Firecracker cannot write directly into CLADEFS_MIGRATE_BUNDLE).
            boot.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snapshot = dir.join("disk-boot.state");
            let persisted = boot.persist_memory(&snapshot)?;
            ensure!(persisted.version != 0, "persist made no memory version: {persisted:?}");

            if migrate_phase.as_deref() == Some("source") {
                boot.kill()?;
                let bundle =
                    migrate_bundle.context("CLADEFS_MIGRATE_BUNDLE required for source phase")?;
                std::fs::create_dir_all(&bundle)?;
                std::fs::copy(&snapshot, bundle.join("disk-boot.state"))
                    .context("copying snapshot into migration bundle")?;
                let ctrl = control(&cladefsd)?;
                ctrl.call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }).await
                })?;
                ctrl.call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: persisted.tenant, cell: persisted.cell })
                        .await
                })?;
                std::fs::write(
                    bundle.join("meta.json"),
                    serde_json::to_vec_pretty(&serde_json::json!({
                        "tenant": persisted.tenant,
                        "cell": persisted.cell,
                        "version": persisted.version,
                    }))?,
                )?;
                println!("OK dax-disk-snapshot");
                return Ok(());
            }

            // Resume original VM and confirm it continues writing cleanly after snapshot.
            drop(reader);
            drop(guest_stream);
            boot.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
            let mut orig_stream =
                boot.accept_within(&listen_boot, Some(Duration::from_secs(120)))?;
            writeln!(orig_stream, "original")?;
            hear(&mut BufReader::new(orig_stream), "done-original")?;
            boot.kill()?;

            // 2. Fork two independent VMs from the snapshot and verify grown size, DAX, dirty
            //    pages captured at snapshot, and divergence between forks.
            for fork_name in ["fork-a", "fork-b"] {
                let uds_fork = uds("daxdisk-snap", fork_name);
                let listen_fork = listen(&uds_fork, SNAP_PORT)?;
                let mem_sock = memory_socket(fork_name);
                let fork_mem = serve_forked_memory(&cladefsd, persisted, &mem_sock)?;
                let overrides = serde_json::json!([{ "id": "disk", "path_on_host": "0/0" }]);
                let overrides = Vm::streamed_overrides(overrides, &["disk"], &uds_fork)?;
                let mut forked =
                    Firecracker::spawn(dir, fork_name, &Vm::api_socket(fork_name), None, &[])?;
                forked.memory = Some(fork_mem);
                forked.request(
                    "PUT",
                    "/snapshot/load",
                    &serde_json::json!({
                        "snapshot_path": snapshot,
                        "mem_backend": { "backend_type": "Mappings", "backend_path": mem_sock },
                        "resume_vm": true,
                        "vsock_override": { "uds_path": uds_fork },
                        "cladefs_overrides": overrides,
                    }),
                )?;
                let mut stream =
                    forked.accept_within(&listen_fork, Some(Duration::from_secs(120)))?;
                writeln!(stream, "{fork_name}")?;
                hear(&mut BufReader::new(stream), &format!("done-{fork_name}"))?;
                forked.kill()?;
            }
            println!("OK dax-disk-snapshot");
            Ok(())
        }
    }

    impl Test for TestDaxDiskSnapshot {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            300
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            self.run(&test_setup)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if !output.contains("OK dax-disk-snapshot") {
                return TestOutcome::Fail(format!("missing OK dax-disk-snapshot\n{output}"));
            }
            TestOutcome::Pass
        }
    }

    // Device dispatch must stay frozen until resume succeeds, even after a failed
    // resume or a restore directly into Paused. An invalid host vsock command is
    // closed entirely by the device, without the guest ever running a vCPU.
    #[cfg(target_os = "linux")]
    fn frozen_vsock(uds: &Path) -> anyhow::Result<UnixStream> {
        use std::io::{ErrorKind, Read};
        let mut stream = UnixStream::connect(uds)?;
        stream.write_all(b"INVALID\n")?;
        stream.set_read_timeout(Some(Duration::from_millis(200)))?;
        let result = stream.read(&mut [0]);
        ensure!(
            matches!(&result, Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
            "vsock processed a device event while paused: {result:?}"
        );
        Ok(stream)
    }

    #[cfg(target_os = "linux")]
    fn resumed_vsock(mut stream: UnixStream) -> anyhow::Result<()> {
        use std::io::Read;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        ensure!(stream.read(&mut [0])? == 0, "expected vsock to close the invalid command");
        Ok(())
    }

    impl TestDaxDiskLiveMigration {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;
            // The disk's cell, which ListCells tells from the memory's by its capacity: the
            // disk's, with its copy-on-write headroom (board 15833, board 16478).
            let disk_capacity = cladefs::memory::disk_cell_capacity(INITIAL);

            let peers = if self.post_copy {
                let bind = || std::net::TcpListener::bind("127.0.0.1:0");
                let (a, b) = (bind()?, bind()?);
                Some([a.local_addr()?.to_string(), b.local_addr()?.to_string()])
            } else {
                None
            };
            let (_sockets, src_sock, dst_sock, mut src_daemon, _dst_daemon) =
                hosts(test_setup, peers.as_ref())?;
            let src_ctrl = control(&src_sock)?;
            let dst_ctrl = control(&dst_sock)?;

            // 1. Boot VM on daemon A, format XFS + DAX, take base snapshot `v1`.
            let uds_boot = uds("daxdisk-mig", "boot");
            let listen_boot = listen(&uds_boot, MIG_PORT)?;
            let mut boot_vm = Vm::new(2, RAM_MIB)?;
            boot_vm.memory_backend(&src_sock);
            boot_vm.guest_kernel()?;
            boot_vm.new_cell_served("disk", INITIAL, 0, &src_sock);
            boot_vm.disk_window(WINDOW);
            boot_vm.read_only_root();
            boot_vm.vsock(&uds_boot);
            let mut boot_fc =
                boot_vm.spawn_api(&root, &test_setup.test_case, "boot", &Vm::api_socket("boot"))?;
            let stream = boot_fc.accept_within(&listen_boot, Some(Duration::from_secs(120)))?;
            hear(&mut BufReader::new(stream), "boot-ready")?;

            let boot_cells: Vec<_> = src_ctrl
                .call(async |c| c.list_cells(ListCellsRequest {}).await)?
                .stores
                .into_iter()
                .filter(|c| c.stat.as_ref().is_some_and(|s| s.capacity == disk_capacity))
                .collect();
            ensure!(boot_cells.len() == 1, "expected 1 boot disk cell, got {}", boot_cells.len());
            let boot_disk = (boot_cells[0].tenant, boot_cells[0].cell);

            boot_fc.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_base = dir.join("base.state");
            let v1 = boot_fc.persist_memory(&snap_base)?;
            boot_fc.kill()?;

            // Upload both base memory version `v1` and `boot_disk` to the shared bucket so `dst`
            // on daemon B can fork `v1` and read `disk_src`'s ancestor extents from the bucket.
            src_ctrl.call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: v1.tenant, cell: v1.cell }).await
            })?;
            src_ctrl.call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: boot_disk.0, cell: boot_disk.1 }).await
            })?;

            // 2. Load `src` on daemon A with `track_dirty_pages: true` and find its forked disk cell.
            let src_before: std::collections::HashSet<(u64, u64)> = src_ctrl
                .call(async |c| c.list_cells(ListCellsRequest {}).await)?
                .stores
                .into_iter()
                .map(|c| (c.tenant, c.cell))
                .collect();

            let uds_src = uds("daxdisk-mig", "src");
            let listen_src = listen(&uds_src, MIG_PORT)?;
            let mem_src = memory_socket("src");
            let src_mem = serve_forked_memory(&src_sock, v1, &mem_src)?;
            let mut src_fc = Firecracker::spawn(dir, "src", &Vm::api_socket("src"), None, &[])?;
            src_fc.request(
                "PUT",
                "/snapshot/load",
                &serde_json::json!({
                    "snapshot_path": snap_base,
                    "mem_backend": { "backend_type": "Mappings", "backend_path": mem_src },
                    "track_dirty_pages": true,
                    "resume_vm": true,
                    "vsock_override": { "uds_path": uds_src },
                    "cladefs_overrides": Vm::streamed_overrides(
                        serde_json::json!([{
                            "id": "disk",
                            "path_on_host": "0/0",
                            "cladefsd_socket": src_sock,
                        }]),
                        &["disk"],
                        &uds_src,
                    )?,
                }),
            )?;

            let disk_src = src_ctrl
                .call(async |c| c.list_cells(ListCellsRequest {}).await)?
                .stores
                .into_iter()
                .find(|c| {
                    !src_before.contains(&(c.tenant, c.cell))
                        && c.stat.as_ref().is_some_and(|s| s.capacity == disk_capacity)
                })
                .map(|c| (c.tenant, c.cell))
                .context("finding restored src disk cell")?;

            let mut stream = src_fc.accept_within(&listen_src, Some(Duration::from_secs(120)))?;
            writeln!(stream, "src")?;
            let mut reader = BufReader::new(stream.try_clone()?);
            hear(&mut reader, "round1-ready")?;

            // 3. Test `for_migration` Diff snapshot + abort-safe `Released` -> `Open` + resume.
            src_fc.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            // A post-copy cutover must not persist RAM. Abandon it and take a Diff
            // against the original base below. The destination needs the dirty pages
            // from before this cutover as well as the writes after the abort.
            if cfg!(target_os = "linux") {
                let state = dir.join("post-copy.state");
                let request = serde_json::json!({
                    "snapshot_type": "Full",
                    "snapshot_path": state,
                    "for_migration": true,
                    "post_copy": true,
                });
                for (key, value) in [
                    ("for_migration", serde_json::json!(false)),
                    ("snapshot_type", serde_json::json!("Diff")),
                    ("mem_file_path", serde_json::json!(dir.join("unexpected.mem"))),
                ] {
                    let mut invalid = request.clone();
                    invalid[key] = value;
                    let err = src_fc.request("PUT", "/snapshot/create", &invalid).unwrap_err();
                    ensure!(err.to_string().contains("Post-copy requires"), "{err:#}");
                    ensure!(!state.try_exists()?, "invalid post-copy wrote VM state");
                }
                src_fc.request("PUT", "/snapshot/create", &request)?;
                ensure!(state.metadata()?.len() > 0, "missing post-copy VM state");
                let memory = src_ctrl.call(async |c| {
                    c.list_versions(ListVersionsRequest {
                        tenant: src_mem.tenant,
                        cell: src_mem.id,
                    })
                    .await
                })?;
                ensure!(memory.versions.is_empty(), "post-copy created a RAM version");
                if self.post_copy {
                    let export = || {
                        src_ctrl.call(async |c| {
                            c.start_memory_post_copy(StartMemoryPostCopyRequest {
                                tenant: src_mem.tenant,
                                cell: src_mem.id,
                            })
                            .await
                        })
                    };
                    let key = export()?.transfer;
                    ensure!(
                        key.len() == 32 && export()?.transfer == key,
                        "export retry changed ticket"
                    );
                    let revoke = |transfer: Vec<u8>| {
                        src_ctrl.call(async |c| {
                            c.end_memory_post_copy(EndMemoryPostCopyRequest {
                                tenant: src_mem.tenant,
                                cell: src_mem.id,
                                transfer: transfer.clone(),
                            })
                            .await
                        })
                    };
                    let mut wrong = key.clone();
                    wrong[0] ^= 1;
                    ensure!(revoke(wrong).is_err(), "revoked a different export");
                    revoke(key.clone())?;
                    revoke(key)?;
                }
            }
            let diff1 = dir.join("diff1.mem");
            src_fc.request(
                "PUT",
                "/snapshot/create",
                &serde_json::json!({
                    "snapshot_type": "Diff",
                    "snapshot_path": dir.join("mig1.state"),
                    "mem_file_path": diff1,
                    "for_migration": true,
                }),
            )?;
            let versions = src_ctrl.call(async |c| {
                c.list_versions(ListVersionsRequest { tenant: disk_src.0, cell: disk_src.1 }).await
            })?;
            ensure!(
                versions.versions.is_empty(),
                "for_migration snapshot must create 0 versions: {:?}",
                versions.versions
            );

            // Release disk cell; verify Resume & CreateSnapshot are refused while released.
            let disk_src_id = cladefs::CellId { tenant: disk_src.0, id: disk_src.1 };
            crate::dax_oracle::assert_handed_over(&src_sock, disk_src_id, "mig1-handover")?;
            src_fc.request(
                "PATCH",
                "/cladefs/disk",
                &serde_json::json!({ "state": "Released" }),
            )?;
            ensure!(
                src_fc.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" })).is_err(),
                "Resume must be refused while disk cell is released"
            );
            ensure!(
                src_fc
                    .request(
                        "PUT",
                        "/snapshot/create",
                        &serde_json::json!({
                            "snapshot_type": "Diff",
                            "snapshot_path": dir.join("released-fail.state"),
                            "mem_file_path": dir.join("released-fail.mem"),
                            "for_migration": true,
                        }),
                    )
                    .is_err(),
                "CreateSnapshot must be refused while disk cell is released"
            );

            // Abort migration: reopen disk cell and resume `src`.
            src_fc.request("PATCH", "/cladefs/disk", &serde_json::json!({ "state": "Open" }))?;
            drop(reader);
            drop(stream);
            #[cfg(target_os = "linux")]
            let probe = frozen_vsock(&uds_src)?;
            src_fc.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
            #[cfg(target_os = "linux")]
            resumed_vsock(probe)?;
            let mut stream = src_fc.accept_within(&listen_src, Some(Duration::from_secs(120)))?;
            writeln!(stream, "continue-after-abort")?;
            let mut reader = BufReader::new(stream.try_clone()?);
            hear(&mut reader, "round2-ready")?;

            // 4. Live migrate src to daemon B over peers or through the shared bucket.
            let uds_dst = uds("daxdisk-mig", "dst");
            let listen_dst = listen(&uds_dst, MIG_PORT)?;
            let mut dst_fc = Firecracker::spawn(dir, "dst", &Vm::api_socket("dst"), None, &[])?;

            let live_plan = if let Some(peers) = &peers {
                use std::io::Read as _;
                let mut secret = vec![0; 32];
                std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
                let plan = CellHandover {
                    source_memory_cell: src_mem.id,
                    tenant: disk_src.0,
                    secret,
                    cells: vec![HandoverCell {
                        cell: disk_src.1,
                        source_token: 1,
                        target_token: 2,
                        target_wal: vec![],
                        committed: 0,
                        writer_epoch: 0,
                        // A durable disk cell's hand-over: no host incarnations (storage v11's
                        // are an ephemeral cell's).
                        source_incarnation: 0,
                        target_incarnation: 0,
                    }],
                };
                src_ctrl.call(async |c| {
                    c.allow_cell_pre_copy(AllowCellPreCopyRequest { plan: Some(plan.clone()) })
                        .await
                })?;
                let warm = dst_ctrl.call(async |c| {
                    c.pre_copy_cell_handover(PreCopyCellHandoverRequest {
                        plan: Some(plan.clone()),
                        peer: peers[0].clone(),
                        max_rounds: 2,
                        stop_below_bytes: 0,
                    })
                    .await
                })?;
                ensure!(warm.rounds == 2 && warm.reused_bytes > 0, "no live disk reuse: {warm:?}");
                Some(plan)
            } else {
                None
            };

            src_fc.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_mig2 = dir.join("mig2.state");
            let diff2 = dir.join("diff2.mem");
            let transfer = if self.post_copy {
                src_fc.request(
                    "PUT",
                    "/snapshot/create",
                    &serde_json::json!({
                        "snapshot_type": "Full", "snapshot_path": snap_mig2,
                        "for_migration": true, "post_copy": true,
                    }),
                )?;
                Some(
                    src_ctrl
                        .call(async |c| {
                            c.start_memory_post_copy(StartMemoryPostCopyRequest {
                                tenant: src_mem.tenant,
                                cell: src_mem.id,
                            })
                            .await
                        })?
                        .transfer,
                )
            } else {
                src_fc.request(
                    "PUT",
                    "/snapshot/create",
                    &serde_json::json!({
                        "snapshot_type": "Diff",
                        "snapshot_path": snap_mig2,
                        "mem_file_path": diff2,
                        "for_migration": true,
                    }),
                )?;
                None
            };
            crate::dax_oracle::assert_handed_over(&src_sock, disk_src_id, "mig2-handover")?;
            let quiesced = if self.post_copy {
                Some(src_ctrl.call(async |c| {
                    c.quiesce_cell_handover(QuiesceCellHandoverRequest {
                        tenant: disk_src.0,
                        cell: disk_src.1,
                        source_token: 1,
                    })
                    .await
                })?)
            } else {
                None
            };
            src_fc.request(
                "PATCH",
                "/cladefs/disk",
                &serde_json::json!({ "state": "Released" }),
            )?;

            let handover = if let (Some(quiesced), Some(ticket), Some(peers)) =
                (quiesced, &transfer, &peers)
            {
                let mut plan = live_plan.context("missing live disk plan")?;
                plan.cells[0].committed = quiesced.committed;
                plan.cells[0].writer_epoch = quiesced.writer_epoch;
                let started = src_ctrl.call(async |c| {
                    c.start_cell_handover(StartCellHandoverRequest {
                        plan: Some(plan.clone()),
                        transfer: ticket.clone(),
                    })
                    .await
                })?;
                let installed = dst_ctrl.call(async |c| {
                    c.receive_cell_handover(ReceiveCellHandoverRequest {
                        plan: Some(plan.clone()),
                        peer: peers[0].clone(),
                        digests: started.digests,
                    })
                    .await
                })?;
                ensure!(installed.reused_bytes > 0, "no live disk bytes survived cutover");
                Some((plan, installed.receipt, peers[1].clone()))
            } else {
                src_ctrl.call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: disk_src.0, cell: disk_src.1 }).await
                })?;
                dst_ctrl.call(async |c| {
                    c.create_cell(CreateCellRequest {
                        capacity: INITIAL,
                        tenant: disk_src.0,
                        cell: disk_src.1,
                        kind: cladefs::cladefsd::control::proto::CellKind::Disk.into(),
                        ..Default::default()
                    })
                    .await
                })?;
                dst_ctrl.call(async |c| {
                    c.place_cell(PlaceCellRequest {
                        tenant: disk_src.0,
                        cell: disk_src.1,
                        token: 2,
                    })
                    .await
                })?;

                None
            };
            let mem_dst = memory_socket("dst");
            let dst_mem = if let (Some(peers), Some(ticket)) = (&peers, &transfer) {
                let made = dst_ctrl.call(async |c| {
                    c.create_cell(CreateCellRequest {
                        kind: cladefs::cladefsd::control::proto::CellKind::Memory.into(),
                        capacity: u64::from(RAM_MIB) << 20,
                        ..Default::default()
                    })
                    .await
                })?;
                let (uid, gid) = crate::vm::jail_user()?.unzip();
                let socket = mem_dst.to_str().context("memory socket")?.to_owned();
                dst_ctrl.call(async |c| {
                    c.serve_post_copy_memory(ServePostCopyMemoryRequest {
                        target: Some(ServeMemoryRequest {
                            tenant: made.tenant,
                            cell: made.cell,
                            uid,
                            gid,
                            socket,
                            ..Default::default()
                        }),
                        peer: peers[0].clone(),
                        transfer: ticket.clone(),
                    })
                    .await
                })?;
                cladefs::CellId { tenant: made.tenant, id: made.cell }
            } else {
                serve_forked_memory_with_diffs(&dst_sock, v1, &mem_dst, &[diff1, diff2])?
            };
            let disk_dst_ref = cladefs::CellId { tenant: disk_src.0, id: disk_src.1 }.to_string();
            dst_fc.request(
                "PUT",
                "/snapshot/load",
                &serde_json::json!({
                    "snapshot_path": snap_mig2,
                    "mem_backend": { "backend_type": "Mappings", "backend_path": mem_dst },
                    "resume_vm": false,
                    "vsock_override": { "uds_path": uds_dst },
                    "cladefs_overrides": Vm::streamed_overrides(
                        serde_json::json!([{
                            "id": "disk",
                            "path_on_host": disk_dst_ref,
                            "cladefsd_socket": dst_sock,
                        }]),
                        &["disk"],
                        &uds_dst,
                    )?,
                }),
            )?;
            if transfer.is_some() {
                // The verification fault loop reads only the local image. It
                // must leave unresolved RAM to the post-copy installer.
                match crate::dax_oracle::query_disk_dax(&dst_sock, disk_src_id, false) {
                    Err(err)
                        if err
                            .downcast_ref::<cladefs::Error>()
                            .is_some_and(|e| e.errno() == Some(cladefs::Errno::EBUSY)) => {}
                    Err(err) => return Err(err),
                    Ok(report) => ensure!(report.mismatched_pages == 0, "dirty restored DAX"),
                }
            }
            #[cfg(target_os = "linux")]
            let probe = frozen_vsock(&uds_dst)?;
            dst_fc.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
            #[cfg(target_os = "linux")]
            resumed_vsock(probe)?;

            if let Some(ticket) = &transfer {
                let arrived = dst_ctrl.call(async |c| {
                    c.wait_memory_post_copy(WaitMemoryPostCopyRequest {
                        tenant: dst_mem.tenant,
                        cell: dst_mem.id,
                        transfer: ticket.clone(),
                    })
                    .await
                })?;
                crate::dax_oracle::assert_clean_disk_dax(
                    &dst_sock,
                    disk_src_id,
                    "post-copy complete",
                )?;
                let (plan, receipt, peer) = handover.context("missing disk hand-over")?;
                src_ctrl.call(async |c| {
                    c.finish_vm_migration(FinishVmMigrationRequest {
                        plan: Some(plan),
                        transfer: ticket.clone(),
                        receiver: arrived.receiver,
                        receipt,
                        peer,
                    })
                    .await
                })?;
                let busy = src_ctrl
                    .call(async |c| {
                        c.finish_host_migration(FinishHostMigrationRequest {
                            transfers: vec![ticket.clone()],
                        })
                        .await
                    })
                    .unwrap_err();
                ensure!(busy.errno() == Some(cladefs::Errno::EBUSY), "live source: {busy}");
                for (ctrl, mem) in [(&src_ctrl, src_mem), (&dst_ctrl, dst_mem)] {
                    let list = ctrl.call(async |c| {
                        c.list_versions(ListVersionsRequest { tenant: mem.tenant, cell: mem.id })
                            .await
                    })?;
                    ensure!(list.versions.is_empty(), "migration persisted RAM on {mem}");
                }
            }
            // Source releases the migrated cell completely after destination starts.
            drop(reader);
            drop(stream);
            src_fc.kill()?;
            src_ctrl.call(async |c| {
                c.drop_cell(DropCellRequest { tenant: disk_src.0, cell: disk_src.1 }).await
            })?;

            if let Some(ticket) = transfer {
                // The VM process has exited. The daemon may still be unregistering it.
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                loop {
                    match src_ctrl.call(async |c| {
                        c.finish_host_migration(FinishHostMigrationRequest {
                            transfers: vec![ticket.clone()],
                        })
                        .await
                    }) {
                        Ok(_) => break,
                        Err(e)
                            if e.errno() == Some(cladefs::Errno::EBUSY)
                                && std::time::Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                // Remove the entire peer before touching cold RAM. A late
                // request to the source must not be necessary even for pages
                // that never faulted while the destination was live.
                src_daemon.kill()?;
                src_daemon.wait()?;
            }
            let mut dst_stream =
                dst_fc.accept_within(&listen_dst, Some(Duration::from_secs(120)))?;
            writeln!(dst_stream, "dst")?;
            hear(&mut BufReader::new(dst_stream), "done-dst")?;
            dst_fc.kill()?;

            let dst_versions = dst_ctrl.call(async |c| {
                c.list_versions(ListVersionsRequest { tenant: disk_src.0, cell: disk_src.1 }).await
            })?;
            ensure!(
                dst_versions.versions.is_empty(),
                "migrated disk cell must have 0 versions: {:?}",
                dst_versions.versions
            );

            println!("OK dax-disk-live-migration");
            Ok(())
        }
    }

    impl Test for TestDaxDiskLiveMigration {
        fn linux_only(&self) -> Option<&'static str> {
            self.post_copy.then_some("post-copy requires Firecracker userfaultfd")
        }

        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            300
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            self.run(&test_setup)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if !output.contains("OK dax-disk-live-migration") {
                return TestOutcome::Fail(format!("missing OK dax-disk-live-migration\n{output}"));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::{is_dax, role_from_host, try_vsock_connect};
    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::{Duration, Instant};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt";

    fn disk_bytes() -> u64 {
        let sectors: u64 =
            fs::read_to_string("/sys/block/vext0/size").unwrap().trim().parse().unwrap();
        sectors * 512
    }

    fn wait_for_disk_bytes(expected: u64) {
        let start = Instant::now();
        while disk_bytes() != expected {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "disk size stayed {}, expected {expected}",
                disk_bytes()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount_xfs() {
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let data = CString::new("dax=always").unwrap();
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), c"xfs".as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount xfs -o dax=always: {}", std::io::Error::last_os_error());
    }

    fn umount() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    fn write_file(path: &str, data: &[u8], sync: bool) {
        let mut f = fs::File::create(path).unwrap();
        f.write_all(data).unwrap();
        if sync {
            f.sync_all().unwrap();
        }
    }

    fn verify_file(path: &str, expected: &[u8]) {
        let mut actual = Vec::with_capacity(expected.len());
        fs::File::open(path).unwrap().read_to_end(&mut actual).unwrap();
        assert_eq!(actual, expected, "content mismatch in {path}");
    }

    fn connect_host(port: u32) -> (fs::File, BufReader<fs::File>) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(stream) = try_vsock_connect(port) {
                let reader = BufReader::new(stream.try_clone().unwrap());
                return (stream, reader);
            }
            assert!(Instant::now() < deadline, "timed out connecting to host vsock port {port}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Tells the host `msg` on `stream`, waits for the host to pause/reset/close the connection,
    /// then reconnects via [`role_from_host`] to receive the next command on the resumed or
    /// restored VM.
    fn hand_off(port: u32, mut stream: fs::File, msg: &str) -> (String, fs::File) {
        writeln!(stream, "{msg}").unwrap();
        let mut wait = String::new();
        let _ = BufReader::new(stream).read_line(&mut wait);
        role_from_host(port)
    }

    impl Test for TestDaxDiskVersion {
        fn in_guest(self: Box<Self>) {
            use std::os::unix::fs::FileExt;
            let (mut stream, mut reader) = connect_host(SNAP_PORT);
            let mut command = String::new();
            let offsets = [0, 128 * MIB, INITIAL - 4096];
            let read_only = fs::read_to_string("/sys/block/vext0/ro").unwrap();
            if read_only.trim() == "1" {
                let refusal = fs::OpenOptions::new()
                    .write(true)
                    .open(DEVICE)
                    .and_then(|disk| disk.write_at(&[0xff; 4096], 0))
                    .expect_err("read-only disk accepted a write");
                use std::io::ErrorKind;
                assert!(
                    matches!(
                        refusal.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                    ),
                    "{refusal}"
                );
                let disk = fs::File::open(DEVICE).unwrap();
                let mut data = [0; 4096];
                disk.read_exact_at(&mut data, 0).unwrap();
                assert_eq!(data.as_slice(), pattern(4096, 31));
                writeln!(stream, "pinned").unwrap();
                reader.read_line(&mut command).unwrap();
                assert_eq!(command.trim(), "verify");
                // First touches of two distant nodes occur only after DropVersions.
                for offset in offsets {
                    disk.read_exact_at(&mut data, offset).unwrap();
                    assert_eq!(data.as_slice(), pattern(4096, 31));
                }
                writeln!(stream, "unchanged").unwrap();
            } else {
                let disk = fs::OpenOptions::new().write(true).open(DEVICE).unwrap();
                for seed in [31, 77] {
                    for offset in offsets {
                        disk.write_all_at(&pattern(4096, seed), offset).unwrap();
                    }
                    disk.sync_all().unwrap();
                    if seed == 31 {
                        writeln!(stream, "written").unwrap();
                        reader.read_line(&mut command).unwrap();
                        assert_eq!(command.trim(), "overwrite");
                    }
                }
                writeln!(stream, "changed").unwrap();
            }
            // Keep the disk attached until the host kills this VM.
            reader.read_line(&mut command).unwrap();
        }
    }

    impl Test for TestDaxDiskSnapshot {
        fn in_guest(self: Box<Self>) {
            assert_eq!(disk_bytes(), INITIAL, "initial disk size");
            run("mkfs.xfs", &["-q", "-f", "-b", "size=4096", DEVICE]);
            mount_xfs();

            let before = pattern(8 * MIB as usize, 0x11);
            let after = pattern(8 * MIB as usize, 0x22);
            let dirty = pattern(MIB as usize, 0x33);

            write_file("/mnt/before-grow", &before, true);
            assert!(is_dax("/mnt/before-grow"), "before-grow must be DAX");

            let (mut stream, mut reader) = connect_host(SNAP_PORT);
            writeln!(stream, "ready-for-grow").unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "grown");
            wait_for_disk_bytes(GROWN);
            run("xfs_growfs", &[MNT]);

            write_file("/mnt/after-grow", &after, true);
            // Leave `dirty-at-snap` unsynced so snapshot must commit dirty DAX disk pages!
            write_file("/mnt/dirty-at-snap", &dirty, false);
            assert!(is_dax("/mnt/after-grow"), "after-grow must be DAX");
            assert!(is_dax("/mnt/dirty-at-snap"), "dirty-at-snap must be DAX");

            // Host pauses, snapshots, then either resumes original or loads a fork.
            drop(reader);
            let (who, mut stream) = hand_off(SNAP_PORT, stream, "ready-for-snapshot");

            assert_eq!(disk_bytes(), GROWN, "{who}: disk size must remain GROWN");
            verify_file("/mnt/before-grow", &before);
            verify_file("/mnt/after-grow", &after);
            verify_file("/mnt/dirty-at-snap", &dirty);
            assert!(is_dax("/mnt/before-grow"), "{who}: before-grow DAX");
            assert!(is_dax("/mnt/dirty-at-snap"), "{who}: dirty-at-snap DAX");

            // Confirm forks are isolated from each other and from the original VM.
            for other in ["original", "fork-a", "fork-b"] {
                if other != who {
                    assert!(
                        !fs::exists(format!("/mnt/only-{other}")).unwrap(),
                        "{who} saw another VM's file only-{other}"
                    );
                }
            }
            let own = pattern(2 * MIB as usize, who.as_bytes()[who.len() - 1]);
            write_file(&format!("/mnt/only-{who}"), &own, true);
            verify_file(&format!("/mnt/only-{who}"), &own);

            umount();
            run("xfs_repair", &["-n", DEVICE]);
            writeln!(stream, "done-{who}").unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    impl Test for TestDaxDiskLiveMigration {
        fn in_guest(self: Box<Self>) {
            assert_eq!(disk_bytes(), INITIAL, "initial disk size");
            run("mkfs.xfs", &["-q", "-f", "-b", "size=4096", DEVICE]);
            mount_xfs();

            let base_data = pattern(4 * MIB as usize, 0x41);
            write_file("/mnt/base", &base_data, true);
            assert!(is_dax("/mnt/base"), "base must be DAX");

            let (stream, _) = connect_host(MIG_PORT);
            let (who, stream) = hand_off(MIG_PORT, stream, "boot-ready");
            assert_eq!(who, "src");

            // Round 1 on `src`: synced + dirty unsynced data before abort-safe release/reopen.
            let round1 = pattern(4 * MIB as usize, 0x52);
            let dirty_abort = pattern(MIB as usize, 0x63);
            write_file("/mnt/round1", &round1, true);
            write_file("/mnt/dirty-abort", &dirty_abort, false);

            // After abort-safe Released -> Open -> Resumed, vsock reconnects and disk stays live.
            let (next, stream) = hand_off(MIG_PORT, stream, "round1-ready");
            assert_eq!(next, "continue-after-abort");
            verify_file("/mnt/base", &base_data);
            verify_file("/mnt/round1", &round1);
            verify_file("/mnt/dirty-abort", &dirty_abort);

            // Round 2 on `src`: synced + dirty unsynced data before real live migration to `dst`.
            let round2 = pattern(4 * MIB as usize, 0x74);
            let dirty_mig = pattern(MIB as usize, 0x85);
            write_file("/mnt/round2", &round2, true);
            write_file("/mnt/dirty-mig", &dirty_mig, false);

            // A private buffer with no file counterpart. Check it against a
            // newly generated pattern after the source process has exited.
            let mut ram = pattern(8 * MIB as usize, 0x37);
            ram[2 * MIB as usize..4 * MIB as usize].fill(0);
            std::hint::black_box(&mut ram);

            // Resumed on `dst`!
            let (dst_who, mut stream) = hand_off(MIG_PORT, stream, "round2-ready");
            assert_eq!(dst_who, "dst");
            let mut expected = pattern(ram.len(), 0x37);
            expected[2 * MIB as usize..4 * MIB as usize].fill(0);
            assert!(ram == expected, "private guest RAM changed during migration");
            assert_eq!(disk_bytes(), INITIAL, "dst disk size");
            verify_file("/mnt/base", &base_data);
            verify_file("/mnt/round1", &round1);
            verify_file("/mnt/dirty-abort", &dirty_abort);
            verify_file("/mnt/round2", &round2);
            verify_file("/mnt/dirty-mig", &dirty_mig);
            assert!(is_dax("/mnt/round2"), "dst round2 DAX");
            assert!(is_dax("/mnt/dirty-mig"), "dst dirty-mig DAX");

            let after = pattern(2 * MIB as usize, 0x96);
            write_file("/mnt/after-migration", &after, true);
            verify_file("/mnt/after-migration", &after);

            umount();
            run("xfs_repair", &["-n", DEVICE]);
            writeln!(stream, "done-dst").unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}
