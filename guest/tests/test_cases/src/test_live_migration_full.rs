// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! End-to-end Firecracker live migration verification matching Hotbed's Linux flow:
//!
//! 1. **`live-migration-ephemeral-multi-hop`**:
//!    - Cold-boots a VM on daemon A using `initrd_path` (zero virtio-blk drives), an **ephemeral**
//!      standalone `Kind::Memory` cell served via `ServeMemory` (`Mappings`), an **ephemeral**
//!      standalone `Kind::Disk` cell (`cladefs:rootfs`, `stream: {port, listener}` + DAX window,
//!      XFS `-o dax=always`), `vsock`, `virtio-net` (when host permits TAP creation), and the
//!      `T2A` custom CPU template (`cpu-config`) on AMD x86_64.
//!    - **Hop 1 (daemon A -> daemon B):** live-promotes the ephemeral memory cell while
//!      Firecracker is running, prepares ephemeral promotion of `rootfs`, runs pre-copy
//!      `PUT /snapshot/create(Full, for_migration: true)` -> `v1` -> resumes + `SyncCell(mem1)`,
//!      mutates RAM & DAX files, cuts over with a second `PUT /snapshot/create(Full,
//!      for_migration: true)` -> `v2` + `PATCH /cladefs/rootfs {state: "Released"}` ->
//!      `PromoteEphemeralCell(rootfs)` + `SyncCell(mem1)`, then target daemon B runs
//!      `CreateCell`+`PlaceCell(token=2)` (disk) + `ForkCell(mem1, v2, ephemeral=true)` +
//!      `ServeMemory` + `PUT /snapshot/load` (`vsock_override`, `network_overrides`,
//!      `cladefs_overrides` with `stream`, `clock_realtime: true`) -> resumes, while source runs
//!      `DropCell(rootfs)`, stops source Firecracker, and runs `DeleteCell(mem1)`.
//!    - **Hop 2 (daemon B -> daemon C):** live-promotes the **forked** ephemeral memory cell
//!      (`mem2`, whose parent `mem1` was already deleted!), runs pre-copy (`v3`) + cutover (`v4`),
//!      migrates `rootfs` (`token=3`) and `mem2` -> `mem3` onto daemon C, deletes `mem2`, and
//!      verifies all guest RAM buffers, DAX files, `eth0` (when attached), and `xfs_repair -n`.
//!
//! 2. **`live-migration-oversized-ram`**:
//!    - Cold-boots a VM with `initrd_path`, ephemeral `ServeMemory` (`Mappings`), `T2A` on x86_64,
//!      and virtual `mem_size_mib` exceeding the host's physical RAM (e.g. >27 GiB on `ubu1`),
//!      live-promotes memory, migrates via `PUT /snapshot/create(Full, for_migration: true)` ->
//!      `ForkCell(v, ephemeral=true)` -> `ServeMemory` -> `PUT /snapshot/load`, and verifies all
//!      resident guest memory survives intact.

use macros::{guest, host};

pub struct TestLiveMigrationEphemeralMultiHop;
pub struct TestLiveMigrationOversizedRam;

const MIB: u64 = 1 << 20;
#[cfg(feature = "host")]
const WINDOW: u64 = 1024 * MIB;
#[cfg(feature = "host")]
const DISK_CAP: u64 = 320 * MIB;
const MULTI_PORT: u32 = 5081;
const OVERSIZED_PORT: u32 = 5082;

#[cfg_attr(feature = "host", allow(dead_code))]
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed ^ ((i % 251) as u8)).collect()
}

#[host]
mod host {
    use super::*;
    use crate::common::{
        cladefs_guest_should_run, control, create_ephemeral_disk_cell, memory_socket,
        serve_ephemeral_forked_memory, setup_rootfs, spawn_host_daemon,
    };
    use crate::vm::{Firecracker, Vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, DeleteCellRequest, DropCellRequest, ListVersionsRequest,
        PlaceCellRequest, PrepareEphemeralPromotionRequest, PromoteEphemeralCellRequest,
        SyncCellRequest,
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

    struct TapGuard {
        name: String,
    }

    impl TapGuard {
        fn try_create(name: &str) -> Option<Self> {
            let status = std::process::Command::new("ip")
                .args(["tuntap", "add", "dev", name, "mode", "tap"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .ok()?;
            if !status.success() {
                return None;
            }
            let _ = std::process::Command::new("ip")
                .args(["link", "set", "dev", name, "up"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            Some(Self { name: name.to_owned() })
        }
    }

    impl Drop for TapGuard {
        fn drop(&mut self) {
            let _ = std::process::Command::new("ip")
                .args(["link", "delete", &self.name])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    /// Firecracker's T2A CPUID modifier set as a custom `"cpu-config"` template (identical to
    /// `vendor/firecracker/tests/data/custom_cpu_templates/T2A.json`), which applies T2A masking
    /// on any AMD x86_64 host (including Zen 4/5 EPYC and Ryzen 9 8945HS) without hitting
    /// Firecracker's static `T2A` `MILAN_FMS`-only allowlist.
    fn t2a_custom_cpu_config() -> serde_json::Value {
        let mut cpuid_modifiers = vec![
            serde_json::json!({
                "leaf": "0x1",
                "subleaf": "0x0",
                "flags": 0,
                "modifiers": [
                    { "register": "eax", "bitmap": "0bxxxx000000000011xx00011011110010" },
                    { "register": "ecx", "bitmap": "0bxxxxxxxxxxxxx0xx00xx00x0000000xx" },
                    { "register": "edx", "bitmap": "0b000x0xxxx00xx0xxxxx1xxxx1xxxxxxx" }
                ]
            }),
            serde_json::json!({
                "leaf": "0x7",
                "subleaf": "0x0",
                "flags": 1,
                "modifiers": [
                    { "register": "ebx", "bitmap": "0b00000000000x000000x00x1xxxx0x0xx" },
                    // Bit 7 (SHSTK) cleared alongside stock T2A because T2A clears XSAVES (0xd:1
                    // EAX bit 3), which SHSTK depends on in Linux 6.12+.
                    { "register": "ecx", "bitmap": "0bx0xxxxxxx0xxxxx0x0x0000000x0000x" },
                    { "register": "edx", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxx0xxx000xx" }
                ]
            }),
            serde_json::json!({
                "leaf": "0xd",
                "subleaf": "0x0",
                "flags": 1,
                "modifiers": [
                    { "register": "eax", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxx0x00000xxx" }
                ]
            }),
            serde_json::json!({
                "leaf": "0xd",
                "subleaf": "0x1",
                "flags": 1,
                "modifiers": [
                    { "register": "eax", "bitmap": "0bxxxxxxxxxxxxxxxxxxxxxxxxxxxx000x" }
                ]
            }),
            serde_json::json!({
                "leaf": "0x80000001",
                "subleaf": "0x0",
                "flags": 0,
                "modifiers": [
                    { "register": "ecx", "bitmap": "0bxx0xxxxxxxxxxxxxxxxxxxx000xxx0xx" },
                    { "register": "edx", "bitmap": "0bxxxxx00xx0xxxxxxxxxxxxxxxxxxxxxx" }
                ]
            }),
            serde_json::json!({
                "leaf": "0x80000008",
                "subleaf": "0x0",
                "flags": 0,
                "modifiers": [
                    { "register": "ebx", "bitmap": "0bxxxxxxxxxxx111xxxxxxxx0xxxxxx1x0" }
                ]
            }),
        ];
        // On Zen 4/5 AMD hosts (e.g. Ryzen 9 8945HS / EPYC Genoa), CPUID 0x7:1 exposes
        // AVX512_BF16 (EAX bit 5) and AVX-VNNI/FZRM/FSRS/FSRC; clear them so the guest kernel
        // sees a consistent non-AVX512 feature set matching Milan.
        if std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| s.contains("avx512_bf16"))
            .unwrap_or(false)
        {
            cpuid_modifiers.push(serde_json::json!({
                "leaf": "0x7",
                "subleaf": "0x1",
                "flags": 1,
                "modifiers": [
                    { "register": "eax", "bitmap": "0bxxxxxxxxxxxxxxxxxxx000xxxx00xxxx" }
                ]
            }));
        }
        serde_json::json!({
            "cpuid_modifiers": cpuid_modifiers,
            "msr_modifiers": []
        })
    }

    fn host_is_amd() -> bool {
        cfg!(target_arch = "x86_64")
            && std::fs::read_to_string("/proc/cpuinfo")
                .map(|s| s.contains("AuthenticAMD"))
                .unwrap_or(false)
    }

    fn host_ram_mib() -> anyhow::Result<u64> {
        let meminfo = std::fs::read_to_string("/proc/meminfo").context("reading /proc/meminfo")?;
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb: u64 = rest
                    .split_whitespace()
                    .next()
                    .context("missing MemTotal value")?
                    .parse()
                    .context("parsing MemTotal")?;
                return Ok(kb / 1024);
            }
        }
        anyhow::bail!("MemTotal not found in /proc/meminfo")
    }

    impl TestLiveMigrationEphemeralMultiHop {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;

            let bucket_dir = dir.join("shared-bucket");
            std::fs::create_dir_all(&bucket_dir)?;
            let bucket_url = format!("file://{}/", bucket_dir.display());
            let sockets = tempfile::Builder::new().prefix("cladefs-lmfull").tempdir()?;

            let mut daemons = Vec::new();
            let mut socks = Vec::new();
            let mut ctrls = Vec::new();
            for (idx, label) in ["node-a", "node-b", "node-c"].iter().enumerate() {
                let cells_root = dir.join(format!("{label}-cells"));
                let eph_dir = dir.join(format!("{label}-ephemeral"));
                std::fs::create_dir_all(&cells_root)?;
                std::fs::create_dir_all(&eph_dir)?;
                let sock = sockets.path().join(format!("{label}.sock"));
                let token = (idx + 1).to_string();
                let daemon = spawn_host_daemon(
                    test_setup,
                    &sock,
                    label,
                    &[
                        ("CLADEFSD_BUCKET", std::ffi::OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", std::ffi::OsStr::new(&token)),
                        ("CLADEFSD_ROOTS", cells_root.as_os_str()),
                        ("CLADEFSD_EPHEMERAL", eph_dir.as_os_str()),
                        ("CLADEFSD_UPLOAD_INTERVAL", std::ffi::OsStr::new("3600")),
                    ],
                    2 << 30,
                )?;
                let ctrl = control(&sock)?;
                daemons.push(daemon);
                socks.push(sock);
                ctrls.push(ctrl);
            }
            let _daemons = daemons;

            // Create TAP interfaces for virtio-net + network_overrides when CAP_NET_ADMIN allows.
            let pid_tag = std::process::id() % 10000;
            let tap_a = TapGuard::try_create(&format!("clt{pid_tag}a"));
            let tap_b =
                tap_a.as_ref().and_then(|_| TapGuard::try_create(&format!("clt{pid_tag}b")));
            let tap_c =
                tap_b.as_ref().and_then(|_| TapGuard::try_create(&format!("clt{pid_tag}c")));
            let has_net = tap_a.is_some() && tap_b.is_some() && tap_c.is_some();
            eprintln!("live-migration-ephemeral-multi-hop: virtio-net enabled={has_net}");

            // 1. Cold-boot VM on node A with initrd_path, ephemeral memory cell, ephemeral disk
            //    cell (`rootfs`, F_DISK + DAX window + vsock stream), vsock, virtio-net, and T2A.
            let disk_cell = create_ephemeral_disk_cell(&socks[0], DISK_CAP)?;
            let uds_a = uds("lmfull", "node-a");
            let listen_a = listen(&uds_a, MULTI_PORT)?;
            let mut vm_a = Vm::new(2, RAM_MIB)?;
            vm_a.memory_backend_ephemeral(&socks[0]);
            vm_a.guest_kernel()?;
            vm_a.initrd_root();
            if host_is_amd() {
                vm_a.cpu_config(t2a_custom_cpu_config());
            }
            vm_a.cell_id_served("rootfs", disk_cell, DISK_CAP, 0, &socks[0]);
            vm_a.disk_window(WINDOW);
            vm_a.vsock(&uds_a);
            if has_net {
                vm_a.network_interface("eth0", &tap_a.as_ref().unwrap().name, "06:00:ac:10:00:02");
                vm_a.env(c"EXPECT_NET=1");
            }
            let mut fc_a = vm_a.spawn_api(
                &root,
                &test_setup.test_case,
                "node-a",
                &Vm::api_socket("lmfull-a"),
            )?;
            let mem_a = fc_a.memory.context("node-a missing memory cell")?;
            let stream_a = fc_a.accept_within(&listen_a, Some(Duration::from_secs(120)))?;
            let mut reader_a = BufReader::new(stream_a.try_clone()?);
            hear(&mut reader_a, "hop0-ready")?;

            // --- HOP 1: node A -> node B ---
            // Live-promote ephemeral standalone memory cell while Firecracker is running, and
            // start background pre-copy promotion on the ephemeral disk cell.
            let prom_mem_a = ctrls[0].call(async |c| {
                c.promote_ephemeral_cell(PromoteEphemeralCellRequest {
                    tenant: mem_a.tenant,
                    cell: mem_a.id,
                    token: 0,
                })
                .await
            })?;
            ensure!(prom_mem_a.cell == mem_a.id, "promoted memory cell ID mismatch");
            ctrls[0].call(async |c| {
                c.prepare_ephemeral_promotion(PrepareEphemeralPromotionRequest {
                    tenant: disk_cell.tenant,
                    cell: disk_cell.id,
                    token: 0,
                })
                .await
            })?;

            // Pre-copy: pause -> PUT /snapshot/create(Full, for_migration: true) -> v1 -> resume
            // + SyncCell(mem_a) while VM continues mutating RAM & DAX disk!
            fc_a.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_pre1 = dir.join("hop1-pre.state");
            let v1 = fc_a.persist_memory_for_migration(&snap_pre1)?;
            ensure!(v1.version != 0, "pre-copy persist must create real bucket version: {v1:?}");
            ensure!(!v1.ephemeral, "promoted memory persist must not be ephemeral: {v1:?}");
            drop(reader_a);
            drop(stream_a);
            fc_a.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
            ctrls[0].call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: mem_a.tenant, cell: mem_a.id }).await
            })?;

            // Let guest dirty RAM and DAX files after pre-copy.
            let mut stream_a2 = fc_a.accept_within(&listen_a, Some(Duration::from_secs(120)))?;
            writeln!(stream_a2, "after-precopy-1")?;
            let mut reader_a2 = BufReader::new(stream_a2.try_clone()?);
            hear(&mut reader_a2, "hop1-cutover-ready")?;

            // Cutover 1: pause -> second Full for_migration snapshot -> v2 -> release rootfs ->
            // PromoteEphemeralCell(rootfs) + SyncCell(mem_a).
            fc_a.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_cut1 = dir.join("hop1-cut.state");
            let v2 = fc_a.persist_memory_for_migration(&snap_cut1)?;
            ensure!(v2.version != 0 && v2.version != v1.version, "cutover v2 mismatch: {v2:?}");
            fc_a.request("PATCH", "/cladefs/rootfs", &serde_json::json!({ "state": "Released" }))?;

            ctrls[0]
                .call(async |c| {
                    c.promote_ephemeral_cell(PromoteEphemeralCellRequest {
                        tenant: disk_cell.tenant,
                        cell: disk_cell.id,
                        token: 0,
                    })
                    .await
                })
                .context("hop1 promote_ephemeral_cell(disk_cell)")?;
            ctrls[0]
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: mem_a.tenant, cell: mem_a.id }).await
                })
                .context("hop1 sync_cell(mem_a)")?;

            // Target node B: take + place disk at token=2, fork mem_a@v2 ephemerally, ServeMemory,
            // PUT /snapshot/load with vsock_override, network_overrides, cladefs_overrides + stream,
            // and clock_realtime: true!
            ctrls[1]
                .call(async |c| {
                    c.create_cell(CreateCellRequest {
                        capacity: DISK_CAP,
                        tenant: disk_cell.tenant,
                        cell: disk_cell.id,
                        kind: CellKind::Disk.into(),
                        ..Default::default()
                    })
                    .await
                })
                .context("hop1 node-b create_cell(disk_cell)")?;
            ctrls[1]
                .call(async |c| {
                    c.place_cell(PlaceCellRequest {
                        tenant: disk_cell.tenant,
                        cell: disk_cell.id,
                        token: 2,
                    })
                    .await
                })
                .context("hop1 node-b place_cell(disk_cell)")?;

            let uds_b = uds("lmfull", "node-b");
            let listen_b = listen(&uds_b, MULTI_PORT)?;
            let mem_sock_b = memory_socket("lmfull-b");
            let mem_b = serve_ephemeral_forked_memory(&socks[1], v2, &mem_sock_b)?;
            let mut fc_b =
                Firecracker::spawn(dir, "node-b", &Vm::api_socket("lmfull-b"), None, &[])?;
            fc_b.memory = Some(mem_b);

            let mut load_b = serde_json::json!({
                "snapshot_path": snap_cut1,
                "mem_backend": { "backend_type": "Mappings", "backend_path": mem_sock_b },
                "resume_vm": true,
                "clock_realtime": true,
                "vsock_override": { "uds_path": uds_b },
                "cladefs_overrides": Vm::streamed_overrides(
                    serde_json::json!([{
                        "id": "rootfs",
                        "path_on_host": disk_cell.to_string(),
                        "cladefsd_socket": socks[1],
                    }]),
                    &["rootfs"],
                    &uds_b,
                )?,
            });
            if has_net {
                load_b["network_overrides"] = serde_json::json!([{
                    "iface_id": "eth0",
                    "host_dev_name": tap_b.as_ref().unwrap().name,
                }]);
            }
            fc_b.request("PUT", "/snapshot/load", &load_b)?;

            // Clean up source node A while node B is running (including DeleteCell(mem_a)!).
            ctrls[0].call(async |c| {
                c.drop_cell(DropCellRequest { tenant: disk_cell.tenant, cell: disk_cell.id }).await
            })?;
            drop(reader_a2);
            drop(stream_a2);
            fc_a.kill()?;
            ctrls[0].call(async |c| {
                c.delete_cell(DeleteCellRequest { tenant: mem_a.tenant, cell: mem_a.id }).await
            })?;

            let mut stream_b = fc_b.accept_within(&listen_b, Some(Duration::from_secs(120)))?;
            writeln!(stream_b, "on-node-b")?;
            let mut reader_b = BufReader::new(stream_b.try_clone()?);
            hear(&mut reader_b, "hop1-verified")?;

            // --- HOP 2: node B -> node C (live-promoting forked ephemeral mem_b after mem_a deleted!) ---
            let prom_mem_b = ctrls[1].call(async |c| {
                c.promote_ephemeral_cell(PromoteEphemeralCellRequest {
                    tenant: mem_b.tenant,
                    cell: mem_b.id,
                    token: 0,
                })
                .await
            })?;
            ensure!(prom_mem_b.cell == mem_b.id, "hop 2 promoted memory cell ID mismatch");

            // Pre-copy 2
            fc_b.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_pre2 = dir.join("hop2-pre.state");
            let v3 = fc_b.persist_memory_for_migration(&snap_pre2)?;
            ensure!(v3.version != 0 && !v3.ephemeral, "hop 2 pre-copy v3 invalid: {v3:?}");
            drop(reader_b);
            drop(stream_b);
            fc_b.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
            ctrls[1].call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: mem_b.tenant, cell: mem_b.id }).await
            })?;

            let mut stream_b2 = fc_b.accept_within(&listen_b, Some(Duration::from_secs(120)))?;
            writeln!(stream_b2, "after-precopy-2")?;
            let mut reader_b2 = BufReader::new(stream_b2.try_clone()?);
            hear(&mut reader_b2, "hop2-cutover-ready")?;

            // Cutover 2
            fc_b.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_cut2 = dir.join("hop2-cut.state");
            let v4 = fc_b.persist_memory_for_migration(&snap_cut2)?;
            ensure!(
                v4.version != 0 && v4.version != v3.version,
                "hop 2 cutover v4 invalid: {v4:?}"
            );
            fc_b.request("PATCH", "/cladefs/rootfs", &serde_json::json!({ "state": "Released" }))?;
            ctrls[1].call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: disk_cell.tenant, cell: disk_cell.id }).await
            })?;
            ctrls[1].call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: mem_b.tenant, cell: mem_b.id }).await
            })?;

            // Target node C: take + place disk at token=3, fork mem_b@v4 ephemerally, ServeMemory,
            // PUT /snapshot/load -> resume!
            ctrls[2]
                .call(async |c| {
                    c.create_cell(CreateCellRequest {
                        capacity: DISK_CAP,
                        tenant: disk_cell.tenant,
                        cell: disk_cell.id,
                        kind: CellKind::Disk.into(),
                        ..Default::default()
                    })
                    .await
                })
                .context("hop2 node-c create_cell(disk_cell)")?;
            ctrls[2]
                .call(async |c| {
                    c.place_cell(PlaceCellRequest {
                        tenant: disk_cell.tenant,
                        cell: disk_cell.id,
                        token: 3,
                    })
                    .await
                })
                .context("hop2 node-c place_cell(disk_cell)")?;

            let uds_c = uds("lmfull", "node-c");
            let listen_c = listen(&uds_c, MULTI_PORT)?;
            let mem_sock_c = memory_socket("lmfull-c");
            let mem_c = serve_ephemeral_forked_memory(&socks[2], v4, &mem_sock_c)?;
            let mut fc_c =
                Firecracker::spawn(dir, "node-c", &Vm::api_socket("lmfull-c"), None, &[])?;
            fc_c.memory = Some(mem_c);

            let mut load_c = serde_json::json!({
                "snapshot_path": snap_cut2,
                "mem_backend": { "backend_type": "Mappings", "backend_path": mem_sock_c },
                "resume_vm": true,
                "clock_realtime": true,
                "vsock_override": { "uds_path": uds_c },
                "cladefs_overrides": Vm::streamed_overrides(
                    serde_json::json!([{
                        "id": "rootfs",
                        "path_on_host": disk_cell.to_string(),
                        "cladefsd_socket": socks[2],
                    }]),
                    &["rootfs"],
                    &uds_c,
                )?,
            });
            if has_net {
                load_c["network_overrides"] = serde_json::json!([{
                    "iface_id": "eth0",
                    "host_dev_name": tap_c.as_ref().unwrap().name,
                }]);
            }
            fc_c.request("PUT", "/snapshot/load", &load_c)?;

            // Clean up node B while node C runs.
            ctrls[1].call(async |c| {
                c.drop_cell(DropCellRequest { tenant: disk_cell.tenant, cell: disk_cell.id }).await
            })?;
            drop(reader_b2);
            drop(stream_b2);
            fc_b.kill()?;
            ctrls[1].call(async |c| {
                c.delete_cell(DeleteCellRequest { tenant: mem_b.tenant, cell: mem_b.id }).await
            })?;

            let mut stream_c = fc_c.accept_within(&listen_c, Some(Duration::from_secs(120)))?;
            writeln!(stream_c, "on-node-c")?;
            hear(&mut BufReader::new(stream_c), "done-hop2")?;
            fc_c.kill()?;
            ctrls[2].call(async |c| {
                c.delete_cell(DeleteCellRequest { tenant: mem_c.tenant, cell: mem_c.id }).await
            })?;

            // Confirm 0 versions were ever created on the handed-over disk cell.
            let disk_versions = ctrls[2].call(async |c| {
                c.list_versions(ListVersionsRequest {
                    tenant: disk_cell.tenant,
                    cell: disk_cell.id,
                })
                .await
            })?;
            ensure!(
                disk_versions.versions.is_empty(),
                "migrated disk cell should have 0 versions: {:?}",
                disk_versions.versions
            );

            println!("OK live-migration-ephemeral-multi-hop");
            Ok(())
        }
    }

    impl Test for TestLiveMigrationEphemeralMultiHop {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            360
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if !output.contains("OK live-migration-ephemeral-multi-hop") {
                return TestOutcome::Fail(format!(
                    "missing OK live-migration-ephemeral-multi-hop\n{output}"
                ));
            }
            TestOutcome::Pass
        }
    }

    impl TestLiveMigrationOversizedRam {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;

            let physical_mib = host_ram_mib()?;
            // Choose virtual guest RAM strictly larger than host physical RAM (at least +4 GiB,
            // rounded to 1 GiB) to test migrating a VM from a larger host onto a smaller host.
            let oversized_mib: u32 = u32::try_from(((physical_mib + 4096).div_ceil(1024)) * 1024)
                .context("oversized_mib overflow")?;
            eprintln!(
                "live-migration-oversized-ram: host physical={physical_mib} MiB, guest virtual={oversized_mib} MiB"
            );

            let bucket_dir = dir.join("shared-bucket");
            std::fs::create_dir_all(&bucket_dir)?;
            let bucket_url = format!("file://{}/", bucket_dir.display());
            let sockets = tempfile::Builder::new().prefix("cladefs-lmovr").tempdir()?;

            let mut daemons = Vec::new();
            let mut socks = Vec::new();
            let mut ctrls = Vec::new();
            for (idx, label) in ["src", "dst"].iter().enumerate() {
                let cells_root = dir.join(format!("{label}-cells"));
                let eph_dir = dir.join(format!("{label}-ephemeral"));
                std::fs::create_dir_all(&cells_root)?;
                std::fs::create_dir_all(&eph_dir)?;
                let sock = sockets.path().join(format!("{label}.sock"));
                let token = (idx + 1).to_string();
                let daemon = spawn_host_daemon(
                    test_setup,
                    &sock,
                    label,
                    &[
                        ("CLADEFSD_BUCKET", std::ffi::OsStr::new(&bucket_url)),
                        ("CLADEFSD_TOKEN", std::ffi::OsStr::new(&token)),
                        ("CLADEFSD_ROOTS", cells_root.as_os_str()),
                        ("CLADEFSD_EPHEMERAL", eph_dir.as_os_str()),
                    ],
                    3 << 30,
                )?;
                let ctrl = control(&sock)?;
                daemons.push(daemon);
                socks.push(sock);
                ctrls.push(ctrl);
            }
            let _daemons = daemons;

            let uds_src = uds("lmovr", "src");
            let listen_src = listen(&uds_src, OVERSIZED_PORT)?;
            let mut vm_src = Vm::new(2, oversized_mib)?;
            vm_src.memory_backend_ephemeral(&socks[0]);
            vm_src.guest_kernel()?;
            vm_src.initrd_root();
            if host_is_amd() {
                vm_src.cpu_config(t2a_custom_cpu_config());
            }
            vm_src.vsock(&uds_src);
            let mut fc_src = vm_src.spawn_api(
                &root,
                &test_setup.test_case,
                "src",
                &Vm::api_socket("lmovr-src"),
            )?;
            let mem_src = fc_src.memory.context("src missing memory cell")?;
            let stream_src = fc_src.accept_within(&listen_src, Some(Duration::from_secs(120)))?;
            hear(&mut BufReader::new(stream_src), "oversized-ready")?;

            // Live-promote memory cell, persist, sync, fork ephemerally on dst, load & resume.
            ctrls[0].call(async |c| {
                c.promote_ephemeral_cell(PromoteEphemeralCellRequest {
                    tenant: mem_src.tenant,
                    cell: mem_src.id,
                    token: 0,
                })
                .await
            })?;
            fc_src.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap = dir.join("oversized.state");
            let v1 = fc_src.persist_memory_for_migration(&snap)?;
            ensure!(v1.version != 0 && !v1.ephemeral, "oversized persist invalid: {v1:?}");
            ctrls[0].call(async |c| {
                c.sync_cell(SyncCellRequest { tenant: mem_src.tenant, cell: mem_src.id }).await
            })?;

            let uds_dst = uds("lmovr", "dst");
            let listen_dst = listen(&uds_dst, OVERSIZED_PORT)?;
            let mem_sock_dst = memory_socket("lmovr-dst");
            let mem_dst = serve_ephemeral_forked_memory(&socks[1], v1, &mem_sock_dst)?;
            let mut fc_dst =
                Firecracker::spawn(dir, "dst", &Vm::api_socket("lmovr-dst"), None, &[])?;
            fc_dst.memory = Some(mem_dst);
            fc_dst.request(
                "PUT",
                "/snapshot/load",
                &serde_json::json!({
                    "snapshot_path": snap,
                    "mem_backend": { "backend_type": "Mappings", "backend_path": mem_sock_dst },
                    "resume_vm": true,
                    "clock_realtime": true,
                    "vsock_override": { "uds_path": uds_dst },
                }),
            )?;

            fc_src.kill()?;
            ctrls[0].call(async |c| {
                c.delete_cell(DeleteCellRequest { tenant: mem_src.tenant, cell: mem_src.id }).await
            })?;

            let mut stream_dst =
                fc_dst.accept_within(&listen_dst, Some(Duration::from_secs(120)))?;
            writeln!(stream_dst, "verify-oversized")?;
            hear(&mut BufReader::new(stream_dst), "done-oversized")?;
            fc_dst.kill()?;
            ctrls[1].call(async |c| {
                c.delete_cell(DeleteCellRequest { tenant: mem_dst.tenant, cell: mem_dst.id }).await
            })?;

            println!("OK live-migration-oversized-ram");
            Ok(())
        }
    }

    impl Test for TestLiveMigrationOversizedRam {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            240
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if !output.contains("OK live-migration-oversized-ram") {
                return TestOutcome::Fail(format!(
                    "missing OK live-migration-oversized-ram\n{output}"
                ));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::FromRawFd;
    use std::process::Command;
    use std::time::{Duration, Instant};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt";

    fn run(cmd: &str, args: &[&str]) {
        let out = Command::new(cmd).args(args).output().unwrap_or_else(|e| panic!("{cmd}: {e}"));
        assert!(
            out.status.success(),
            "{cmd} {args:?} failed ({}): stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    fn mount_xfs() {
        fs::create_dir_all(MNT).unwrap();
        run("mount", &["-t", "xfs", "-o", "dax=always", DEVICE, MNT]);
    }

    fn umount() {
        run("umount", &[MNT]);
    }

    fn write_file(path: &str, data: &[u8], sync: bool) {
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(path).unwrap();
        f.write_all(data).unwrap();
        if sync {
            f.sync_all().unwrap();
        }
    }

    fn verify_file(path: &str, expected: &[u8]) {
        let actual = fs::read(path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
        assert_eq!(actual.len(), expected.len(), "{path} length mismatch");
        assert_eq!(actual, expected, "{path} contents mismatch");
    }

    fn try_vsock_connect(port: u32) -> std::io::Result<fs::File> {
        // SAFETY: Plain vsock socket + connect to host CID 2.
        let fd = unsafe { nix::libc::socket(nix::libc::AF_VSOCK, nix::libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `sockaddr_vm` zero-initialized and populated with host CID + port.
        let mut addr: nix::libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = nix::libc::AF_VSOCK as _;
        addr.svm_port = port;
        addr.svm_cid = 2;
        // SAFETY: `fd` is a valid AF_VSOCK socket.
        let rc = unsafe {
            nix::libc::connect(
                fd,
                (&raw const addr).cast(),
                std::mem::size_of::<nix::libc::sockaddr_vm>() as _,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: closing failed socket fd.
            unsafe { nix::libc::close(fd) };
            return Err(err);
        }
        // SAFETY: `fd` is connected and owned here.
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }

    fn connect_host(port: u32) -> fs::File {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(stream) = try_vsock_connect(port) {
                return stream;
            }
            assert!(Instant::now() < deadline, "timed out connecting to host vsock port {port}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn role_from_host(port: u32) -> (String, fs::File) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(stream) = try_vsock_connect(port) {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) > 0 {
                    return (line.trim().to_owned(), stream);
                }
            }
            assert!(Instant::now() < deadline, "timed out waiting for host role on port {port}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn hand_off(port: u32, mut stream: fs::File, msg: &str) -> (String, fs::File) {
        writeln!(stream, "{msg}").unwrap();
        let mut wait = String::new();
        let _ = BufReader::new(stream).read_line(&mut wait);
        role_from_host(port)
    }

    impl Test for TestLiveMigrationEphemeralMultiHop {
        fn in_guest(self: Box<Self>) {
            let expect_net = std::env::var("EXPECT_NET").as_deref() == Ok("1");
            if expect_net {
                assert!(
                    fs::exists("/sys/class/net/eth0").unwrap(),
                    "expected virtio-net eth0 on boot"
                );
            }

            run("mkfs.xfs", &["-q", "-f", "-b", "size=4096", "-m", "reflink=0", DEVICE]);
            mount_xfs();

            // Keep live heap buffers across all 3 hosts to verify guest RAM (both pre-copy and
            // cutover deltas) survives two full live-migration hops!
            let ram_boot = pattern(4 * MIB as usize, 0x11);
            let file_boot = pattern(2 * MIB as usize, 0x22);
            write_file("/mnt/boot-file", &file_boot, true);

            let stream = connect_host(MULTI_PORT);
            let (cmd, stream) = hand_off(MULTI_PORT, stream, "hop0-ready");
            assert_eq!(cmd, "after-precopy-1");

            // Mutate RAM & DAX disk between pre-copy 1 and cutover 1 (including unsynced file).
            let ram_hop1 = pattern(4 * MIB as usize, 0x33);
            let file_hop1 = pattern(2 * MIB as usize, 0x44);
            let file_hop1_dirty = pattern(MIB as usize, 0x55);
            write_file("/mnt/hop1-synced", &file_hop1, true);
            write_file("/mnt/hop1-dirty", &file_hop1_dirty, false);

            // Cutover 1 -> now running on node B!
            let (who, stream) = hand_off(MULTI_PORT, stream, "hop1-cutover-ready");
            assert_eq!(who, "on-node-b");
            if expect_net {
                assert!(
                    fs::exists("/sys/class/net/eth0").unwrap(),
                    "eth0 missing after hop 1 restore"
                );
            }
            assert_eq!(ram_boot, pattern(4 * MIB as usize, 0x11), "ram_boot corrupted on hop 1");
            assert_eq!(ram_hop1, pattern(4 * MIB as usize, 0x33), "ram_hop1 corrupted on hop 1");
            verify_file("/mnt/boot-file", &file_boot);
            verify_file("/mnt/hop1-synced", &file_hop1);
            verify_file("/mnt/hop1-dirty", &file_hop1_dirty);

            // Notify node B verified, wait for hop 2 pre-copy resume.
            let (cmd2, stream) = hand_off(MULTI_PORT, stream, "hop1-verified");
            assert_eq!(cmd2, "after-precopy-2");

            // Mutate RAM & DAX disk between pre-copy 2 and cutover 2.
            let ram_hop2 = pattern(4 * MIB as usize, 0x66);
            let file_hop2 = pattern(2 * MIB as usize, 0x77);
            let file_hop2_dirty = pattern(MIB as usize, 0x88);
            write_file("/mnt/hop2-synced", &file_hop2, true);
            write_file("/mnt/hop2-dirty", &file_hop2_dirty, false);

            // Cutover 2 -> now running on node C!
            let (who2, mut stream) = hand_off(MULTI_PORT, stream, "hop2-cutover-ready");
            assert_eq!(who2, "on-node-c");
            if expect_net {
                assert!(
                    fs::exists("/sys/class/net/eth0").unwrap(),
                    "eth0 missing after hop 2 restore"
                );
            }
            assert_eq!(ram_boot, pattern(4 * MIB as usize, 0x11), "ram_boot corrupted on hop 2");
            assert_eq!(ram_hop1, pattern(4 * MIB as usize, 0x33), "ram_hop1 corrupted on hop 2");
            assert_eq!(ram_hop2, pattern(4 * MIB as usize, 0x66), "ram_hop2 corrupted on hop 2");
            verify_file("/mnt/boot-file", &file_boot);
            verify_file("/mnt/hop1-synced", &file_hop1);
            verify_file("/mnt/hop1-dirty", &file_hop1_dirty);
            verify_file("/mnt/hop2-synced", &file_hop2);
            verify_file("/mnt/hop2-dirty", &file_hop2_dirty);

            let file_final = pattern(MIB as usize, 0x99);
            write_file("/mnt/final-node-c", &file_final, true);
            verify_file("/mnt/final-node-c", &file_final);

            umount();
            run("xfs_repair", &["-n", DEVICE]);
            writeln!(stream, "done-hop2").unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    impl Test for TestLiveMigrationOversizedRam {
        fn in_guest(self: Box<Self>) {
            let buf = pattern(4 * MIB as usize, 0xa5);
            let stream = connect_host(OVERSIZED_PORT);
            let (cmd, mut stream) = hand_off(OVERSIZED_PORT, stream, "oversized-ready");
            assert_eq!(cmd, "verify-oversized");
            assert_eq!(buf, pattern(4 * MIB as usize, 0xa5), "oversized guest RAM corrupted");
            writeln!(stream, "done-oversized").unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}
