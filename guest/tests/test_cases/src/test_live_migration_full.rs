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
//!      and virtual `mem_size_mib` (`12..=32 GiB`) strictly exceeding both the host's physical RAM
//!      on `<=28 GiB` hosts (`ubu2`, GitHub runners, `ubu1`) and the combined per-side cgroup RAM
//!      cap (no-swap VMM plus daemon, including KASAN shadow) on larger hosts,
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
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::net::{SocketAddr, UdpSocket};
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
        /// Adds the tap `name`, up: the jail's user's, if Firecracker runs in one, which may not
        /// attach to root's (board 16478).
        fn create(name: &str) -> anyhow::Result<Self> {
            let mut add = std::process::Command::new("ip");
            add.args(["tuntap", "add", "dev", name, "mode", "tap"]);
            if let Some((uid, gid)) = crate::vm::jail_user()? {
                add.args(["user", &uid.to_string(), "group", &gid.to_string()]);
            }
            let out = add.output().with_context(|| format!("spawning ip tuntap add {name}"))?;
            ensure!(
                out.status.success(),
                "ip tuntap add dev {name} failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let guard = Self { name: name.to_owned() };
            let out = std::process::Command::new("ip")
                .args(["link", "set", "dev", name, "up"])
                .output()
                .with_context(|| format!("spawning ip link set {name} up"))?;
            ensure!(
                out.status.success(),
                "ip link set dev {name} up failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Ok(guard)
        }

        fn activate(&self, cidr: &str, mac: &str) -> anyhow::Result<()> {
            let out = std::process::Command::new("ip")
                .args(["link", "set", "dev", &self.name, "down"])
                .output()
                .with_context(|| format!("bringing {} down", self.name))?;
            ensure!(
                out.status.success(),
                "ip link set dev {} down failed: {}",
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let out = std::process::Command::new("ip")
                .args(["link", "set", "dev", &self.name, "address", mac])
                .output()
                .with_context(|| format!("setting MAC on {}", self.name))?;
            ensure!(
                out.status.success(),
                "ip link set dev {} address {mac} failed: {}",
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let out = std::process::Command::new("ip")
                .args(["addr", "replace", cidr, "dev", &self.name])
                .output()
                .with_context(|| format!("assigning {cidr} to {}", self.name))?;
            ensure!(
                out.status.success(),
                "ip addr replace {cidr} dev {} failed: {}",
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let out = std::process::Command::new("ip")
                .args(["link", "set", "dev", &self.name, "up"])
                .output()
                .with_context(|| format!("bringing {} up", self.name))?;
            ensure!(
                out.status.success(),
                "ip link set dev {} up failed: {}",
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Ok(())
        }

        fn deactivate(&self) -> anyhow::Result<()> {
            let out = std::process::Command::new("ip")
                .args(["addr", "flush", "dev", &self.name])
                .output()
                .with_context(|| format!("flushing addresses on {}", self.name))?;
            ensure!(
                out.status.success(),
                "ip addr flush dev {} failed: {}",
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let out = std::process::Command::new("ip")
                .args(["link", "set", "dev", &self.name, "down"])
                .output()
                .with_context(|| format!("bringing {} down", self.name))?;
            ensure!(
                out.status.success(),
                "ip link set dev {} down failed: {}",
                self.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Ok(())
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

    /// Background host UDP echo server bound to `0.0.0.0:0` that replies `echo:<payload>` and
    /// records every unique payload observed across all three migration hops (review 541 #3515).
    struct UdpEchoServer {
        port: u16,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        seen: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl UdpEchoServer {
        fn start() -> anyhow::Result<Self> {
            Self::start_with(UdpSocket::recv_from)
        }

        fn start_with(
            mut receive: impl FnMut(&UdpSocket, &mut [u8]) -> std::io::Result<(usize, SocketAddr)>
            + Send
            + 'static,
        ) -> anyhow::Result<Self> {
            let sock = UdpSocket::bind("0.0.0.0:0").context("binding host UDP echo")?;
            sock.set_read_timeout(Some(Duration::from_millis(100)))?;
            let port = sock.local_addr()?.port();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::<
                String,
            >::new()));
            let thread_stop = std::sync::Arc::clone(&stop);
            let thread_seen = std::sync::Arc::clone(&seen);
            let thread = std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    match receive(&sock, &mut buf) {
                        Ok((n, peer)) => {
                            let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                            thread_seen.lock().unwrap().insert(msg.clone());
                            let reply = format!("echo:{msg}");
                            if let Err(e) = sock.send_to(reply.as_bytes(), peer) {
                                // The guest retransmits until its deadline.
                                eprintln!("host UDP echo to {peer} failed: {e}");
                            }
                        }
                        // A signal can interrupt a timed receive at cutover (board 18045).
                        // Keep the same port alive for the next VM.
                        Err(e) => match e.kind() {
                            ErrorKind::Interrupted
                            | ErrorKind::WouldBlock
                            | ErrorKind::TimedOut => continue,
                            _ => {
                                eprintln!("host UDP echo receive failed: {e}");
                                break;
                            }
                        },
                    }
                }
            });
            Ok(Self { port, stop, seen, thread: Some(thread) })
        }

        fn saw(&self, msg: &str) -> bool {
            self.seen.lock().unwrap().contains(msg)
        }
    }

    impl Drop for UdpEchoServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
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

            // Require TAP interfaces for virtio-net + network_overrides and verify live UDP packet
            // delivery across every hop (review 541 #3515).
            let pid = std::process::id();
            let pid_tag = pid % 10000;
            let third = (pid >> 6) & 0xff;
            let base = (pid & 0x3f) * 4;
            let host_ip = format!("10.201.{third}.{}", base + 1);
            let host_cidr = format!("{host_ip}/30");
            let guest_ip = format!("10.201.{third}.{}", base + 2);
            const GW_MAC: &str = "06:00:ac:10:00:01";
            let tap_a = TapGuard::create(&format!("clt{pid_tag}a"))?;
            let tap_b = TapGuard::create(&format!("clt{pid_tag}b"))?;
            let tap_c = TapGuard::create(&format!("clt{pid_tag}c"))?;
            tap_a.activate(&host_cidr, GW_MAC)?;
            let udp_echo = UdpEchoServer::start()?;
            eprintln!(
                "live-migration-ephemeral-multi-hop: virtio-net host={host_ip}:{} guest={guest_ip}",
                udp_echo.port
            );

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
            vm_a.network_interface("eth0", &tap_a.name, "06:00:ac:10:00:02");
            let host_ip_env = std::ffi::CString::new(format!("HOST_NET_IP={host_ip}"))?;
            let guest_ip_env = std::ffi::CString::new(format!("GUEST_NET_IP={guest_ip}"))?;
            let host_port_env = std::ffi::CString::new(format!("HOST_NET_PORT={}", udp_echo.port))?;
            vm_a.env(&host_ip_env);
            vm_a.env(&guest_ip_env);
            vm_a.env(&host_port_env);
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
            })
            .context("hop1 promote_ephemeral_cell(mem_a)")?;
            ensure!(prom_mem_a.cell == mem_a.id, "promoted memory cell ID mismatch");
            ctrls[0].call(async |c| {
                c.prepare_ephemeral_promotion(PrepareEphemeralPromotionRequest {
                    tenant: disk_cell.tenant,
                    cell: disk_cell.id,
                    token: 0,
                })
                .await
            })
            .context("hop1 prepare_ephemeral_promotion(disk_cell)")?;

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
            ctrls[0]
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: mem_a.tenant, cell: mem_a.id }).await
                })
                .context("hop1 pre-copy sync_cell(mem_a)")?;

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
            crate::dax_oracle::assert_handed_over(&socks[0], disk_cell, "hop1-cutover")?;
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

            let load_b = serde_json::json!({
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
                "network_overrides": [{
                    "iface_id": "eth0",
                    "host_dev_name": tap_b.name,
                }],
            });
            fc_b.request("PUT", "/snapshot/load", &load_b)?;

            // Clean up source node A and cut host-side gateway IP over to tap_b.
            ctrls[0]
                .call(async |c| {
                    c.drop_cell(DropCellRequest { tenant: disk_cell.tenant, cell: disk_cell.id })
                        .await
                })
                .context("hop1 node-a drop_cell(disk_cell)")?;
            drop(reader_a2);
            drop(stream_a2);
            fc_a.kill()?;
            tap_a.deactivate()?;
            tap_b.activate(&host_cidr, GW_MAC)?;
            ctrls[0]
                .call(async |c| {
                    c.delete_cell(DeleteCellRequest { tenant: mem_a.tenant, cell: mem_a.id }).await
                })
                .context("hop1 node-a delete_cell(mem_a)")?;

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
            })
            .context("hop2 promote_ephemeral_cell(mem_b)")?;
            ensure!(prom_mem_b.cell == mem_b.id, "hop 2 promoted memory cell ID mismatch");

            // Pre-copy 2
            fc_b.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap_pre2 = dir.join("hop2-pre.state");
            let v3 = fc_b.persist_memory_for_migration(&snap_pre2)?;
            ensure!(v3.version != 0 && !v3.ephemeral, "hop 2 pre-copy v3 invalid: {v3:?}");
            drop(reader_b);
            drop(stream_b);
            fc_b.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
            ctrls[1]
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: mem_b.tenant, cell: mem_b.id }).await
                })
                .context("hop2 pre-copy sync_cell(mem_b)")?;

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
            crate::dax_oracle::assert_handed_over(&socks[1], disk_cell, "hop2-cutover")?;
            fc_b.request("PATCH", "/cladefs/rootfs", &serde_json::json!({ "state": "Released" }))?;
            ctrls[1]
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: disk_cell.tenant, cell: disk_cell.id })
                        .await
                })
                .context("hop2 sync_cell(disk_cell)")?;
            ctrls[1]
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: mem_b.tenant, cell: mem_b.id }).await
                })
                .context("hop2 sync_cell(mem_b)")?;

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

            let load_c = serde_json::json!({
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
                "network_overrides": [{
                    "iface_id": "eth0",
                    "host_dev_name": tap_c.name,
                }],
            });
            fc_c.request("PUT", "/snapshot/load", &load_c)?;

            // Clean up node B and cut host-side gateway IP over to tap_c.
            ctrls[1]
                .call(async |c| {
                    c.drop_cell(DropCellRequest { tenant: disk_cell.tenant, cell: disk_cell.id })
                        .await
                })
                .context("hop2 node-b drop_cell(disk_cell)")?;
            drop(reader_b2);
            drop(stream_b2);
            fc_b.kill()?;
            tap_b.deactivate()?;
            tap_c.activate(&host_cidr, GW_MAC)?;
            ctrls[1]
                .call(async |c| {
                    c.delete_cell(DeleteCellRequest { tenant: mem_b.tenant, cell: mem_b.id }).await
                })
                .context("hop2 node-b delete_cell(mem_b)")?;

            let mut stream_c = fc_c.accept_within(&listen_c, Some(Duration::from_secs(120)))?;
            writeln!(stream_c, "on-node-c")?;
            hear(&mut BufReader::new(stream_c), "done-hop2")?;
            fc_c.kill()?;
            for probe in ["ping-hop0", "ping-hop1", "ping-hop2"] {
                ensure!(
                    udp_echo.saw(probe),
                    "host UDP echo server never received {probe:?} over migrated virtio-net"
                );
            }
            ctrls[2]
                .call(async |c| {
                    c.delete_cell(DeleteCellRequest { tenant: mem_c.tenant, cell: mem_c.id }).await
                })
                .context("node-c delete_cell(mem_c)")?;

            // Confirm 0 versions were ever created on the handed-over disk cell.
            let disk_versions = ctrls[2]
                .call(async |c| {
                    c.list_versions(ListVersionsRequest {
                        tenant: disk_cell.tenant,
                        cell: disk_cell.id,
                    })
                    .await
                })
                .context("node-c list_versions(disk_cell)")?;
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
        fn linux_only(&self) -> Option<&'static str> {
            Some(crate::LINUX_ONLY_TAP)
        }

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
            self.run(&test_setup)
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

    /// Simulated host RAM limit for each `cladefsd` daemon in `live-migration-oversized-ram`.
    const OVERSIZED_DAEMON_HOST_MEMORY: u64 = 3 << 30;
    /// Generic KASAN populates one shadow byte per eight bytes of guest RAM during boot.
    /// At 32 GiB the shadow alone consumes the entire 4 GiB no-swap VMM budget (board 18051).
    /// Charge it to both VMMs while keeping the same budget for everything else.
    fn oversized_vmm_max(guest_mib: u32, kasan: bool) -> u64 {
        let shadow = if kasan { u64::from(guest_mib) * MIB / 8 } else { 0 };
        (4 << 30) + shadow
    }

    /// Even at 12 GiB, the guest exceeds the combined VMM and daemon caps (8.5 GiB with KASAN).
    const MIN_OVERSIZED_MIB: u64 = 12 * 1024;
    /// Maximum virtual guest RAM (`32 GiB`): strictly exceeds physical host RAM on 8–28 GiB
    /// hosts/runners (`ubu2`, GitHub `ubuntu-24.04`, `ubu1`) while avoiding >4 GiB of Linux
    /// `vmemmap` (`struct page` array) faulting into the 3 GiB daemon cgroup on 256 GiB hosts
    /// (`vultr-ams-b0c0`) and exceeding the 120 s persist deadline (board 16725).
    const MAX_OVERSIZED_MIB: u64 = 32 * 1024;

    fn oversized_ram_mib_for(physical_mib: u64, cgroup_enforced: bool) -> anyhow::Result<u32> {
        let rounded = ((physical_mib + 4096).div_ceil(1024)) * 1024;
        // Only cap at 32 GiB when the OS cgroup limits (VMM and daemon) are
        // actively enforced; on platforms without cgroups (e.g. macOS), keep virtual RAM strictly
        // larger than host physical RAM so the oversized condition is always exercised
        // (review 884 #5197).
        let chosen = if cgroup_enforced {
            rounded.clamp(MIN_OVERSIZED_MIB, MAX_OVERSIZED_MIB)
        } else {
            rounded
        };
        u32::try_from(chosen).context("oversized_mib overflow")
    }

    impl TestLiveMigrationOversizedRam {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let dir = &test_setup.tmp_dir;

            let physical_mib = crate::common::host_memory()? / MIB;
            let cgroup_enforced = cfg!(target_os = "linux");
            let oversized_mib = oversized_ram_mib_for(physical_mib, cgroup_enforced)?;
            let kasan = std::env::var("CLADEFS_GUEST_KERNEL_BUILD").as_deref() == Ok("kasan");
            let vmm_max = oversized_vmm_max(oversized_mib, kasan);
            if cgroup_enforced {
                ensure!(
                    u64::from(oversized_mib) * MIB > vmm_max + OVERSIZED_DAEMON_HOST_MEMORY,
                    "guest RAM must exceed the combined VMM and daemon memory limits"
                );
                eprintln!(
                    "live-migration-oversized-ram: host physical={physical_mib} MiB, guest virtual={oversized_mib} MiB, vmm_cgroup={} MiB, daemon_host={} MiB",
                    vmm_max / MIB,
                    OVERSIZED_DAEMON_HOST_MEMORY / MIB,
                );
            } else {
                eprintln!(
                    "live-migration-oversized-ram: host physical={physical_mib} MiB, guest virtual={oversized_mib} MiB (uncapped: no OS cgroup cap)"
                );
            }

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
                    OVERSIZED_DAEMON_HOST_MEMORY,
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
            vm_src.cgroup_memory_max(vmm_max);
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
            ctrls[0]
                .call(async |c| {
                    c.promote_ephemeral_cell(PromoteEphemeralCellRequest {
                        tenant: mem_src.tenant,
                        cell: mem_src.id,
                        token: 0,
                    })
                    .await
                })
                .context("src promote_ephemeral_cell(mem_src)")?;
            fc_src.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snap = dir.join("oversized.state");
            let v1 = fc_src.persist_memory_for_migration(&snap)?;
            ensure!(v1.version != 0 && !v1.ephemeral, "oversized persist invalid: {v1:?}");
            ctrls[0]
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: mem_src.tenant, cell: mem_src.id }).await
                })
                .context("src sync_cell(mem_src)")?;

            let uds_dst = uds("lmovr", "dst");
            let listen_dst = listen(&uds_dst, OVERSIZED_PORT)?;
            let mem_sock_dst = memory_socket("lmovr-dst");
            let mem_dst = serve_ephemeral_forked_memory(&socks[1], v1, &mem_sock_dst)?;
            let mut fc_dst = Firecracker::spawn_with_memory_max(
                dir,
                "dst",
                &Vm::api_socket("lmovr-dst"),
                None,
                &[],
                Some(vmm_max),
            )?;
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
            ctrls[0]
                .call(async |c| {
                    c.delete_cell(DeleteCellRequest { tenant: mem_src.tenant, cell: mem_src.id })
                        .await
                })
                .context("src delete_cell(mem_src) after its VM process was killed")?;

            let mut stream_dst =
                fc_dst.accept_within(&listen_dst, Some(Duration::from_secs(120)))?;
            writeln!(stream_dst, "verify-oversized")?;
            hear(&mut BufReader::new(stream_dst), "done-oversized")?;
            fc_dst.kill()?;
            ctrls[1]
                .call(async |c| {
                    c.delete_cell(DeleteCellRequest { tenant: mem_dst.tenant, cell: mem_dst.id })
                        .await
                })
                .context("dst delete_cell(mem_dst) after its VM process was killed")?;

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
            self.run(&test_setup)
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

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn udp_echo_survives_an_interrupted_receive_between_hops() -> anyhow::Result<()> {
            let mut interrupt = false;
            let echo = UdpEchoServer::start_with(move |sock, buf| {
                if std::mem::take(&mut interrupt) {
                    return Err(ErrorKind::Interrupted.into());
                }
                let packet = sock.recv_from(buf)?;
                interrupt = true;
                Ok(packet)
            })?;
            for probe in ["ping-hop0", "ping-hop1", "ping-hop2"] {
                let guest = UdpSocket::bind("127.0.0.1:0")?;
                guest.set_read_timeout(Some(Duration::from_secs(2)))?;
                guest.connect(("127.0.0.1", echo.port))?;
                guest.send(probe.as_bytes())?;
                let mut reply = [0; 64];
                let n = guest.recv(&mut reply).with_context(|| format!("waiting for {probe}"))?;
                assert_eq!(&reply[..n], format!("echo:{probe}").as_bytes());
                assert!(echo.saw(probe));
            }
            Ok(())
        }

        #[test]
        fn oversized_ram_mib_exceeds_small_hosts_and_caps_huge_hosts() {
            // Every size Linux can choose must leave the ordinary VMM budget after KASAN
            // populates its shadow, yet still force migration beyond each side's physical budget.
            for gib in 4..=32 {
                let guest = oversized_ram_mib_for(gib * 1024, true).unwrap();
                let bytes = u64::from(guest) * MIB;
                assert_eq!(oversized_vmm_max(guest, false), 4 << 30);
                let limit = oversized_vmm_max(guest, true);
                assert_eq!(limit - bytes / 8, 4 << 30);
                assert!(bytes > limit + OVERSIZED_DAEMON_HOST_MEMORY);
            }
            // Linux (cgroup-enforced): tiny host -> floored at 12 GiB (> 7 GiB combined cgroup).
            assert_eq!(oversized_ram_mib_for(4 * 1024, true).unwrap(), 12 * 1024);
            // 8 GiB host (e.g. ubu2) -> 12 GiB.
            assert_eq!(oversized_ram_mib_for(8 * 1024, true).unwrap(), 12 * 1024);
            // 16 GiB runner -> 20 GiB.
            assert_eq!(oversized_ram_mib_for(16 * 1024, true).unwrap(), 20 * 1024);
            // 27 GiB host -> 31 GiB; 28 GiB host -> 32 GiB.
            assert_eq!(oversized_ram_mib_for(27 * 1024, true).unwrap(), 31 * 1024);
            assert_eq!(oversized_ram_mib_for(28 * 1024, true).unwrap(), 32 * 1024);
            // 253 GiB Linux host (vultr-ams-b0c0) -> capped at 32 GiB (> 7 GiB combined cgroup).
            let huge = oversized_ram_mib_for(253_224, true).unwrap();
            assert_eq!(huge, 32 * 1024);
            assert!(
                u64::from(huge) * MIB > oversized_vmm_max(huge, false) + OVERSIZED_DAEMON_HOST_MEMORY
            );
            // Non-Linux (e.g. 64 GiB macOS host, no OS cgroup cap) -> uncapped (68 GiB > 64 GiB).
            assert_eq!(oversized_ram_mib_for(64 * 1024, false).unwrap(), 68 * 1024);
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

    fn udp_echo(host_ip: &str, host_port: u16, msg: &str) {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("binding guest UDP socket");
        sock.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
        let target = format!("{host_ip}:{host_port}");
        let expected = format!("echo:{msg}");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut buf = [0u8; 512];
        loop {
            let _ = sock.send_to(msg.as_bytes(), &target);
            if let Ok((n, _)) = sock.recv_from(&mut buf)
                && &buf[..n] == expected.as_bytes()
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for UDP echo {expected:?} from {target}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    impl Test for TestLiveMigrationEphemeralMultiHop {
        fn in_guest(self: Box<Self>) {
            let host_ip = std::env::var("HOST_NET_IP").expect("HOST_NET_IP must be set");
            let guest_ip = std::env::var("GUEST_NET_IP").expect("GUEST_NET_IP must be set");
            let host_port: u16 = std::env::var("HOST_NET_PORT")
                .expect("HOST_NET_PORT must be set")
                .parse()
                .expect("HOST_NET_PORT must be u16");
            assert!(fs::exists("/sys/class/net/eth0").unwrap(), "expected virtio-net eth0 on boot");
            let guest_cidr = format!("{guest_ip}/30");
            run("ip", &["addr", "add", &guest_cidr, "dev", "eth0"]);
            run("ip", &["link", "set", "eth0", "up"]);
            udp_echo(&host_ip, host_port, "ping-hop0");

            run("mkfs.xfs", &["-q", "-f", "-b", "size=4096", DEVICE]);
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
            assert!(fs::exists("/sys/class/net/eth0").unwrap(), "eth0 missing after hop 1 restore");
            udp_echo(&host_ip, host_port, "ping-hop1");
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
            assert!(fs::exists("/sys/class/net/eth0").unwrap(), "eth0 missing after hop 2 restore");
            udp_echo(&host_ip, host_port, "ping-hop2");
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
