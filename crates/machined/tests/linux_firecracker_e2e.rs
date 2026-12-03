// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Live end-to-end Linux Firecracker integration test for `machined`: boots a real Firecracker VM
//! with XFS-DAX `F_DISK`, per-VM cgroup v2 leaf (verified by `cladefsd::doctor::examine_vm`),
//! `virtio-balloon` (`free_page_reporting: true`), zero-thread userspace TAP networking with
//! `EgressRule` enforcement (`10.0.2.2 -> 10.0.2.1`), and full persistent cold-park
//! (`PauseMachine` -> `SnapshotMachine` -> `DeleteMachine` -> `RestoreMachine`).
//!
//! Ignored by default so sandboxed unit runs do not falsely report a skipped KVM test as passed;
//! run via `scripts/test-machined-e2e.sh` (or `--ignored --nocapture`), which fails hard if
//! `/dev/kvm`, `CLADEFS_FIRECRACKER`, `CLADEFS_GUEST_KERNEL`, or `CLADEFS_LINUX_ROOTFS` is absent.
#![cfg(all(target_os = "linux", not(madsim)))]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod common;

use cladefsd::control::proto::{
    CellKind, CreateCellRequest, ForkCellRequest, ImportFilesystem, ImportImageRequest,
    ServeMemoryRequest,
};
use machined::client::{MachinedClient, connect_unix};
use machined::proto;
use tokio_stream::StreamExt as _;
use tonic::transport::Channel;

const STATE_WAIT: Duration = Duration::from_secs(60);

async fn console(client: &mut MachinedClient<Channel>, name: &str) -> String {
    let request = proto::StreamConsoleRequest { name: name.into(), offset: 0, follow: false };
    let mut answers = client.stream_console(request).await.unwrap().into_inner();
    let mut text = Vec::new();
    while let Some(answer) = answers.next().await {
        text.extend(answer.unwrap().data);
    }
    String::from_utf8_lossy(&text).replace("\r\n", "\n")
}

async fn console_has(client: &mut MachinedClient<Channel>, name: &str, needle: &str) -> String {
    let res = tokio::time::timeout(STATE_WAIT, async {
        loop {
            let text = console(client, name).await;
            if text.contains(needle) {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    match res {
        Ok(text) => text,
        Err(_) => {
            let text = console(client, name).await;
            let tail = &text[text.len().saturating_sub(4096)..];
            panic!("{name}: no {needle:?} on console within {STATE_WAIT:?}; console tail:\n{tail}")
        }
    }
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn linux_live_assets() -> (PathBuf, PathBuf, PathBuf, Option<PathBuf>) {
    assert!(
        Path::new("/dev/kvm").exists(),
        "required Linux Firecracker E2E fixture missing: /dev/kvm not available"
    );
    let fc = std::env::var_os("CLADEFS_FIRECRACKER")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| machined::Config::default_helper().ok().filter(|p| p.is_file()))
        .expect(
            "required Linux Firecracker E2E fixture missing: no Firecracker binary \
             (set CLADEFS_FIRECRACKER)",
        );
    let kernel =
        std::env::var_os("CLADEFS_GUEST_KERNEL").map(PathBuf::from).filter(|p| p.is_file()).expect(
            "required Linux Firecracker E2E fixture missing: no guest vmlinux \
             (set CLADEFS_GUEST_KERNEL)",
        );
    let rootfs =
        std::env::var_os("CLADEFS_LINUX_ROOTFS").map(PathBuf::from).filter(|p| p.exists()).expect(
            "required Linux Firecracker E2E fixture missing: no Linux rootfs dir/tar \
             (set CLADEFS_LINUX_ROOTFS)",
        );
    let initramfs =
        std::env::var_os("CLADEFS_LINUX_INITRAMFS").map(PathBuf::from).filter(|p| p.is_file());
    (fc, kernel, rootfs, initramfs)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires KVM + Linux fixtures; run via scripts/test-machined-e2e.sh"]
async fn linux_firecracker_e2e_dax_cgroup_net_and_cold_park() {
    let (fc, kernel, rootfs, initramfs) = linux_live_assets();
    let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let image_dir = dir.path().join("images");
    std::fs::create_dir(&image_dir).unwrap();
    std::fs::copy(&kernel, image_dir.join("vmlinux")).unwrap();
    if let Some(ref initrd) = initramfs {
        std::fs::copy(initrd, image_dir.join("initramfs.cpio")).unwrap();
    }
    let state = dir.path().join("state");
    let server = machined::start(machined::Config {
        cladefs: common::cladefs(&state),
        socket: Some(dir.path().join("machined.sock")),
        tcp: None,
        images: image_dir,
        helper: fc,
        state,
        cgroup_base: None,
        allow_ungoverned_cgroup: false,
    })
    .await
    .unwrap();
    let socket = server.socket().unwrap().to_owned();
    let mut client = connect_unix(&socket).await.unwrap();
    let mut cfs = common::cladefsd(&socket).await;

    // Import rootfs as an XFS F_DISK cell and fork a writable workspace cell.
    let imported = cfs
        .import_image(ImportImageRequest {
            capacity: 2 << 30,
            image: rootfs.to_string_lossy().into_owned(),
            filesystem: ImportFilesystem::Xfs.into(),
            make_version: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let forked = cfs
        .fork_cell(ForkCellRequest {
            tenant: imported.tenant,
            cell: imported.cell,
            version: imported.version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let root_cell = proto::Cell { tenant: forked.tenant, cell: forked.cell };

    // Create a persistent memory cell + ServeMemory socket for cold-park snapshot/restore.
    let mem_bytes: u64 = 512 << 20;
    let mem_cell = cfs
        .create_cell(CreateCellRequest {
            tenant: 0,
            capacity: mem_bytes,
            kind: CellKind::Memory.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let mem_sock = dir.path().join("m1.mem.sock");
    // SAFETY: plain syscalls.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    cfs.serve_memory(ServeMemoryRequest {
        tenant: mem_cell.tenant,
        cell: mem_cell.cell,
        socket: mem_sock.to_string_lossy().into_owned(),
        uid: Some(uid),
        gid: Some(gid),
        ..Default::default()
    })
    .await
    .unwrap();

    // Set up one allowed and one denied host TCP listener to test egress enforcement.
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    let denied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let denied_port = denied.local_addr().unwrap().port();
    let served = std::thread::spawn(move || {
        let (mut conn, _) = allowed.accept().unwrap();
        let mut got = String::new();
        conn.read_to_string(&mut got).unwrap();
        got
    });

    // Base64-encoded guest script avoids kernel cmdline quoting quirks and guarantees markers
    // never match the kernel's `Command line:` echo.
    let guest_script = format!(
        r#"#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t tmpfs tmpfs /tmp 2>/dev/null
mount | grep vext0
echo BALLOON_DEVS=$(cat /sys/bus/virtio/devices/*/device | tr '\n' ' ')
echo kept-on-disk > /kept && sync
echo kept-in-ram > /tmp/ram_marker
python3 -c 'import socket; s=socket.create_connection(("10.0.2.1", {allowed_port}), 5); s.sendall(b"hello-machined-linux\n"); s.close()' && echo NET_ALLOW=0 || echo NET_ALLOW=1
python3 -c 'import socket; socket.create_connection(("10.0.2.1", {denied_port}), 2)' 2>/dev/null && echo NET_DENY=0 || echo NET_DENY=1
echo MACHINED_READY
while true; do
  sleep 1
  echo "ALIVE_RAM=$(cat /tmp/ram_marker) ALIVE_DISK=$(cat /kept)"
done
"#
    );
    let script_b64 = b64_encode(guest_script.as_bytes());
    let spec = proto::MachineSpec {
        vcpus: 2,
        memory_bytes: mem_bytes,
        boot: Some(proto::Boot {
            kernel: "vmlinux".into(),
            initramfs: initramfs.as_ref().map(|_| "initramfs.cpio".into()).unwrap_or_default(),
            command_line: format!(r#"init=/bin/sh -- -c "echo {script_b64} | base64 -d | sh""#),
        }),
        network: Some(proto::Network {
            egress: vec![proto::EgressRule {
                action: proto::EgressAction::Allow.into(),
                host: "127.0.0.1".into(),
                first_port: u32::from(allowed_port),
                last_port: u32::from(allowed_port),
            }],
            ..Default::default()
        }),
        root: Some(root_cell),
        balloon: true,
        memory_backend_socket: mem_sock.to_string_lossy().into_owned(),
        ..Default::default()
    };

    // Use a name containing both `_` and `.` (valid in machined.proto, invalid as a raw
    // Firecracker --id) to verify internal Firecracker instance-ID decoupling (#2835).
    let vm1_name = "fc_1.test";
    client
        .create_machine(proto::CreateMachineRequest { name: vm1_name.into(), spec: Some(spec) })
        .await
        .unwrap();
    let started = client
        .start_machine(proto::StartMachineRequest { name: vm1_name.into() })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();
    assert_ne!(started.pid, 0);
    assert!(!started.vsock_socket.is_empty());
    assert!(!started.cpu_fingerprint.is_empty());

    // When running as root on cgroup v2, verify machined placed Firecracker into a valid per-VM
    // cgroup v2 leaf that passes `cladefsd --doctor --vm <pid>`'s leaf/controller/PSI checks.
    if uid == 0 && Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        let report = cladefsd::doctor::examine_vm(&started.pid.to_string());
        for finding in &report.findings {
            if matches!(
                finding.check,
                "VM cgroup v2 leaf" | "VM memory controller" | "VM cgroup PSI"
            ) {
                assert!(
                    finding.found.is_ok(),
                    "doctor check {:?} failed for machined VM pid {}: {:?}",
                    finding.check,
                    started.pid,
                    finding.found
                );
            }
        }
    }

    let text = console_has(&mut client, vm1_name, "MACHINED_READY").await;
    let tail = &text[text.len().saturating_sub(4096)..];
    assert!(tail.contains("dax=always"), "expected XFS-DAX root mount:\n{tail}");
    assert!(tail.contains("0x0005"), "expected virtio-balloon device:\n{tail}");
    assert!(tail.contains("NET_ALLOW=0"), "expected allowed host connection to succeed:\n{tail}");
    assert!(tail.contains("NET_DENY=1"), "expected denied host connection to fail:\n{tail}");
    assert_eq!(served.join().unwrap(), "hello-machined-linux\n");

    // Cold-park cycle: Pause -> Snapshot (to memory cell) -> Delete (0 bytes RAM) -> Restore!
    let paused = client
        .pause_machine(proto::PauseMachineRequest { name: vm1_name.into() })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();
    assert_eq!(paused.status.unwrap().state(), proto::MachineState::Suspended);

    let snap_path = dir.path().join("fc1.state");
    let snap = client
        .snapshot_machine(proto::SnapshotMachineRequest {
            name: vm1_name.into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            for_migration: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(snap.memory_tenant, mem_cell.tenant);
    assert_eq!(snap.memory_cell, mem_cell.cell);
    assert_ne!(snap.memory_version, 0, "persistent memory cell should produce a version");
    assert!(!snap.memory_ephemeral);

    // Delete original VM completely (frees 100% of host RAM).
    client
        .delete_machine(proto::DeleteMachineRequest { name: vm1_name.into(), force: true })
        .await
        .unwrap();

    // Fork the persisted memory cell version and restore a brand-new machine from the snapshot.
    let mem_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: snap.memory_tenant,
            cell: snap.memory_cell,
            version: snap.memory_version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let restore_mem_sock = dir.path().join("fc2.mem.sock");
    cfs.serve_memory(ServeMemoryRequest {
        tenant: mem_fork.tenant,
        cell: mem_fork.cell,
        socket: restore_mem_sock.to_string_lossy().into_owned(),
        uid: Some(uid),
        gid: Some(gid),
        ..Default::default()
    })
    .await
    .unwrap();

    // Restoring a networked snapshot WITHOUT a network policy must be rejected (#2827).
    let no_net_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc2-nonet".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: restore_mem_sock.to_string_lossy().into_owned(),
            root: None,
            network: None,
            vsock_listen_ports: vec![],
            labels: Default::default(),
            resume: true,
        })
        .await
        .unwrap_err();
    assert_eq!(no_net_err.code(), tonic::Code::InvalidArgument);

    // Tampering with cpu_fingerprint in the snapshot metadata must be rejected (#2838).
    let meta_path = PathBuf::from(format!("{}.machined-meta.json", snap_path.display()));
    let orig_meta = std::fs::read(&meta_path).unwrap();
    let mut bad_meta: serde_json::Value = serde_json::from_slice(&orig_meta).unwrap();
    bad_meta["cpu_fingerprint"] = serde_json::json!("linux-x86_64:vendor_id=MismatchCPU");
    std::fs::write(&meta_path, serde_json::to_vec(&bad_meta).unwrap()).unwrap();
    let bad_fp_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc2-badfp".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: restore_mem_sock.to_string_lossy().into_owned(),
            root: None,
            network: Some(proto::Network {
                egress: vec![proto::EgressRule {
                    action: proto::EgressAction::Allow.into(),
                    host: "127.0.0.1".into(),
                    first_port: u32::from(allowed_port),
                    last_port: u32::from(allowed_port),
                }],
                ..Default::default()
            }),
            vsock_listen_ports: vec![],
            labels: Default::default(),
            resume: true,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_fp_err.code(), tonic::Code::FailedPrecondition);
    std::fs::write(&meta_path, &orig_meta).unwrap();

    // Tampering with snapshot state bytes without updating metadata must be rejected via SHA-256
    // digest binding (#2855).
    let mut orig_state = std::fs::read(&snap_path).unwrap();
    assert!(!orig_state.is_empty());
    orig_state[0] ^= 0xff;
    std::fs::write(&snap_path, &orig_state).unwrap();
    let bad_hash_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc2-badhash".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: restore_mem_sock.to_string_lossy().into_owned(),
            root: None,
            network: Some(proto::Network {
                egress: vec![proto::EgressRule {
                    action: proto::EgressAction::Allow.into(),
                    host: "127.0.0.1".into(),
                    first_port: u32::from(allowed_port),
                    last_port: u32::from(allowed_port),
                }],
                ..Default::default()
            }),
            vsock_listen_ports: vec![],
            labels: Default::default(),
            resume: true,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_hash_err.code(), tonic::Code::FailedPrecondition);
    orig_state[0] ^= 0xff;
    std::fs::write(&snap_path, &orig_state).unwrap();

    let restored = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc2".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: restore_mem_sock.to_string_lossy().into_owned(),
            root: None,
            network: Some(proto::Network {
                egress: vec![proto::EgressRule {
                    action: proto::EgressAction::Allow.into(),
                    host: "127.0.0.1".into(),
                    first_port: u32::from(allowed_port),
                    last_port: u32::from(allowed_port),
                }],
                ..Default::default()
            }),
            vsock_listen_ports: vec![],
            labels: Default::default(),
            resume: true,
        })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();
    assert_eq!(restored.status.unwrap().state(), proto::MachineState::Running);
    assert_ne!(restored.pid, 0);
    assert_ne!(restored.pid, started.pid);
    // Verify GetMachine / RestoreMachine report the actual restored hardware and root (#2836).
    let restored_spec = restored.spec.unwrap();
    assert_eq!(restored_spec.vcpus, 2);
    assert_eq!(restored_spec.memory_bytes, mem_bytes);
    assert_eq!(restored_spec.root, Some(root_cell));
    assert!(restored_spec.balloon);

    // Verify restored VM is alive and retained BOTH in-RAM state (/tmp/ram_marker) and disk state!
    let restored_console =
        console_has(&mut client, "fc2", "ALIVE_RAM=kept-in-ram ALIVE_DISK=kept-on-disk").await;
    assert!(restored_console.contains("ALIVE_RAM=kept-in-ram ALIVE_DISK=kept-on-disk"));

    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc2".into(), force: true })
        .await
        .unwrap();

    // Also exercise the default auto-ephemeral memory cell path (memory_backend_socket omitted),
    // which hotbed uses for normal workspace VMs: machined creates a Kind::Memory cell, serves it,
    // mounts backend-served pmem DAX over it, and deletes the ephemeral cell on VM teardown.
    let eph_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: imported.tenant,
            cell: imported.cell,
            version: imported.version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let eph_script = "#!/bin/sh\nmount | grep vext0\necho EPH_OK\nsleep 60\n";
    let eph_b64 = b64_encode(eph_script.as_bytes());
    client
        .create_machine(proto::CreateMachineRequest {
            name: "fc-eph".into(),
            spec: Some(proto::MachineSpec {
                vcpus: 1,
                memory_bytes: 256 << 20,
                boot: Some(proto::Boot {
                    kernel: "vmlinux".into(),
                    initramfs: initramfs
                        .as_ref()
                        .map(|_| "initramfs.cpio".into())
                        .unwrap_or_default(),
                    command_line: format!(
                        r#"init=/bin/sh -- -c "echo {eph_b64} | base64 -d | sh""#
                    ),
                }),
                root: Some(proto::Cell { tenant: eph_fork.tenant, cell: eph_fork.cell }),
                // Exercise the full 512 GiB Firecracker `past_mmio64_memory` pmem DAX window
                // end-to-end on real KVM + Linux guest kernel (board 15798).
                root_dax_window_bytes: 512 << 30,
                balloon: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    client.start_machine(proto::StartMachineRequest { name: "fc-eph".into() }).await.unwrap();
    let eph_console = console_has(&mut client, "fc-eph", "EPH_OK").await;
    assert!(eph_console.contains("dax=always"), "ephemeral VM missing DAX:\n{eph_console}");
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-eph".into(), force: true })
        .await
        .unwrap();

    server.shutdown().await.unwrap();
}
