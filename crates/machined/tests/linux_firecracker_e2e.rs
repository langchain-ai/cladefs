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
    ResizeCellRequest, ServeMemoryRequest, StatCellRequest,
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
        state: state.clone(),
        cgroup_base: None,
        allow_ungoverned_cgroup: false,
        vm_uid_base: None,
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

    // Verify per-VM Firecracker process isolation (board 15772): non-root/non-machined UID+GID,
    // empty supplementary groups, zero capabilities, NoNewPrivs=1, PID 1 in its own PID namespace,
    // distinct mount/pid/ipc/net/uts namespaces from machined, empty environ, and pivoted root
    // hiding machined's control socket and state directory.
    let vm1_isolation = inspect_vm_isolation(started.pid, &socket, &state);
    assert!(
        vm1_isolation.uid >= 100_000 && vm1_isolation.uid != uid,
        "VM1 must run as an unprivileged non-machined UID: {vm1_isolation:?}"
    );
    assert_eq!(vm1_isolation.uid, vm1_isolation.gid);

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
            extra_disks: vec![],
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
            extra_disks: vec![],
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
            extra_disks: vec![],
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
            extra_disks: vec![],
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
    let restored_isolation = inspect_vm_isolation(restored.pid, &socket, &state);
    assert!(
        restored_isolation.uid >= 100_000 && restored_isolation.uid != uid,
        "restored VM must run isolated: {restored_isolation:?}"
    );
    let restored_console =
        console_has(&mut client, "fc2", "ALIVE_RAM=kept-in-ram ALIVE_DISK=kept-on-disk").await;
    assert!(restored_console.contains("ALIVE_RAM=kept-in-ram ALIVE_DISK=kept-on-disk"));

    // Start a concurrent sibling VM while `fc2` is STILL running to verify:
    // 1. Auto-ephemeral memory cell path (memory_backend_socket omitted) works inside the jail,
    // 2. Concurrent sibling VMs receive distinct UIDs/GIDs and distinct namespaces,
    // 3. `vsock_listen_ports` guest-to-host relay works across the jail boundary (allowed port
    //    succeeds, undeclared port fails).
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
    let eph_script = r#"#!/bin/sh
mount | grep vext0
python3 -c '
import socket
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.settimeout(5)
s.connect((2, 9123))
s.sendall(b"hello-vsock-jail")
resp = s.recv(64)
s.close()
assert resp == b"ack-vsock-jail", resp
print("VSOCK_ALLOW=0")
' || echo VSOCK_ALLOW=1
python3 -c '
import socket
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.settimeout(2)
s.connect((2, 9124))
s.close()
' 2>/dev/null && echo VSOCK_DENY=0 || echo VSOCK_DENY=1
echo EPH_OK
sleep 60
"#;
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
                vsock_listen_ports: vec![9123],
                // Exercise the full 512 GiB Firecracker `past_mmio64_memory` pmem DAX window
                // end-to-end on real KVM + Linux guest kernel (board 15798).
                root_dax_window_bytes: 512 << 30,
                balloon: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    let eph_started = client
        .start_machine(proto::StartMachineRequest { name: "fc-eph".into() })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();

    // Bind both an allowed (`9123`) and an undeclared (`9124`) host vsock listener AFTER
    // StartMachine returns `vsock_socket`, verifying the jailed relay serves only declared ports.
    let allowed_vsock_sock = format!("{}_9123", eph_started.vsock_socket);
    let denied_vsock_sock = format!("{}_9124", eph_started.vsock_socket);
    let allowed_vsock_listener = tokio::net::UnixListener::bind(&allowed_vsock_sock).unwrap();
    let _denied_vsock_listener = tokio::net::UnixListener::bind(&denied_vsock_sock).unwrap();
    let vsock_srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut stream, _) = allowed_vsock_listener.accept().await.unwrap();
        let mut buf = [0u8; 16];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-vsock-jail");
        stream.write_all(b"ack-vsock-jail").await.unwrap();
    });

    // Compare isolation domains of the two concurrently running sibling VMs (`fc2` vs `fc-eph`).
    let eph_isolation = inspect_vm_isolation(eph_started.pid, &socket, &state);
    assert_ne!(
        restored_isolation.uid, eph_isolation.uid,
        "concurrent sibling VMs must have distinct UIDs"
    );
    assert_ne!(
        restored_isolation.gid, eph_isolation.gid,
        "concurrent sibling VMs must have distinct GIDs"
    );
    assert_ne!(
        restored_isolation.mnt_ns, eph_isolation.mnt_ns,
        "concurrent sibling VMs must have distinct mount namespaces"
    );
    assert_ne!(
        restored_isolation.pid_ns, eph_isolation.pid_ns,
        "concurrent sibling VMs must have distinct PID namespaces"
    );
    assert_ne!(
        restored_isolation.ipc_ns, eph_isolation.ipc_ns,
        "concurrent sibling VMs must have distinct IPC namespaces"
    );
    assert_ne!(
        restored_isolation.net_ns, eph_isolation.net_ns,
        "concurrent sibling VMs must have distinct network namespaces"
    );

    let eph_console = console_has(&mut client, "fc-eph", "EPH_OK").await;
    assert!(eph_console.contains("dax=always"), "ephemeral VM missing DAX:\n{eph_console}");
    assert!(
        eph_console.contains("VSOCK_ALLOW=0"),
        "declared vsock_listen_ports relay failed:\n{eph_console}"
    );
    assert!(
        eph_console.contains("VSOCK_DENY=1"),
        "undeclared vsock port must be refused:\n{eph_console}"
    );
    vsock_srv.await.unwrap();
    let _ = std::fs::remove_file(&allowed_vsock_sock);
    let _ = std::fs::remove_file(&denied_vsock_sock);

    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc2".into(), force: true })
        .await
        .unwrap();
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-eph".into(), force: true })
        .await
        .unwrap();

    // Board 15947: fork a 256 GiB Kind::Disk cell (whose OpenCell quota expands past 512 GiB via
    // `disk_cell_capacity`), boot it with an inferred DAX window (`root_dax_window_bytes: 0`),
    // stop/delete the VM, and boot the same cell a second time with an inferred DAX window.
    let disk_256g: u64 = 256 << 30;
    let reboot_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: imported.tenant,
            cell: imported.cell,
            version: imported.version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    cfs.resize_cell(ResizeCellRequest {
        tenant: reboot_fork.tenant,
        cell: reboot_fork.cell,
        capacity: disk_256g,
    })
    .await
    .unwrap();
    let stat_256g = cfs
        .stat_cell(StatCellRequest { tenant: reboot_fork.tenant, cell: reboot_fork.cell })
        .await
        .unwrap()
        .into_inner();
    assert!(
        stat_256g.capacity > (512 << 30),
        "expected CoW-padded OpenCell quota > 512 GiB for 256 GiB disk, got {}",
        stat_256g.capacity
    );

    let boot1_b64 = b64_encode(
        b"#!/bin/sh\necho persisted-256g > /reboot_marker\nsync\necho BOOT1_OK\nsleep 60\n",
    );
    client
        .create_machine(proto::CreateMachineRequest {
            name: "fc-256g-boot1".into(),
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
                        r#"init=/bin/sh -- -c "echo {boot1_b64} | base64 -d | sh""#
                    ),
                }),
                root: Some(proto::Cell { tenant: reboot_fork.tenant, cell: reboot_fork.cell }),
                root_dax_window_bytes: 0,
                balloon: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    client
        .start_machine(proto::StartMachineRequest { name: "fc-256g-boot1".into() })
        .await
        .unwrap();
    let _ = console_has(&mut client, "fc-256g-boot1", "BOOT1_OK").await;
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-256g-boot1".into(), force: true })
        .await
        .unwrap();

    let boot2_b64 = b64_encode(b"#!/bin/sh\necho BOOT2_OK=$(cat /reboot_marker)\nsleep 60\n");
    client
        .create_machine(proto::CreateMachineRequest {
            name: "fc-256g-boot2".into(),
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
                        r#"init=/bin/sh -- -c "echo {boot2_b64} | base64 -d | sh""#
                    ),
                }),
                root: Some(proto::Cell { tenant: reboot_fork.tenant, cell: reboot_fork.cell }),
                root_dax_window_bytes: 0,
                balloon: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    client
        .start_machine(proto::StartMachineRequest { name: "fc-256g-boot2".into() })
        .await
        .unwrap();
    let boot2_console = console_has(&mut client, "fc-256g-boot2", "BOOT2_OK=persisted-256g").await;
    assert!(boot2_console.contains("BOOT2_OK=persisted-256g"), "{boot2_console}");
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-256g-boot2".into(), force: true })
        .await
        .unwrap();

    // Portable CPU template end-to-end: boot with `cpu_template: "auto"`, verify template-scoped
    // cpu_fingerprint and masked guest CPU flags, snapshot -> restore, and verify restored machine
    // preserves both `spec.cpu_template` and the template-scoped `cpu_fingerprint` for multi-hop
    // cross-generation live migration.
    let tpl_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: imported.tenant,
            cell: imported.cell,
            version: imported.version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let tpl_mem_cell = cfs
        .create_cell(CreateCellRequest {
            tenant: 0,
            capacity: 256 << 20,
            kind: CellKind::Memory.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let tpl_mem_sock = dir.path().join("tpl1.mem.sock");
    cfs.serve_memory(ServeMemoryRequest {
        tenant: tpl_mem_cell.tenant,
        cell: tpl_mem_cell.cell,
        socket: tpl_mem_sock.to_string_lossy().into_owned(),
        uid: Some(uid),
        gid: Some(gid),
        ..Default::default()
    })
    .await
    .unwrap();
    let tpl_script = b64_encode(
        br#"#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t tmpfs tmpfs /tmp 2>/dev/null
echo "CPU_FLAGS=$(grep -m1 '^flags' /proc/cpuinfo)"
echo "PORTABLE_READY"
i=0
while true; do
  i=$((i + 1))
  echo "PORTABLE_TICK=$i"
  sleep 1
done
"#,
    );
    client
        .create_machine(proto::CreateMachineRequest {
            name: "fc-portable-1".into(),
            spec: Some(proto::MachineSpec {
                vcpus: 2,
                memory_bytes: 256 << 20,
                boot: Some(proto::Boot {
                    kernel: "vmlinux".into(),
                    initramfs: initramfs
                        .as_ref()
                        .map(|_| "initramfs.cpio".into())
                        .unwrap_or_default(),
                    command_line: format!(
                        r#"init=/bin/sh -- -c "echo {tpl_script} | base64 -d | sh""#
                    ),
                }),
                root: Some(proto::Cell { tenant: tpl_fork.tenant, cell: tpl_fork.cell }),
                memory_backend_socket: tpl_mem_sock.to_string_lossy().into_owned(),
                cpu_template: "auto".into(),
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    let tpl_started = client
        .start_machine(proto::StartMachineRequest { name: "fc-portable-1".into() })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();
    let expected_tpl = if cfg!(target_arch = "x86_64") { "x86-64-v3" } else { "armv8.0" };
    assert!(
        tpl_started.cpu_fingerprint.ends_with(&format!(":template={expected_tpl}")),
        "expected template-scoped cpu_fingerprint ending with :template={expected_tpl}, got {:?}",
        tpl_started.cpu_fingerprint
    );
    let tpl_console = console_has(&mut client, "fc-portable-1", "PORTABLE_TICK=1").await;
    if cfg!(target_arch = "x86_64") {
        let flags_line = tpl_console
            .lines()
            .find(|l| l.contains("CPU_FLAGS="))
            .unwrap_or_else(|| panic!("missing CPU_FLAGS line:\n{tpl_console}"));
        for required in ["avx2", "bmi1", "bmi2", "fma", "sse4_2", "popcnt"] {
            assert!(
                flags_line.split_whitespace().any(|f| f == required),
                "expected {required} in guest flags: {flags_line}"
            );
        }
        for masked in ["avx512f", "pcid", "invpcid", "la57", "erms", "svm", "pku", "umip", "xsaves"]
        {
            assert!(
                !flags_line.split_whitespace().any(|f| f == masked),
                "expected {masked} to be masked from guest flags: {flags_line}"
            );
        }
    }
    client
        .pause_machine(proto::PauseMachineRequest { name: "fc-portable-1".into() })
        .await
        .unwrap();
    let tpl_snap_path = dir.path().join("fc-portable.state");
    let tpl_snap = client
        .snapshot_machine(proto::SnapshotMachineRequest {
            name: "fc-portable-1".into(),
            snapshot_path: tpl_snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            for_migration: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tpl_snap.cpu_fingerprint, tpl_started.cpu_fingerprint);
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-portable-1".into(), force: true })
        .await
        .unwrap();

    let tpl_mem_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: tpl_snap.memory_tenant,
            cell: tpl_snap.memory_cell,
            version: tpl_snap.memory_version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let tpl_restore_mem_sock = dir.path().join("tpl2.mem.sock");
    cfs.serve_memory(ServeMemoryRequest {
        tenant: tpl_mem_fork.tenant,
        cell: tpl_mem_fork.cell,
        socket: tpl_restore_mem_sock.to_string_lossy().into_owned(),
        uid: Some(uid),
        gid: Some(gid),
        ..Default::default()
    })
    .await
    .unwrap();
    let tpl_restored = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc-portable-2".into(),
            snapshot_path: tpl_snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: tpl_restore_mem_sock.to_string_lossy().into_owned(),
            root: None,
            network: None,
            vsock_listen_ports: vec![],
            labels: Default::default(),
            resume: true,
            extra_disks: vec![],
        })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();
    assert_eq!(tpl_restored.cpu_fingerprint, tpl_started.cpu_fingerprint);
    assert_eq!(tpl_restored.spec.unwrap().cpu_template, expected_tpl);
    let _ = console_has(&mut client, "fc-portable-2", "PORTABLE_TICK=").await;
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-portable-2".into(), force: true })
        .await
        .unwrap();

    // Secondary `Kind::Disk` cells (`extra_disks`): boot with root (/dev/vext0) + RW "repo"
    // (/dev/vext1) + RO "cache" (/dev/vext2), verify deterministic ordering, sysfs tag discovery,
    // RW persistence, RO enforcement, ReleaseMachineCells/ReopenMachineCells, SnapshotMachine +
    // RestoreMachine, and clean cell hold release after DeleteMachine.
    verify_extra_disks_e2e(
        &mut client,
        &mut cfs,
        dir.path(),
        initramfs.is_some(),
        imported.tenant,
        imported.cell,
        imported.version,
        uid,
        gid,
    )
    .await;

    server.shutdown().await.unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn verify_extra_disks_e2e(
    client: &mut MachinedClient<Channel>,
    cfs: &mut cladefsd::control::proto::cladefsd_client::CladefsdClient<Channel>,
    dir: &Path,
    has_initramfs: bool,
    root_base_tenant: u64,
    root_base_cell: u64,
    root_base_version: u64,
    uid: u32,
    gid: u32,
) {
    // Seed two small XFS data directories (repo + cache) and import them as `Kind::Disk` cells.
    let repo_src = dir.join("repo-src");
    let cache_src = dir.join("cache-src");
    std::fs::create_dir(&repo_src).unwrap();
    std::fs::create_dir(&cache_src).unwrap();
    std::fs::write(repo_src.join("README.txt"), b"repo-seed-v1\n").unwrap();
    std::fs::write(cache_src.join("artifact.txt"), b"cache-seed-v1\n").unwrap();

    let repo_base = cfs
        .import_image(ImportImageRequest {
            capacity: 512 << 20,
            image: repo_src.to_string_lossy().into_owned(),
            filesystem: ImportFilesystem::Xfs.into(),
            make_version: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let cache_base = cfs
        .import_image(ImportImageRequest {
            capacity: 512 << 20,
            image: cache_src.to_string_lossy().into_owned(),
            filesystem: ImportFilesystem::Xfs.into(),
            make_version: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();

    let vm_root = cfs
        .fork_cell(ForkCellRequest {
            tenant: root_base_tenant,
            cell: root_base_cell,
            version: root_base_version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let repo_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: repo_base.tenant,
            cell: repo_base.cell,
            version: repo_base.version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let cache_fork = cfs
        .fork_cell(ForkCellRequest {
            tenant: cache_base.tenant,
            cell: cache_base.cell,
            version: cache_base.version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();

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
    let mem_sock = dir.join("extra1.mem.sock");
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

    let guest_script = r#"#!/bin/sh
set -u
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t tmpfs tmpfs /tmp 2>/dev/null
mkdir -p /mnt/repo /mnt/cache
for i in 0 1 2; do
  echo "VEXT${i}_TAG=$(cat /sys/block/vext${i}/tag) DEVTAG=$(cat /sys/block/vext${i}/device/tag) RO=$(cat /sys/block/vext${i}/ro)"
done
mount -t xfs -o dax=always,rw /dev/vext1 /mnt/repo && echo REPO_MOUNT_RW=0 || echo REPO_MOUNT_RW=1
echo "REPO_SEED=$(cat /mnt/repo/README.txt)"
echo "delta-from-guest" > /mnt/repo/delta.txt && sync && echo REPO_WRITE=0 || echo REPO_WRITE=1
mount -t xfs -o dax=always,ro,norecovery /dev/vext2 /mnt/cache && echo CACHE_MOUNT_RO=0 || echo CACHE_MOUNT_RO=1
mount -o remount,rw /mnt/cache 2>/dev/null && echo CACHE_REMOUNT_RW=0 || echo CACHE_REMOUNT_RW=1
echo "CACHE_SEED=$(cat /mnt/cache/artifact.txt)"
(echo bad > /mnt/cache/nope.txt 2>/dev/null) && echo CACHE_WRITE=0 || echo CACHE_WRITE=1
dd if=/dev/zero of=/dev/vext2 bs=4096 count=1 2>/dev/null && echo CACHE_RAW_WRITE=0 || echo CACHE_RAW_WRITE=1
echo EXTRA_DISKS_READY
n=0
while true; do
  n=$((n + 1))
  echo "EXTRA_TICK=$n REPO_DELTA=$(cat /mnt/repo/delta.txt) CACHE=$(cat /mnt/cache/artifact.txt)"
  sleep 1
done
"#;
    let script_b64 = b64_encode(guest_script.as_bytes());
    let root_proto = proto::Cell { tenant: vm_root.tenant, cell: vm_root.cell };
    let repo_proto = proto::Cell { tenant: repo_fork.tenant, cell: repo_fork.cell };
    let cache_proto = proto::Cell { tenant: cache_fork.tenant, cell: cache_fork.cell };
    let spec = proto::MachineSpec {
        vcpus: 2,
        memory_bytes: mem_bytes,
        boot: Some(proto::Boot {
            kernel: "vmlinux".into(),
            initramfs: if has_initramfs { "initramfs.cpio".into() } else { String::new() },
            command_line: format!(r#"init=/bin/sh -- -c "echo {script_b64} | base64 -d | sh""#),
        }),
        root: Some(root_proto),
        extra_disks: vec![
            proto::ExtraDisk {
                cell: Some(repo_proto),
                tag: "repo-main.1".into(),
                read_only: false,
                dax_window_bytes: 0,
            },
            proto::ExtraDisk {
                cell: Some(cache_proto),
                tag: "cache".into(),
                read_only: true,
                dax_window_bytes: 0,
            },
        ],
        memory_backend_socket: mem_sock.to_string_lossy().into_owned(),
        ..Default::default()
    };

    client
        .create_machine(proto::CreateMachineRequest { name: "fc-extra-1".into(), spec: Some(spec) })
        .await
        .unwrap();
    client.start_machine(proto::StartMachineRequest { name: "fc-extra-1".into() }).await.unwrap();

    let out = console_has(client, "fc-extra-1", "EXTRA_DISKS_READY").await;
    assert!(out.contains("VEXT0_TAG=root DEVTAG=root RO=0"), "{out}");
    assert!(out.contains("VEXT1_TAG=repo-main.1 DEVTAG=repo-main.1 RO=0"), "{out}");
    assert!(out.contains("VEXT2_TAG=cache DEVTAG=cache RO=1"), "{out}");
    assert!(out.contains("REPO_MOUNT_RW=0"), "{out}");
    assert!(out.contains("REPO_SEED=repo-seed-v1"), "{out}");
    assert!(out.contains("REPO_WRITE=0"), "{out}");
    assert!(out.contains("CACHE_MOUNT_RO=0"), "{out}");
    assert!(out.contains("CACHE_REMOUNT_RW=1"), "RO extra disk must refuse remount rw:\n{out}");
    assert!(out.contains("CACHE_SEED=cache-seed-v1"), "{out}");
    assert!(out.contains("CACHE_WRITE=1"), "RO extra disk must refuse writes:\n{out}");
    assert!(
        out.contains("CACHE_RAW_WRITE=1"),
        "RO extra disk must refuse raw block writes:\n{out}"
    );

    // Pause -> ReleaseMachineCells -> ReopenMachineCells -> ResumeMachine across all 3 cells.
    client.pause_machine(proto::PauseMachineRequest { name: "fc-extra-1".into() }).await.unwrap();
    client
        .release_machine_cells(proto::ReleaseMachineCellsRequest { name: "fc-extra-1".into() })
        .await
        .unwrap();
    client
        .reopen_machine_cells(proto::ReopenMachineCellsRequest { name: "fc-extra-1".into() })
        .await
        .unwrap();
    client.resume_machine(proto::ResumeMachineRequest { name: "fc-extra-1".into() }).await.unwrap();
    let _ = console_has(client, "fc-extra-1", "EXTRA_TICK=").await;

    // Pause -> SnapshotMachine -> DeleteMachine -> RestoreMachine with all 3 cells.
    client.pause_machine(proto::PauseMachineRequest { name: "fc-extra-1".into() }).await.unwrap();
    let snap_path = dir.join("fc-extra.state");
    let snap = client
        .snapshot_machine(proto::SnapshotMachineRequest {
            name: "fc-extra-1".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            for_migration: false,
        })
        .await
        .unwrap()
        .into_inner();
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-extra-1".into(), force: true })
        .await
        .unwrap();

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
    let mem_sock2 = dir.join("extra2.mem.sock");
    cfs.serve_memory(ServeMemoryRequest {
        tenant: mem_fork.tenant,
        cell: mem_fork.cell,
        socket: mem_sock2.to_string_lossy().into_owned(),
        uid: Some(uid),
        gid: Some(gid),
        ..Default::default()
    })
    .await
    .unwrap();

    // Omitting root on a multi-disk snapshot restore must be rejected (review 601 #3808).
    let missing_root_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc-extra-no-root".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: mem_sock2.to_string_lossy().into_owned(),
            root: None,
            extra_disks: vec![
                proto::ExtraDisk {
                    cell: Some(repo_proto),
                    tag: "repo-main.1".into(),
                    read_only: false,
                    ..Default::default()
                },
                proto::ExtraDisk {
                    cell: Some(cache_proto),
                    tag: "cache".into(),
                    read_only: true,
                    ..Default::default()
                },
            ],
            resume: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(missing_root_err.code(), tonic::Code::InvalidArgument);

    // Omitting extra_disks, mismatched read_only, or unknown extra disk tag on RestoreMachine
    // must all be rejected (review 593 #3777).
    let missing_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc-extra-missing".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: mem_sock2.to_string_lossy().into_owned(),
            root: Some(root_proto),
            resume: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(missing_err.code(), tonic::Code::InvalidArgument);

    let wrong_ro_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc-extra-wrong-ro".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: mem_sock2.to_string_lossy().into_owned(),
            root: Some(root_proto),
            extra_disks: vec![
                proto::ExtraDisk {
                    cell: Some(repo_proto),
                    tag: "repo-main.1".into(),
                    read_only: false,
                    ..Default::default()
                },
                proto::ExtraDisk {
                    cell: Some(cache_proto),
                    tag: "cache".into(),
                    read_only: false,
                    ..Default::default()
                },
            ],
            resume: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(wrong_ro_err.code(), tonic::Code::InvalidArgument);

    let bad_tag_err = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc-extra-bad".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: mem_sock2.to_string_lossy().into_owned(),
            root: Some(root_proto),
            extra_disks: vec![proto::ExtraDisk {
                cell: Some(repo_proto),
                tag: "bogus".into(),
                ..Default::default()
            }],
            resume: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(bad_tag_err.code(), tonic::Code::InvalidArgument);

    let restored = client
        .restore_machine(proto::RestoreMachineRequest {
            name: "fc-extra-2".into(),
            snapshot_path: snap_path.to_string_lossy().into_owned(),
            memory_path: String::new(),
            memory_backend_socket: mem_sock2.to_string_lossy().into_owned(),
            root: Some(root_proto),
            extra_disks: vec![
                proto::ExtraDisk {
                    cell: Some(repo_proto),
                    tag: "repo-main.1".into(),
                    read_only: false,
                    ..Default::default()
                },
                proto::ExtraDisk {
                    cell: Some(cache_proto),
                    tag: "cache".into(),
                    read_only: true,
                    ..Default::default()
                },
            ],
            resume: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .machine
        .unwrap();
    let restored_spec = restored.spec.unwrap();
    assert_eq!(restored_spec.extra_disks.len(), 2);
    assert_eq!(restored_spec.extra_disks[0].tag, "repo-main.1");
    assert!(!restored_spec.extra_disks[0].read_only);
    assert_eq!(restored_spec.extra_disks[1].tag, "cache");
    assert!(restored_spec.extra_disks[1].read_only);

    let out2 =
        console_has(client, "fc-extra-2", "REPO_DELTA=delta-from-guest CACHE=cache-seed-v1").await;
    assert!(out2.contains("REPO_DELTA=delta-from-guest CACHE=cache-seed-v1"), "{out2}");

    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-extra-2".into(), force: true })
        .await
        .unwrap();

    // Verify clean cell hold release: attach the mutated `repo_fork` to a fresh VM and confirm
    // `delta.txt` persisted on disk while `cache_fork` is reusable and unmodified.
    let vm_root2 = cfs
        .fork_cell(ForkCellRequest {
            tenant: root_base_tenant,
            cell: root_base_cell,
            version: root_base_version,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let verify_script = r#"#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mkdir -p /mnt/repo /mnt/cache
mount -t xfs -o dax=always,rw /dev/vext1 /mnt/repo
mount -t xfs -o dax=always,ro,norecovery /dev/vext2 /mnt/cache
echo "PERSISTED_DELTA=$(cat /mnt/repo/delta.txt)"
echo "CLEAN_CACHE=$(ls /mnt/cache | tr '\n' ',')"
poweroff -f
"#;
    let verify_b64 = b64_encode(verify_script.as_bytes());
    client
        .create_machine(proto::CreateMachineRequest {
            name: "fc-extra-verify".into(),
            spec: Some(proto::MachineSpec {
                vcpus: 1,
                memory_bytes: 256 << 20,
                boot: Some(proto::Boot {
                    kernel: "vmlinux".into(),
                    initramfs: if has_initramfs { "initramfs.cpio".into() } else { String::new() },
                    command_line: format!(
                        r#"init=/bin/sh -- -c "echo {verify_b64} | base64 -d | sh""#
                    ),
                }),
                root: Some(proto::Cell { tenant: vm_root2.tenant, cell: vm_root2.cell }),
                extra_disks: vec![
                    proto::ExtraDisk {
                        cell: Some(repo_proto),
                        tag: "repo".into(),
                        read_only: false,
                        dax_window_bytes: 0,
                    },
                    proto::ExtraDisk {
                        cell: Some(cache_proto),
                        tag: "cache".into(),
                        read_only: true,
                        dax_window_bytes: 0,
                    },
                ],
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    client
        .start_machine(proto::StartMachineRequest { name: "fc-extra-verify".into() })
        .await
        .unwrap();
    let out3 = console_has(client, "fc-extra-verify", "PERSISTED_DELTA=delta-from-guest").await;
    assert!(out3.contains("CLEAN_CACHE=artifact.txt,"), "{out3}");
    client
        .delete_machine(proto::DeleteMachineRequest { name: "fc-extra-verify".into(), force: true })
        .await
        .unwrap();
}

#[derive(Debug)]
struct VmIsolationInfo {
    uid: u32,
    gid: u32,
    mnt_ns: String,
    pid_ns: String,
    ipc_ns: String,
    net_ns: String,
}

fn read_ns_link(pid: &str, ns: &str) -> String {
    std::fs::read_link(format!("/proc/{pid}/ns/{ns}"))
        .unwrap_or_else(|e| panic!("reading /proc/{pid}/ns/{ns}: {e}"))
        .to_string_lossy()
        .into_owned()
}

fn status_field(status: &str, key: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_owned()))
        .unwrap_or_else(|| panic!("missing {key} in /proc/<pid>/status:\n{status}"))
}

fn inspect_vm_isolation(pid: u32, machined_sock: &Path, state_dir: &Path) -> VmIsolationInfo {
    let pid_str = pid.to_string();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();

    // All 4 UID slots (real, effective, saved, fs) must match a single unprivileged non-zero UID.
    let uids: Vec<u32> =
        status_field(&status, "Uid:").split_whitespace().map(|v| v.parse().unwrap()).collect();
    assert_eq!(uids.len(), 4, "Uid line: {uids:?}");
    assert!(uids.iter().all(|&u| u == uids[0] && u != 0), "VM UIDs must be non-root: {uids:?}");

    let gids: Vec<u32> =
        status_field(&status, "Gid:").split_whitespace().map(|v| v.parse().unwrap()).collect();
    assert_eq!(gids.len(), 4, "Gid line: {gids:?}");
    assert!(gids.iter().all(|&g| g == gids[0] && g != 0), "VM GIDs must be non-root: {gids:?}");

    let groups = status_field(&status, "Groups:");
    assert!(groups.is_empty(), "VM must have no supplementary groups, got {groups:?}");

    for cap in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        let val = status_field(&status, cap);
        assert_eq!(val, "0000000000000000", "VM must drop {cap}, got {val}");
    }
    assert_eq!(status_field(&status, "NoNewPrivs:"), "1", "VM must set PR_SET_NO_NEW_PRIVS");

    let nspid: Vec<u32> =
        status_field(&status, "NSpid:").split_whitespace().map(|v| v.parse().unwrap()).collect();
    assert!(
        nspid.len() >= 2 && *nspid.last().unwrap() == 1,
        "VM must be PID 1 inside its own PID namespace, got NSpid={nspid:?}"
    );

    let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
    assert!(environ.is_empty(), "VM environ must be cleared, got {} bytes", environ.len());

    // Every isolation namespace must differ from machined's own.
    let mnt_ns = read_ns_link(&pid_str, "mnt");
    let pid_ns = read_ns_link(&pid_str, "pid");
    let ipc_ns = read_ns_link(&pid_str, "ipc");
    let net_ns = read_ns_link(&pid_str, "net");
    let uts_ns = read_ns_link(&pid_str, "uts");
    assert_ne!(mnt_ns, read_ns_link("self", "mnt"), "VM shares machined mount namespace");
    assert_ne!(pid_ns, read_ns_link("self", "pid"), "VM shares machined PID namespace");
    assert_ne!(ipc_ns, read_ns_link("self", "ipc"), "VM shares machined IPC namespace");
    assert_ne!(net_ns, read_ns_link("self", "net"), "VM shares machined net namespace");
    assert_ne!(uts_ns, read_ns_link("self", "uts"), "VM shares machined UTS namespace");

    // Verify pivot_root isolated the filesystem: machined's control socket, state dir, and host
    // files must not exist under `/proc/<pid>/root`.
    let proc_root = PathBuf::from(format!("/proc/{pid}/root"));
    let rel_sock = machined_sock.strip_prefix("/").unwrap();
    let rel_state = state_dir.strip_prefix("/").unwrap();
    assert!(
        !proc_root.join(rel_sock).exists(),
        "machined control socket must not be reachable inside VM jail"
    );
    assert!(
        !proc_root.join(rel_state).exists(),
        "machined state dir must not be reachable inside VM jail"
    );
    assert!(
        !proc_root.join("etc/passwd").exists(),
        "host /etc must not be reachable inside VM jail"
    );
    assert!(!proc_root.join("proc/1").exists(), "host /proc must not be mounted inside VM jail");
    assert!(proc_root.join("firecracker").is_file(), "jailed /firecracker missing");
    assert!(proc_root.join("run/c.sock").exists(), "jailed /run/c.sock missing");
    assert!(proc_root.join("dev/kvm").exists(), "jailed /dev/kvm missing");

    VmIsolationInfo { uid: uids[0], gid: gids[0], mnt_ns, pid_ns, ipc_ns, net_ns }
}
