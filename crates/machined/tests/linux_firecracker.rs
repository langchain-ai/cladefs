// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux `machined` gRPC API tests (no KVM required): request validation, live-migration state
//! guards, Unix socket permissions, TCP mutual TLS, and shutdown drain of embedded `cladefsd`.
//!
//! Consolidated into one test function because `libcladefs::Daemon` enforces one embedded daemon
//! per process (so plain `cargo test` and `bazel test` pass without per-test process isolation).
#![cfg(all(target_os = "linux", not(madsim)))]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

mod common;

use cladefsd::control::proto::{CellKind, CreateCellRequest};
use machined::client::{MachinedClient, connect_unix};
use machined::proto;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

fn tls_dir() -> PathBuf {
    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        let p = Path::new(manifest).join("tests/tls");
        if p.is_dir() {
            return p;
        }
    }
    PathBuf::from("crates/machined/tests/tls")
}

#[tokio::test(flavor = "multi_thread")]
async fn linux_api_validation_mtls_and_drain() {
    let dir = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let image_dir = dir.path().join("images");
    std::fs::create_dir(&image_dir).unwrap();
    std::fs::write(image_dir.join("vmlinux"), b"not a kernel").unwrap();

    let helper = dir.path().join("firecracker-dummy");
    std::fs::write(&helper, b"#!/bin/sh\nexit 1\n").unwrap();

    let tls = tls_dir();
    let state = dir.path().join("state");
    // SAFETY: plain syscall.
    let euid = unsafe { libc::geteuid() };
    let config = machined::Config {
        cladefs: common::cladefs(&state),
        socket: Some(dir.path().join("machined.sock")),
        tcp: Some(machined::Tcp {
            address: "127.0.0.1:0".parse().unwrap(),
            cert: tls.join("server.crt"),
            key: tls.join("server.key"),
            client_ca: tls.join("ca.crt"),
        }),
        images: image_dir,
        helper,
        state: state.clone(),
        cgroup_base: None,
        allow_ungoverned_cgroup: false,
        vm_uid_base: None,
    };
    let server = machined::start(config).await.unwrap();
    let socket = server.socket().unwrap().to_owned();
    let tcp_addr = server.tcp_address().unwrap();
    let mut client = connect_unix(&socket).await.unwrap();

    // 1. Unix socket is mode 0600, owned by machined's user alone.
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");

    // 2. TCP mutual TLS: valid client cert succeeds, wrong CA or no cert is refused.
    let read = |name: &str| std::fs::read(tls.join(name)).unwrap();
    let call_tls = async |identity: Option<Identity>| {
        let mut tls_cfg = ClientTlsConfig::new()
            .domain_name("machined")
            .ca_certificate(Certificate::from_pem(read("ca.crt")));
        if let Some(identity) = identity {
            tls_cfg = tls_cfg.identity(identity);
        }
        let endpoint = Channel::from_shared(format!("https://{tcp_addr}"))
            .unwrap()
            .tls_config(tls_cfg)
            .unwrap();
        let channel = endpoint.connect().await.map_err(|e| e.to_string())?;
        let mut c = MachinedClient::new(channel);
        c.list_machines(proto::ListMachinesRequest {}).await.map(drop).map_err(|e| e.to_string())
    };
    call_tls(Some(Identity::from_pem(read("client.crt"), read("client.key")))).await.unwrap();
    let other = Identity::from_pem(read("other/client.crt"), read("other/client.key"));
    assert!(call_tls(Some(other)).await.is_err(), "wrong client CA must be refused");
    assert!(call_tls(None).await.is_err(), "missing client cert must be refused");

    // 3. Request validation & edge refusals on Linux Firecracker.
    let mut create = async |name: &str, spec: proto::MachineSpec| {
        let request = proto::CreateMachineRequest { name: name.into(), spec: Some(spec) };
        client.create_machine(request).await.map(drop).map_err(|s| s.code())
    };
    let boot = |k: &str| proto::MachineSpec {
        boot: Some(proto::Boot { kernel: k.into(), ..Default::default() }),
        root: Some(proto::Cell { tenant: 0, cell: 1 }),
        ..Default::default()
    };

    let cases = vec![
        ("bad name", create("Bad", boot("vmlinux")).await, Code::InvalidArgument),
        ("name too long", create(&"a".repeat(64), boot("vmlinux")).await, Code::InvalidArgument),
        ("no boot", create("a", proto::MachineSpec::default()).await, Code::InvalidArgument),
        ("traversal kernel", create("a", boot("../machined.sock")).await, Code::InvalidArgument),
        ("absolute kernel", create("a", boot("/etc/passwd")).await, Code::InvalidArgument),
        ("missing kernel", create("a", boot("nope")).await, Code::NotFound),
        (
            "non-page RAM",
            create("a", proto::MachineSpec { memory_bytes: 4097, ..boot("vmlinux") }).await,
            Code::InvalidArgument,
        ),
        (
            "non-MiB RAM",
            create("a", proto::MachineSpec { memory_bytes: 4096, ..boot("vmlinux") }).await,
            Code::InvalidArgument,
        ),
        (
            "too many vCPUs",
            create("a", proto::MachineSpec { vcpus: 33, ..boot("vmlinux") }).await,
            Code::InvalidArgument,
        ),
        (
            "no root",
            create("a", proto::MachineSpec { root: None, ..boot("vmlinux") }).await,
            Code::InvalidArgument,
        ),
        (
            "cell 0",
            create(
                "a",
                proto::MachineSpec {
                    root: Some(proto::Cell { tenant: 0, cell: 0 }),
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "unaligned DAX",
            create("a", proto::MachineSpec { root_dax_window_bytes: 4096, ..boot("vmlinux") })
                .await,
            Code::InvalidArgument,
        ),
        (
            "DAX above 512 GiB",
            create(
                "a",
                proto::MachineSpec {
                    root_dax_window_bytes: (512 << 30) + (2 << 20),
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "DAX 256 GiB",
            create(
                "dax-256g",
                proto::MachineSpec { root_dax_window_bytes: 256 << 30, ..boot("vmlinux") },
            )
            .await,
            Code::Ok,
        ),
        (
            "DAX 512 GiB",
            create(
                "dax-512g",
                proto::MachineSpec { root_dax_window_bytes: 512 << 30, ..boot("vmlinux") },
            )
            .await,
            Code::Ok,
        ),
        (
            "duplicate vsock port",
            create("a", proto::MachineSpec { vsock_listen_ports: vec![5, 5], ..boot("vmlinux") })
                .await,
            Code::InvalidArgument,
        ),
        (
            "reserved cladefs stream port",
            create(
                "a",
                proto::MachineSpec { vsock_listen_ports: vec![0x4658_0000], ..boot("vmlinux") },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "nested virt on Firecracker",
            create("a", proto::MachineSpec { nested_virtualization: true, ..boot("vmlinux") })
                .await,
            Code::FailedPrecondition,
        ),
        (
            "port forward",
            create(
                "a",
                proto::MachineSpec {
                    network: Some(proto::Network {
                        port_forwards: vec![proto::PortForward { host_port: 8080, guest_port: 80 }],
                        ..Default::default()
                    }),
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::Unimplemented,
        ),
        (
            "egress port out of range",
            create(
                "a",
                proto::MachineSpec {
                    network: Some(proto::Network {
                        egress: vec![proto::EgressRule {
                            action: 1,
                            host: "*".into(),
                            first_port: 0,
                            last_port: 70000,
                        }],
                        ..Default::default()
                    }),
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        ("valid create", create("a", boot("vmlinux")).await, Code::Ok),
        ("duplicate name", create("a", boot("vmlinux")).await, Code::AlreadyExists),
    ];
    for (label, got, want) in cases {
        assert_eq!(got.err().unwrap_or(Code::Ok), want, "{label}");
    }

    // 4. Live-migration RPCs refuse CREATED machine and invalid restore arguments.
    assert_eq!(
        client
            .pause_machine(proto::PauseMachineRequest { name: "a".into() })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition,
    );
    assert_eq!(
        client
            .resume_machine(proto::ResumeMachineRequest { name: "a".into() })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition,
    );
    assert_eq!(
        client
            .release_machine_cells(proto::ReleaseMachineCellsRequest { name: "a".into() })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition,
    );
    assert_eq!(
        client
            .reopen_machine_cells(proto::ReopenMachineCellsRequest { name: "a".into() })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition,
    );
    assert_eq!(
        client
            .restore_machine(proto::RestoreMachineRequest {
                name: "r".into(),
                snapshot_path: dir.path().join("s.snap").to_string_lossy().into_owned(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument,
    );
    // Flat `memory_path` split snapshots are explicitly refused on Linux Firecracker (backend pmem
    // requires a ServeMemory `memory_backend_socket`).
    assert_eq!(
        client
            .restore_machine(proto::RestoreMachineRequest {
                name: "r-flat".into(),
                snapshot_path: dir.path().join("s.snap").to_string_lossy().into_owned(),
                memory_path: dir.path().join("s.mem").to_string_lossy().into_owned(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented,
    );

    // 4b. Inferred root DAX window on StartMachine accepts cells up to 512 GiB and rejects
    // cells above 512 GiB before spawning Firecracker (board 15798).
    let mut cfs = common::cladefsd(&socket).await;
    let oversized_cell = cfs
        .create_cell(CreateCellRequest {
            tenant: 0,
            capacity: (512 << 30) + (2 << 20),
            kind: CellKind::Disk.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    client
        .create_machine(proto::CreateMachineRequest {
            name: "dax-inferred-too-big".into(),
            spec: Some(proto::MachineSpec {
                root: Some(proto::Cell {
                    tenant: oversized_cell.tenant,
                    cell: oversized_cell.cell,
                }),
                ..boot("vmlinux")
            }),
        })
        .await
        .unwrap();
    let too_big_err = client
        .start_machine(proto::StartMachineRequest { name: "dax-inferred-too-big".into() })
        .await
        .unwrap_err();
    assert_eq!(too_big_err.code(), Code::InvalidArgument, "{too_big_err}");
    assert!(too_big_err.message().contains("exceeds maximum"), "{too_big_err}");

    let max_cell = cfs
        .create_cell(CreateCellRequest {
            tenant: 0,
            capacity: 512 << 30,
            kind: CellKind::Disk.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    client
        .create_machine(proto::CreateMachineRequest {
            name: "dax-inferred-512g".into(),
            spec: Some(proto::MachineSpec {
                root: Some(proto::Cell { tenant: max_cell.tenant, cell: max_cell.cell }),
                ..boot("vmlinux")
            }),
        })
        .await
        .unwrap();
    // With a 512 GiB root cell, StartMachine must pass the DAX window check and fail only later
    // (isolation privilege precondition when non-root, or dummy helper / cgroup when root), never
    // with InvalidArgument. When running non-root, isolation must fail hard with
    // FailedPrecondition rather than silently spawning an unisolated Firecracker process.
    let max_err = client
        .start_machine(proto::StartMachineRequest { name: "dax-inferred-512g".into() })
        .await
        .unwrap_err();
    assert_ne!(
        max_err.code(),
        Code::InvalidArgument,
        "512 GiB inferred window rejected: {max_err}"
    );
    if euid != 0 {
        assert_eq!(
            max_err.code(),
            Code::FailedPrecondition,
            "non-root StartMachine must fail hard on isolation precondition: {max_err}"
        );
        assert!(
            max_err.message().contains("per-VM Firecracker isolation requires root"),
            "unexpected non-root isolation error: {max_err}"
        );
    }

    // 5. Linux does not expose a shared wildcard default-tenant VM socket (each VM receives a
    // cell-scoped socket), and shutdown still drains embedded cladefsd even if machined's Unix
    // socket was already unlinked (board 15191).
    assert!(!state.join("vsock/cladefs").exists());
    std::fs::remove_file(&socket).unwrap();
    server.shutdown().await.unwrap();
}

/// Board 14083: a separate `machined` process (embedding `libcladefs`) that served `ImportImage`
/// drains and exits promptly on `SIGTERM` instead of hanging past its drain bound.
#[tokio::test(flavor = "multi_thread")]
async fn separate_machined_process_drains_promptly_after_import_image() {
    use cladefsd::control::proto::{
        ImportFilesystem, ImportImageRequest, cladefsd_client::CladefsdClient,
    };
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let machined_bin = std::env::var_os("MACHINED_BIN")
        .or_else(|| option_env!("CARGO_BIN_EXE_machined").map(std::ffi::OsString::from))
        .map(PathBuf::from)
        .expect("MACHINED_BIN or CARGO_BIN_EXE_machined must be set");
    assert!(machined_bin.is_file(), "machined binary missing at {}", machined_bin.display());

    let dir = tempfile::tempdir().unwrap();
    let images = dir.path().join("images");
    let state = dir.path().join("state");
    let socket = dir.path().join("machined.sock");
    let helper = dir.path().join("fake-firecracker");
    std::fs::create_dir_all(&images).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();

    // Provide an explicit cladefs config with a fixed memory budget so the child process does not
    // require privileged cgroup2 host governing inside the unprivileged Bazel test sandbox.
    let cladefs_dir = state.join("cladefs");
    std::fs::create_dir_all(&cladefs_dir).unwrap();
    let master_key = cladefs_dir.join("master.key");
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&master_key)
            .unwrap();
        f.write_all(&[0x42u8; 32]).unwrap();
    }
    let cladefs_config = dir.path().join("cladefs.toml");
    let bucket_url = format!("file://{}", cladefs_dir.join("bucket").display());
    std::fs::write(
        &cladefs_config,
        format!(
            "[daemon]\ntoken = 1\ntenants_dir = {:?}\n\n[bucket]\nurl = {:?}\n\n[disk]\npart_cache = true\n\n[[disks]]\npath = {:?}\n\n[kms]\nmaster_key_file = {:?}\n\n[memory]\nbytes = \"512MiB\"\n",
            cladefs_dir.join("tenants"),
            bucket_url,
            cladefs_dir.join("disk"),
            master_key
        ),
    )
    .unwrap();

    // Build a one-layer tar archive (matching board 14083's repro) and a raw sparse image.
    let tar_path = dir.path().join("layer.tar");
    {
        let file = std::fs::File::create(&tar_path).unwrap();
        let mut builder = tar::Builder::new(file);
        let data = b"hello machined drain\n";
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append_data(&mut header, "etc/hello", &data[..]).unwrap();
        builder.finish().unwrap();
    }

    let mut child = Command::new(&machined_bin)
        .args([
            "--socket",
            socket.to_str().unwrap(),
            "--images",
            images.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "--helper",
            helper.to_str().unwrap(),
            "--cladefs-config",
            cladefs_config.to_str().unwrap(),
            "--allow-ungoverned-cgroup",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning machined child process");

    // Wait for machined's Unix socket to become connectable.
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    let channel = loop {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "machined exited prematurely ({status}):\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if socket.exists()
            && let Ok(ch) = machined::client::channel_unix(&socket).await
        {
            break ch;
        }
        assert!(Instant::now() < wait_deadline, "timed out waiting for machined socket");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Serve Cladefsd::ImportImage (tar layer -> ext4).
    let mut cladefs = CladefsdClient::new(channel);
    let imported = cladefs
        .import_image(ImportImageRequest {
            capacity: 16 << 20,
            image: tar_path.to_str().unwrap().to_owned(),
            reference: String::new(),
            tenant: 0,
            filesystem: ImportFilesystem::Ext4.into(),
            make_version: true,
            ephemeral: false,
        })
        .await
        .expect("ImportImage on separate machined process must succeed")
        .into_inner();
    assert_ne!(imported.cell, 0);
    assert_ne!(imported.version, 0);
    drop(cladefs);

    // Send SIGTERM and assert machined drains embedded cladefsd and exits well within 20 s.
    let pid = libc::pid_t::try_from(child.id()).unwrap();
    // SAFETY: `pid` is our live child process not yet reaped.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);

    let stop_started = Instant::now();
    let drain_deadline = stop_started + Duration::from_secs(20);
    let exited = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= drain_deadline {
            break None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let Some(status) = exited else {
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        panic!(
            "board 14083: machined hung past 20 s draining after ImportImage:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        status.success(),
        "machined did not exit cleanly after SIGTERM ({status}, elapsed {:?}):\n{stderr}",
        stop_started.elapsed()
    );
    assert!(
        stderr.contains("machined: draining cladefs's daemon"),
        "expected drain log line in machined stderr:\n{stderr}"
    );
}
