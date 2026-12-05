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

use cladefsd::control::proto::{
    CellKind, CreateCellRequest, ImportFilesystem, ImportImageRequest, StatCellRequest,
};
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
            "reserved extra disk stream port",
            create(
                "a",
                proto::MachineSpec { vsock_listen_ports: vec![0x4658_0001], ..boot("vmlinux") },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "extra_disks root tag rejected",
            create(
                "a",
                proto::MachineSpec {
                    extra_disks: vec![proto::ExtraDisk {
                        cell: Some(proto::Cell { tenant: 0, cell: 2 }),
                        tag: "root".into(),
                        ..Default::default()
                    }],
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "extra_disks duplicate cell with root rejected",
            create(
                "a",
                proto::MachineSpec {
                    extra_disks: vec![proto::ExtraDisk {
                        cell: Some(proto::Cell { tenant: 0, cell: 1 }),
                        tag: "repo".into(),
                        ..Default::default()
                    }],
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "extra_disks cross-tenant rejected",
            create(
                "a",
                proto::MachineSpec {
                    extra_disks: vec![proto::ExtraDisk {
                        cell: Some(proto::Cell { tenant: 2, cell: 2 }),
                        tag: "repo".into(),
                        ..Default::default()
                    }],
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "extra_disks combined DAX above 512 GiB rejected",
            create(
                "a",
                proto::MachineSpec {
                    root_dax_window_bytes: 300 << 30,
                    extra_disks: vec![proto::ExtraDisk {
                        cell: Some(proto::Cell { tenant: 0, cell: 2 }),
                        tag: "repo".into(),
                        dax_window_bytes: 214 << 30,
                        ..Default::default()
                    }],
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::InvalidArgument,
        ),
        (
            "extra_disks valid RW and RO",
            create(
                "extra-ok",
                proto::MachineSpec {
                    extra_disks: vec![
                        proto::ExtraDisk {
                            cell: Some(proto::Cell { tenant: 0, cell: 2 }),
                            tag: "repo".into(),
                            read_only: false,
                            dax_window_bytes: 64 << 20,
                        },
                        proto::ExtraDisk {
                            cell: Some(proto::Cell { tenant: 0, cell: 3 }),
                            tag: "cache".into(),
                            read_only: true,
                            dax_window_bytes: 0,
                        },
                    ],
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::Ok,
        ),
        (
            "nested virt on Firecracker",
            create("a", proto::MachineSpec { nested_virtualization: true, ..boot("vmlinux") })
                .await,
            Code::FailedPrecondition,
        ),
        (
            "unknown cpu_template",
            create("a", proto::MachineSpec { cpu_template: "bogus".into(), ..boot("vmlinux") })
                .await,
            Code::InvalidArgument,
        ),
        (
            "wrong-arch cpu_template",
            create(
                "a",
                proto::MachineSpec {
                    cpu_template: if cfg!(target_arch = "x86_64") {
                        "V1N1".into()
                    } else {
                        "x86-64-v3".into()
                    },
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::FailedPrecondition,
        ),
        (
            "portable cpu_template auto",
            create(
                "tpl-auto",
                proto::MachineSpec { cpu_template: "auto".into(), ..boot("vmlinux") },
            )
            .await,
            Code::Ok,
        ),
        (
            "portable cpu_template baseline",
            create(
                "tpl-base",
                proto::MachineSpec {
                    cpu_template: if cfg!(target_arch = "x86_64") {
                        "x86-64-v3".into()
                    } else {
                        "armv8.0".into()
                    },
                    ..boot("vmlinux")
                },
            )
            .await,
            Code::Ok,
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

    // 4c. Board 15947: initialized Kind::Disk cells whose OpenCell quota was expanded by
    // `disk_cell_capacity` (> 512 GiB for a 256 GiB virtual disk) must infer/validate root DAX
    // window size from the logical BlockDevice size (256 GiB), not the 9x CoW OpenCell quota.
    let disk_256g: u64 = 256 << 30;
    let raw_256g = dir.path().join("disk-256g.raw");
    std::fs::File::create(&raw_256g).unwrap().set_len(disk_256g).unwrap();
    let imported_256g = cfs
        .import_image(ImportImageRequest {
            tenant: 0,
            capacity: disk_256g,
            image: raw_256g.to_string_lossy().into_owned(),
            filesystem: ImportFilesystem::Raw.into(),
            ephemeral: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let stat_256g = cfs
        .stat_cell(StatCellRequest { tenant: imported_256g.tenant, cell: imported_256g.cell })
        .await
        .unwrap()
        .into_inner();
    assert!(
        stat_256g.capacity > (512 << 30),
        "expected CoW-padded OpenCell quota > 512 GiB for 256 GiB disk, got {}",
        stat_256g.capacity
    );

    for (name, dax_window) in [("cow-256g-inferred", 0u64), ("cow-256g-explicit", disk_256g)] {
        client
            .create_machine(proto::CreateMachineRequest {
                name: name.into(),
                spec: Some(proto::MachineSpec {
                    root: Some(proto::Cell {
                        tenant: imported_256g.tenant,
                        cell: imported_256g.cell,
                    }),
                    root_dax_window_bytes: dax_window,
                    ..boot("vmlinux")
                }),
            })
            .await
            .unwrap();
        let err = client
            .start_machine(proto::StartMachineRequest { name: name.into() })
            .await
            .unwrap_err();
        assert_ne!(
            err.code(),
            Code::InvalidArgument,
            "{name}: CoW-padded 256 GiB disk cell must not be rejected as oversized DAX: {err}"
        );
    }

    // Verify `cell_capacity` returns the exact 256 GiB logical BlockDevice size (not a smaller
    // guess and not the 9x CoW quota): 256 GiB - 2 MiB must be rejected naming exact `disk_256g`.
    client
        .create_machine(proto::CreateMachineRequest {
            name: "cow-256g-too-small".into(),
            spec: Some(proto::MachineSpec {
                root: Some(proto::Cell { tenant: imported_256g.tenant, cell: imported_256g.cell }),
                root_dax_window_bytes: disk_256g - (2 << 20),
                ..boot("vmlinux")
            }),
        })
        .await
        .unwrap();
    let too_small_err = client
        .start_machine(proto::StartMachineRequest { name: "cow-256g-too-small".into() })
        .await
        .unwrap_err();
    assert_eq!(too_small_err.code(), Code::InvalidArgument, "{too_small_err}");
    let want_msg = format!("smaller than root cell capacity ({disk_256g})");
    assert!(too_small_err.message().contains(&want_msg), "want {want_msg:?} in {too_small_err}");

    // 5. Linux does not expose a shared wildcard default-tenant VM socket (each VM receives a
    // cell-scoped socket), and shutdown still drains embedded cladefsd even if machined's Unix
    // socket was already unlinked (board 15191).
    assert!(!state.join("vsock/cladefs").exists());
    std::fs::remove_file(&socket).unwrap();
    server.shutdown().await.unwrap();
}
