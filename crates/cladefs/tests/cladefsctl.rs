// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tests of cladefsctl, cladefs's tool for VMs' disks: offline commands (bucket administration,
//! `import`, `import-memory`, read-only `stat`) without a daemon, and live-cell / control commands
//! through an extent daemon's control API (TASK-43.5, board 11705, hotbed question 542).

use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::process::SpawnedDaemon;

/// cladefsctl, acting on cells itself, with `env` in its environment, or through a daemon,
/// `cladefsd`, of its own.
struct Cladefsctl {
    /// The daemon's control socket, and the daemon, which goes with this.
    daemon: Option<(PathBuf, SpawnedDaemon)>,
    env: Vec<(&'static str, String)>,
}

impl Cladefsctl {
    /// cladefsctl acting through a daemon of its own, serving in `dir`, with `env` in its
    /// environment too.
    fn through_daemon(dir: &Path, env: &[(&str, &str)]) -> Self {
        Self { daemon: Some(daemon(dir, env, std::process::Stdio::inherit())), env: Vec::new() }
    }

    /// Runs cladefsctl with `args`: what it prints, or, if it fails, what it says.
    fn run(&self, args: &[&Path]) -> Result<String, String> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsctl"));
        for name in ["CLADEFSD_GRPC", "CLADEFSD_BUCKET", "CLADEFSD_TOKEN", "CLADEFS_CONFIG"] {
            command.env_remove(name);
        }
        if let Some((control, _)) = &self.daemon {
            command.arg("--socket").arg(control);
        }
        for (name, value) in &self.env {
            if *name == "CLADEFSD_GRPC" {
                command.arg("--socket").arg(value);
            } else {
                command.env(name, value);
            }
        }
        command.args(args);
        let output = command.output().expect("running cladefsctl failed");
        match output.status.success() {
            true => Ok(String::from_utf8(output.stdout).unwrap()),
            false => Err(String::from_utf8_lossy(&output.stderr).into_owned()),
        }
    }
}

/// Builds a `cladefs::config::Config` for a test daemon in `dir` from legacy `(key, value)` pairs,
/// returning `(config, remaining_process_env)`.
fn build_daemon_config(
    dir: &Path,
    disk: &Path,
    env: &[(&str, &str)],
) -> (cladefs::config::Config, Vec<(String, String)>) {
    let mut cfg = cladefs::config::Config::default();
    cfg.daemon.vm_socket = Some(dir.join("vms.sock"));
    cfg.daemon.control_socket = Some(dir.join("control.sock"));
    cfg.daemon.token = Some(1);
    cfg.bucket.url = Some("memory:///cells".to_owned());
    cfg.disks.push(common::process::disk_entry(disk.to_path_buf()));
    let mut extra_env = Vec::new();
    for &(name, value) in env {
        match name {
            "CLADEFSD_BUCKET" => cfg.bucket.url = Some(value.to_owned()),
            "CLADEFSD_TOKEN" => cfg.daemon.token = value.parse().ok(),
            "CLADEFSD_GRPC" => cfg.daemon.control_socket = Some(PathBuf::from(value)),
            "CLADEFSD_ROOTS" => {
                cfg.disks = std::env::split_paths(value).map(common::process::disk_entry).collect();
            }
            "CLADEFSD_PART_CACHE" => cfg.disk.part_cache = true,
            "CLADEFSD_EPHEMERAL" => cfg.disk.ephemeral_journal = Some(PathBuf::from(value)),
            "CLADEFSD_PEER_ADDRESS" => {
                cfg.peers.address = Some(value.to_owned());
                if cfg.peers.tls_dir.is_none() {
                    cfg.peers.tls_dir = Some(common::peer_tls_dir());
                }
            }
            "CLADEFS_LOG_FORMAT" => cfg.telemetry.log_format = Some(value.to_owned()),
            "CLADEFS_KMS" => cfg.kms.url = Some(value.to_owned()),
            "CLADEFSD_KMS_LOCAL" => cfg.kms.allow_local = Some(value == "1"),
            other => extra_env.push((other.to_owned(), value.to_owned())),
        }
    }
    (cfg, extra_env)
}

/// An extent daemon serving in `dir`, a host as tests have it ([`HOST`]), with `env` in its
/// environment too, and its standard error `stderr`, once it serves its control API and VM
/// processes: the control socket, and the daemon, which goes with this. Each socket waited for: on
/// macOS a test's VM found no `vms.sock` yet once the control socket served.
fn daemon(
    dir: &Path,
    env: &[(&str, &str)],
    stderr: std::process::Stdio,
) -> (PathBuf, SpawnedDaemon) {
    let disk = dir.join("disk0");
    std::fs::create_dir_all(&disk).unwrap();
    let (cfg, extra_env) = build_daemon_config(dir, &disk, env);
    let control = cfg.daemon.control_socket.clone().unwrap();
    let config_path = common::write_config(&dir.join("cladefs.toml"), &cfg);
    let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
    command.args(["--config", config_path.to_str().unwrap()]).envs(extra_env).stderr(stderr);
    let child = command.spawn().unwrap();
    let child = SpawnedDaemon::new(child);
    common::process::wait_for_sockets(&[&control, &dir.join("vms.sock")], |socket| {
        format!("the daemon never served at {}", socket.display())
    });
    (control, child)
}

/// TASK-154: `cladefsctl drop` deletes what `take` made, a copy of a cell this host holds nothing
/// of, and a second finds nothing there.
#[test]
fn copies_are_dropped_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let capacity = Path::new("16777216");
    let cell = cladefsctl.run(&[Path::new("create"), capacity]).unwrap();
    let cell = Path::new(cell.trim());
    cladefsctl.run(&[Path::new("drop"), cell]).unwrap();
    assert!(cladefsctl.run(&[Path::new("drop"), cell]).is_err(), "a second drop found a cell");
    cladefsctl.run(&[Path::new("take"), capacity, cell, Path::new("2")]).unwrap();
    cladefsctl.run(&[Path::new("drop"), cell]).unwrap();
    assert!(cladefsctl.run(&[Path::new("drop"), cell]).is_err(), "a second drop found a cell");
}

/// TASK-395.7: `cladefsctl share` / `unshare` / `drop-versions` manage a cell's versions through
/// the daemon.
#[test]
fn versions_are_shared_and_unshared_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = format!("file://{}", dir.path().join("bucket").display());
    std::fs::create_dir(dir.path().join("bucket")).unwrap();
    let cladefsctl =
        Cladefsctl::through_daemon(dir.path(), &[("CLADEFSD_BUCKET", bucket.as_str())]);
    let base = cladefsctl.run(&[Path::new("create"), Path::new("16777216")]).unwrap();
    let base = Path::new(base.trim());
    let printed = cladefsctl.run(&[Path::new("version"), base]).unwrap();
    let version = printed.trim().to_owned();
    let listed = || cladefsctl.run(&[Path::new("versions"), base]).unwrap();
    assert_eq!(listed(), format!("{version} uploaded\n"));
    let id = Path::new(&version);
    cladefsctl.run(&[Path::new("share"), base, id]).unwrap();
    assert_eq!(listed(), format!("{version} uploaded shared\n"));
    cladefsctl.run(&[Path::new("unshare"), base, id]).unwrap();
    assert_eq!(listed(), format!("{version} uploaded\n"));
    cladefsctl.run(&[Path::new("drop-versions"), base, id]).unwrap();
    assert_eq!(listed(), "");
}

/// cladefsctl changes no cell another process has open: through the daemon, it refuses (`EBUSY`).
#[test]
fn cells_open_elsewhere_are_left_alone_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let vm = cladefs::CellClient::connect_new(dir.path().join("vms.sock"), 0, 1 << 24).unwrap();
    let cell = cladefs::CellId { tenant: 0, id: vm.cell() }.to_string();
    let error =
        cladefsctl.run(&[Path::new("delete"), Path::new(&cell)]).expect_err("deleted an open cell");
    assert!(error.contains("EBUSY (errno 16)"), "{error}");
    drop(vm);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while cladefsctl.run(&[Path::new("delete"), Path::new(&cell)]).is_err() {
        assert!(std::time::Instant::now() < deadline, "delete never succeeded after close");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn declare_wal_lost_writes_declaration_for_peer_incarnation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("bucket");
    std::fs::create_dir(&root).unwrap();
    let url = format!("file://{}/", root.display());
    let master = "ab".repeat(32);
    let ctl = Cladefsctl { daemon: None, env: vec![("CLADEFS_MASTER_KEY", master)] };
    ctl.run(&[Path::new("format-bucket"), Path::new(&url)]).unwrap();
    let inc = bucket_cell::layout::new_wal_uuid_v7();
    let id = bucket_cell::layout::format_wal_uuid(inc);
    ctl.run(&[
        Path::new("declare-wal-lost"),
        Path::new(&url),
        Path::new(&id),
        Path::new("double node loss"),
    ])
    .unwrap();
    assert!(
        root.join("lost-wal-volumes").join(&id).exists(),
        "declare-wal-lost must write lost-wal-volumes/{id}"
    );
}

#[test]
fn managed_disk_refuses_symlinked_cells_dir() {
    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join("disk");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&disk).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let (cfg, _) = build_daemon_config(dir.path(), &disk, &[]);
    let config = common::write_config(&dir.path().join("cladefs.toml"), &cfg);
    let master = "ab".repeat(32);
    std::os::unix::fs::symlink(&outside, disk.join("cells")).unwrap();
    let message = boot_refusal(dir.path(), &config, &master);
    assert!(message.contains("cells") || message.contains("symlink"), "{message}");
}

fn boot_refusal(dir: &Path, config: &Path, master: &str) -> String {
    use std::time::{Duration, Instant};
    let log = dir.join("daemon.log");
    let mut child = SpawnedDaemon::new(
        Command::new(env!("CARGO_BIN_EXE_cladefsd"))
            .arg("--config")
            .arg(config)
            .env("CLADEFS_MASTER_KEY", master)
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let exited = loop {
        if let Some(exited) = child.exited() {
            break exited;
        }
        assert!(Instant::now() < deadline, "daemon did not refuse the disk");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!exited.success());
    std::fs::read_to_string(log).unwrap()
}

/// Board 18791: writing has a floor of `CURRENT_STORAGE - 1`, and unreadable `storage_versions`
/// refuse boot/open for readers and writers alike while `cladefsctl formats` and `ratchet` keep
/// working.
#[test]
fn write_floor_and_storage_versions_refuse_boot_while_formats_ratchet_and_readonly_work() {
    use formats::gates::{
        CURRENT_REMOVED_FXFS, CURRENT_STORAGE, OLDEST_STORAGE, OLDEST_WRITABLE_STORAGE,
    };
    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join("disk");
    let root = dir.path().join("bucket");
    std::fs::create_dir(&disk).unwrap();
    std::fs::create_dir(&root).unwrap();
    let url = format!("file://{}/", root.display());
    let (mut cfg, _) = build_daemon_config(dir.path(), &disk, &[]);
    cfg.bucket.url = Some(url.clone());
    let config = common::write_config(&dir.path().join("cladefs.toml"), &cfg);
    let master = "ab".repeat(32);
    let ctl = Cladefsctl { daemon: None, env: vec![("CLADEFS_MASTER_KEY", master.clone())] };

    // Format the bucket, then place its metadata at level 7 (one below the write floor).
    ctl.run(&[Path::new("format-bucket"), Path::new(&url)]).unwrap();
    let below = OLDEST_WRITABLE_STORAGE - 1;
    let below_meta = bucket_cell::metadata::Metadata::new(
        formats::Gates { storage: below, removed_fxfs: CURRENT_REMOVED_FXFS },
        std::collections::BTreeSet::from([OLDEST_STORAGE, below]),
    );
    std::fs::write(root.join(bucket_cell::layout::METADATA), below_meta.encode()).unwrap();

    // 1. Daemon boot under default `ratchet = "manual"` refuses with the named write-floor error.
    let message = boot_refusal(dir.path(), &config, &master);
    assert!(
        message
            .contains(&format!("bucket storage version {below} is below this build's write floor"))
            && message.contains("cladefsctl ratchet"),
        "expected write-floor refusal, got: {message}"
    );

    // 2. Open-for-write in `cladefs_core` refuses with `BelowWriteFloor`, while read-only open
    //    succeeds on the same storage-7 bucket.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let host = cladefs_core::Host::new();
        let err = cladefs_core::host_cell::bucket_loaded_on(&host, &url)
            .await
            .err()
            .expect("write open must refuse bucket below write floor");
        assert!(
            matches!(
                err.downcast_ref::<bucket_cell::Error>(),
                Some(bucket_cell::Error::Gates(formats::GateError::BelowWriteFloor {
                    gated,
                    floor,
                })) if *gated == below && *floor == OLDEST_WRITABLE_STORAGE
            ),
            "expected BelowWriteFloor, got: {err:#}"
        );
        let ro = cladefs_core::host_cell::bucket_readonly_loaded_on(&host, &url).await.unwrap();
        assert_eq!(bucket_cell::Bucket::ratchet(&*ro).storage(), below);
        // Opening the cached read-only handle for write still refuses!
        let err2 = cladefs_core::host_cell::bucket_loaded_on(&host, &url)
            .await
            .err()
            .expect("cached read-only handle must still refuse write open");
        assert!(
            matches!(
                err2.downcast_ref::<bucket_cell::Error>(),
                Some(bucket_cell::Error::Gates(formats::GateError::BelowWriteFloor { .. }))
            ),
            "expected BelowWriteFloor on cached ro bucket, got: {err2:#}"
        );
    });

    // 3. `cladefsctl formats` and `cladefsctl ratchet` both work on the storage-7 bucket.
    let shown = ctl.run(&[Path::new("formats"), Path::new(&url)]).unwrap();
    assert!(
        shown.contains(&format!("storage {below}"))
            && shown.contains(&format!("writes {OLDEST_WRITABLE_STORAGE}..={CURRENT_STORAGE}")),
        "{shown}"
    );
    let ratcheted = ctl.run(&[Path::new("ratchet"), Path::new(&url)]).unwrap();
    assert!(ratcheted.contains(&format!("storage {CURRENT_STORAGE}")), "{ratcheted}");
    rt.block_on(async {
        let host = cladefs_core::Host::new();
        let rw = cladefs_core::host_cell::bucket_loaded_on(&host, &url).await.unwrap();
        assert_eq!(bucket_cell::Bucket::ratchet(&*rw).storage(), CURRENT_STORAGE);
    });

    // 4. Unreadable `storage_versions` alongside readable `storage = CURRENT_STORAGE`:
    //    daemon boot and both read-only and read-write opens refuse with UnreadableStorageVersions,
    //    while `cladefsctl formats` still prints the metadata so the operator can inspect it.
    let future_version = CURRENT_STORAGE + 1;
    let unreadable = bucket_cell::metadata::Metadata::new(
        formats::Gates::current(),
        std::collections::BTreeSet::from([CURRENT_STORAGE, future_version]),
    );
    std::fs::write(root.join(bucket_cell::layout::METADATA), unreadable.encode()).unwrap();

    let message = boot_refusal(dir.path(), &config, &master);
    assert!(
        message.contains(&format!("storage version(s) {future_version}"))
            && message.contains("outside what this build reads"),
        "expected UnreadableStorageVersions boot refusal, got: {message}"
    );
    rt.block_on(async {
        let host = cladefs_core::Host::new();
        for res in [
            cladefs_core::host_cell::bucket_readonly_loaded_on(&host, &url).await,
            cladefs_core::host_cell::bucket_loaded_on(&host, &url).await,
        ] {
            let err = res.err().expect("must refuse unreadable storage_versions");
            assert!(
                matches!(
                    err.downcast_ref::<bucket_cell::Error>(),
                    Some(bucket_cell::Error::Gates(
                        formats::GateError::UnreadableStorageVersions { .. }
                    ))
                ),
                "expected UnreadableStorageVersions, got: {err:#}"
            );
        }
    });
    let shown = ctl.run(&[Path::new("formats"), Path::new(&url)]).unwrap();
    assert!(
        shown.contains(&format!("storage_versions {CURRENT_STORAGE} {future_version}")),
        "{shown}"
    );
}

#[test]
fn formats_refuses_legacy_formats_past_current_storage() {
    use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE, OLDEST_STORAGE};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("bucket");
    std::fs::create_dir_all(&root).unwrap();
    let url = format!("file://{}/", root.display());
    let ctl = Cladefsctl { daemon: None, env: Vec::new() };
    let expected_range = format!("versions {OLDEST_STORAGE} to {CURRENT_STORAGE}");

    for above in [CURRENT_STORAGE + 1, u32::MAX] {
        let future = formats::Gates { storage: above, removed_fxfs: CURRENT_REMOVED_FXFS };
        std::fs::write(root.join(bucket_cell::layout::FORMATS), future.encode()).unwrap();

        let err = ctl
            .run(&[Path::new("formats"), Path::new(&url)])
            .expect_err("cladefsctl formats must refuse legacy formats past CURRENT_STORAGE");
        assert!(
            err.contains(&above.to_string()) && err.contains(&expected_range),
            "expected refusal naming {above} and {expected_range}, got: {err}"
        );
    }
}

/// Hotbed question 738: buckets gated below storage 6 (including pre-ratchet non-empty buckets)
/// are refused up front by both `cladefsctl` and `cladefsd`, and `ratchet` cannot lower below 6.
#[test]
fn refuses_buckets_below_storage_6_and_pre_ratchet() {
    let dir = tempfile::tempdir().unwrap();
    let master = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let ctl = Cladefsctl { daemon: None, env: vec![("CLADEFS_MASTER_KEY", master.to_owned())] };

    // 1. Storage-5 bucket (`metadata.json` with storage: 5).
    let old_dir = dir.path().join("bucket-s5");
    std::fs::create_dir_all(&old_dir).unwrap();
    std::fs::write(
        old_dir.join("metadata.json"),
        r#"{"format":1,"storage":5,"fxfs":66,"storage_versions":[5]}"#,
    )
    .unwrap();
    let old_url = format!("file://{}", old_dir.display());
    for args in [
        vec!["format-bucket", &old_url],
        vec!["formats", &old_url],
        vec!["ratchet", &old_url],
        vec!["buckets", &old_url],
    ] {
        let p_args: Vec<&Path> = args.iter().map(Path::new).collect();
        let err =
            ctl.run(&p_args).expect_err(&format!("cladefsctl {args:?} must refuse storage 5"));
        assert!(
            err.contains("storage is gated at version 5"),
            "cladefsctl {args:?}: unexpected error: {err}"
        );
    }

    // `cladefsd` refuses to boot against the storage-5 bucket.
    let disk_s5 = dir.path().join("disk-s5");
    std::fs::create_dir_all(&disk_s5).unwrap();
    let (cfg_s5, _) = build_daemon_config(dir.path(), &disk_s5, &[("CLADEFSD_BUCKET", &old_url)]);
    let cfg_s5_path = common::write_config(&dir.path().join("s5.toml"), &cfg_s5);
    let msg = boot_refusal(dir.path(), &cfg_s5_path, master);
    assert!(msg.contains("storage is gated at version 5"), "{msg}");

    // 2. Pre-ratchet non-empty bucket (missing `metadata.json` and `formats`).
    let pre_dir = dir.path().join("bucket-pre");
    std::fs::create_dir_all(&pre_dir).unwrap();
    std::fs::write(pre_dir.join("some-object"), b"x").unwrap();
    let pre_url = format!("file://{}", pre_dir.display());
    for args in [
        vec!["format-bucket", &pre_url],
        vec!["formats", &pre_url],
        vec!["ratchet", &pre_url],
        vec!["buckets", &pre_url],
    ] {
        let p_args: Vec<&Path> = args.iter().map(Path::new).collect();
        let err =
            ctl.run(&p_args).expect_err(&format!("cladefsctl {args:?} must refuse pre-ratchet"));
        assert!(
            err.contains("storage is gated at version 1"),
            "cladefsctl {args:?}: unexpected error: {err}"
        );
    }

    let disk_pre = dir.path().join("disk-pre");
    std::fs::create_dir_all(&disk_pre).unwrap();
    let (cfg_pre, _) = build_daemon_config(dir.path(), &disk_pre, &[("CLADEFSD_BUCKET", &pre_url)]);
    let cfg_pre_path = common::write_config(&dir.path().join("pre.toml"), &cfg_pre);
    let msg = boot_refusal(dir.path(), &cfg_pre_path, master);
    assert!(msg.contains("storage is gated at version 1"), "{msg}");

    // 3. Formatted bucket cannot be ratcheted below 6.
    let root_dir = dir.path().join("bucket-root");
    std::fs::create_dir_all(&root_dir).unwrap();
    let root_url = format!("file://{}", root_dir.display());
    ctl.run(&[Path::new("format-bucket"), Path::new(&root_url)]).unwrap();
    let err = ctl
        .run(&[Path::new("ratchet"), Path::new(&root_url), Path::new("--storage"), Path::new("5")])
        .expect_err("ratchet --storage 5 must be refused");
    assert!(err.contains("cannot ratchet storage backward"), "{err}");
}

/// Board 19258: `cladefsctl sweep-storage` inspects (dry-run, per storage version) and rewrites a
/// storage-9 bucket holding `storage_versions: [1, 2, 3, 4, 9]` and cells at layouts 37 and 41 so
/// `storage_versions` shrinks to `[CURRENT_STORAGE]` and normal opens/formats succeed afterwards.
#[test]
fn sweep_storage_cli_upgrades_legacy_bucket_and_unlocks_open() {
    use bucket_cell::bucket::{self, Bucket as _, PutMode};
    use bucket_cell::bucket_kms::BucketKms;
    use bucket_cell::cell::Kind as CellKind;
    use bucket_cell::keys::{CachingKms, FIRST, Kek};
    use bucket_cell::layout::{self, EpochState, Head, Record};
    use bucket_cell::metadata::Metadata;
    use bucket_cell::record::Made;
    use bucket_cell::upgrade::legacy::encode_legacy;
    use extent_device::ExtentId;
    use extent_frame::segment::{Contents, Footer};
    use extent_keys::Secret;
    use extent_keys::kms::master::{MASTER_KEY_VAR, MasterKeys};
    use formats::gates::{CURRENT_REMOVED_FXFS, CURRENT_STORAGE};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let bucket_dir = dir.path().join("bucket-langsmith");
    std::fs::create_dir_all(&bucket_dir).unwrap();
    let url = format!("file://{}/", bucket_dir.display());
    let master_hex = "22".repeat(32);

    // Seed a storage-9 bucket with storage_versions [1, 2, 3, 4, 9], a layout-37 cell, and a
    // layout-41 cell (mirroring the LangSmith dev bucket).
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let b = Arc::new(bucket_cell::object_bucket::ObjectBucket::from_url(&url).unwrap());
        let mk = MasterKeys::parse(&master_hex, MASTER_KEY_VAR).unwrap();
        let kms = CachingKms::new(Arc::new(BucketKms::new(b.clone(), mk)));
        bucket_cell::identity::format(&*b, &bucket_cell::identity::Details::default())
            .await
            .unwrap();

        // Layout-37 cell with an encrypted flat segment.
        let c37 = layout::test_cell(10);
        let (kek37_sec, wrapped37) = kms.new_kek(c37).await.unwrap();
        let kek37 = Kek { generation: FIRST, wrapped: wrapped37 };
        let dek37_sec = Secret::random();
        let dek37 = bucket_cell::keys::wrap_dek((&kek37_sec, FIRST), c37, FIRST, &dek37_sec);
        let kid37 = extent_frame::KeyId { cell: c37.id, generation: FIRST };
        let ext37 = ExtentId::new(c37.id, 1);
        let seg37_footer = Footer {
            cell: c37,
            segment: 0,
            epoch: 1,
            contents: Contents {
                commits: vec![1],
                extents: vec![(ext37, 0, 5)],
                next_sequence: 2,
                ..Contents::default()
            },
        };
        bucket::create(
            &*b,
            &layout::flat::segment(c37, 0, 1),
            layout::Segment { data: b"hello".to_vec(), footer: seg37_footer }
                .encode_as((&dek37_sec, kid37), 37),
        )
        .await
        .unwrap();
        let head37 = Head {
            format: 37,
            owner: 10,
            made: Made::Own,
            kind: Some(CellKind::Disk),
            keks: vec![kek37],
            deks: vec![dek37],
            epoch: 1,
            holder: 1,
            token: 1,
            end: 1,
            swaps: 1,
            runs: vec![(0, 1)],
            ..Head::default()
        };
        bucket::create(&*b, &layout::head(c37), encode_legacy::head_v37(&head37)).await.unwrap();

        // Layout-41 cell with an EpochState.
        let c41 = layout::test_cell(20);
        let rec41 = Record {
            format: 41,
            owner: 20,
            made: Made::Own,
            kind: Some(CellKind::Disk),
            epoch: 1,
            holder: 2,
            token: 2,
            swaps: 1,
            opened: Some(1),
            paths_from: 1,
            level: Some(layout::Fsync::Ordered),
            ..Record::default()
        };
        bucket::create(&*b, &layout::head(c41), encode_legacy::record_v41(&rec41)).await.unwrap();
        let st41 = EpochState { format: 41, epoch: 1, n: 0, ..EpochState::default() };
        bucket::create(&*b, &layout::state(c41, 1, 0), encode_legacy::state_v41(&st41))
            .await
            .unwrap();

        // Downgrade metadata.json to storage 9 with unreadable storage_versions [1, 2, 3, 4, 9].
        let meta = Metadata::new(
            formats::Gates { storage: 9, removed_fxfs: CURRENT_REMOVED_FXFS },
            BTreeSet::from([1, 2, 3, 4, 9]),
        );
        b.put(layout::METADATA, meta.encode().into(), PutMode::Overwrite).await.unwrap();
    });

    // Normal bucket open refuses the bucket before sweep due to unreadable storage_versions.
    let err = rt
        .block_on(async {
            let host = cladefs_core::Host::new();
            cladefs_core::host_cell::bucket_loaded_on(&host, &url).await
        })
        .err()
        .expect("bucket with storage_versions [1,2,3,4,9] must be refused before sweep");
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("cladefsctl sweep-storage"),
        "refusal should point to cladefsctl sweep-storage: {err_msg}"
    );

    // Dry run via CLI (without KMS) lists objects per storage version and changes nothing.
    let ctl = Cladefsctl { daemon: None, env: vec![("CLADEFS_MASTER_KEY", master_hex)] };
    let dry_out =
        ctl.run(&[Path::new("sweep-storage"), Path::new(&url), Path::new("--dry-run")]).unwrap();
    assert!(dry_out.contains("dry_run 1"), "{dry_out}");
    assert!(dry_out.contains("storage_version=3 format=37 kind=head"), "{dry_out}");
    assert!(dry_out.contains("storage_version=3 format=37 kind=segment"), "{dry_out}");
    assert!(dry_out.contains("storage_version=8 format=41 kind=head"), "{dry_out}");
    assert!(dry_out.contains("storage_version=8 format=41 kind=state"), "{dry_out}");

    // Live sweep via CLI with `--json` (`--settle-secs 0` for offline test bucket).
    let json_out = ctl
        .run(&[
            Path::new("sweep-storage"),
            Path::new(&url),
            Path::new("--settle-secs"),
            Path::new("0"),
            Path::new("--json"),
        ])
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(parsed["dry_run"], false);
    assert_eq!(parsed["storage_to"], CURRENT_STORAGE);
    assert_eq!(parsed["storage_versions_after"], serde_json::json!([CURRENT_STORAGE]));
    assert_eq!(parsed["storage_versions_shrunk"], true);
    assert_eq!(parsed["failed"], serde_json::json!([]));

    // `cladefsctl formats` now shows storage CURRENT_STORAGE and storage_versions CURRENT_STORAGE.
    let shown = ctl.run(&[Path::new("formats"), Path::new(&url)]).unwrap();
    assert!(shown.contains(&format!("storage {CURRENT_STORAGE}")), "{shown}");
    assert!(shown.contains(&format!("storage_versions {CURRENT_STORAGE}\n")), "{shown}");

    // Normal bucket open now succeeds!
    rt.block_on(async {
        let host = cladefs_core::Host::new();
        let opened = cladefs_core::host_cell::bucket_loaded_on(&host, &url).await.unwrap();
        assert_eq!(bucket_cell::Bucket::ratchet(&*opened).storage(), CURRENT_STORAGE);
    });
}
