// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tests of cladefsctl, cladefs's tool for VMs' disks: offline commands (bucket administration,
//! `import`, `import-memory`, read-only `stat`) without a daemon, and live-cell / control commands
//! through an extent daemon's control API (TASK-43.5, board 11705, hotbed question 542).

use cladefs::{ExtentId, VolatileSliceMut};
use cladefs::{OpenCell, VolatileSlice};
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;

const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

/// The environment of a host of the multi-node system, as tests have it: a bucket in each
/// process's memory, and placement 1.
const HOST: [(&str, &str); 2] = [("CLADEFSD_BUCKET", "memory:///cells"), ("CLADEFSD_TOKEN", "1")];

/// cladefsctl, acting on cells itself, with `env` in its environment, or through a daemon,
/// `cladefsd`, of its own.
struct Cladefsctl {
    /// The daemon's control socket, and the daemon, which goes with this.
    daemon: Option<(PathBuf, KillOnDrop)>,
    env: Vec<(&'static str, String)>,
}

impl Cladefsctl {
    /// cladefsctl acting offline, as a host whose bucket is in its process's memory, of
    /// placement 1.
    fn local() -> Self {
        Self::with_env(&HOST)
    }

    /// cladefsctl acting offline, with `env`, and nothing else of its kind, in its environment.
    fn with_env(env: &[(&'static str, &str)]) -> Self {
        let env = env.iter().map(|&(name, value)| (name, value.to_owned())).collect();
        Self { daemon: None, env }
    }

    /// cladefsctl acting through a daemon of its own, serving in `dir`, a host as tests have it
    /// ([`HOST`]), with `env` in its environment too.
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
    cfg.disks.push(cladefs::config::DiskEntryConfig {
        id: None,
        path: disk.to_path_buf(),
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: cladefs::config::PlacementSpec::ReadWrite,
    });
    let mut extra_env = Vec::new();
    for &(name, value) in env {
        match name {
            "CLADEFSD_BUCKET" => cfg.bucket.url = Some(value.to_owned()),
            "CLADEFSD_TOKEN" => cfg.daemon.token = value.parse().ok(),
            "CLADEFSD_GRPC" => cfg.daemon.control_socket = Some(PathBuf::from(value)),
            "CLADEFSD_ROOTS" => {
                cfg.disks = std::env::split_paths(value)
                    .map(|path| cladefs::config::DiskEntryConfig {
                        id: None,
                        path,
                        cap: None,
                        headroom: None,
                        cache_cap: None,
                        dirty_budget: None,
                        placement: cladefs::config::PlacementSpec::ReadWrite,
                    })
                    .collect();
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
fn daemon(dir: &Path, env: &[(&str, &str)], stderr: std::process::Stdio) -> (PathBuf, KillOnDrop) {
    use std::time::{Duration, Instant};
    let disk = dir.join("disk0");
    std::fs::create_dir_all(&disk).unwrap();
    let (cfg, extra_env) = build_daemon_config(dir, &disk, env);
    let control = cfg.daemon.control_socket.clone().unwrap();
    let config_path = common::write_config(&dir.join("cladefs.toml"), &cfg);
    let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
    command.args(["--config", config_path.to_str().unwrap()]).envs(extra_env).stderr(stderr);
    let child = command.spawn().unwrap();
    let child = KillOnDrop(child);
    let deadline = Instant::now() + Duration::from_secs(30);
    for socket in [&control, &dir.join("vms.sock")] {
        while std::os::unix::net::UnixStream::connect(socket).is_err() {
            assert!(Instant::now() < deadline, "the daemon never served at {}", socket.display());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    (control, child)
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

/// TASK-39.4: `cladefsctl delete` deletes a cell whose fork lives: it in its bucket and its
/// directory, the fork living on, a cell of its own, reading what it inherited in the bucket
/// (TASK-165.7). Before, the cell directory stayed, holding what the fork shared of it.
#[test]
fn cells_are_deleted_while_their_forks_live_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let vms = dir.path().join("vms.sock");
    let vm = cladefs::CellClient::connect_new(&vms, 0, 1 << 24).unwrap();
    let base = cladefs::CellId { tenant: 0, id: vm.cell() };
    let extent = ExtentId { cell: base.id, sequence: 1 };
    vm.write(extent, 0, &[VolatileSlice::from(&[7; BLOCK][..])]).unwrap();
    vm.commit(None).unwrap();
    drop(vm);
    let base_str = base.to_string();
    let printed = cladefsctl.run(&[Path::new("fork"), Path::new(&base_str)]).unwrap();
    let fork: cladefs::CellId = printed.trim().parse().unwrap();
    let fork_str = fork.to_string();

    cladefsctl.run(&[Path::new("delete"), Path::new(&base_str)]).unwrap();
    let forked = cladefs::CellClient::connect_cell(&vms, fork).unwrap();
    assert_eq!(forked.cell(), fork.id);
    let mut got = vec![0; BLOCK];
    forked.read(extent, 0, &mut [VolatileSliceMut::from(&mut got[..])]).unwrap();
    assert_eq!(got, [7; BLOCK]);
    let own = ExtentId { cell: fork.id, sequence: 1 };
    forked.write(own, 0, &[VolatileSlice::from(&[9; BLOCK][..])]).unwrap();
    forked.commit(None).unwrap();
    drop(forked);
    let stat = cladefsctl.run(&[Path::new("stat"), Path::new(&fork_str)]).unwrap();
    assert!(stat.contains(&format!("used {}\n", 2 * BLOCK)), "{stat}");
    assert!(stat.contains(&format!("own {BLOCK}\ninherited {BLOCK}\n")), "{stat}");
    assert!(
        cladefsctl.run(&[Path::new("delete"), Path::new(&base_str)]).is_err(),
        "deleted nothing again"
    );
    let forked = cladefs::CellClient::connect_cell(&vms, fork).unwrap();
    let mut got = vec![0; BLOCK];
    forked.read(extent, 0, &mut [VolatileSliceMut::from(&mut got[..])]).unwrap();
    assert_eq!(got, [7; BLOCK]);
    drop(forked);
    // Wait briefly for daemon to observe VM socket close before deleting.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while cladefsctl.run(&[Path::new("delete"), Path::new(&fork_str)]).is_err() {
        assert!(std::time::Instant::now() < deadline, "fork delete never succeeded");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// TASK-454: `cladefsctl stat` prints how many extents a cell holds, own and inherited, with their
/// bytes: of a new cell, none; of one written, its own, an extent written again or grown counted
/// once; of its fork, all inherited; of the fork written and freed in, what it wrote and kept and
/// what it kept of what it inherited; the cell forked from as before.
#[test]
fn stat_counts_extents_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let vms = dir.path().join("vms.sock");
    let held = |cell: cladefs::CellId| {
        let cell_str = cell.to_string();
        let stat = cladefsctl.run(&[Path::new("stat"), Path::new(&cell_str)]).unwrap();
        let named = ["own", "inherited", "own_extents", "inherited_extents"];
        let value = |name: &str| -> u64 {
            let line = stat.lines().find_map(|line| line.strip_prefix(&format!("{name} ")));
            line.unwrap_or_else(|| panic!("no {name} in {stat}")).parse().unwrap()
        };
        named.map(value)
    };
    let block = BLOCK as u64;
    let base: cladefs::CellId = cladefsctl
        .run(&[Path::new("create"), Path::new("16777216")])
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(held(base), [0, 0, 0, 0]);
    let vm = cladefs::CellClient::connect_cell(&vms, base).unwrap();
    for sequence in 1..=3 {
        let extent = ExtentId { cell: base.id, sequence };
        vm.write(extent, 0, &[VolatileSlice::from(&[sequence as u8; BLOCK][..])]).unwrap();
    }
    vm.write(ExtentId { cell: base.id, sequence: 1 }, 0, &[VolatileSlice::from(&[9; BLOCK][..])])
        .unwrap();
    vm.write(
        ExtentId { cell: base.id, sequence: 2 },
        block,
        &[VolatileSlice::from(&[9; BLOCK][..])],
    )
    .unwrap();
    vm.commit(None).unwrap();
    assert_eq!(held(base), [4 * block, 0, 3, 0]);
    drop(vm);

    let base_str = base.to_string();
    let fork: cladefs::CellId =
        cladefsctl.run(&[Path::new("fork"), Path::new(&base_str)]).unwrap().trim().parse().unwrap();
    assert_eq!(held(fork), [0, 4 * block, 0, 3]);
    let vm = cladefs::CellClient::connect_cell(&vms, fork).unwrap();
    for sequence in 1..=2 {
        let extent = ExtentId { cell: fork.id, sequence };
        vm.write(extent, 0, &[VolatileSlice::from(&[7; BLOCK][..])]).unwrap();
    }
    vm.free(ExtentId { cell: base.id, sequence: 2 }).unwrap();
    vm.free(ExtentId { cell: fork.id, sequence: 2 }).unwrap();
    vm.commit(None).unwrap();
    assert_eq!(held(fork), [block, 2 * block, 1, 2]);
    assert_eq!(held(base), [4 * block, 0, 3, 0]);
    drop(vm);
}

/// `cladefsctl stat` says what a cell holds, through the daemon, which owns its host's cells:
/// offline once (board 11705), the daemon's alone since (board 14305).
#[test]
fn stat_says_what_a_cell_holds() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    // The VM socket, which the daemon binds last, once its control socket serves.
    let vms = dir.path().join("vms.sock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !vms.exists() {
        assert!(std::time::Instant::now() < deadline, "the daemon never bound its VM socket");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let vm = cladefs::CellClient::connect_new(&vms, 0, 1 << 24).unwrap();
    let cell = cladefs::CellId { tenant: 0, id: vm.cell() }.to_string();
    let extent = cladefs::ExtentId { cell: vm.cell(), sequence: 1 };
    vm.write(extent, 0, &[VolatileSlice::from(&[5; BLOCK][..])]).unwrap();
    vm.commit(None).unwrap();
    drop(vm);
    let stat = cladefsctl.run(&[Path::new("stat"), Path::new(&cell)]).unwrap();
    assert!(stat.contains(&format!("own {BLOCK}\ninherited 0\n")), "{stat}");
    assert!(stat.contains("own_extents 1\ninherited_extents 0\n"), "{stat}");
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

/// TASK-633.9: `cladefsctl format-bucket` makes a bucket the root of buckets of its own, number 1;
/// `add-bucket` gives each bucket added the next number, which the cells made in it carry in their
/// IDs' high bits, and records every bucket, with its details, in every bucket's root, which
/// `buckets` prints. Adding a bucket again keeps its number; a bucket already formatted is no
/// bucket to add (`EEXIST`), and a bucket not the root adds none (`EINVAL`).
#[test]
fn buckets_are_added_in_turn_and_recorded_in_every_root() {
    let dir = tempfile::tempdir().unwrap();
    let url = |name: &str| {
        std::fs::create_dir(dir.path().join(name)).unwrap();
        format!("file://{}", dir.path().join(name).display())
    };
    let (root, east, west, other) = (url("root"), url("east"), url("west"), url("other"));
    let cladefsctl = Cladefsctl::with_env(&[("CLADEFSD_BUCKET", &east), ("CLADEFSD_TOKEN", "1")]);
    let run = |args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        cladefsctl.run(&args)
    };
    let west_key = "33".repeat(32);
    let west_mk_id = extent_keys::kms::master::MasterKeys::parse(&west_key, "test")
        .unwrap()
        .newest()
        .id()
        .to_string();
    let root_details = ["--region", "home", "--master-key-id", "0123456789abcdef"];
    let formatted = run(&[&["format-bucket", root.as_str()][..], &root_details].concat());
    assert_eq!(formatted, Ok("1\n".to_owned()));
    let east_details =
        ["--region", "us-east-1", "--kms", "aws-kms://us-east-1?key=alias/cladefs-tenant-{tenant}"];
    let added = run(&[&["add-bucket", root.as_str(), east.as_str()][..], &east_details].concat());
    assert_eq!(added, Ok("2\n".to_owned()));
    let added = run(&[
        "add-bucket",
        &root,
        &west,
        "--region",
        "eu-west-1",
        "--endpoint",
        "https://e",
        "--master-key-id",
        &west_mk_id,
    ]);
    assert_eq!(added, Ok("3\n".to_owned()));
    assert_eq!(run(&["add-bucket", &root, &east]), Ok("2\n".to_owned()));
    run(&["format-bucket", &other, "--master-key-id", "fedcba9876543210"]).unwrap();
    let refused = run(&["add-bucket", &root, &other]).unwrap_err();
    assert!(refused.contains("the bucket is bucket 1 already"), "{refused}");
    assert!(refused.contains("EEXIST (errno 17)"), "{refused}");
    let refused = run(&["add-bucket", &root, "memory:///nowhere"]).unwrap_err();
    assert!(refused.contains("a memory bucket is one process's"), "{refused}");
    assert!(refused.contains("EINVAL (errno 22)"), "{refused}");
    let refused = run(&["add-bucket", &east, &url("more")]).unwrap_err();
    assert!(refused.contains("bucket 2 is not the root bucket"), "{refused}");
    assert!(refused.contains("EINVAL (errno 22)"), "{refused}");
    let expected = format!(
        "version 3\n\
         1 provider=file region=home url={root} master_key_id=0123456789abcdef\n\
         2 provider=file region=us-east-1 url={east} kms=aws-kms://us-east-1?key=alias/cladefs-tenant-{{tenant}}\n\
         3 provider=file region=eu-west-1 url={west} endpoint=https://e master_key_id={west_mk_id}\n"
    );
    for bucket in [&root, &east, &west] {
        assert_eq!(run(&["buckets", bucket]), Ok(expected.clone()), "{bucket}");
    }
    // Bucket commands still use their own synchronous entry point with a control socket set.
    let socket = dir.path().join("unused-control.sock");
    let with_socket = Cladefsctl::with_env(&[("CLADEFSD_GRPC", socket.to_str().unwrap())]);
    assert_eq!(with_socket.run(&[Path::new("buckets"), Path::new(&root)]), Ok(expected));
    // A cell imported into `west`, through a daemon whose bucket it is, carries bucket 3 in its
    // ID's high bits (`east` pins an external aws-kms URL, which boot enforcement refuses without
    // a matching KMS; `west` pins `west_mk_id`, satisfied by `CLADEFS_MASTER_KEY`). Use a small
    // 64 KiB raw image (`--fs raw`, aligned to 4 KiB / 16 KiB / 64 KiB host page sizes) so this
    // test runs on both Linux and macOS (hotbed review 301 finding 1763).
    {
        let image = dir.path().join("raw.img");
        std::fs::write(&image, vec![0x5Au8; 64 << 10]).unwrap();
        let host = dir.path().join("host");
        std::fs::create_dir(&host).unwrap();
        let daemon = Cladefsctl::through_daemon(
            &host,
            &[("CLADEFSD_BUCKET", &west), ("CLADEFS_MASTER_KEY", &west_key)],
        );
        let imported = daemon
            .run(&[
                Path::new("import"),
                Path::new("--fs"),
                Path::new("raw"),
                Path::new("67108864"),
                &image,
            ])
            .unwrap();
        let cell: cladefs::CellId = imported.trim().parse().unwrap();
        assert_eq!(cell.id >> 48, 3, "{cell}");
    }
}

/// `cladefsctl import` builds a base image into a `Kind::Disk` cell of the daemon's, the daemon
/// owning its host's cells (board 14305): its `BlockDevice` opens and reads back cleanly.
#[cfg(target_os = "linux")]
#[test]
fn images_imported_mount_and_read_back() {
    use cladefs::import::testing::{Entry, Kind, layer};
    let dir = tempfile::tempdir().unwrap();
    let daemon = common::daemon::Daemon::new(dir.path());
    let control = dir.path().join("control.sock");
    let cladefsctl = Cladefsctl::with_env(&[("CLADEFSD_GRPC", control.to_str().unwrap())]);
    let image = dir.path().join("layer.tar");
    std::fs::write(&image, layer(&[Entry::new("hello", Kind::File(b"hello\n"))]).unwrap()).unwrap();
    let imported = cladefsctl
        .run(&[
            Path::new("import"),
            Path::new("--fs"),
            Path::new("ext4"),
            Path::new("67108864"),
            &image,
        ])
        .unwrap();
    let cell: cladefs::CellId = imported.trim().parse().unwrap();
    let stat = cladefsctl.run(&[Path::new("stat"), Path::new(imported.trim())]).unwrap();
    // Board 15833 / 15907: `Kind::Disk` cells pad their `OpenCell` quota with CoW/B-tree headroom
    // via `disk_cell_capacity`, while the logical `BlockDevice` size stays exactly 64 MiB.
    let expected_cap = cladefs_core::memory::disk_cell_capacity(67108864);
    assert!(stat.contains(&format!("capacity {expected_cap}\n")), "{stat}");
    let base = daemon.cell_path(cell);
    let open = daemon.runtime.block_on(OpenCell::open(&base)).unwrap();
    let dev = cladefs::OpenCellDevice::new(std::sync::Arc::new(open), None).unwrap();
    let blocks =
        block_device::BlockDevice::open(storage_device::DeviceHolder::new(dev), Default::default())
            .unwrap();
    let size = blocks.size().unwrap();
    assert_eq!(size, 67108864);
    let scratch = tempfile::NamedTempFile::new().unwrap();
    scratch.as_file().set_len(size).unwrap();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    while off < size {
        let len = ((size - off) as usize).min(buf.len());
        blocks.read(off, &mut buf[..len]).unwrap();
        if buf[..len].iter().any(|&b| b != 0) {
            std::os::unix::fs::FileExt::write_all_at(scratch.as_file(), &buf[..len], off).unwrap();
        }
        off += len as u64;
    }
    let out = std::process::Command::new(common::debugfs())
        .args(["-R", "cat /hello"])
        .arg(scratch.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "debugfs cat /hello: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"hello\n");
}

/// Every command through the daemon: a cell imported, made a public base, grown, forked, synced
/// to object storage, its fork dropped locally, taken back placed after it, and deleted.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn commands_through_the_daemon() {
    use cladefs::import::testing::{Entry, Kind, layer};
    let dir = tempfile::tempdir().unwrap();
    let bucket = format!("file://{}/", dir.path().canonicalize().unwrap().join("bucket").display());
    let env = [("CLADEFSD_BUCKET", bucket.as_str()), ("CLADEFSD_TOKEN", "1")];
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &env);
    let image = dir.path().join("layer.tar");
    std::fs::write(&image, layer(&[Entry::new("hello", Kind::File(b"hello\n"))]).unwrap()).unwrap();
    let run = |args: &[&dyn AsRef<Path>]| {
        let args: Vec<&Path> = args.iter().map(|arg| arg.as_ref()).collect();
        cladefsctl.run(&args).unwrap()
    };

    let base_str = run(&[&"import", &"--fs", &"ext4", &"67108864", &image]).trim().to_owned();
    let base_id: cladefs::CellId = base_str.parse().unwrap();
    run(&[&"resize", &base_str.as_str(), &"134217728"]);
    run(&[&"public", &base_str.as_str()]);
    let fork_str = run(&[&"fork", &base_str.as_str()]).trim().to_owned();
    let fork_id: cladefs::CellId = fork_str.parse().unwrap();
    run(&[&"sync", &fork_str.as_str()]);
    run(&[&"drop", &fork_str.as_str()]);
    run(&[&"take", &"67108864", &fork_str.as_str(), &"2"]);
    run(&[&"place", &fork_str.as_str(), &"3"]);
    run(&[&"delete", &fork_str.as_str()]);
    let fork_dir = dir
        .path()
        .join("disk0/cells")
        .join(base32_id::Padded(fork_id.tenant).to_string())
        .join(base32_id::Padded(fork_id.id).to_string());
    assert!(!fork_dir.exists());

    // As the daemon left the base cell, which serves none of them now.
    drop(cladefsctl);
    let base_dir = dir
        .path()
        .join("disk0/cells")
        .join(base32_id::Padded(base_id.tenant).to_string())
        .join(base32_id::Padded(base_id.id).to_string());
    let base = std::sync::Arc::new(OpenCell::open(&base_dir).await.unwrap());
    // Board 15833 / 15907: resized `Kind::Disk` cell carries `disk_cell_capacity` quota headroom
    // while its persisted `BlockDevice` logical size equals the requested 128 MiB.
    assert_eq!(base.info().unwrap().capacity, cladefs_core::memory::disk_cell_capacity(134217728));
    assert!(base.is_public());
    let check_base = std::sync::Arc::clone(&base);
    let logical_size = tokio::task::spawn_blocking(move || {
        let dev = cladefs::OpenCellDevice::new(check_base, None).unwrap();
        let blocks = block_device::BlockDevice::open_read_only(
            storage_device::DeviceHolder::new(dev),
            Default::default(),
        )
        .unwrap();
        blocks.size().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(logical_size, 134217728);
}

/// cladefs TASK-111.4: `stats --json` prints the stats of one moment through the daemon: its build
/// and counters, and its VM process's, as its guest answered, with the guest's counters, histograms
/// and build; without `--json`, the same as lines of a path and a value. Without the daemon,
/// refused.
#[test]
fn stats_are_of_one_moment_of_the_daemon_and_its_vms() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let client = cladefs::CellClient::connect_new(dir.path().join("vms.sock"), 0, 1 << 24);
    let client = std::sync::Arc::new(client.unwrap());
    // Its guest answers each ask, off the thread the ask comes on.
    let answering = std::sync::Arc::downgrade(&client);
    client.on_stats_asked(move |ask| {
        let client = answering.clone();
        std::thread::spawn(move || {
            let guest = "seals 3\nseals_hist 0,2,1\ncommit abc\n";
            if let Some(client) = client.upgrade() {
                client.answer_stats(ask, Some(guest)).unwrap();
            }
        });
        true
    });
    let run = |args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        cladefsctl.run(&args).unwrap()
    };

    let json: serde_json::Value = serde_json::from_str(&run(&["stats", "--json"])).unwrap();
    assert_eq!(json["cladefsd"]["build"], cladefs::BUILD_COMMIT);
    assert_eq!(json["cladefsd"]["gauges"]["connections"], 1);
    assert!(json["taken_unix_ns"].as_u64() > Some(0), "{json}");
    let vm = &json["vms"][0];
    assert_eq!(vm["tenant"], "0");
    assert_eq!(vm["cell"], base32_id::Short(client.cell()).to_string());
    assert_eq!(vm["answered"], true);
    assert_eq!(vm["vmm"]["build"], cladefs::BUILD_COMMIT);
    assert_eq!(vm["vmm"]["counters"]["stage_ops"], 0);
    assert_eq!(vm["window"], serde_json::Value::Null);
    let guest = &vm["guest"];
    assert_eq!(guest["build"], "abc");
    assert_eq!(guest["counters"], serde_json::json!({ "seals": 3 }));
    assert_eq!(guest["histograms"], serde_json::json!({ "seals": [0, 2, 1] }));

    let lines = run(&["stats"]);
    let line = |at: &str| lines.lines().find_map(|line| line.strip_prefix(&format!("{at} ")));
    assert_eq!(line("vms.0.guest.counters.seals"), Some("3"), "{lines}");
    assert_eq!(line("vms.0.guest.histograms.seals.1"), Some("2"), "{lines}");
    assert_eq!(line("cladefsd.build"), Some(cladefs::BUILD_COMMIT), "{lines}");

    // board 8581: what the caller leaves out, as a host of many VMs needs.
    let json = |args: &[&str]| -> serde_json::Value { serde_json::from_str(&run(args)).unwrap() };
    let without = json(&["stats", "--json", "--leave-out", "histograms", "--wait", "5"]);
    assert_eq!(without["vms"][0]["guest"]["counters"], serde_json::json!({ "seals": 3 }));
    assert_eq!(without["vms"][0]["guest"]["histograms"], serde_json::json!({}));
    let without = json(&["stats", "--leave-out", "guests", "--json"]);
    assert_eq!(without["vms"][0]["guest"], serde_json::Value::Null);
    assert_eq!(without["vms"][0]["answered"], true);
    let without = json(&["stats", "--json", "--leave-out", "vms"]);
    assert_eq!(without["vms"], serde_json::json!([]));
    assert_eq!(without["cladefsd"]["gauges"]["connections"], 1);
    for wrong in [["stats", "--leave-out", "cells"], ["stats", "--wait", "0"]] {
        let wrong: Vec<&Path> = wrong.iter().map(Path::new).collect();
        assert!(cladefsctl.run(&wrong).is_err(), "{wrong:?} taken");
    }

    drop(client);
    let refused = Cladefsctl::local().run(&[Path::new("stats"), Path::new("--json")]);
    assert!(refused.unwrap_err().contains("--socket"));
}

/// What `child`, whose standard error is piped, writes there once sent SIGQUIT (TASK-44.13): its
/// threads' stacks, from their heading to the first line after it naming `waiting`, a function a
/// thread of it waits in. Its standard error is read to its end, so that its writes never fail.
#[cfg(target_os = "linux")]
fn stacks_on_sigquit(child: &mut std::process::Child, waiting: &str) -> String {
    use std::io::BufRead;
    use std::time::{Duration, Instant};
    const HEADING: &str = "cladefs: the threads' stacks, on SIGQUIT:";
    let stderr = child.stderr.take().expect("its standard error, piped");
    let (sent, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
            // Once the test has what it needs, nothing receives the rest.
            let _ = sent.send(line);
        }
    });
    // SAFETY: Signals a process this test started.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGQUIT) }, 0);
    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut printed, mut heading) = (String::new(), None);
    loop {
        let line = match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => line,
            Err(err) => panic!("no stack naming {waiting} ({err}); it wrote:\n{printed}"),
        };
        // cladefs: a record of the log, after its time and level (board 8567).
        // cladefs: eu-stack killed past its bound, which no waiting would see past (board 8567).
        assert!(!line.contains("killed: no stacks"), "{line}\n{printed}");
        if heading.is_none() && line.contains(HEADING) {
            heading = Some(printed.len());
        }
        printed += &line;
        printed.push('\n');
        if let Some(heading) = heading.filter(|_| line.contains(waiting)) {
            return printed.split_off(heading);
        }
    }
}

/// TASK-44.13: SIGQUIT has the daemon write its threads' stacks, naming where they wait: here, the
/// thread that waits for SIGTERM (and SIGINT and SIGHUP). It goes on running, and SIGTERM still
/// stops it, successfully. cladefs: board 8567: through its log, which, JSON, is a JSON object a
/// line all through them, as it was not, the dump written past the log.
#[cfg(target_os = "linux")]
#[test]
fn the_daemon_writes_its_stacks_on_sigquit() {
    let dir = tempfile::tempdir().unwrap();
    let json = [("CLADEFS_LOG_FORMAT", "json")];
    let (_, mut child) = daemon(dir.path(), &json, std::process::Stdio::piped());
    let stacks = stacks_on_sigquit(&mut child.0, "drain_on_signals");
    for line in stacks.lines() {
        let record: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("{err}: a line not JSON: {line}\n{stacks}"));
        assert_eq!(record["level"], "WARN", "{line}");
    }
    assert_eq!(child.0.try_wait().unwrap(), None, "SIGQUIT stopped the daemon:\n{stacks}");
    // SAFETY: Signals the daemon this test started.
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGTERM) }, 0);
    let status = child.0.wait().unwrap();
    assert!(status.success(), "{status}");
}

/// TASK-44.13: SIGQUIT has cladefsctl write its threads' stacks, naming where they wait, as an
/// import that hung needed (TASK-98): here, its call through a daemon that never answers. It goes
/// on waiting.
#[cfg(target_os = "linux")]
#[test]
fn cladefsctl_writes_its_stacks_on_sigquit() {
    use std::io::Read;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    // A control socket that takes connections and never answers them.
    let control = dir.path().join("control.sock");
    let listener = std::os::unix::net::UnixListener::bind(&control).unwrap();
    listener.set_nonblocking(true).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .arg("--socket")
        .arg(&control)
        .args(["stat", "0/1"])
        .env_remove("CLADEFS_CONFIG")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = KillOnDrop(child);
    // Connected, so past the first thing it does, handling SIGQUIT, which would end it before.
    let deadline = Instant::now() + Duration::from_secs(30);
    let _connection = loop {
        match listener.accept() {
            Ok((connection, _)) => break connection,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(status) = child.0.try_wait().unwrap() {
                    let mut said = String::new();
                    child.0.stderr.take().unwrap().read_to_string(&mut said).unwrap();
                    panic!("cladefsctl stopped before it connected, {status}: {said}");
                }
                assert!(Instant::now() < deadline, "cladefsctl never connected");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("accepting cladefsctl's connection: {err}"),
        }
    };
    let stacks = stacks_on_sigquit(&mut child.0, "through");
    assert_eq!(child.0.try_wait().unwrap(), None, "SIGQUIT stopped cladefsctl:\n{stacks}");
}

/// TASK-71: `cladefsctl grant` gives a tenant a VM socket of its own, given to the user and group
/// named, and prints its path: its VM processes open cells of that tenant alone. Granted again, it
/// prints it again. `revoke` takes it away: its VM process connected keeps its cell, and no other
/// connects; revoked again, there is no grant to revoke.
#[test]
fn tenants_are_granted_and_revoked() {
    use cladefs::{CellClient, Errno};
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    // SAFETY: Reads the process's own ids.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let (uid, gid) = (uid.to_string(), gid.to_string());
    let (uid, gid) = (Path::new(&uid), Path::new(&gid));
    let grant = [Path::new("grant"), Path::new("a"), uid, gid];
    let socket = dir.path().join("tenants/a.sock");
    assert_eq!(cladefsctl.run(&grant).unwrap(), format!("{}\n", socket.display()));
    assert_eq!(cladefsctl.run(&grant[..2]).unwrap(), format!("{}\n", socket.display()));
    let vm = CellClient::connect_new(&socket, 10, 1 << 24).unwrap();
    let refused = CellClient::connect_new(&socket, 11, 1 << 24);
    assert_eq!(refused.err().and_then(|err| err.errno()), Some(Errno::EACCES));

    let revoke = [Path::new("revoke"), Path::new("a")];
    assert_eq!(cladefsctl.run(&revoke).unwrap(), "");
    assert!(!socket.exists(), "the revoked tenant's socket stayed");
    assert!(CellClient::connect_new(&socket, 10, 1 << 24).is_err());
    assert_eq!(vm.info().unwrap().capacity, 1 << 24);
    drop(vm);
    let error = cladefsctl.run(&revoke).expect_err("revoked a tenant not granted");
    assert!(error.contains("revoking tenant a"), "{error}");
}

/// TASK-71: tenants' grants are the daemon's: without one, `grant` and `revoke` are refused,
/// saying so.
#[test]
fn grants_need_the_daemon() {
    let cladefsctl = Cladefsctl::local();
    for args in
        [[Path::new("grant"), Path::new("a")].as_slice(), &[Path::new("revoke"), Path::new("a")]]
    {
        let error = cladefsctl.run(args).expect_err("granted without a daemon");
        assert!(error.contains("tenants' grants are the extent daemon's"), "{error}");
    }
}

/// TASK-48: SIGTERM stops the daemon: it exits, successfully. cladefs: board 8567: and so do SIGINT
/// (Ctrl-C) and SIGHUP (its terminal closing), drained as SIGTERM drains it, where their default
/// action killed it, every cell crashed.
#[test]
fn the_daemon_stops_on_sigterm() {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let dir = tempfile::tempdir().unwrap();
        let mut cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
        let (_, child) = cladefsctl.daemon.as_mut().unwrap();
        // SAFETY: Signals the daemon this test started.
        assert_eq!(unsafe { libc::kill(child.0.id() as i32, signal) }, 0);
        let status = child.0.wait().unwrap();
        assert!(status.success(), "signal {signal}: {status}");
    }
}

/// board 11705, hotbed question 542, board 14305: without `CLADEFSD_GRPC`, every command on a cell
/// refuses, naming `CLADEFSD_GRPC`: imports and stats too, which ran offline before, the daemon
/// owning its host's cells.
#[test]
fn cell_commands_need_the_daemon() {
    let cladefsctl = Cladefsctl::local();
    for args in [
        ["create", "16777216"].as_slice(),
        &["take", "16777216", "0/1"],
        &["import", "67108864", "layer.tar"],
        &["import-memory", "memory.file"],
        &["stat", "0/1"],
        &["place", "0/1", "2"],
        &["sync", "0/1"],
        &["fork", "0/1"],
        &["version", "0/1"],
        &["versions", "0/1"],
        &["drop-versions", "0/1", "1"],
        &["share", "0/1", "1"],
        &["unshare", "0/1", "1"],
        &["fork-version", "0/1", "1"],
        &["delete", "0/1"],
        &["drop", "0/1"],
        &["resize", "0/1", "33554432"],
        &["public", "0/1"],
    ] {
        let paths: Vec<&Path> = args.iter().map(Path::new).collect();
        let error = cladefsctl.run(&paths).expect_err("ran a cell's command without the daemon");
        assert!(
            error.contains("the extent daemon's") && error.contains("--socket"),
            "{args:?}: {error}"
        );
    }
}

/// Commands with more arguments than they take are refused, with the usage.
#[test]
fn commands_with_more_arguments_print_the_usage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let cladefsctl = Cladefsctl::with_env(&[]);
    let image = dir.path().join("layer.tar");
    for args in [
        ["take", "67108864", "0/1f", "2", "3"].as_slice(),
        ["import", "67108864", "layer.tar", "ref", "more"].as_slice(),
    ] {
        let mut all: Vec<&Path> = vec![Path::new(args[0])];
        all.extend(args[1..].iter().map(|arg| match *arg {
            "layer.tar" => image.as_path(),
            arg => Path::new(arg),
        }));
        let error = cladefsctl.run(&all).expect_err("ran with more arguments");
        assert!(error.contains("usage"), "{error}");
        assert!(!path.exists());
    }
}

/// TASK-111.7: `cladefsctl --version` prints the commit it was built of, the library's.
#[test]
fn the_version_is_the_build_commit() {
    let printed = Cladefsctl::with_env(&[]).run(&[Path::new("--version")]).unwrap();
    assert_eq!(printed, format!("cladefsctl {}\n", cladefs::BUILD_COMMIT));
}

/// board 8585: `cells` lists the cells VM processes have open, each with what StatCell says of it,
/// and `counters` the daemon's counters, its bucket's with them; as lines of a path and a value, or
/// with `--json` as one JSON object.
#[test]
fn cells_and_counters_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let run = |args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        cladefsctl.run(&args).unwrap()
    };
    assert_eq!(run(&["cells"]), "");
    let vm = cladefs::CellClient::connect_new(dir.path().join("vms.sock"), 0, 1 << 24).unwrap();
    let cell_b32 = base32_id::Short(vm.cell()).to_string();

    let lines = run(&["cells"]);
    let line = |at: &str| lines.lines().find_map(|line| line.strip_prefix(&format!("{at} ")));
    assert_eq!(line("cells.0.tenant"), Some("0"), "{lines}");
    assert_eq!(line("cells.0.cell"), Some(cell_b32.as_str()), "{lines}");
    assert_eq!(line("cells.0.disk_id"), Some("disk-0"), "{lines}");
    assert_eq!(line("cells.0.stat.cell"), Some(cell_b32.as_str()), "{lines}");
    assert_eq!(line("cells.0.stat.open"), Some("true"), "{lines}");
    assert_eq!(line("cells.0.stat.capacity"), Some("16777216"), "{lines}");
    assert_eq!(line("cells.0.stat.fsync"), Some("FSYNC_LEVEL_ORDERED"), "{lines}");
    assert_eq!(line("cells.1.cell"), None, "{lines}");
    let json: serde_json::Value = serde_json::from_str(&run(&["cells", "--json"])).unwrap();
    assert_eq!(json["cells"][0]["cell"], cell_b32);
    assert_eq!(json["cells"][0]["disk_id"], "disk-0");
    assert_eq!(json["cells"][0]["stat"]["tenant"], "0");

    let lines = run(&["counters"]);
    let line = |at: &str| lines.lines().find_map(|line| line.strip_prefix(&format!("{at} ")));
    // No guest mapped or faulted.
    assert_eq!(line("maps"), Some("0"), "{lines}");
    assert_eq!(line("faults"), Some("0"), "{lines}");
    let json: serde_json::Value = serde_json::from_str(&run(&["counters", "--json"])).unwrap();
    assert_eq!(json["maps"], 0);
    assert!(json["object_storage"]["requests"]["create"].is_u64(), "{json}");
    drop(vm);
}

/// hotbed question 547: `cladefsctl disks` and `cladefsctl set-disk` inspect and update per-disk
/// caps and placement governance at runtime through the control API.
#[test]
fn disks_and_set_disk_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let run = |args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        cladefsctl.run(&args)
    };
    let json: serde_json::Value =
        serde_json::from_str(&run(&["disks", "--json"]).unwrap()).unwrap();
    assert_eq!(json["disks"][0]["id"], "disk-0");
    assert_eq!(json["disks"][0]["placement"], "read_write");
    assert_eq!(json["disks"][0]["health"], "online");

    let updated = run(&["set-disk", "disk-0", "--cap", "512MiB", "--placement", "drain"]).unwrap();
    assert!(updated.contains("id disk-0"), "{updated}");
    assert!(updated.contains("placement drain"), "{updated}");
    assert!(updated.contains(&format!("cap_bytes {}", 512u64 << 20)), "{updated}");

    let cleared =
        run(&["set-disk", "disk-0", "--cap", "none", "--placement", "read_write"]).unwrap();
    assert!(cleared.contains("placement read_write"), "{cleared}");
    assert!(cleared.contains("cap_bytes null"), "{cleared}");
}

/// board 8585: the memory's and the disks' calls through cladefsctl, of a tenant granted and of
/// every tenant: what each answers printed, nothing for those answering nothing, and a refusal
/// said with its errno.
#[test]
fn memory_and_disks_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let run = |args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        cladefsctl.run(&args)
    };
    run(&["grant", "a"]).unwrap();
    let vm = cladefs::CellClient::connect_new(dir.path().join("tenants/a.sock"), 10, 1 << 24);
    let vm = vm.unwrap();

    for args in [
        ["memory-limit", "--tenant", "a", "16777216"].as_slice(),
        &["memory-limit", "--tenant", "a", "none"],
        &["memory-limit", "1073741824"],
        &["memory-limit", "none"],
        &["memory-weight", "a", "3"],
        &["in-flight", "--tenant", "a", "134217728"],
        &["in-flight", "default"],
        &["disk-limit", "--tenant", "a", "1073741824"],
        &["disk-limit", "none"],
        &["disk-weight", "a", "2"],
    ] {
        assert_eq!(run(args), Ok(String::new()), "{args:?}");
    }
    let disk = run(&["tenant-disk", "--tenant", "a"]).unwrap();
    assert!(disk.contains("limit_bytes 1073741824\n"), "{disk}");
    assert!(disk.starts_with("bytes "), "{disk}");
    let json: serde_json::Value =
        serde_json::from_str(&run(&["tenant-disk", "--json"]).unwrap()).unwrap();
    assert_eq!(json["limit_bytes"], serde_json::Value::Null, "{json}");
    let shrunk = run(&["shrink-memory", "--tenant", "a", "0"]).unwrap();
    assert!(shrunk.strip_prefix("bytes ").is_some_and(|bytes| bytes.trim().parse::<u64>().is_ok()));

    // Under a slab (1 MiB), and of a tenant no daemon has.
    let refused = run(&["memory-limit", "4096"]).unwrap_err();
    assert!(refused.contains("limiting the memory of every tenant"), "{refused}");
    assert!(refused.contains("EINVAL"), "{refused}");
    let refused = run(&["tenant-disk", "--tenant", "b"]).unwrap_err();
    assert!(refused.contains("counting the disk of tenant b"), "{refused}");
    assert!(refused.contains("ENOENT"), "{refused}");
    for wrong in [
        ["memory-limit", "--tenant", "a"].as_slice(),
        &["memory-weight", "a", "heavy"],
        &["in-flight", "none"],
        &["tenant-disk", "--tenant"],
    ] {
        assert!(run(wrong).is_err(), "{wrong:?} taken");
    }
    drop(vm);
}

/// board 8585: `set-peers`, `migrate-ephemeral` and `hand-over-ephemeral` reach the daemon's calls,
/// which say what they refuse: no peers, a cell no migration's, a migration of none; board 8577:
/// `abort-ephemeral-migration` too.
#[test]
fn peers_and_migrations_through_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let address = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let cache = dir.path().join("cache");
    let ephemeral_dir = dir.path().join("ephemeral");
    let env = [
        ("CLADEFSD_PEER_ADDRESS", address.as_str()),
        ("CLADEFSD_PART_CACHE", cache.to_str().unwrap()),
        ("CLADEFSD_EPHEMERAL", ephemeral_dir.to_str().unwrap()),
    ];
    let cladefsctl = Cladefsctl::through_daemon(dir.path(), &env);
    let run = |args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        cladefsctl.run(&args)
    };
    assert_eq!(run(&["set-peers", &address, "127.0.0.1:1"]), Ok(String::new()));
    assert_eq!(run(&["set-peers"]), Ok(String::new()));
    let refused = run(&["set-peers", "nowhere"]).unwrap_err();
    assert!(refused.contains("setting the daemon's peers"), "{refused}");
    assert!(refused.contains("EINVAL"), "{refused}");

    let cell = run(&["create", "16777216"]).unwrap().trim().to_owned();
    let refused = run(&["migrate-ephemeral", &cell, "127.0.0.1:1"]).unwrap_err();
    assert!(refused.contains(&format!("migrating cell {cell}")), "{refused}");
    assert!(refused.contains("ENOTSUP"), "{refused}");
    let refused = run(&["hand-over-ephemeral", &cell]).unwrap_err();
    assert!(refused.contains(&format!("handing cell {cell} over")), "{refused}");
    assert!(refused.contains("ENOTSUP"), "{refused}");
    let refused = run(&["abort-ephemeral-migration", &cell]).unwrap_err();
    let aborting = format!("aborting the migration of cell {cell}");
    assert!(refused.contains(&aborting), "{refused}");
    // Peer migration RPCs serve ephemeral cells only (board 14467): bucket-backed cells are
    // refused with ENOTSUP.
    assert!(refused.contains("ENOTSUP"), "{refused}");

    // board 14975: ephemeral promotion commands refuse bucket-backed cells and promote a real
    // ephemeral fork into the bucket.
    let refused = run(&["prepare-promote-ephemeral", &cell]).unwrap_err();
    assert!(
        refused.contains(&format!("preparing promotion of ephemeral cell {cell}")),
        "{refused}"
    );
    assert!(refused.contains("ENOTSUP"), "{refused}");
    let refused = run(&["promote-ephemeral", &cell]).unwrap_err();
    assert!(refused.contains(&format!("promoting ephemeral cell {cell} into bucket")), "{refused}");
    assert!(refused.contains("ENOTSUP"), "{refused}");
    let refused = run(&["abort-promote-ephemeral", &cell]).unwrap_err();
    assert!(refused.contains(&format!("aborting promotion of ephemeral cell {cell}")), "{refused}");
    assert!(refused.contains("ENOENT"), "{refused}");

    let version = run(&["version", &cell]).unwrap().trim().to_owned();
    let ephemeral =
        run(&["fork-version", "--ephemeral", &cell, &version]).unwrap().trim().to_owned();
    let prepared = run(&["prepare-promote-ephemeral", &ephemeral]).unwrap().trim().to_owned();
    assert_eq!(prepared, ephemeral);
    assert_eq!(run(&["abort-promote-ephemeral", &ephemeral]), Ok(String::new()));
    let promoted = run(&["promote-ephemeral", &ephemeral]).unwrap();
    assert!(promoted.starts_with(&format!("{ephemeral} segments=")), "{promoted}");
    let version_after = run(&["version", &ephemeral]).unwrap().trim().to_owned();
    assert!(!version_after.is_empty());
}

/// board 8585: `--timeout`, or CLADEFSCTL_TIMEOUT, bounds a call the daemon holds, here a GetStats
/// waiting for a guest that never answers: it fails in about the time given, `ETIMEDOUT`, saying
/// the daemon may still complete it.
#[test]
fn calls_end_at_their_timeouts() {
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let mut cladefsctl = Cladefsctl::through_daemon(dir.path(), &[]);
    let vm = cladefs::CellClient::connect_new(dir.path().join("vms.sock"), 0, 1 << 24).unwrap();
    // Its guest asked, and never answering.
    vm.on_stats_asked(|_| true);
    let timed = |cladefsctl: &Cladefsctl, args: &[&str]| {
        let args: Vec<&Path> = args.iter().map(Path::new).collect();
        let start = Instant::now();
        let refused = cladefsctl.run(&args).unwrap_err();
        (refused, start.elapsed())
    };
    let (refused, took) = timed(&cladefsctl, &["--timeout", "1", "stats", "--wait", "30"]);
    assert!(refused.contains("ETIMEDOUT"), "{refused}");
    assert!(
        refused.contains("no answer within 1s: the extent daemon may still complete"),
        "{refused}"
    );
    assert!(took >= Duration::from_secs(1) && took < Duration::from_secs(10), "{took:?}");

    let mut timeout_cfg = cladefs::config::Config::default();
    timeout_cfg.ctl.timeout_secs = Some(1);
    let timeout_cfg_path = common::write_config(&dir.path().join("ctl-timeout.toml"), &timeout_cfg);
    cladefsctl.env.push(("CLADEFS_CONFIG", timeout_cfg_path.display().to_string()));
    let (refused, took) = timed(&cladefsctl, &["stats", "--wait", "30"]);
    assert!(refused.contains("ETIMEDOUT"), "{refused}");
    assert!(took >= Duration::from_secs(1) && took < Duration::from_secs(10), "{took:?}");
    // A wait under a millisecond is one, not the daemon's default, 2 s, past the timeout
    // (hotbed review 67).
    let args: Vec<&Path> = ["stats", "--json", "--wait", "0.0005"].iter().map(Path::new).collect();
    let json: serde_json::Value = serde_json::from_str(&cladefsctl.run(&args).unwrap()).unwrap();
    assert_eq!(json["vms"][0]["answered"], false, "{json}");
    // A timeout that is none.
    let (refused, _) = timed(&cladefsctl, &["--timeout", "soon", "stats"]);
    assert!(refused.contains("--timeout must be a positive number of seconds"), "{refused}");
    drop(vm);
}

/// board 8585: the control API's calls cladefsctl makes are the daemon's: without one, refused,
/// saying so.
#[test]
fn calls_of_the_daemon_need_it() {
    let cladefsctl = Cladefsctl::local();
    for args in [
        ["cells"].as_slice(),
        &["disks"],
        &["set-disk", "disk-0", "--placement", "drain"],
        &["counters", "--json"],
        &["set-peers", "a:1"],
        &["migrate-ephemeral", "0/1", "a:1"],
        &["hand-over-ephemeral", "0/1"],
        &["wait-ephemeral-hand-over", "0/1"],
        &["abort-ephemeral-migration", "0/1"],
        &["prepare-promote-ephemeral", "0/1"],
        &["promote-ephemeral", "0/1"],
        &["abort-promote-ephemeral", "0/1"],
        &["memory-limit", "none"],
        &["memory-weight", "a", "1"],
        &["in-flight", "default"],
        &["shrink-memory", "0"],
        &["disk-limit", "none"],
        &["disk-weight", "a", "1"],
        &["tenant-disk"],
    ] {
        let paths: Vec<&Path> = args.iter().map(Path::new).collect();
        let error = cladefsctl.run(&paths).expect_err("called without a daemon");
        assert!(
            error.contains("the extent daemon's: pass --socket PATH or --config PATH"),
            "{error}"
        );
    }
}

/// TASK-45, board 15645: the daemon refuses to start without the bucket and its placement token
/// in its TOML config, saying why.
#[test]
fn the_daemon_needs_a_bucket_and_a_token() {
    let dir = tempfile::tempdir().unwrap();
    let start = |name: &str, cfg: &cladefs::config::Config| {
        let config_path = common::write_config(&dir.path().join(name), cfg);
        let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
        command.args(["--config", config_path.to_str().unwrap()]);
        for var in ["CLADEFSD_BUCKET", "CLADEFSD_TOKEN", "CLADEFS_CONFIG"] {
            command.env_remove(var);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success(), "the daemon started");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let mut cfg = common::test_daemon_config(&dir.path().join("vms.sock"), dir.path(), "", 1);
    cfg.bucket.url = None;
    let error = start("no-bucket.toml", &cfg);
    assert!(error.contains("bucket.url"), "{error}");

    cfg.bucket.url = Some("memory:///cells".to_owned());
    cfg.daemon.token = None;
    let error = start("no-token.toml", &cfg);
    assert!(error.contains("daemon.token"), "{error}");

    cfg.daemon.token = Some(0);
    let error = start("zero-token.toml", &cfg);
    assert!(error.contains("daemon.token"), "{error}");
    assert!(!dir.path().join("vms.sock").exists(), "it listened");
}

/// The standard error of a daemon that refused to start in `dir`, a host as tests have it
/// ([`HOST`]), with `env`, and `limit` open files at most if given: it exits, failing, having bound
/// no socket.
fn refused_to_start(dir: &Path, env: &[(&str, &str)], limit: Option<u64>) -> String {
    use std::os::unix::process::CommandExt as _;
    let (cfg, extra_env) = build_daemon_config(dir, dir, env);
    let config_path = common::write_config(&dir.join("refused.toml"), &cfg);
    let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
    command.args(["--config", config_path.to_str().unwrap()]).envs(extra_env);
    if let Some(limit) = limit {
        // SAFETY: Between fork and exec, a system call alone, async-signal-safe.
        unsafe {
            command.pre_exec(move || {
                let limit = libc::rlimit { rlim_cur: limit, rlim_max: limit };
                match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
    }
    let child = command.stderr(std::process::Stdio::piped()).spawn().unwrap();
    let mut child = KillOnDrop(child);
    // One that started serves until killed: a deadline, not a hang (killed as this drops).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "the daemon started, and served");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(!status.success(), "the daemon started");
    assert!(!dir.join("vms.sock").exists(), "it listened");
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.0.stderr.take().unwrap(), &mut stderr).unwrap();
    stderr
}

/// board 8595, board 15645: a disk entry in `[[disks]]` that is a file (not a directory) stops the
/// daemon at its start, naming it.
#[test]
fn the_daemon_refuses_roots_it_cannot_resolve() {
    let dir = tempfile::tempdir().unwrap();
    let (root, file) = (dir.path().join("root"), dir.path().join("file"));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(&file, b"").unwrap();
    let under = file.join("disk");
    for bad in [&file, &under] {
        let roots = std::env::join_paths([&root, bad]).unwrap();
        let error =
            refused_to_start(dir.path(), &[("CLADEFSD_ROOTS", roots.to_str().unwrap())], None);
        assert!(error.contains(&bad.display().to_string()), "{error}");
    }
}

/// board 8595, board 15645: a part cache the daemon can't use stops it at its start: one on a
/// filesystem that can't bypass the page cache (`direct::bypass`), a disk already locked by
/// another daemon, or a regular file blocking `<disk>/part-cache`.
#[test]
fn the_daemon_refuses_a_part_cache_it_cannot_use() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second, third) =
        (dir.path().join("first"), dir.path().join("second"), dir.path().join("third"));
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    std::fs::create_dir(&third).unwrap();

    let bypass = [("CLADEFSD_PART_CACHE", "1"), ("FAILPOINTS", "direct::bypass=return")];
    let error = refused_to_start(&second, &bypass, None);
    assert!(error.contains("part cache"), "{error}");

    let (_control, _running) =
        daemon(&first, &[("CLADEFSD_PART_CACHE", "1")], std::process::Stdio::inherit());
    let shared_disk = first.join("disk0");
    let error = refused_to_start(
        &second,
        &[("CLADEFSD_ROOTS", shared_disk.to_str().unwrap()), ("CLADEFSD_PART_CACHE", "1")],
        None,
    );
    assert!(error.contains(&shared_disk.display().to_string()), "{error}");

    // Regular file at `<disk>/part-cache` blocks creating the part-cache directory.
    std::fs::write(third.join("part-cache"), b"").unwrap();
    let error = refused_to_start(&third, &[("CLADEFSD_PART_CACHE", "1")], None);
    assert!(error.contains("part-cache"), "{error}");
}

/// board 14217: a limit of open files under the daemon's floor is a warning, its doctor's, naming
/// RLIMIT_NOFILE, the floor and the cells it leaves room for, and the daemon starts and serves
/// (the user, 2026-11-26). It refused to start before (board 8595).
#[test]
fn the_daemon_warns_of_too_few_open_files() {
    use std::os::unix::process::CommandExt as _;
    let dir = tempfile::tempdir().unwrap();
    let floor = cladefs::cladefsd::open_files_floor();
    let disk = dir.path().join("disk0");
    std::fs::create_dir_all(&disk).unwrap();
    let control = dir.path().join("control.sock");
    let (cfg, _) = build_daemon_config(dir.path(), &disk, &[]);
    let config_path = common::write_config(&dir.path().join("cladefs.toml"), &cfg);
    let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
    command.args(["--config", config_path.to_str().unwrap()]);
    let limit = floor - 1;
    // SAFETY: Between fork and exec, a system call alone, async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            let limit = libc::rlimit { rlim_cur: limit, rlim_max: limit };
            match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let mut daemon = KillOnDrop(command.stderr(std::process::Stdio::piped()).spawn().unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(&control).is_err() {
        assert!(daemon.0.try_wait().unwrap().is_none(), "the daemon exited");
        assert!(std::time::Instant::now() < deadline, "the daemon never served");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut daemon.0.stderr.take().unwrap(), &mut stderr).unwrap();
    // Its own 1024, and each cell's files.
    let floor_cells = cladefs::cladefsd::FLOOR_CELLS;
    let cells = (limit - 1024) / ((floor - 1024) / floor_cells);
    let warned = format!(
        "cladefsd: doctor: open files: RLIMIT_NOFILE is {limit}, under the {floor} for \
         {floor_cells} cells' files at their most: the daemon serves room for {cells}"
    );
    assert!(stderr.contains(&warned), "{stderr}");
}

/// Board 15645: `cladefsctl format-bucket` auto-pins the configured KMS URL or master key ID in
/// the bucket registry, and `cladefsd` enforces the home bucket's pinned KMS at boot (refusing
/// mismatches or missing keys).
#[test]
fn home_bucket_kms_pinning_and_mismatch_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let bucket_kms = dir.path().join("bucket-kms");
    let bucket_mk = dir.path().join("bucket-mk");
    let kms_a_dir = dir.path().join("kms-a");
    let kms_b_dir = dir.path().join("kms-b");
    for d in [&bucket_kms, &bucket_mk, &kms_a_dir, &kms_b_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let kms_a_url = format!("local://{}", kms_a_dir.display());
    let kms_b_url = format!("local://{}", kms_b_dir.display());
    let bucket_kms_url = format!("file://{}", bucket_kms.display());
    let bucket_mk_url = format!("file://{}", bucket_mk.display());

    // 1. Format bucket_kms with --config holding [kms].url = kms_a_url -> auto-pins kms=kms_a_url.
    let mut fmt_cfg = cladefs::config::Config::default();
    fmt_cfg.kms.url = Some(kms_a_url.clone());
    let fmt_cfg_path = common::write_config(&dir.path().join("fmt-kms.toml"), &fmt_cfg);
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args(["--config", fmt_cfg_path.to_str().unwrap(), "format-bucket", &bucket_kms_url])
        .env_remove("CLADEFS_MASTER_KEY")
        .env_remove("CLADEFS_KMS")
        .output()
        .unwrap();
    assert!(out.status.success(), "format-bucket failed: {}", String::from_utf8_lossy(&out.stderr));
    let listed =
        Cladefsctl::with_env(&[]).run(&[Path::new("buckets"), Path::new(&bucket_kms_url)]).unwrap();
    assert!(listed.contains(&format!("kms={kms_a_url}")), "expected auto-pinned kms: {listed}");

    // Booting cladefsd with mismatched KMS URL must fail before serving.
    let bad_dir = dir.path().join("bad-kms");
    std::fs::create_dir(&bad_dir).unwrap();
    let err = refused_to_start(
        &bad_dir,
        &[("CLADEFSD_BUCKET", &bucket_kms_url), ("CLADEFS_KMS", &kms_b_url)],
        None,
    );
    assert!(
        err.contains("pins KMS") && err.contains("but host configured"),
        "expected KMS mismatch refusal: {err}"
    );

    // Booting cladefsd with matching KMS URL succeeds.
    let good_dir = dir.path().join("good-kms");
    std::fs::create_dir(&good_dir).unwrap();
    let (_ctl, _running) = daemon(
        &good_dir,
        &[("CLADEFSD_BUCKET", &bucket_kms_url), ("CLADEFS_KMS", &kms_a_url)],
        std::process::Stdio::inherit(),
    );

    // 2. Format bucket_mk with CLADEFS_MASTER_KEY -> auto-pins master_key_id.
    let key_a = "11".repeat(32);
    let key_b = "22".repeat(32);
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args(["format-bucket", &bucket_mk_url])
        .env("CLADEFS_MASTER_KEY", &key_a)
        .env_remove("CLADEFS_CONFIG")
        .env_remove("CLADEFS_KMS")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "format-bucket mk failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed =
        Cladefsctl::with_env(&[]).run(&[Path::new("buckets"), Path::new(&bucket_mk_url)]).unwrap();
    assert!(listed.contains("master_key_id="), "expected auto-pinned master_key_id: {listed}");

    // Booting cladefsd with wrong CLADEFS_MASTER_KEY must fail.
    let bad_mk_dir = dir.path().join("bad-mk");
    std::fs::create_dir(&bad_mk_dir).unwrap();
    let err = refused_to_start(
        &bad_mk_dir,
        &[("CLADEFSD_BUCKET", &bucket_mk_url), ("CLADEFS_MASTER_KEY", &key_b)],
        None,
    );
    assert!(
        err.contains("pins master key") && err.contains("which this host has not"),
        "expected master_key_id mismatch refusal: {err}"
    );

    // Booting cladefsd with matching CLADEFS_MASTER_KEY succeeds.
    let good_mk_dir = dir.path().join("good-mk");
    std::fs::create_dir(&good_mk_dir).unwrap();
    let (_ctl2, _running2) = daemon(
        &good_mk_dir,
        &[("CLADEFSD_BUCKET", &bucket_mk_url), ("CLADEFS_MASTER_KEY", &key_a)],
        std::process::Stdio::inherit(),
    );
}

/// Hotbed review #424 regressions:
/// - #2638: `format-bucket` refuses to create an unpinned root when no KMS/master key is given.
/// - #2639: `format-bucket` refuses host-local `ca=`/`keys=` on `--kms` and strips them when
///   auto-pinning from `[kms].url`.
/// - #2637: `add-bucket` auto-pins `[buckets.<N>].CLADEFS_KMS` for the new member instead of the
///   host default `[kms].url`.
/// - #2634: `cladefsd` boot refuses a formatted bucket whose `buckets` registry is missing.
/// - #2632: standalone `cladefsctl shred-tenant` respects TOML `[kms].url` on an unpinned bucket.
#[test]
fn review_424_kms_pinning_registry_and_standalone_shred() {
    let dir = tempfile::tempdir().unwrap();
    let mk_dir = |name: &str| {
        let p = dir.path().join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    };
    let unpinned_bucket = mk_dir("unpinned");
    let root_bucket = mk_dir("root");
    let member_bucket = mk_dir("member");
    let stripped_bucket = mk_dir("stripped");
    let broken_bucket = mk_dir("broken");
    let host_kms = mk_dir("host-kms");
    let member_kms = mk_dir("member-kms");
    let override_keys = dir.path().join("override-keys.txt");
    std::fs::write(&override_keys, "").unwrap();

    let file_url = |p: &Path| format!("file://{}", p.display());
    let host_kms_url = format!("local://{}", host_kms.display());
    let member_kms_url = format!("local://{}", member_kms.display());

    // #2638: format-bucket with no KMS pin and no configured KMS must fail hard.
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args(["format-bucket", &file_url(&unpinned_bucket)])
        .env_remove("CLADEFS_CONFIG")
        .env_remove("CLADEFS_KMS")
        .env_remove("CLADEFS_MASTER_KEY")
        .env_remove("CLADEFS_MASTER_KEY_FILE")
        .output()
        .unwrap();
    assert!(!out.status.success(), "unpinned format-bucket must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no KMS pin configured"), "{stderr}");

    // #2639 / #2661: explicit --kms with host-local ca=/keys= (including percent-encoded) is refused.
    for bad_kms in [
        "openbaos://vault.internal:8200/transit?key=t-{tenant}&ca=/etc/cladefs/ca.pem",
        "openbaos://vault.internal:8200/transit?key=t-{tenant}&%63a=/etc/cladefs/ca.pem",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
            .args(["format-bucket", &file_url(&stripped_bucket), "--kms", bad_kms])
            .env_remove("CLADEFS_CONFIG")
            .env_remove("CLADEFS_KMS")
            .env_remove("CLADEFS_MASTER_KEY")
            .output()
            .unwrap();
        assert!(!out.status.success(), "explicit --kms {bad_kms} must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("host-local file options"), "{stderr}");
    }

    // #2662 / #2684: unusable KMS URL or non-canonical master key ID (including a 64-hex raw key)
    // is refused before writing registry metadata.
    let raw_64_hex = "ab".repeat(32);
    for (flag, bad_val) in [
        ("--kms", "aws-kms://us-east-1"),
        ("--master-key-id", "mk1"),
        ("--master-key-id", raw_64_hex.as_str()),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
            .args(["format-bucket", &file_url(&stripped_bucket), flag, bad_val])
            .env_remove("CLADEFS_CONFIG")
            .env_remove("CLADEFS_KMS")
            .env_remove("CLADEFS_MASTER_KEY")
            .output()
            .unwrap();
        assert!(!out.status.success(), "format-bucket {flag} {bad_val} must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(&raw_64_hex),
            "rejected --master-key-id must never echo a raw master key to stderr: {stderr}"
        );
    }

    // #2639 / #2660 / #2661: auto-pinning from [kms].url strips host-local keys=/ca= (including
    // percent-encoded) on external KMS schemes while keeping non-local params verbatim.
    let portable_bao = "openbaos://vault.internal:8200/transit?key=cladefs-tenant-{tenant}";
    let mut strip_cfg = cladefs::config::Config::default();
    strip_cfg.kms.url =
        Some(format!("{portable_bao}&%63a=/etc/cladefs/ca.pem&keys={}", override_keys.display()));
    let strip_cfg_path = common::write_config(&dir.path().join("strip.toml"), &strip_cfg);
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args([
            "--config",
            strip_cfg_path.to_str().unwrap(),
            "format-bucket",
            &file_url(&stripped_bucket),
        ])
        .env_remove("CLADEFS_KMS")
        .env_remove("CLADEFS_MASTER_KEY")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "auto-pin strip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = Cladefsctl::with_env(&[])
        .run(&[Path::new("buckets"), Path::new(&file_url(&stripped_bucket))])
        .unwrap();
    assert!(listed.contains(&format!("kms={portable_bao}")), "{listed}");
    assert!(!listed.contains("keys=") && !listed.contains("ca="), "host-local leaked: {listed}");

    // #2637: add-bucket uses [buckets.2].CLADEFS_KMS rather than host default [kms].url.
    let mut multi_cfg = cladefs::config::Config::default();
    multi_cfg.kms.url = Some(host_kms_url.clone());
    multi_cfg.buckets.insert(
        2,
        cladefs::config::BucketOverrideConfig {
            env: [("CLADEFS_KMS".to_owned(), member_kms_url.clone())].into_iter().collect(),
        },
    );
    let multi_cfg_path = common::write_config(&dir.path().join("multi.toml"), &multi_cfg);
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args([
            "--config",
            multi_cfg_path.to_str().unwrap(),
            "add-bucket",
            &file_url(&root_bucket),
            &file_url(&member_bucket),
        ])
        .env_remove("CLADEFS_KMS")
        .env_remove("CLADEFS_MASTER_KEY")
        .output()
        .unwrap();
    assert!(out.status.success(), "add-bucket failed: {}", String::from_utf8_lossy(&out.stderr));
    let listed = Cladefsctl::with_env(&[])
        .run(&[Path::new("buckets"), Path::new(&file_url(&root_bucket))])
        .unwrap();
    assert!(
        listed.contains(&format!(
            "1 provider=file url={} kms={host_kms_url}",
            file_url(&root_bucket)
        )) && listed.contains(&format!(
            "2 provider=file url={} kms={member_kms_url}",
            file_url(&member_bucket)
        )),
        "expected root pinned to host_kms and member pinned to member_kms: {listed}"
    );

    // #2654: adding another member from a host with CLADEFS_MASTER_KEY must NOT corrupt the
    // existing root's `kms=` pin by also merging `master_key_id=` onto bucket 1.
    let member3_bucket = mk_dir("member3");
    let master_hex = "44".repeat(32);
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args(["add-bucket", &file_url(&root_bucket), &file_url(&member3_bucket)])
        .env_remove("CLADEFS_CONFIG")
        .env_remove("CLADEFS_KMS")
        .env("CLADEFS_MASTER_KEY", &master_hex)
        .output()
        .unwrap();
    assert!(out.status.success(), "add-bucket 3 failed: {}", String::from_utf8_lossy(&out.stderr));
    let listed = Cladefsctl::with_env(&[])
        .run(&[Path::new("buckets"), Path::new(&file_url(&root_bucket))])
        .unwrap();
    let root_line = listed.lines().find(|l| l.starts_with("1 ")).unwrap();
    assert!(
        root_line.contains(&format!("kms={host_kms_url}")) && !root_line.contains("master_key_id="),
        "root entry must preserve single kms pin without adding master_key_id: {root_line}"
    );

    // #2634 & #2655: formatted bucket whose `buckets` registry is missing fails hard at daemon
    // boot AND retrying `format-bucket` without a KMS pin still refuses to publish an unpinned root.
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args(["format-bucket", &file_url(&broken_bucket), "--kms", &host_kms_url])
        .env_remove("CLADEFS_CONFIG")
        .env_remove("CLADEFS_KMS")
        .env_remove("CLADEFS_MASTER_KEY")
        .output()
        .unwrap();
    assert!(out.status.success(), "format broken failed: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::remove_file(broken_bucket.join("buckets")).unwrap();
    let retry_unpinned = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args(["format-bucket", &file_url(&broken_bucket)])
        .env_remove("CLADEFS_CONFIG")
        .env_remove("CLADEFS_KMS")
        .env_remove("CLADEFS_MASTER_KEY")
        .env_remove("CLADEFS_MASTER_KEY_FILE")
        .output()
        .unwrap();
    assert!(!retry_unpinned.status.success(), "interrupted format retry without KMS pin must fail");
    let broken_host = mk_dir("broken-host");
    let err = refused_to_start(
        &broken_host,
        &[("CLADEFSD_BUCKET", &file_url(&broken_bucket)), ("CLADEFS_KMS", &host_kms_url)],
        None,
    );
    assert!(err.contains("no buckets registry"), "expected registry refusal: {err}");

    // Review 675 #4247: a formatting cut short before its identity, its registry recording no
    // pin (this build writes the registry first, board 16149), is not pinned by a later
    // format-bucket, as hosts may have booted under it; a pinned one is finished, its pin kept.
    let begun = mk_dir("begun-unpinned");
    let format_begun = |dir: &Path, kms: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsctl"));
        command.args(["format-bucket", &file_url(dir)]);
        if let Some(kms) = kms {
            command.args(["--kms", kms]);
        }
        command
            .env_remove("CLADEFS_CONFIG")
            .env_remove("CLADEFS_KMS")
            .env_remove("CLADEFS_MASTER_KEY")
            .env_remove("CLADEFS_MASTER_KEY_FILE")
            .output()
            .unwrap()
    };
    let unpinned = bucket_cell::identity::Registry {
        format: bucket_cell::layout::FORMAT.current,
        version: 1,
        buckets: vec![bucket_cell::identity::Entry {
            number: bucket_cell::identity::ROOT,
            id: 0x64,
            details: bucket_cell::identity::Details::default(),
        }],
    };
    std::fs::write(begun.join("buckets"), bucket_cell::layout::encode(&unpinned)).unwrap();
    let out = format_begun(&begun, Some(&host_kms_url));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "pinning a formatting begun unpinned must fail");
    assert!(
        stderr.contains("began with no KMS pin"),
        "expected the begun-unpinned refusal: {stderr}"
    );
    assert!(!begun.join("identity").exists(), "a refused format-bucket wrote an identity");
    let begun_pinned = mk_dir("begun-pinned");
    let mut pinned = unpinned.clone();
    pinned.buckets[0].details.kms = Some(host_kms_url.clone());
    std::fs::write(begun_pinned.join("buckets"), bucket_cell::layout::encode(&pinned)).unwrap();
    let out = format_begun(&begun_pinned, None);
    assert!(
        out.status.success(),
        "finishing a pinned formatting: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let identity = std::fs::read(begun_pinned.join("identity")).unwrap();
    assert_eq!(bucket_cell::identity::parse(&identity).map(|found| found.id), Ok(0x64));

    // #2632: standalone shred-tenant with TOML [kms].url refuses to claim success on an unpinned
    // external-KMS bucket (instead of ignoring [kms].url and publishing TenantShredded).
    let mut shred_cfg = cladefs::config::Config::default();
    shred_cfg.kms.url = Some(host_kms_url.clone());
    let shred_cfg_path = common::write_config(&dir.path().join("shred.toml"), &shred_cfg);
    let out = Command::new(env!("CARGO_BIN_EXE_cladefsctl"))
        .args([
            "--config",
            shred_cfg_path.to_str().unwrap(),
            "shred-tenant",
            "--bucket",
            &file_url(&unpinned_bucket),
            "1",
        ])
        .env_remove("CLADEFS_KMS")
        .env_remove("CLADEFS_MASTER_KEY")
        .output()
        .unwrap();
    assert!(!out.status.success(), "standalone shred-tenant on external-KMS bucket must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is not under the bucket KMS"), "{stderr}");
}

/// board 14217: `cladefsd --doctor` says what the daemon's doctor finds of the host, a line a
/// check, starting no daemon: with a memory size, as a daemon given one, no governor's check.
#[test]
fn the_doctor_says_what_it_finds_of_the_host() {
    let output = Command::new(env!("CARGO_BIN_EXE_cladefsd"))
        .args(["--doctor", "1073741824"])
        .output()
        .unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    // Each line `MARK     CHECK: WHAT IT FOUND`, its mark padded to 8.
    let checks: Vec<&str> =
        (said.lines()).map(|line| line[9..].split_once(": ").unwrap().0).collect();
    assert_eq!(checks, ["page size", "open files", "SO_PEERPIDFD", "vm.max_map_count"], "{said}");
    assert!(said.starts_with("ok       page size: "), "{said}");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    // `--doctor --vm /` rejects root cgroup placement with a non-zero exit code.
    let bad_vm = Command::new(env!("CARGO_BIN_EXE_cladefsd"))
        .args(["--doctor", "1073741824", "--vm", "/"])
        .output()
        .unwrap();
    let bad_out = String::from_utf8(bad_vm.stdout).unwrap();
    assert!(!bad_vm.status.success(), "expected root cgroup to fail doctor --vm: {bad_out}");
    assert!(
        bad_out.contains("refused  VM cgroup v2"),
        "expected VM cgroup v2 refusal line, got: {bad_out}"
    );
}
