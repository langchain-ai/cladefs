// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tests of importing container images and raw disk images into `Kind::Disk` cells.

#![cfg(all(target_os = "linux", not(madsim)))]

mod common;

use cladefs::Errno;
use cladefs::import::testing::{Entry, Kind, gzip, layer, oci_layout, whiteout};
use std::path::Path;

const MTIME: u64 = 1_700_000_000;

/// Hotbed review 57 (board 8541, hotbed review 292 finding 1700): a layer's blob swapped at its
/// path once hashed is never applied in place of what was hashed, because `DiskImporter` applies
/// from the already-opened file descriptor it verified.
#[test]
fn a_layer_swapped_once_hashed_is_not_applied() {
    use cladefs::import::{DiskFs, DiskImporter, OciImage};
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let layout = dir.path().join("image");
    let hashed = layer(&[Entry::new("hashed", Kind::File(b"as hashed"))]).unwrap();
    oci_layout(&layout, "sample:1", &[hashed]).unwrap();
    let swapped = layer(&[Entry::new("swapped", Kind::File(b"swapped in"))]).unwrap();
    let image = OciImage::open(&layout, None).unwrap();
    let mut importer = DiskImporter::new(16 << 20, DiskFs::Ext4).unwrap();
    let swap = |path: &Path| {
        let beside = path.with_extension("swapped");
        std::fs::write(&beside, &swapped).unwrap();
        std::fs::rename(&beside, path).unwrap();
    };
    importer.apply_oci_image_hashed(&image, swap).unwrap();
    let img = dir.path().join("out.ext4");
    importer.write_to_image_file(&img).unwrap();

    let debugfs = common::debugfs();
    let out = Command::new(&debugfs).args(["-R", "cat /hashed"]).arg(&img).output().unwrap();
    assert!(out.status.success(), "debugfs cat /hashed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"as hashed");
    let swapped_stat =
        Command::new(&debugfs).args(["-R", "stat /swapped"]).arg(&img).output().unwrap();
    let stderr = String::from_utf8_lossy(&swapped_stat.stderr);
    assert!(
        stderr.contains("File not found") || !swapped_stat.status.success(),
        "swapped file must not exist: stdout={} stderr={stderr}",
        String::from_utf8_lossy(&swapped_stat.stdout)
    );
}

/// Hotbed review 57 (board 8541, board 9703, hotbed review 292 finding 1700): a layer's blob
/// written in place once hashed (preserving its size and timestamps) is refused with `EINVAL`
/// because `DiskImporter` re-hashes the bytes it actually reads while applying.
#[test]
fn a_layer_written_in_place_once_hashed_is_refused() {
    use cladefs::import::{DiskFs, DiskImporter, OciImage};
    use std::os::unix::fs::FileExt as _;

    let dir = tempfile::tempdir().unwrap();
    let layout = dir.path().join("image");
    let hashed = layer(&[Entry::new("hashed", Kind::File(b"as hashed"))]).unwrap();
    oci_layout(&layout, "sample:1", &[hashed.clone()]).unwrap();
    let at = hashed.windows(9).position(|bytes| bytes == b"as hashed").unwrap();
    let flipped = [b'A'];
    let (at, len) = (at as u64, hashed.len() as u64);

    let image = OciImage::open(&layout, None).unwrap();
    let mut importer = DiskImporter::new(16 << 20, DiskFs::Ext4).unwrap();
    let write = |path: &Path| {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        let times = file.metadata().unwrap();
        file.write_all_at(&flipped, at).unwrap();
        let times = (times.modified().unwrap(), times.accessed().unwrap());
        file.set_times(std::fs::FileTimes::new().set_modified(times.0).set_accessed(times.1))
            .unwrap();
        assert_eq!(file.metadata().unwrap().len(), len);
    };
    let error = importer.apply_oci_image_hashed(&image, write).expect_err("imported");
    let said = format!("{error:#}");
    assert!(said.contains("changed as it was imported"), "{said}");
    assert_eq!(error.errno(), Some(Errno::EINVAL), "{said}");
}

fn sample_layers() -> Vec<Vec<u8>> {
    let base = layer(&[
        Entry::new("bin/sh", Kind::File(b"\x7fELF")).perm(0o755),
        Entry::new("bin/ping", Kind::File(b"ping")).xattrs(&[("user.a", b"1"), ("user.b", b"2")]),
        Entry::new("etc/hosts", Kind::File(b"127.0.0.1 localhost\n")).mtime(MTIME + 5),
        Entry::new("etc/alias", Kind::Symlink("hosts")).owner(3, 4),
        Entry::new("etc/again", Kind::HardLink("etc/hosts")),
        Entry::new("dev/zero", Kind::CharDevice(1, 5)),
        Entry::new("gone", Kind::File(b"gone")),
    ])
    .unwrap();
    let top = layer(&[
        Entry::new(&whiteout("gone"), Kind::File(b"")),
        Entry::new("etc/motd", Kind::File(b"hello\n")).owner(1, 2),
    ])
    .unwrap();
    vec![gzip(&base).unwrap(), top]
}

/// Runs cladefsctl with `args` through the daemon at `control`, and returns whether it succeeded,
/// what it printed, and what it said on stderr.
fn cladefsctl(control: &Path, args: &[&str]) -> (bool, String, String) {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_cladefsctl"));
    command.arg("--socket").arg(control).args(args).env_remove("CLADEFS_CONFIG");
    let output = command.output().expect("running cladefsctl failed");
    let said = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (output.status.success(), said(&output.stdout), said(&output.stderr))
}

/// `cladefsctl import` and the daemon's `ImportImage` RPC build sparse `BlockDevice`
/// disk cells (XFS, ext4, raw) from OCI layouts, tarballs, and host directories, with optional
/// `--version` and `--ephemeral`, and refuse removed Fxfs cells/imports.
#[test]
fn cladefsctl_and_daemon_import_disk_cells() {
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, ForkCellRequest, ImportFilesystem, ImportImageRequest,
        ResizeCellRequest,
    };

    let dir = tempfile::tempdir().unwrap();
    let mut daemon = common::daemon::Daemon::isolated(dir.path());
    let control = dir.path().join("control.sock");
    let layout = dir.path().join("image");
    let layers = sample_layers();
    oci_layout(&layout, "sample:1", &layers).unwrap();

    // 1. cladefsctl import --fs ext4 --version from OCI layout.
    let (ok, said, stderr) = cladefsctl(
        &control,
        &["import", "--fs", "ext4", "--version", "16777216", layout.to_str().unwrap(), "sample:1"],
    );
    assert!(ok, "cladefsctl import --fs ext4 --version failed: {stderr}");
    let parts: Vec<&str> = said.split_whitespace().collect();
    assert_eq!(parts.len(), 2, "expected '<cell> <version>', got {said:?}");
    let base: cladefs::CellId = parts[0].parse().unwrap();
    let ver = u64::from_str_radix(parts[1], 16).unwrap();
    assert_ne!(ver, 0);

    // 2. Forking that version succeeds through the daemon and inherits `Kind::Disk`.
    let forked = daemon
        .runtime
        .block_on(daemon.client.fork_cell(ForkCellRequest {
            tenant: base.tenant,
            cell: base.id,
            version: ver,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    assert_ne!(forked.cell, base.id);
    let forked_id = cladefs::CellId { tenant: forked.tenant, id: forked.cell };
    // 2a. Growing the closed forked disk cell via `ResizeCell` succeeds and updates its capacity.
    daemon
        .runtime
        .block_on(daemon.client.resize_cell(ResizeCellRequest {
            tenant: forked_id.tenant,
            cell: forked_id.id,
            capacity: 32 << 20,
        }))
        .unwrap();
    let disk_client = cladefs::DaemonConnection::connect(&daemon.vms)
        .unwrap()
        .open_disk(forked_id.to_string(), 32 << 20)
        .unwrap();
    assert_eq!(
        disk_client.info().unwrap().capacity,
        cladefs_core::memory::disk_cell_capacity(32 << 20)
    );
    drop(disk_client);

    // 2b. `cladefsctl create` defaults to `Kind::Disk`; `CellKind::Fxfs` and
    //     `ImportFilesystem::Fxfs` are refused with FAILED_PRECONDITION (ENOTSUP).
    let (ok, disk_out, stderr) = cladefsctl(&control, &["create", "16777216"]);
    assert!(ok, "cladefsctl create failed: {stderr}");
    let created_disk: cladefs::CellId = disk_out.trim().parse().unwrap();
    let disk_client = cladefs::DaemonConnection::connect(&daemon.vms)
        .unwrap()
        .open_disk(created_disk.to_string(), 16 << 20)
        .unwrap();
    assert_eq!(disk_client.info().unwrap().capacity, 16 << 20);
    drop(disk_client);

    #[allow(deprecated)]
    let fxfs_create = daemon
        .runtime
        .block_on(daemon.client.create_cell(CreateCellRequest {
            capacity: 16 << 20,
            kind: CellKind::Fxfs as i32,
            ..Default::default()
        }))
        .unwrap_err();
    assert_eq!(fxfs_create.code(), tonic::Code::FailedPrecondition);

    #[allow(deprecated)]
    let fxfs_import = daemon
        .runtime
        .block_on(daemon.client.import_image(ImportImageRequest {
            capacity: 16 << 20,
            image: layout.to_str().unwrap().to_owned(),
            reference: "sample:1".to_owned(),
            tenant: 0,
            filesystem: ImportFilesystem::Fxfs as i32,
            make_version: false,
            ephemeral: false,
        }))
        .unwrap_err();
    assert_eq!(fxfs_import.code(), tonic::Code::FailedPrecondition);

    // 3. Host directory import into an ephemeral ext4 disk cell via control RPC.
    let host_dir = dir.path().join("host-dir");
    std::fs::create_dir_all(host_dir.join("etc")).unwrap();
    std::fs::write(host_dir.join("etc/hello"), b"world\n").unwrap();
    let eph = daemon
        .runtime
        .block_on(daemon.client.import_image(ImportImageRequest {
            capacity: 16 << 20,
            image: host_dir.to_str().unwrap().to_owned(),
            reference: String::new(),
            tenant: 0,
            filesystem: ImportFilesystem::Ext4.into(),
            make_version: false,
            ephemeral: true,
        }))
        .unwrap()
        .into_inner();
    assert_eq!(eph.version, 0);

    // 4. Raw sparse disk image import via `cladefsctl import --fs raw --version`.
    let raw_img = dir.path().join("raw.img");
    let raw_file =
        std::fs::File::options().write(true).create(true).truncate(true).open(&raw_img).unwrap();
    raw_file.set_len(8 << 20).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&raw_file, b"RAWIMAGE", 0).unwrap();
    drop(raw_file);
    let (ok, said, stderr) = cladefsctl(
        &control,
        &["import", "--fs", "raw", "--version", "16777216", raw_img.to_str().unwrap()],
    );
    assert!(ok, "cladefsctl import --fs raw --version failed: {stderr}");
    let raw_parts: Vec<&str> = said.split_whitespace().collect();
    assert_eq!(raw_parts.len(), 2, "expected '<cell> <version>', got {said:?}");
    let raw_ver = u64::from_str_radix(raw_parts[1], 16).unwrap();
    assert_ne!(raw_ver, 0);

    // 5. Combining ephemeral + make_version is refused with INVALID_ARGUMENT (EINVAL).
    let bad = daemon
        .runtime
        .block_on(daemon.client.import_image(ImportImageRequest {
            capacity: 16 << 20,
            image: host_dir.to_str().unwrap().to_owned(),
            reference: String::new(),
            tenant: 0,
            filesystem: ImportFilesystem::Ext4.into(),
            make_version: true,
            ephemeral: true,
        }))
        .unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);

    // 5b. Importing a nonexistent OCI image reference fails with the daemon's human-readable
    //     reason in cladefsctl's stderr rather than a bare errno (board 14314).
    let (ok, _out, err) = cladefsctl(
        &control,
        &["import", "--fs", "ext4", "16777216", layout.to_str().unwrap(), "x:1"],
    );
    assert!(!ok, "importing missing reference x:1 must fail");
    assert!(
        err.contains(r#"no image is named "x:1""#),
        "cladefsctl import stderr must carry the daemon's reason, got: {err}"
    );

    // 6. Opening a `Kind::Disk` cell with a mismatched kind (`open_memory`) is refused with EINVAL.
    let wrong_kind = cladefs::DaemonConnection::connect(&daemon.vms)
        .unwrap()
        .open_memory(forked_id.to_string(), 32 << 20)
        .err()
        .expect("opening Kind::Disk cell with open_memory must fail");
    assert_eq!(wrong_kind.errno(), Some(Errno::EINVAL), "{wrong_kind}");
}

/// `DiskFs::Xfs` formats with XFS's modern `reflink=1` default (`XFS_SB_FEAT_RO_COMPAT_REFLINK`)
/// while keeping `metadir=0` (`XFS_SB_FEAT_INCOMPAT_METADIR` unset) for Linux < 6.13 host/guest
/// compatibility.
#[test]
fn xfs_import_enables_reflink_and_disables_metadir() {
    use cladefs::import::{DiskFs, DiskImporter};
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let host_root = dir.path().join("root");
    std::fs::create_dir_all(&host_root).unwrap();
    std::fs::write(host_root.join("hello"), b"world\n").unwrap();

    let mut importer = DiskImporter::new(300 << 20, DiskFs::Xfs).unwrap();
    importer.apply_host_dir(&host_root).unwrap();
    let img_path = dir.path().join("out.xfs");
    importer.write_to_image_file(&img_path).unwrap();

    let xfs_db = common::host_tool("xfs_db");
    let out = Command::new(&xfs_db)
        .args(["-r", "-c", "sb 0", "-c", "print features_ro_compat features_incompat"])
        .arg(&img_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "xfs_db failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parse_hex = |field: &str| -> u32 {
        let line = stdout
            .lines()
            .find(|l| l.trim_start().starts_with(field))
            .unwrap_or_else(|| panic!("missing {field} in xfs_db output: {stdout:?}"));
        let hex = line
            .split("0x")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or_else(|| panic!("unexpected {field} line: {line:?}"));
        u32::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("parsing {field} hex {hex:?}: {e}"))
    };

    const XFS_SB_FEAT_RO_COMPAT_REFLINK: u32 = 1 << 2;
    const XFS_SB_FEAT_INCOMPAT_METADIR: u32 = 1 << 8;
    let ro_compat = parse_hex("features_ro_compat");
    let incompat = parse_hex("features_incompat");
    assert_ne!(
        ro_compat & XFS_SB_FEAT_RO_COMPAT_REFLINK,
        0,
        "XFS image should use default reflink=1 (features_ro_compat = 0x{ro_compat:x})"
    );
    assert_eq!(
        incompat & XFS_SB_FEAT_INCOMPAT_METADIR,
        0,
        "XFS image should keep metadir=0 (features_incompat = 0x{incompat:x})"
    );
}
