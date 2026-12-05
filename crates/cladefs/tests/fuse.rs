// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! FUSE disk files (board 16153): a daemon's disk cells as `MOUNTPOINT/TENANT/CELL/volume.img`,
//! mounted for real through `/dev/fuse`: a pattern written and synced, read back on another host,
//! which takes the cell from the bucket once the one that wrote it drained; XFS made on a file,
//! loop-mounted, its files written, read back the same way, a trim of it discarding through the
//! file; and a second writer refused, whichever way it comes, the first never fenced.
//!
//! Root's, as a FUSE mount every tenant's user reaches is (`allow_other`), and loop devices:
//! ignored, run as root by `scripts/test-fuse-disks.sh` on a host with `/dev/fuse`, loop devices,
//! and `mkfs.xfs` (xfsprogs).

#![cfg(all(target_os = "linux", not(madsim)))]

mod common;

use cladefs::CellId;
use cladefs::cladefsd::drain::drain_daemon;
use cladefs_config::{FuseConfig, FuseSync};
use common::daemon::Daemon;
use std::fs::OpenOptions;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Sets the bucket every daemon of the test shares: a directory of `dir`'s, as a host's bucket is
/// another's than its disks.
fn shared_bucket(dir: &Path) {
    let bucket = dir.join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    let master_key: String = (0..32u8).map(|b| format!("{b:02x}")).collect();
    // SAFETY: each test runs in a process of its own (nextest), whose other threads don't read
    // the environment yet.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master_key);
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}/", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
}

/// The hosts of a test, sharing one bucket: each a daemon of its own, with disks of its own.
struct Hosts {
    dir: PathBuf,
    hosts: usize,
}

impl Hosts {
    fn new(dir: &Path) -> Self {
        shared_bucket(dir);
        Self { dir: dir.to_owned(), hosts: 0 }
    }

    /// The next host's daemon, its disk files mounted on its mountpoint, which it returns.
    fn daemon(&mut self, fsync: FuseSync) -> (Daemon, PathBuf) {
        self.daemon_with(FuseConfig { fsync, ..FuseConfig::default() })
    }

    /// The next host's daemon, its disk files mounted on its mountpoint as `config` says.
    fn daemon_with(&mut self, config: FuseConfig) -> (Daemon, PathBuf) {
        self.hosts += 1;
        let dir = self.dir.join(format!("host{}", self.hosts));
        let mountpoint = dir.join("files");
        std::fs::create_dir_all(&mountpoint).unwrap();
        let daemon = Daemon::cold(&dir);
        let config = FuseConfig { mountpoint: Some(mountpoint.clone()), ..config };
        daemon.inner.mount_fuse(&config).unwrap();
        assert!(daemon.inner.fuse_mounted());
        (daemon, mountpoint)
    }

    /// The next host's daemon, as [`Hosts::daemon`], having taken `cell` from the bucket, as its
    /// control plane would move it there once the host before drained.
    fn taking(&mut self, fsync: FuseSync, cell: CellId) -> (Daemon, PathBuf) {
        let (mut daemon, mountpoint) = self.daemon(fsync);
        let token = 1 + self.hosts as u64;
        assert_eq!(daemon.create(cell, Some(token)).unwrap(), cell);
        (daemon, mountpoint)
    }
}

/// Drains `daemon`, which must drain whole, its disk files unmounted with it.
fn drain(daemon: &Daemon, mountpoint: &Path) {
    let inner = &daemon.inner;
    inner.block_on(drain_daemon(inner, Duration::from_secs(60))).unwrap();
    assert!(!inner.fuse_mounted());
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
    assert!(!mounts.contains(mountpoint.to_str().unwrap()), "{mountpoint:?} unmounted: {mounts}");
}

/// The path of `cell`'s file `name` under `mountpoint`.
fn file(mountpoint: &Path, cell: CellId, name: &str) -> PathBuf {
    mountpoint.join(format!("{cell}")).join(name)
}

/// Runs `command` with `args`, which must succeed: what it printed.
fn run(command: &str, args: &[&str]) -> String {
    let ran = Command::new(command).args(args).output().unwrap();
    assert!(ran.status.success(), "{command} {args:?}: {}", String::from_utf8_lossy(&ran.stderr));
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// A new disk cell of the default tenant's on `daemon`, of `capacity` bytes.
fn disk_cell(daemon: &mut Daemon, capacity: u64) -> CellId {
    use cladefs::cladefsd::control::proto::{CellKind, CreateCellRequest};
    let request =
        CreateCellRequest { capacity, kind: CellKind::Disk as i32, ..CreateCellRequest::default() };
    let made = daemon.runtime.block_on(daemon.client.create_cell(request)).unwrap().into_inner();
    CellId { tenant: made.tenant, id: made.cell }
}

/// The bytes of the cells of the tests that need no filesystem on them.
const CAPACITY: u64 = 64 << 20;

/// The bytes of a cell XFS is made on: more than `mkfs.xfs`'s least, 300 MB.
const XFS_CAPACITY: u64 = 512 << 20;

/// Opens `cell` as a VM process does, once the mount's files of it are let go of: a `close(2)`
/// returns before the kernel lets go of the file (`FUSE_RELEASE` comes after), and the cell
/// closes after that, so an opening refused meanwhile (`EBUSY`) is tried again, for 10 s at most.
fn open_once_released(daemon: &Daemon, cell: CellId) -> cladefs::CellClient {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match cladefs::CellClient::connect_cell(&daemon.vms, cell) {
            Ok(client) => return client,
            Err(err) if std::time::Instant::now() < deadline => {
                assert!(format!("{err:#}").contains("EBUSY"), "opening {cell}: {err:#}");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("opening {cell}, its files let go of 10 s ago: {err:#}"),
        }
    }
}

/// What a test writes at `at` of an image: [`common::pattern`]'s bytes of `seed`.
const WRITES: [(u64, u64); 3] = [(0, 1), (5 << 20, 2), (CAPACITY - (64 << 10), 3)];

/// A pattern written to a cell's `volume.img` and synced reads back the same on another host,
/// which takes the cell from the bucket once the one that wrote it drained, its mount gone with
/// it; where nothing was written, zeros. The file is the cell's capacity; its directory lists `cell.json`
/// beside it, which says the cell's capacity and that no one writes it.
#[test]
#[ignore = "root's: mounts FUSE for every user (scripts/test-fuse-disks.sh)"]
fn a_pattern_written_and_synced_survives_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let mut hosts = Hosts::new(dir.path());
    let (mut daemon, mountpoint) = hosts.daemon(FuseSync::Local);
    let cell = disk_cell(&mut daemon, CAPACITY);
    let volume = file(&mountpoint, cell, "volume.img");
    let tenant_dir: Vec<_> = std::fs::read_dir(mountpoint.join("0"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let cell_name = format!("{cell}").rsplit('/').next().unwrap().to_owned();
    assert_eq!(tenant_dir, [cell_name]);
    assert_eq!(std::fs::metadata(&volume).unwrap().len(), CAPACITY);
    {
        let image = OpenOptions::new().read(true).write(true).open(&volume).unwrap();
        for (at, seed) in WRITES {
            image.write_all_at(&common::pattern(seed), at).unwrap();
        }
        image.sync_all().unwrap();
    }
    drain(&daemon, &mountpoint);

    let (daemon, mountpoint) = hosts.taking(FuseSync::Local, cell);
    let volume = file(&mountpoint, cell, "volume.img");
    let image = OpenOptions::new().read(true).open(&volume).unwrap();
    for (at, seed) in WRITES {
        let mut read = vec![0; 64 << 10];
        image.read_exact_at(&mut read, at).unwrap();
        assert!(read == common::pattern(seed), "the pattern of {seed} at {at}");
    }
    let mut hole = vec![1; 64 << 10];
    image.read_exact_at(&mut hole, 1 << 20).unwrap();
    assert!(hole.iter().all(|&byte| byte == 0), "what was never written reads as zeros");
    let mut past = Vec::new();
    let mut end = image.try_clone().unwrap();
    end.seek(SeekFrom::Start(CAPACITY - 10)).unwrap();
    end.read_to_end(&mut past).unwrap();
    assert_eq!(past.len(), 10, "reads end at its capacity");
    drop((image, end));
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(file(&mountpoint, cell, "cell.json")).unwrap())
            .unwrap();
    assert_eq!(meta["capacity"], CAPACITY);
    assert_eq!(meta["writer"], "nobody");
    drain(&daemon, &mountpoint);
}

/// XFS made on a cell's `volume.img` through the mount, loop-mounted, its files written and
/// unmounted, reads back whole on another host, which takes the cell from the bucket; a trim of it, its
/// discards punched holes in the file, leaves what it keeps. Its fsyncs wait for the bucket here
/// (`[fuse].fsync = "uploaded"`), as a host whose disk doesn't outlive it has them.
#[test]
#[ignore = "root's: mounts FUSE for every user, and XFS on a loop device (scripts/test-fuse-disks.sh)"]
fn xfs_on_a_loop_device_survives_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let mut hosts = Hosts::new(dir.path());
    let (mut daemon, mountpoint) = hosts.daemon(FuseSync::Uploaded);
    let cell = disk_cell(&mut daemon, XFS_CAPACITY);
    let volume = file(&mountpoint, cell, "volume.img");
    let xfs = dir.path().join("xfs");
    std::fs::create_dir(&xfs).unwrap();
    let (volume_path, xfs_path) = (volume.to_str().unwrap(), xfs.to_str().unwrap());
    run("mkfs.xfs", &["-q", volume_path]);
    run("mount", &["-o", "loop", volume_path, xfs_path]);
    let files: Vec<(String, Vec<u8>)> = (0..16u64)
        .map(|n| (format!("dir{}/file{n}", n % 3), (0..n + 1).flat_map(common::pattern).collect()))
        .collect();
    for (name, contents) in &files {
        let path = xfs.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::File::create(&path).unwrap().write_all(contents).unwrap();
    }
    std::fs::write(xfs.join("doomed"), vec![7u8; 8 << 20]).unwrap();
    run("sync", &[]);
    std::fs::remove_file(xfs.join("doomed")).unwrap();
    let trimmed = run("fstrim", &["-v", xfs_path]);
    assert!(trimmed.contains("trimmed"), "fstrim: {trimmed}");
    run("umount", &[xfs_path]);
    drain(&daemon, &mountpoint);

    let (daemon, mountpoint) = hosts.taking(FuseSync::Uploaded, cell);
    let volume = file(&mountpoint, cell, "volume.img");
    let volume_path = volume.to_str().unwrap();
    run("xfs_repair", &["-n", "-f", volume_path]);
    run("mount", &["-o", "loop,ro", volume_path, xfs_path]);
    for (name, contents) in &files {
        assert!(std::fs::read(xfs.join(name)).unwrap() == *contents, "{name} read back");
    }
    assert!(!xfs.join("doomed").exists());
    run("umount", &[xfs_path]);
    drain(&daemon, &mountpoint);
}

/// A cell's image is written by one at a time: while a file writes it, a second file's opening to
/// write is refused, and a VM process's opening of the cell; while a VM process has it, the file's
/// opening is refused, the VM process never fenced: its cell still its, open and writable.
#[test]
#[ignore = "root's: mounts FUSE for every user (scripts/test-fuse-disks.sh)"]
fn a_second_writer_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut hosts = Hosts::new(dir.path());
    let (mut daemon, mountpoint) = hosts.daemon(FuseSync::Local);
    let cell = disk_cell(&mut daemon, CAPACITY);
    let volume = file(&mountpoint, cell, "volume.img");
    let busy =
        |opened: std::io::Result<std::fs::File>| opened.map(drop).map_err(|err| err.raw_os_error());

    let writing = OpenOptions::new().read(true).write(true).open(&volume).unwrap();
    assert_eq!(busy(OpenOptions::new().write(true).open(&volume)), Err(Some(libc::EBUSY)));
    let refused = cladefs::CellClient::connect_cell(&daemon.vms, cell).map(drop);
    assert!(refused.is_err(), "a VM process's opening is refused while a file writes the cell");
    // Read alone, a file shares it with the one writing.
    drop(OpenOptions::new().read(true).open(&volume).unwrap());
    drop(writing);

    let vm = open_once_released(&daemon, cell);
    assert_eq!(
        busy(OpenOptions::new().read(true).write(true).open(&volume)),
        Err(Some(libc::EBUSY))
    );
    assert_eq!(busy(OpenOptions::new().read(true).open(&volume)), Err(Some(libc::EBUSY)));
    assert!(daemon.stat(cell).unwrap().open, "the VM process has its cell still");
    drop(vm);
    daemon.wait_closed(cell);
    // The cell is the file's again once the VM process lets it go.
    let mut writing = OpenOptions::new().write(true).open(&volume).unwrap();
    writing.write_all(b"the cell is the file's once the VM process lets it go").unwrap();
    writing.sync_all().unwrap();
    drop(writing);
    drain(&daemon, &mountpoint);
}

/// `[fuse]`'s owner and mode, with `allow_other`, are what the kernel holds every user to: `stat`
/// says them, the user they name reads the cell's files, and another user is refused.
#[test]
#[ignore = "root's: mounts FUSE for every user, runs commands as others (scripts/test-fuse-disks.sh)"]
fn the_configured_owner_alone_reaches_the_files() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let dir = tempfile::tempdir().unwrap();
    // The way to the mount open to every user: a tempdir is its maker's alone.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut hosts = Hosts::new(dir.path());
    let config = FuseConfig {
        uid: Some(65534),
        gid: Some(65534),
        mode: Some("0600".to_owned()),
        allow_other: true,
        ..FuseConfig::default()
    };
    let (mut daemon, mountpoint) = hosts.daemon_with(config);
    std::fs::set_permissions(mountpoint.parent().unwrap(), std::fs::Permissions::from_mode(0o755))
        .unwrap();
    let cell = disk_cell(&mut daemon, CAPACITY);
    let volume = file(&mountpoint, cell, "volume.img");
    let stat = std::fs::metadata(&volume).unwrap();
    assert_eq!((stat.uid(), stat.gid(), stat.mode() & 0o7777), (65534, 65534, 0o600));
    let dir_mode = std::fs::metadata(volume.parent().unwrap()).unwrap().mode() & 0o7777;
    assert_eq!(dir_mode, 0o700);
    let as_user = |uid: u32, path: &Path| {
        let id = uid.to_string();
        Command::new("setpriv")
            .args(["--reuid", &id, "--regid", &id, "--clear-groups", "head", "-c", "16"])
            .arg(path)
            .output()
            .unwrap()
    };
    let owner = as_user(65534, &volume);
    assert!(owner.status.success(), "the owner reads: {}", String::from_utf8_lossy(&owner.stderr));
    assert_eq!(owner.stdout, vec![0; 16], "a new image reads as zeros");
    let meta = as_user(65534, &file(&mountpoint, cell, "cell.json"));
    assert!(meta.status.success(), "the owner reads cell.json");
    let other = as_user(65533, &volume);
    assert!(!other.status.success(), "another user is refused");
    assert!(
        String::from_utf8_lossy(&other.stderr).contains("Permission denied"),
        "refused for permission: {}",
        String::from_utf8_lossy(&other.stderr)
    );
    drain(&daemon, &mountpoint);
}
