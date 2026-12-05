// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Mounted disks (board 15893): a version of a `Kind::Disk` cell mounted on the host as a
//! read-only kernel block device through ublk (MountDisk), an EROFS image on it mounted and read
//! back, its parts fetched as they are read; and its device gone again once unmounted, or the
//! daemon drained, nothing of it left open.
//!
//! Root's, as ublk's devices are, and a mount: ignored, run as root by
//! `scripts/test-mounted-disks.sh` on a host with ublk (`/dev/ublk-control`, `modprobe ublk_drv`)
//! and `mkfs.erofs` (erofs-utils).

#![cfg(all(target_os = "linux", not(madsim)))]

mod common;

use cladefs::CellId;
use cladefs::Errno;
use cladefs::cladefsd::control::proto::{
    GetCountersRequest, ImportFilesystem, ImportImageRequest, ListMountedDisksRequest,
    MountDiskRequest, MountDiskResponse, SyncCellRequest, UnmountDiskRequest,
};
use common::daemon::Daemon;
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The image's large file: 32 MiB of bytes that don't compress, 32 parts of the bucket's.
const LARGE: usize = 32 << 20;

/// What the EROFS image holds: its files' paths and contents.
fn files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("hello", b"hello, mounted disk\n".to_vec()),
        ("lib/small.bin", common::pattern(7)),
        ("lib/large.bin", (0..LARGE as u64 / (64 << 10)).flat_map(common::pattern).collect()),
    ]
}

/// Builds an EROFS image of `files` in `dir`, uncompressed: its path.
fn erofs_image(dir: &Path, files: &[(&str, Vec<u8>)]) -> PathBuf {
    let tree = dir.join("tree");
    for (path, contents) in files {
        let path = tree.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let image = dir.join("image.erofs");
    let made = Command::new("mkfs.erofs").arg(&image).arg(&tree).output().unwrap();
    assert!(made.status.success(), "mkfs.erofs: {}", String::from_utf8_lossy(&made.stderr));
    image
}

/// Imports `image` raw on `daemon`, with a version, uploaded: the cell and the version.
fn import(daemon: &mut Daemon, image: &Path) -> (CellId, u64) {
    let len = std::fs::metadata(image).unwrap().len();
    let imported = daemon
        .runtime
        .block_on(daemon.client.import_image(ImportImageRequest {
            capacity: len,
            image: image.to_str().unwrap().to_owned(),
            reference: String::new(),
            tenant: 0,
            filesystem: ImportFilesystem::Raw.into(),
            make_version: true,
            ephemeral: false,
        }))
        .unwrap()
        .into_inner();
    assert_ne!(imported.version, 0);
    let cell = CellId { tenant: imported.tenant, id: imported.cell };
    daemon
        .runtime
        .block_on(daemon.client.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }))
        .unwrap();
    (cell, imported.version)
}

fn mount_disk(daemon: &mut Daemon, (cell, version): (CellId, u64)) -> MountDiskResponse {
    let request = MountDiskRequest { tenant: cell.tenant, cell: cell.id, version };
    daemon.runtime.block_on(daemon.client.mount_disk(request)).unwrap().into_inner()
}

fn unmount_disk(
    daemon: &mut Daemon,
    (cell, version): (CellId, u64),
    force: bool,
) -> Result<(), tonic::Status> {
    let request = UnmountDiskRequest { tenant: cell.tenant, cell: cell.id, version, force };
    daemon.runtime.block_on(daemon.client.unmount_disk(request)).map(drop)
}

/// The bytes `daemon` downloaded from its bucket so far.
fn downloaded(daemon: &mut Daemon) -> u64 {
    let counters =
        daemon.runtime.block_on(daemon.client.get_counters(GetCountersRequest {})).unwrap();
    counters.into_inner().object_storage.expect("object storage counters").downloaded_bytes
}

/// What a failed call failed with: its code and errno.
fn failure(status: tonic::Status) -> (tonic::Code, Errno) {
    let errno = cladefs::cladefsd::control::errno(&status).expect("an errno");
    (status.code(), errno)
}

/// Runs `command` with `args`, which must succeed.
fn run(command: &str, args: &[&str]) {
    let ran = Command::new(command).args(args).output().unwrap();
    assert!(ran.status.success(), "{command} {args:?}: {}", String::from_utf8_lossy(&ran.stderr));
}

/// What of this process is ublk's: its descriptors of ublk's devices and of io_uring rings, and
/// its threads serving queues.
fn ublk_held() -> (Vec<String>, Vec<String>) {
    let links = std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|entry| {
        let target = std::fs::read_link(entry.ok()?.path()).ok()?;
        Some(target.to_string_lossy().into_owned())
    });
    let descriptors =
        links.filter(|target| target.starts_with("/dev/ublk") || target.contains("io_uring"));
    let threads = std::fs::read_dir("/proc/self/task").unwrap().filter_map(|entry| {
        let comm = std::fs::read_to_string(entry.ok()?.path().join("comm")).ok()?;
        comm.starts_with("ublk").then(|| comm.trim().to_owned())
    });
    (descriptors.collect(), threads.collect())
}

/// Sets the bucket every daemon of the test shares: a directory of `dir`'s, as a host's bucket is
/// another's than its disks.
fn shared_bucket(dir: &Path) {
    let bucket = dir.join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    let master_key: String = (0..32u8).map(|b| format!("{b:02x}")).collect();
    // SAFETY: each test runs in a process of its own (nextest, scripts/test-mounted-disks-guest.sh),
    // whose other threads don't read the environment yet.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master_key);
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}/", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
}

/// A version imported on one host mounts on another, whose disks hold nothing of it: its device
/// read-only, the EROFS on it read back whole, its parts fetched from the bucket as they are read
/// and not before; mounted again, the same device; refused while a filesystem is mounted on it,
/// unmounted once not, though something has it open still, leaving nothing of ublk's open. What
/// isn't a version, or is mounted not, is refused.
#[test]
#[ignore = "root's: serves a ublk device and mounts an EROFS on it (scripts/test-mounted-disks.sh)"]
fn a_version_mounts_read_only_and_reads_lazily() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let files = files();
    let image = erofs_image(dir.path(), &files);
    let version = {
        let seed_dir = dir.path().join("seed");
        std::fs::create_dir(&seed_dir).unwrap();
        let mut seed = Daemon::cold(&seed_dir);
        import(&mut seed, &image)
    };
    let cold_dir = dir.path().join("cold");
    std::fs::create_dir(&cold_dir).unwrap();
    let mut daemon = Daemon::cold(&cold_dir);
    let (version_0, unnamed) = ((version.0, 0), (version.0, version.1 + 1));
    let refused = daemon.runtime.block_on(daemon.client.mount_disk(MountDiskRequest {
        tenant: version_0.0.tenant,
        cell: version_0.0.id,
        version: version_0.1,
    }));
    assert_eq!(failure(refused.unwrap_err()), (tonic::Code::InvalidArgument, Errno::EINVAL));
    let refused = daemon.runtime.block_on(daemon.client.mount_disk(MountDiskRequest {
        tenant: unnamed.0.tenant,
        cell: unnamed.0.id,
        version: unnamed.1,
    }));
    assert_eq!(failure(refused.unwrap_err()), (tonic::Code::NotFound, Errno::ENOENT));
    let refused = unmount_disk(&mut daemon, version, false).unwrap_err();
    assert_eq!(failure(refused), (tonic::Code::NotFound, Errno::ENOENT));
    assert_eq!(ublk_held(), (vec![], vec![]));

    let before = downloaded(&mut daemon);
    let mounted = mount_disk(&mut daemon, version);
    let image_len = std::fs::metadata(&image).unwrap().len();
    assert_eq!(mounted.size, image_len);
    let device = PathBuf::from(&mounted.device);
    assert!(mounted.device.starts_with("/dev/ublkb"), "{}", mounted.device);
    let id = mounted.device.trim_start_matches("/dev/ublkb").to_owned();
    let ro = std::fs::read_to_string(format!("/sys/block/ublkb{id}/ro")).unwrap();
    assert_eq!(ro.trim(), "1", "its block device is read-only");
    let sectors = std::fs::read_to_string(format!("/sys/block/ublkb{id}/size")).unwrap();
    assert_eq!(sectors.trim().parse::<u64>().unwrap(), image_len / 512);
    assert_eq!(mount_disk(&mut daemon, version), mounted, "mounted again: the same device");

    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    run("mount", &["-t", "erofs", "-o", "ro", &mounted.device, mnt.to_str().unwrap()]);
    let mounted_fetched = downloaded(&mut daemon) - before;
    assert!(
        mounted_fetched < LARGE as u64 / 4,
        "mounting fetched {mounted_fetched} bytes, a quarter of the image or more: not lazily"
    );
    for (path, contents) in &files {
        let read = std::fs::read(mnt.join(path)).unwrap();
        assert_eq!(read.len(), contents.len(), "{path}'s length");
        assert_eq!(Sha256::digest(&read), Sha256::digest(contents), "{path}'s checksum");
    }
    let read_fetched = downloaded(&mut daemon) - before;
    assert!(
        read_fetched >= LARGE as u64,
        "reading the image back fetched {read_fetched} bytes, less than its large file's"
    );

    let listed =
        daemon.runtime.block_on(daemon.client.list_mounted_disks(ListMountedDisksRequest {}));
    let listed = listed.unwrap().into_inner().disks;
    assert_eq!(listed.len(), 1);
    let disk = &listed[0];
    assert_eq!(
        (disk.tenant, disk.cell, disk.version, disk.device.as_str(), disk.size, disk.errors),
        (version.0.tenant, version.0.id, version.1, mounted.device.as_str(), image_len, 0)
    );
    assert!(disk.bytes_read >= LARGE as u64, "it served {} bytes", disk.bytes_read);

    let busy = unmount_disk(&mut daemon, version, false).unwrap_err();
    assert_eq!(failure(busy), (tonic::Code::FailedPrecondition, Errno::EBUSY));
    run("umount", &[mnt.to_str().unwrap()]);
    // What merely has the block device open claims it not: the unmount detaches it, not waiting
    // for it to be closed (hotbed review 500 #3133).
    let reader = std::fs::File::open(&device).unwrap();
    unmount_disk(&mut daemon, version, false).unwrap();
    drop(reader);
    assert!(!device.exists(), "{} there still", device.display());
    assert!(!Path::new(&format!("/dev/ublkc{id}")).exists(), "its character device there still");
    let listed =
        daemon.runtime.block_on(daemon.client.list_mounted_disks(ListMountedDisksRequest {}));
    assert_eq!(listed.unwrap().into_inner().disks, vec![]);
    assert_eq!(ublk_held(), (vec![], vec![]));
    let refused = unmount_disk(&mut daemon, version, false).unwrap_err();
    assert_eq!(failure(refused), (tonic::Code::NotFound, Errno::ENOENT));
}

/// A daemon drains with a disk mounted and an EROFS mounted on it: its device detached and deleted,
/// the drain done within its bound all the same, nothing of ublk's left open, nothing waiting for
/// the filesystem mounted on it (hotbed review 500 #3135).
#[test]
#[ignore = "root's: serves a ublk device and mounts an EROFS on it (scripts/test-mounted-disks.sh)"]
fn the_drain_detaches_mounted_disks() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let files = files();
    let image = erofs_image(dir.path(), &files);
    let disks = dir.path().join("host");
    std::fs::create_dir(&disks).unwrap();
    let mut daemon = Daemon::cold(&disks);
    let version = import(&mut daemon, &image);
    let mounted = mount_disk(&mut daemon, version);
    let mnt = dir.path().join("mnt");
    std::fs::create_dir(&mnt).unwrap();
    run("mount", &["-t", "erofs", "-o", "ro", &mounted.device, mnt.to_str().unwrap()]);
    assert_eq!(std::fs::read(mnt.join("hello")).unwrap(), files[0].1);

    let drained = daemon.runtime.block_on(daemon.inner.drain(std::time::Duration::from_secs(30)));
    assert_eq!(drained, Ok(()));
    let id = mounted.device.trim_start_matches("/dev/ublkb");
    assert!(!Path::new(&format!("/sys/block/ublkb{id}")).exists(), "its disk there still");
    assert!(!Path::new(&format!("/dev/ublkc{id}")).exists(), "its character device there still");
    assert_eq!(ublk_held(), (vec![], vec![]));
    run("umount", &[mnt.to_str().unwrap()]);
}

/// Repeated mount/unmount cycles of the same version and simultaneous mounts of distinct versions
/// leak no ublk devices, io_uring FDs, or queue threads, and a forced unmount while EROFS is still
/// mounted detaches cleanly and allows immediate remount of the same version.
#[test]
#[ignore = "root's: serves a ublk device and mounts an EROFS on it (scripts/test-mounted-disks.sh)"]
fn repeated_and_concurrent_mounts_and_forced_unmount_remount_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    shared_bucket(dir.path());
    let files_a = vec![("a.txt", b"disk-a-payload\n".to_vec()), ("bin", common::pattern(11))];
    let files_b = vec![("b.txt", b"disk-b-payload\n".to_vec()), ("bin", common::pattern(29))];
    let dir_a = dir.path().join("img-a");
    let dir_b = dir.path().join("img-b");
    std::fs::create_dir(&dir_a).unwrap();
    std::fs::create_dir(&dir_b).unwrap();
    let image_a = erofs_image(&dir_a, &files_a);
    let image_b = erofs_image(&dir_b, &files_b);

    let host = dir.path().join("host");
    std::fs::create_dir(&host).unwrap();
    let mut daemon = Daemon::cold(&host);
    let ver_a = import(&mut daemon, &image_a);
    let ver_b = import(&mut daemon, &image_b);

    // 1. Repeated mount/unmount cycles leak zero FDs, threads, or device nodes.
    for _ in 0..5 {
        let mounted = mount_disk(&mut daemon, ver_a);
        assert!(Path::new(&mounted.device).exists());
        unmount_disk(&mut daemon, ver_a, false).unwrap();
        assert!(!Path::new(&mounted.device).exists());
        assert_eq!(ublk_held(), (vec![], vec![]));
    }

    // 2. Two distinct versions mounted simultaneously serve independent EROFS filesystems.
    let m_a = mount_disk(&mut daemon, ver_a);
    let m_b = mount_disk(&mut daemon, ver_b);
    assert_ne!(m_a.device, m_b.device);
    let mnt_a = dir.path().join("mnt-a");
    let mnt_b = dir.path().join("mnt-b");
    std::fs::create_dir(&mnt_a).unwrap();
    std::fs::create_dir(&mnt_b).unwrap();
    run("mount", &["-t", "erofs", "-o", "ro", &m_a.device, mnt_a.to_str().unwrap()]);
    run("mount", &["-t", "erofs", "-o", "ro", &m_b.device, mnt_b.to_str().unwrap()]);
    assert_eq!(std::fs::read(mnt_a.join("a.txt")).unwrap(), files_a[0].1);
    assert_eq!(std::fs::read(mnt_b.join("b.txt")).unwrap(), files_b[0].1);

    // 3. Forced unmount while EROFS is still mounted detaches immediately and lets the same
    //    version be remounted cleanly on a new ublk device.
    unmount_disk(&mut daemon, ver_a, true).unwrap();
    let m_a2 = mount_disk(&mut daemon, ver_a);
    let mnt_a2 = dir.path().join("mnt-a2");
    std::fs::create_dir(&mnt_a2).unwrap();
    run("mount", &["-t", "erofs", "-o", "ro", &m_a2.device, mnt_a2.to_str().unwrap()]);
    assert_eq!(std::fs::read(mnt_a2.join("bin")).unwrap(), files_a[1].1);

    run("umount", &[mnt_a2.to_str().unwrap()]);
    run("umount", &[mnt_b.to_str().unwrap()]);
    run("umount", &[mnt_a.to_str().unwrap()]);
    unmount_disk(&mut daemon, ver_a, false).unwrap();
    unmount_disk(&mut daemon, ver_b, false).unwrap();
    assert_eq!(ublk_held(), (vec![], vec![]));
}
