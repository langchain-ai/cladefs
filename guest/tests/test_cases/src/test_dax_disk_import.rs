// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side filesystem image import into `F_DISK` `block_device::BlockDevice` cells (`/dev/vext0`):
//!
//! 1. `dax-disk-import-ext4`: imports a 2-layer OCI image (gzipped lower + raw upper, with
//!    permissions including setuid/sticky, arbitrary uid/gid, mtimes, symlinks short & long,
//!    hard links, char/block devices, FIFO, `security.capability` + `user.origin` xattrs,
//!    3 MiB file, 1 MiB holey file, whiteouts, opaque dir, implicit dirs) via `ImportImage`
//!    (`IMPORT_FILESYSTEM_EXT4`, `make_version = true`) into a 128 MiB `BlockDevice` cell, forks
//!    its version, boots a Firecracker VM on `/dev/vext0` inside a 256 MiB DAX window, runs
//!    `e2fsck -f -n`, mounts `-o dax=always`, verifies every entry + DAX + writes on the fork +
//!    post-write `e2fsck -f -n` + persistence across remount, and verifies fork isolation on the
//!    host.
//! 2. `dax-disk-import-xfs`: imports a 2-layer OCI image via `ImportImage`
//!    (`IMPORT_FILESYSTEM_XFS`, `make_version = true`) into a 320 MiB `BlockDevice` cell, forks
//!    its version, boots a Firecracker VM on `/dev/vext0` inside a 512 MiB DAX window, runs
//!    `xfs_repair -n`, mounts `-o dax=always`, verifies permissions (including sticky/setuid),
//!    uid/gid, mtimes, symlinks, devices, FIFO, `user.origin` xattr, whiteouts, opaque dir,
//!    file contents, DAX, `FICLONE` reflinks + CoW overwrites (full-page, sub-page copy-around,
//!    tail-page, `mmap(MAP_SHARED)` CoW fault, and `FALLOC_FL_UNSHARE_RANGE`) + `fsync` +
//!    post-write `xfs_repair -n` + persistence across remount.

use macros::{guest, host};

/// Which filesystem format to import and test on `/dev/vext0`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DiskFsKind {
    Ext4,
    Xfs,
}

pub struct TestDaxDiskImport {
    pub fs: DiskFsKind,
}

const MTIME: u64 = 1_600_000_000;
const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/sh\n";
const NOTES: &[u8] = b"the user's notes\n";
const MOTD: &[u8] = b"replaced by the upper layer\n";
const CAPABILITY: [u8; 20] = [1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(feature = "guest")]
const WRITTEN: &str = "written-by-the-guest";

const EXT4_CAPACITY: u64 = 128 << 20;
#[cfg_attr(feature = "guest", allow(dead_code))]
const EXT4_WINDOW: u64 = 256 << 20;
const XFS_CAPACITY: u64 = 320 << 20;
#[cfg_attr(feature = "guest", allow(dead_code))]
const XFS_WINDOW: u64 = 512 << 20;

fn large() -> Vec<u8> {
    (0..(3 << 20) + 4321).map(|i: usize| (i % 251) as u8 ^ (i / 4096) as u8).collect()
}

fn holey() -> Vec<u8> {
    [&b"before the hole"[..], &[0; 1 << 20], b"after the hole"].concat()
}

fn long_symlink_target() -> String {
    "a".repeat(300)
}

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context as _;
    use cladefs::cladefsd::control::proto::{
        ForkCellRequest, ImportFilesystem, ImportImageRequest,
    };
    use cladefs::import::testing::{Entry, Kind, gzip, layer, oci_layout, opaque, whiteout};
    use cladefs::testing::control_path;
    use std::path::PathBuf;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache e2fsprogs xfsprogs xfsprogs-extra util-linux
";

    fn layers(fs: DiskFsKind) -> anyhow::Result<Vec<Vec<u8>>> {
        let large = large();
        let holey = holey();
        let long_sym = long_symlink_target();
        let ping_xattrs: &[(&str, &[u8])] = match fs {
            DiskFsKind::Ext4 => &[("security.capability", &CAPABILITY), ("user.origin", b"lower")],
            DiskFsKind::Xfs => &[("user.origin", b"lower")],
        };
        let mut lower_entries = vec![
            Entry::new("etc", Kind::Dir).mtime(MTIME + 1),
            Entry::new("etc/passwd", Kind::File(PASSWD)).mtime(MTIME + 2),
            Entry::new("etc/motd", Kind::File(b"the lower layer's\n")),
            Entry::new("tmp", Kind::Dir).perm(0o1777).mtime(MTIME),
            Entry::new("usr/bin/sudo", Kind::File(b"#!/bin/false\n")).perm(0o4755).mtime(MTIME),
            Entry::new("bin/ping", Kind::File(b"#!/bin/false\n"))
                .perm(0o755)
                .mtime(MTIME)
                .xattrs(ping_xattrs),
            Entry::new("home/user", Kind::Dir).perm(0o700).owner(1000, 1000).mtime(MTIME),
            Entry::new("home/user/notes", Kind::File(NOTES))
                .perm(0o600)
                .owner(1000, 100)
                .mtime(MTIME),
            Entry::new("home/user/link", Kind::Symlink("notes")).owner(1000, 100).mtime(MTIME),
            Entry::new("home/user/longlink", Kind::Symlink(&long_sym))
                .owner(1000, 100)
                .mtime(MTIME),
            Entry::new("dev/null", Kind::CharDevice(1, 3)).perm(0o666).mtime(MTIME),
            Entry::new("dev/sda1", Kind::BlockDevice(8, 1)).perm(0o660).owner(0, 6).mtime(MTIME),
            Entry::new("run/fifo", Kind::Fifo).perm(0o620).mtime(MTIME),
            Entry::new("data/large", Kind::File(&large)).mtime(MTIME),
            Entry::new("data/holey", Kind::File(&holey)).mtime(MTIME),
            Entry::new("gone", Kind::File(b"whited out\n")),
            Entry::new("cache/stale", Kind::File(b"stale\n")),
        ];
        if fs == DiskFsKind::Ext4 {
            lower_entries.push(Entry::new("home/user/hard", Kind::HardLink("home/user/notes")));
        }
        let lower = layer(&lower_entries)?;
        let upper = layer(&[
            Entry::new(&whiteout("gone"), Kind::File(b"")),
            Entry::new(&opaque("cache"), Kind::File(b"")),
            Entry::new("cache/fresh", Kind::File(b"fresh\n")).mtime(MTIME),
            Entry::new("etc/motd", Kind::File(MOTD)).owner(1, 2).mtime(MTIME + 3),
        ])?;
        Ok(vec![gzip(&lower)?, upper])
    }

    impl Test for TestDaxDiskImport {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            180
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let dir = &test_setup.tmp_dir;
            let layout = dir.join("image");
            oci_layout(&layout, "cladefs/test:disk-import", &layers(self.fs)?)?;

            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let control = crate::common::control(&cladefsd)?;
            let (capacity, window, proto_fs) = match self.fs {
                DiskFsKind::Ext4 => (EXT4_CAPACITY, EXT4_WINDOW, ImportFilesystem::Ext4),
                DiskFsKind::Xfs => (XFS_CAPACITY, XFS_WINDOW, ImportFilesystem::Xfs),
            };
            let imported = control.call(async |client| {
                client
                    .import_image(ImportImageRequest {
                        capacity,
                        image: control_path(&layout),
                        reference: "cladefs/test:disk-import".into(),
                        tenant: 0,
                        filesystem: proto_fs.into(),
                        make_version: true,
                        ephemeral: false,
                    })
                    .await
            })?;
            anyhow::ensure!(imported.version != 0, "expected non-zero version from import_image");
            let base = cladefs::CellId { tenant: imported.tenant, id: imported.cell };
            let fork = control
                .call(async |client| {
                    client
                        .fork_cell(ForkCellRequest {
                            tenant: base.tenant,
                            cell: base.id,
                            version: imported.version,
                            ..Default::default()
                        })
                        .await
                })
                .map(|r| cladefs::CellId { tenant: r.tenant, id: r.cell })?;

            let mut vm = Vm::new(2, 512)?;
            vm.memory_backend(&cladefsd);
            vm.guest_kernel()?;
            vm.cell_id_served("disk", fork, capacity, 0, &cladefsd);
            vm.disk_window(window);
            let firecracker =
                vm.spawn_api(&root, &test_setup.test_case, "guest", &Vm::api_socket("guest"))?;
            let (status, console) = firecracker.wait()?;
            crate::vm::split_console(std::fs::File::open(&console)?)?;
            anyhow::ensure!(status.success(), "the guest VM exited {status}");
            Ok(())
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if output == "OK\n" {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!("expected \"OK\\n\", got {output:?}"))
            }
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::is_dax;
    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const FICLONE: u64 = 0x4004_9409;
    const FS_IOC_FIEMAP: u64 = 0xC020_660B;
    const FIEMAP_EXTENT_SHARED: u32 = 0x2000;
    const FALLOC_FL_UNSHARE_RANGE: libc::c_int = 0x40;

    fn ficlone(src_path: &str, dst_path: &str) {
        let src = fs::File::open(src_path).unwrap();
        let dst = fs::File::create(dst_path).unwrap();
        // SAFETY: `dst` and `src` are valid open file descriptors on the same XFS mount.
        let ret = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
        assert_eq!(ret, 0, "FICLONE {src_path} -> {dst_path}: {}", std::io::Error::last_os_error());
    }

    fn has_shared_extents(file_path: &str) -> bool {
        #[repr(C)]
        struct Fiemap {
            fm_start: u64,
            fm_length: u64,
            fm_flags: u32,
            fm_mapped_extents: u32,
            fm_extent_count: u32,
            fm_reserved: u32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct FiemapExtent {
            fe_logical: u64,
            fe_physical: u64,
            fe_length: u64,
            fe_reserved64: [u64; 2],
            fe_flags: u32,
            fe_reserved: [u32; 3],
        }
        const MAX_EXTS: usize = 64;
        let hdr_size = std::mem::size_of::<Fiemap>();
        let ext_size = std::mem::size_of::<FiemapExtent>();
        let mut buf = vec![0u64; (hdr_size + MAX_EXTS * ext_size).div_ceil(8)];
        let file = fs::File::open(file_path).unwrap();
        let hdr_ptr = buf.as_mut_ptr().cast::<Fiemap>();
        // SAFETY: `buf` is 8-byte aligned and sized for `Fiemap` + `MAX_EXTS` extents.
        unsafe {
            hdr_ptr.write(Fiemap {
                fm_start: 0,
                fm_length: u64::MAX,
                fm_flags: 0,
                fm_mapped_extents: 0,
                fm_extent_count: MAX_EXTS as u32,
                fm_reserved: 0,
            });
            let ret = libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP as _, hdr_ptr);
            assert_eq!(ret, 0, "FS_IOC_FIEMAP {file_path}: {}", std::io::Error::last_os_error());
            let mapped = ((*hdr_ptr).fm_mapped_extents as usize).min(MAX_EXTS);
            let exts = buf.as_ptr().cast::<u8>().add(hdr_size).cast::<FiemapExtent>();
            (0..mapped).any(|i| ((*exts.add(i)).fe_flags & FIEMAP_EXTENT_SHARED) != 0)
        }
    }

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount(fs_kind: DiskFsKind) {
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let fstype = match fs_kind {
            DiskFsKind::Ext4 => c"ext4",
            DiskFsKind::Xfs => c"xfs",
        };
        let opts = c"dax=always";
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, opts.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount -o dax=always: {}", std::io::Error::last_os_error());
    }

    fn umount() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    fn fsck(fs_kind: DiskFsKind) {
        match fs_kind {
            DiskFsKind::Ext4 => run("e2fsck", &["-f", "-n", DEVICE]),
            DiskFsKind::Xfs => run("xfs_repair", &["-n", DEVICE]),
        }
    }

    fn path(rel: &str) -> String {
        format!("{MNT}/{rel}")
    }

    fn stat(rel: &str) -> (u32, u32, u32, i64) {
        let md = fs::symlink_metadata(path(rel)).unwrap();
        (md.mode(), md.uid(), md.gid(), md.mtime())
    }

    fn xattr(rel: &str, name: &str) -> Vec<u8> {
        let (p, n) = (CString::new(path(rel)).unwrap(), CString::new(name).unwrap());
        let mut value = vec![0u8; 256];
        // SAFETY: valid NUL-terminated C strings and writable `value` buffer.
        let len = unsafe {
            libc::lgetxattr(p.as_ptr(), n.as_ptr(), value.as_mut_ptr().cast(), value.len())
        };
        assert!(len >= 0, "lgetxattr {rel} {name}: {}", std::io::Error::last_os_error());
        value.truncate(len as usize);
        value
    }

    fn names(rel: &str) -> Vec<String> {
        let mut out: Vec<String> = fs::read_dir(path(rel))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "lost+found")
            .collect();
        out.sort();
        out
    }

    impl Test for TestDaxDiskImport {
        fn in_guest(self: Box<Self>) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !std::path::Path::new("/sys/block/vext0").exists() {
                assert!(std::time::Instant::now() < deadline, "no /dev/vext0 30 s after boot");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let expected_bytes = match self.fs {
                DiskFsKind::Ext4 => EXT4_CAPACITY,
                DiskFsKind::Xfs => XFS_CAPACITY,
            };
            let sectors: u64 =
                fs::read_to_string("/sys/block/vext0/size").unwrap().trim().parse().unwrap();
            assert_eq!(sectors * 512, expected_bytes, "imported disk size");

            // Check filesystem integrity BEFORE mounting.
            fsck(self.fs);

            fs::create_dir_all(MNT).unwrap();
            mount(self.fs);

            let mtime = MTIME as i64;
            assert_eq!(stat("etc"), (0o40755, 0, 0, mtime + 1));
            assert_eq!(stat("etc/passwd"), (0o100644, 0, 0, mtime + 2));
            assert_eq!(fs::read(path("etc/passwd")).unwrap(), PASSWD);
            assert_eq!(stat("tmp"), (0o41777, 0, 0, mtime));
            assert_eq!(stat("usr/bin/sudo"), (0o104755, 0, 0, mtime));
            assert_eq!(stat("usr"), (0o40755, 0, 0, 0));

            if self.fs == DiskFsKind::Ext4 {
                assert_eq!(xattr("bin/ping", "security.capability"), CAPABILITY);
            }
            assert_eq!(xattr("bin/ping", "user.origin"), b"lower");

            assert_eq!(stat("home/user"), (0o40700, 1000, 1000, mtime));
            assert_eq!(stat("home/user/notes"), (0o100600, 1000, 100, mtime));
            if self.fs == DiskFsKind::Ext4 {
                let notes = fs::metadata(path("home/user/notes")).unwrap();
                let hard = fs::metadata(path("home/user/hard")).unwrap();
                assert_eq!((hard.ino(), hard.nlink()), (notes.ino(), 2));
                assert_eq!(fs::read(path("home/user/hard")).unwrap(), NOTES);
            }
            assert_eq!(stat("home/user/link"), (0o120777, 1000, 100, mtime));
            assert_eq!(fs::read_link(path("home/user/link")).unwrap().to_str(), Some("notes"));
            assert_eq!(fs::read(path("home/user/link")).unwrap(), NOTES);
            assert_eq!(
                fs::read_link(path("home/user/longlink")).unwrap().to_str(),
                Some(long_symlink_target().as_str())
            );

            let null = fs::symlink_metadata(path("dev/null")).unwrap();
            assert!(null.file_type().is_char_device());
            assert_eq!(
                (null.mode() & 0o7777, libc::major(null.rdev()), libc::minor(null.rdev())),
                (0o666, 1, 3)
            );
            let sda1 = fs::symlink_metadata(path("dev/sda1")).unwrap();
            assert!(sda1.file_type().is_block_device());
            assert_eq!((sda1.gid(), libc::major(sda1.rdev()), libc::minor(sda1.rdev())), (6, 8, 1));
            assert_eq!(stat("run/fifo"), (0o10620, 0, 0, mtime));

            assert_eq!(fs::read(path("data/large")).unwrap(), large());
            assert_eq!(fs::read(path("data/holey")).unwrap(), holey());
            assert!(is_dax(&path("data/large")), "imported large file must be DAX");

            // Upper layer overrides, whiteout, opaque directory.
            assert_eq!(stat("etc/motd"), (0o100644, 1, 2, mtime + 3));
            assert_eq!(fs::read(path("etc/motd")).unwrap(), MOTD);
            assert!(!fs::exists(path("gone")).unwrap());
            assert_eq!(names("cache"), ["fresh"]);
            assert_eq!(
                names(""),
                ["bin", "cache", "data", "dev", "etc", "home", "run", "tmp", "usr"]
            );

            // Guest writes to the forked disk persist across unmount/fsck/remount.
            fs::write(path(WRITTEN), b"the fork's own").unwrap();
            assert!(is_dax(&path(WRITTEN)), "written file must be DAX");

            // On XFS (default `reflink=1` + `-o dax=always`), verify `FICLONE` block sharing,
            // CoW overwrites across full-page pwrite, sub-page copy-around, tail-page pwrite,
            // `mmap(MAP_SHARED)` CoW faults, and `FALLOC_FL_UNSHARE_RANGE`, plus persistence.
            let mut expected_cow = Vec::new();
            if self.fs == DiskFsKind::Xfs {
                let src = path("data/large");
                let cow = path("clone-cow");
                let unshared = path("clone-unshare");
                ficlone(&src, &cow);
                ficlone(&src, &unshared);
                assert!(is_dax(&cow), "reflink clone-cow must be DAX");
                assert!(is_dax(&unshared), "reflink clone-unshare must be DAX");
                assert!(has_shared_extents(&cow), "clone-cow must share extents after FICLONE");
                assert!(
                    has_shared_extents(&unshared),
                    "clone-unshare must share extents after FICLONE"
                );

                expected_cow = large();
                let cow_file = fs::OpenOptions::new().read(true).write(true).open(&cow).unwrap();
                // 1. Full-page CoW overwrite at offset 0.
                let page0 = vec![0xA1u8; 4096];
                cow_file.write_all_at(&page0, 0).unwrap();
                expected_cow[0..4096].copy_from_slice(&page0);
                // 2. Sub-page unaligned CoW overwrite (exercises `dax_iomap_copy_around`).
                let unaligned_off = 4096 + 137;
                let unaligned_patch = vec![0xB2u8; 500];
                cow_file.write_all_at(&unaligned_patch, unaligned_off as u64).unwrap();
                expected_cow[unaligned_off..unaligned_off + unaligned_patch.len()]
                    .copy_from_slice(&unaligned_patch);
                // 3. `mmap(MAP_SHARED)` CoW write fault + `msync` on page 2.
                let mmap_off = 8192usize;
                let mmap_len = 4096usize;
                {
                    let mut mapping =
                        crate::guest_dax::SharedMapping::new(&cow_file, mmap_off, mmap_len);
                    mapping.write(0, &[0xC3; 4096]);
                    mapping.sync();
                }
                expected_cow[mmap_off..mmap_off + mmap_len].fill(0xC3);
                // 4. Tail-page CoW overwrite across the non-page-aligned EOF.
                let tail_off = 3 << 20;
                let tail_patch = vec![0xD4u8; expected_cow.len() - tail_off];
                cow_file.write_all_at(&tail_patch, tail_off as u64).unwrap();
                expected_cow[tail_off..].copy_from_slice(&tail_patch);
                cow_file.sync_all().unwrap();

                // 5. Explicit `FALLOC_FL_UNSHARE_RANGE` (exercises `dax_unshare_iter`).
                let unshare_file =
                    fs::OpenOptions::new().read(true).write(true).open(&unshared).unwrap();
                // SAFETY: valid open R/W fd on DAX XFS.
                let ret = unsafe {
                    libc::fallocate(
                        unshare_file.as_raw_fd(),
                        FALLOC_FL_UNSHARE_RANGE,
                        0,
                        expected_cow.len() as libc::off_t,
                    )
                };
                assert_eq!(
                    ret,
                    0,
                    "fallocate(FALLOC_FL_UNSHARE_RANGE): {}",
                    std::io::Error::last_os_error()
                );
                unshare_file.sync_all().unwrap();
                assert!(
                    !has_shared_extents(&unshared),
                    "clone-unshare must have no shared extents after FALLOC_FL_UNSHARE_RANGE"
                );
            }

            umount();
            fsck(self.fs);
            mount(self.fs);
            assert_eq!(fs::read(path(WRITTEN)).unwrap(), b"the fork's own");
            if self.fs == DiskFsKind::Xfs {
                assert_eq!(
                    fs::read(path("data/large")).unwrap(),
                    large(),
                    "original imported file must stay intact after clone CoW writes"
                );
                assert_eq!(
                    fs::read(path("clone-cow")).unwrap(),
                    expected_cow,
                    "CoW overwrites on reflinked DAX file must persist across remount"
                );
                assert!(is_dax(&path("clone-cow")), "clone-cow must remain DAX after remount");
                assert_eq!(
                    fs::read(path("clone-unshare")).unwrap(),
                    large(),
                    "unshared clone must retain original bytes across remount"
                );
                assert!(
                    !has_shared_extents(&path("clone-unshare")),
                    "clone-unshare must stay unshared after remount"
                );
            }
            umount();
            println!("OK");
        }
    }
}
