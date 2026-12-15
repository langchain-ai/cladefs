// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A block-device cell as a disk, which stock ext4 or XFS mounts with DAX (doc-4's `F_DISK`, board 14870):
//! the extent device's window is a pmem device's memory, the memory backend's, which serves it from
//! the cell's image, and the guest's virtio-extent driver makes a disk of it, `/dev/vext0`.
//!
//! All cases reset a writer and boot a reader on the same cell. The sparse cases probe
//! raw disk offsets directly (sparse.rs). The ext4 case also exercises journal replay:
//!
//! 1. `write`: makes ext4 on the disk (discarding it whole), mounts it `-o dax`, writes a file with
//!    write(2) and another through a shared mapping, each synced, both DAX; writes a third, synced,
//!    notes where its blocks are, removes it and trims the filesystem, and reads zeros there on the
//!    disk; notes them in a file, synced; and resets the VM at once, unsynced and unmounted, as a
//!    crash does.
//! 2. `read`: mounts the filesystem, which replays its journal, and unmounts it; checks it with
//!    e2fsck, which finds nothing to fix; mounts it again, `-o dax`, and reads both files as
//!    written, DAX, and zeros where the third's blocks were: what the trim discarded is the cell's
//!    image's, read in anew.

use macros::{guest, host};

#[cfg(feature = "guest")]
mod sparse;

pub enum TestDaxDisk {
    Ext4,
    Sparse,
    LargeSparse,
    LargeXfs,
    /// Compare the same set of sparse I/Os on different window sizes and kernels.
    Profile(u64),
}

impl TestDaxDisk {
    fn window(&self) -> u64 {
        match self {
            Self::Ext4 => 256 << 20,
            Self::LargeSparse | Self::LargeXfs => 10 << 40,
            Self::Sparse => 64 << 30,
            Self::Profile(window) => *window,
        }
    }

    #[cfg(feature = "host")]
    fn uses_oracle(&self) -> bool {
        matches!(self, Self::Ext4 | Self::LargeXfs)
    }
}

/// AF_VSOCK port for host-side Untracked DAX Mutation Oracle barriers.
const ORACLE_PORT: u32 = 5081;

/// What the guest is: `write`, the first VM, or `read`, the second.
const ROLE: &str = "CLADEFS_DAX_DISK_ROLE";
/// The written files' bytes, and the byte at each offset of each: a pattern a lost or torn write
/// would break.
#[cfg_attr(feature = "host", allow(dead_code))]
const FILE_LEN: usize = 8 << 20;
#[cfg_attr(feature = "host", allow(dead_code))]
fn byte_at(offset: usize, seed: u8) -> u8 {
    seed ^ (offset % 251) as u8
}

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, create_disk_cell, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache e2fsprogs util-linux
";

    impl TestDaxDisk {
        fn capacity(&self) -> u64 {
            match self {
                // Match the default Firecracker launch plan, where cell capacity sizes the window.
                Self::LargeSparse | Self::LargeXfs => self.window(),
                // Leave the small fixtures room for both the disk image and its tree.
                _ => 2 * self.window(),
            }
        }

        /// Boots a VM in role `role` on the disk of `cell`, and waits for it to end, passing on what
        /// its guest said.
        fn boot(
            &self,
            test_setup: &TestSetup,
            root: &Path,
            role: &str,
            cell: cladefs::CellId,
            cladefsd: &Path,
        ) -> anyhow::Result<()> {
            let ram_mib = match self {
                Self::LargeSparse | Self::LargeXfs => 4096,
                _ => 512,
            };
            let mut vm = Vm::new(2, ram_mib)?;
            vm.memory_backend(cladefsd);
            vm.guest_kernel()?;
            vm.cell_id_served("disk", cell, self.capacity(), 0, cladefsd);
            vm.disk_window(self.window());
            vm.env(&CString::new(format!("{ROLE}={role}"))?);
            vm.root_image(&format!("{role}.rootfs.ext4"));
            let oracle_listener = if self.uses_oracle() && role == "read" {
                let (uds, listener) = crate::dax_oracle::bind_oracle_listener(
                    &test_setup.test_case,
                    role,
                    ORACLE_PORT,
                )?;
                vm.vsock(&uds);
                Some((uds, listener))
            } else {
                None
            };
            let firecracker =
                vm.spawn_api(root, &test_setup.test_case, role, &Vm::api_socket(role))?;
            if let Some((uds, listener)) = oracle_listener {
                crate::dax_oracle::wait_vm_with_oracle(
                    firecracker,
                    &uds,
                    ORACLE_PORT,
                    &listener,
                    cladefsd,
                    &[cell],
                    role,
                    std::time::Duration::from_secs(120),
                    1,
                )?;
                return Ok(());
            }
            let (status, console) = firecracker.wait()?;
            crate::vm::split_console(std::fs::File::open(&console)?)?;
            anyhow::ensure!(status.success(), "the {role} VM exited {status}");
            Ok(())
        }
    }

    impl Test for TestDaxDisk {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            let image = match *self {
                Self::LargeXfs => "FROM alpine:3.22\nRUN apk add --no-cache xfsprogs util-linux\n",
                _ => CONTAINERFILE,
            };
            Some(crate::rootfs::Image::new(image))
        }

        fn timeout_secs(&self) -> u64 {
            180
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let cell = create_disk_cell(&cladefsd, self.capacity())?;
            self.boot(&test_setup, &root, "write", cell, &cladefsd)?;
            self.boot(&test_setup, &root, "read", cell, &cladefsd)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            // say_out begins its line anew.
            let expected = "\nWRITTEN\nOK\n";
            if output == expected {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!("expected {expected:?}, got {output:?}"))
            }
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::{disk_window, is_dax};
    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    /// Written with write(2).
    const WRITTEN: &str = "/mnt/disk/written";
    /// Written through a shared mapping.
    const MAPPED: &str = "/mnt/disk/mapped";
    /// Written 4 KiB at a time, fdatasync'd each time.
    const SMALL: &str = "/mnt/disk/small";
    const SMALL_PAGES: usize = 50;
    /// Removed and trimmed.
    const TRIMMED: &str = "/mnt/disk/trimmed";
    /// Where the trimmed file's blocks were on the disk: lines of an offset and a length.
    const WHERE: &str = "/mnt/disk/where";

    fn pattern(seed: u8) -> Vec<u8> {
        (0..FILE_LEN).map(|i| byte_at(i, seed)).collect()
    }

    fn mount(kind: &std::ffi::CStr, options: &str) {
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let data = CString::new(options).unwrap();
        // SAFETY: plain C strings, alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), kind.as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount -o {options:?}: {}", std::io::Error::last_os_error());
    }

    fn umount() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: a plain C string, alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    /// Runs `program`, what it prints said on standard error: standard output is the test's.
    fn run(program: &str, args: &[&str]) {
        let status = (std::process::Command::new(program).args(args))
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    /// `FS_IOC_FIEMAP` of `struct fiemap` with 32 extents: `_IOWR('f', 11, struct fiemap)`.
    // As the C library types requests: musl's an int, glibc's an unsigned long.
    const FS_IOC_FIEMAP: libc::Ioctl = 0xc020_660b_u32 as libc::Ioctl;
    const FIEMAP_FLAG_SYNC: u32 = 1;
    const FIEMAP_EXTENT_LAST: u32 = 1;
    /// `FITRIM`: `_IOWR('X', 121, struct fstrim_range)`.
    const FITRIM: libc::Ioctl = 0xc018_5879_u32 as libc::Ioctl;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FiemapExtent {
        logical: u64,
        physical: u64,
        length: u64,
        reserved64: [u64; 2],
        flags: u32,
        reserved: [u32; 3],
    }

    #[repr(C)]
    #[derive(Default)]
    struct Fiemap {
        start: u64,
        length: u64,
        flags: u32,
        mapped_extents: u32,
        extent_count: u32,
        reserved: u32,
        extents: [FiemapExtent; 32],
    }

    /// Where `path`'s blocks are on the disk: each extent's offset and length, in bytes.
    fn extents(path: &str) -> Vec<(u64, u64)> {
        let file = fs::File::open(path).unwrap();
        let mut map = Fiemap {
            length: u64::MAX,
            flags: FIEMAP_FLAG_SYNC,
            extent_count: 32,
            ..Default::default()
        };
        // SAFETY: FS_IOC_FIEMAP fills `map`, of room for its 32 extents, alive for the call.
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut map) };
        assert_eq!(ret, 0, "FIEMAP of {path}: {}", std::io::Error::last_os_error());
        let found = &map.extents[..map.mapped_extents as usize];
        assert!(
            found.last().is_some_and(|extent| extent.flags & FIEMAP_EXTENT_LAST != 0),
            "{path}'s extents, more than 32, or none"
        );
        found.iter().map(|extent| (extent.physical, extent.length)).collect()
    }

    /// Reads `len` bytes of the disk at `offset`, past its page cache, and checks they're zeros.
    fn zeros_at(offset: u64, len: u64) {
        let disk =
            fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(DEVICE).unwrap();
        let layout = std::alloc::Layout::from_size_align(len as usize, 4096).unwrap();
        // SAFETY: a buffer of `len` bytes, aligned for O_DIRECT, freed below.
        let buf = unsafe { std::alloc::alloc_zeroed(layout) };
        // SAFETY: the buffer just made, of `len` bytes.
        let bytes = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
        bytes.fill(0xff);
        disk.read_exact_at(bytes, offset).unwrap();
        let first = bytes.iter().position(|&byte| byte != 0);
        // SAFETY: allocated above, with `layout`.
        unsafe { std::alloc::dealloc(buf, layout) };
        assert_eq!(first, None, "a trimmed block at {offset:#x}, of {len:#x} bytes, not zeros");
    }

    /// Writes `MAPPED` through a shared mapping, and syncs it.
    fn write_mapped(data: &[u8]) {
        let file = fs::OpenOptions::new().read(true).write(true).create(true).open(MAPPED).unwrap();
        file.set_len(data.len() as u64).unwrap();
        let mut mapping = crate::guest_dax::SharedMapping::new(&file, 0, data.len());
        mapping.write(0, data);
        mapping.sync();
        drop(mapping);
        file.sync_all().unwrap();
    }

    /// The disk's flushes and the nanoseconds they took, all told.
    fn flushes() -> (u64, u64) {
        let text = fs::read_to_string("/sys/block/vext0/flushes").unwrap();
        let mut counts = text.split_whitespace().map(|n| n.parse::<u64>().unwrap());
        (counts.next().unwrap(), counts.next().unwrap())
    }

    /// What 4 KiB written and fdatasync'd 50 times over costs a flush, with the files above written
    /// before: their pages are found unwritten since, so each flush writes a page or so, not
    /// them again. Said, not checked: a measurement.
    fn small_fsyncs() -> String {
        let file = fs::OpenOptions::new().read(true).write(true).create(true).open(SMALL).unwrap();
        let page = vec![0x77u8; 4096];
        let (count, ns) = flushes();
        for i in 0..SMALL_PAGES as u64 {
            file.write_all_at(&page, i * 4096).unwrap();
            file.sync_data().unwrap();
        }
        let (after, after_ns) = flushes();
        let n = after - count;
        format!("{n} flushes, {} µs each", (after_ns - ns) / n.max(1) / 1000)
    }

    /// Writes `TRIMMED`, synced, removes it, and trims the filesystem: where its blocks were.
    fn trim() -> Vec<(u64, u64)> {
        let mut file = fs::File::create(TRIMMED).unwrap();
        file.write_all(&pattern(0x33)).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let blocks = extents(TRIMMED);
        fs::remove_file(TRIMMED).unwrap();
        fs::File::open(MNT).unwrap().sync_all().unwrap();
        // SAFETY: a plain system call.
        unsafe { libc::sync() };
        let mnt = fs::File::open(MNT).unwrap();
        let mut range = [0u64, u64::MAX, 0];
        // SAFETY: FITRIM of a struct fstrim_range, alive for the call.
        let ret = unsafe { libc::ioctl(mnt.as_raw_fd(), FITRIM, range.as_mut_ptr()) };
        assert_eq!(ret, 0, "FITRIM: {}", std::io::Error::last_os_error());
        assert!(range[1] > 0, "FITRIM trimmed nothing");
        blocks
    }

    impl Test for TestDaxDisk {
        fn in_guest(self: Box<Self>) {
            // Its driver adds the disk once the kernel booted, as init starts.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !std::path::Path::new("/sys/block/vext0").exists() {
                assert!(std::time::Instant::now() < deadline, "no disk 30 s after boot");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let sectors = fs::read_to_string("/sys/block/vext0/size").unwrap();
            assert_eq!(
                sectors.trim().parse::<u64>().unwrap(),
                self.window() >> 9,
                "the disk's size"
            );
            let role = std::env::var(ROLE).expect("the VM's role");
            match *self {
                TestDaxDisk::Sparse | TestDaxDisk::LargeSparse => {
                    return sparse::exercise(DEVICE, self.window(), &role);
                }
                TestDaxDisk::Profile(window) => return sparse::profile(DEVICE, window, &role),
                TestDaxDisk::Ext4 | TestDaxDisk::LargeXfs => {}
            }
            fs::create_dir_all(MNT).unwrap();
            let xfs = matches!(*self, TestDaxDisk::LargeXfs);
            let mount_dax = || {
                if xfs {
                    mount(c"xfs", "dax=always");
                    let capacity = crate::guest_dax::fs_bytes(MNT);
                    crate::guest_init::complain_out(&format!("XFS {role} capacity={capacity}"));
                    // XFS excludes its internal log from f_blocks.
                    assert!(
                        (self.window() - (2 << 30)..=self.window()).contains(&capacity),
                        "XFS capacity {capacity}"
                    );
                } else {
                    mount(c"ext4", "dax");
                }
            };
            match role.as_str() {
                "write" => {
                    if xfs {
                        // The fresh cell already reads as zeros. Skip discarding the entire disk.
                        run("mkfs.xfs", &["-K", "-f", "-b", "size=4096", DEVICE]);
                    } else {
                        run("mkfs.ext4", &["-q", "-F", "-b", "4096", DEVICE]);
                    }
                    mount_dax();
                    let mut file = fs::File::create(WRITTEN).unwrap();
                    file.write_all(&pattern(0x5a)).unwrap();
                    file.sync_all().unwrap();
                    drop(file);
                    assert!(is_dax(WRITTEN), "{WRITTEN} isn't DAX");
                    assert_eq!(disk_window(self.window()).made, 0, "writes built struct pages");
                    write_mapped(&pattern(0xa5));
                    assert!(is_dax(MAPPED), "{MAPPED} isn't DAX");
                    assert!(
                        disk_window(self.window()).made > 0,
                        "no DAX fault on a shared mapping"
                    );
                    if !xfs {
                        write_and_trim_ext4();
                    }
                    fs::File::open(MNT).unwrap().sync_all().unwrap();
                    crate::guest_init::say_out("WRITTEN");
                    crate::guest_init::crash();
                }
                "read" => {
                    if !xfs {
                        mount(c"ext4", "");
                        umount();
                        run("e2fsck", &["-f", "-n", DEVICE]);
                    }
                    mount_dax();
                    assert_eq!(fs::read(WRITTEN).unwrap(), pattern(0x5a), "{WRITTEN}");
                    assert_eq!(fs::read(MAPPED).unwrap(), pattern(0xa5), "{MAPPED}");
                    assert!(is_dax(WRITTEN) && is_dax(MAPPED), "the files, mounted again, DAX");
                    assert_eq!(disk_window(self.window()).made, 0, "reads built struct pages");
                    if !xfs {
                        verify_ext4();
                    }
                    umount();
                    let mut oracle = crate::guest_dax::DaxOracleClient::connect(ORACLE_PORT);
                    oracle.verify_clean("dax-disk-read-umounted");
                    oracle.finish();
                    println!("OK");
                }
                role => panic!("no role {role:?}"),
            }
        }
    }

    fn write_and_trim_ext4() {
        let small = small_fsyncs();
        // Pre-allocate `WHERE` before trimming so noting the trimmed ranges overwrites
        // its existing block in place and can't reuse a trimmed block.
        let mut where_file = fs::File::create(WHERE).unwrap();
        where_file.write_all(&[b' '; 4096]).unwrap();
        where_file.sync_all().unwrap();
        let blocks = trim();
        for &(offset, len) in &blocks {
            zeros_at(offset, len);
        }
        let noted: String =
            blocks.iter().map(|(offset, len)| format!("{offset} {len}\n")).collect();
        assert!(noted.len() <= 4096, "{WHERE} exceeded its pre-allocated block");
        where_file.write_all_at(noted.as_bytes(), 0).unwrap();
        where_file.set_len(noted.len() as u64).unwrap();
        where_file.sync_all().unwrap();
        let flushes = fs::read_to_string("/sys/block/vext0/flushes").unwrap();
        crate::guest_init::complain_out(&format!("flushes, ns: {flushes}"));
        crate::guest_init::complain_out(&format!("a 4 KiB fsync's flushes: {small}"));
    }

    fn verify_ext4() {
        assert_eq!(fs::read(SMALL).unwrap(), vec![0x77u8; SMALL_PAGES * 4096], "{SMALL}");
        let noted = fs::read_to_string(WHERE).unwrap();
        assert!(!noted.is_empty(), "no trimmed blocks noted");
        for line in noted.lines() {
            let (offset, len) = line.split_once(' ').unwrap();
            zeros_at(offset.parse().unwrap(), len.parse().unwrap());
        }
    }
}
