// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Deterministic clean-`umount` + cold-reboot matrix guarding `F_DISK` guest-tracked DAX dirty
//! flushes (`0016-dax-ops-flush-hook.patch`, `0017-dax-flush-dirty-entries-before-layout-break-delete.patch`,
//! and future Linux kernel bumps) on both XFS (`dax=always`) and ext4 (`dax`).
//!
//! Exercises every `fs/dax.c` teardown, zeroing, and layout-break path after `MAP_SHARED` writes
//! (without `msync` or prior `fsync`), including `>2 MiB` files crossing 2 MiB PMD boundaries on
//! non-2-MiB-aligned physical extents:
//! - Negative self-test proving the host-side Untracked DAX Mutation Oracle (`VerifyDiskDax`)
//!   catches an exact single-byte unsynced `MAP_SHARED` mutation at its exact disk offset.
//! - `fallocate(0)` default grow, `FALLOC_FL_KEEP_SIZE`, `FALLOC_FL_PUNCH_HOLE`,
//!   `FALLOC_FL_ZERO_RANGE`, `FALLOC_FL_COLLAPSE_RANGE`, `FALLOC_FL_INSERT_RANGE`.
//! - `ftruncate` shrink (unaligned tail-page zeroing + PMD teardown) & regrow, and `ftruncate` grow.
//! - `echo 3 > /proc/sys/vm/drop_caches` + unlinked-inode eviction (`dax_break_layout_final`).
//! - Exact Go-linker pattern (`fallocate` -> `MAP_SHARED` `>2 MiB` -> `ftruncate` grow ->
//!   `MAP_SHARED` tail -> `pwrite` at `0xf5c`).
//! - XFS `FICLONE` reflink + `MAP_SHARED` CoW + `fallocate` punch-hole (XFS case).
//!
//! Each scenario ends with `fsync(fd)`, then settles the filesystem (`sync()`, `FITRIM`, clean
//! `umount()`: `DaxOracleClient::verify_settled`), immediately triggering the host-side Untracked
//! DAX Mutation Oracle while vCPUs are paused, followed by a cold reboot into a fresh reader VM that
//! runs `xfs_repair -n` / `e2fsck -f -n` and verifies every file byte-for-byte.

use macros::{guest, host};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirtyTrackFs {
    Xfs,
    Ext4,
}

impl DirtyTrackFs {
    fn tag(self) -> &'static str {
        match self {
            Self::Xfs => "xfs",
            Self::Ext4 => "ext4",
        }
    }
}

pub struct TestDaxDirtyTracking {
    pub fs: DirtyTrackFs,
}

const ROLE: &str = "CLADEFS_DAX_DIRTY_ROLE";
#[cfg(feature = "host")]
const WINDOW: u64 = 512 << 20;
#[cfg(feature = "host")]
const CAPACITY: u64 = 2 * WINDOW;
const ORACLE_PORT: u32 = 5082;

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, create_disk_cell, setup_rootfs};
    use crate::dax_oracle::{bind_oracle_listener, wait_vm_with_oracle};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache e2fsprogs xfsprogs xfsprogs-extra util-linux
";

    impl TestDaxDirtyTracking {
        fn boot(
            &self,
            test_setup: &TestSetup,
            root: &Path,
            role: &str,
            cell: cladefs::CellId,
            cladefsd: &Path,
            min_barriers: usize,
        ) -> anyhow::Result<()> {
            let mut vm = Vm::new(2, 512)?;
            vm.memory_backend(cladefsd);
            vm.guest_kernel()?;
            vm.cell_id_served("disk", cell, CAPACITY, 0, cladefsd);
            vm.disk_window(WINDOW);
            vm.env(&CString::new(format!("{ROLE}={role}"))?);
            vm.root_image(&format!("{role}.rootfs.ext4"));
            let (uds, listener) = bind_oracle_listener(&test_setup.test_case, role, ORACLE_PORT)?;
            vm.vsock(&uds);
            let firecracker =
                vm.spawn_api(root, &test_setup.test_case, role, &Vm::api_socket(role))?;
            wait_vm_with_oracle(
                firecracker,
                &uds,
                ORACLE_PORT,
                &listener,
                cladefsd,
                &[cell],
                role,
                Duration::from_secs(120),
                min_barriers,
            )?;
            Ok(())
        }
    }

    impl Test for TestDaxDirtyTracking {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            240
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let cell = create_disk_cell(&cladefsd, CAPACITY)?;
            let write_barriers = match self.fs {
                DirtyTrackFs::Xfs => 12,
                DirtyTrackFs::Ext4 => 11,
            };
            self.boot(&test_setup, &root, "write", cell, &cladefsd, write_barriers)?;
            self.boot(&test_setup, &root, "read", cell, &cladefsd, 1)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            let expected = format!("WRITTEN {}\nOK {}\n", self.fs.tag(), self.fs.tag());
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
    use crate::guest_dax::{DaxOracleClient, SharedMapping, is_dax, trim};
    use nix::libc;
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const KIB: usize = 1 << 10;
    const MIB: usize = 1 << 20;

    // Linux fallocate mode flags (`include/uapi/linux/falloc.h`).
    const FALLOC_FL_KEEP_SIZE: libc::c_int = 0x01;
    const FALLOC_FL_PUNCH_HOLE: libc::c_int = 0x02;
    const FALLOC_FL_COLLAPSE_RANGE: libc::c_int = 0x08;
    const FALLOC_FL_ZERO_RANGE: libc::c_int = 0x10;
    const FALLOC_FL_INSERT_RANGE: libc::c_int = 0x20;

    // `FS_IOC_FIEMAP` (`_IOWR('f', 11, struct fiemap)`).
    const FS_IOC_FIEMAP: libc::Ioctl = 0xc020_660b_u32 as libc::Ioctl;
    const FIEMAP_FLAG_SYNC: u32 = 1;
    // `FICLONE` (`_IOW(0x94, 9, int)`).
    const FICLONE: libc::Ioctl = 0x4004_9409_u32 as libc::Ioctl;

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

    fn pattern_byte(offset: usize, seed: u8) -> u8 {
        let page = (offset >> 12) as u8;
        let in_page = (offset % 251) as u8;
        let b = seed ^ page.wrapping_mul(17) ^ in_page;
        if b == 0 { 0x5a } else { b }
    }

    fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| pattern_byte(i, seed)).collect()
    }

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount_dax(fs_kind: DirtyTrackFs) {
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let (fstype, opts) = match fs_kind {
            DirtyTrackFs::Xfs => (c"xfs", "dax=always"),
            DirtyTrackFs::Ext4 => (c"ext4", "dax"),
        };
        let data = CString::new(opts).unwrap();
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount {fstype:?} -o {opts}: {}", std::io::Error::last_os_error());
    }

    fn fallocate(file: &File, mode: libc::c_int, offset: usize, len: usize) {
        // SAFETY: valid fd and non-negative byte offset/length.
        let ret = unsafe { libc::fallocate(file.as_raw_fd(), mode, offset as i64, len as i64) };
        assert_eq!(
            ret,
            0,
            "fallocate(mode={mode:#x}, offset={offset:#x}, len={len:#x}): {}",
            std::io::Error::last_os_error()
        );
    }

    fn first_extent_physical(file: &File) -> u64 {
        let mut map = Fiemap {
            start: 0,
            length: u64::MAX,
            flags: FIEMAP_FLAG_SYNC,
            extent_count: 32,
            ..Default::default()
        };
        // SAFETY: valid fd and aligned `Fiemap` buffer alive for the ioctl.
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut map) };
        assert_eq!(ret, 0, "FS_IOC_FIEMAP: {}", std::io::Error::last_os_error());
        assert!(map.mapped_extents > 0, "FS_IOC_FIEMAP returned no extents");
        map.extents[0].physical
    }

    fn open_rw_create(name: &str) -> (String, File) {
        let path = format!("{MNT}/{name}");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        (path, file)
    }

    /// Allocates and writes `len` bytes of sentinel `0x0f`, then flushes with `fsync` + `sync` so
    /// every extent is already written (`XFS_EXT_NORM`) and `vd->dirty_pages` is drained to 0.
    /// Any subsequent `MAP_SHARED` overwrite (without `msync`) relies exclusively on
    /// `PAGECACHE_TAG_DIRTY` -> `dax_flush()`, so a missing `dax_flush()` before
    /// `dax_delete_mapping_range` cannot be masked by stale `xfs_zero_extent` dirty bits.
    fn prepare_clean_written_file(name: &str, len: usize) -> (String, File) {
        let (path, mut file) = open_rw_create(name);
        let chunk = vec![0x0fu8; 256 * KIB];
        let mut rem = len;
        while rem > 0 {
            let take = rem.min(chunk.len());
            file.write_all(&chunk[..take]).unwrap();
            rem -= take;
        }
        file.sync_all().unwrap();
        // SAFETY: plain sync(2) so `vd->dirty_pages` is completely drained before MAP_SHARED stores.
        unsafe { libc::sync() };
        (path, file)
    }

    fn mmap_write_no_msync(file: &File, offset: usize, data: &[u8]) {
        let page = 4096usize;
        let aligned_off = offset & !(page - 1);
        let delta = offset - aligned_off;
        let map_len = (delta + data.len()).next_multiple_of(page);
        let file_len = file.metadata().unwrap().len() as usize;
        let actual_map_len = map_len.min(file_len - aligned_off);
        assert!(
            delta + data.len() <= actual_map_len,
            "mmap write past EOF: off={offset:#x} len={:#x} file_len={file_len:#x}",
            data.len()
        );
        let mut mapping = SharedMapping::new(file, aligned_off, actual_map_len);
        mapping.write(delta, data);
        // Deliberately do NOT call `mapping.sync()` (msync) before drop!
    }

    fn settle_verify(
        fs_kind: DirtyTrackFs,
        oracle: &mut DaxOracleClient,
        scenario: &str,
        remount: bool,
    ) {
        oracle.verify_settled(&format!("{}-{scenario}", fs_kind.tag()), &[MNT]);
        if remount {
            mount_dax(fs_kind);
        }
    }

    fn assert_file_matches(name: &str, expected: &[u8]) {
        let path = format!("{MNT}/{name}");
        assert!(is_dax(&path), "{path} must have STATX_ATTR_DAX");
        let actual = fs::read(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
        assert_eq!(
            actual.len(),
            expected.len(),
            "{path}: length mismatch (got {:#x}, expected {:#x})",
            actual.len(),
            expected.len()
        );
        if actual != expected {
            let first = actual.iter().zip(expected.iter()).position(|(a, b)| a != b).unwrap();
            let end = (first + 16).min(actual.len());
            panic!(
                "{path}: byte mismatch at file offset {first:#x} (page {:#x}): got {:02x?}, \
                 expected {:02x?}",
                first & !0xfff,
                &actual[first..end],
                &expected[first..end]
            );
        }
    }

    // Deterministic expected byte builders shared by both `write` and cold-reboot `read` VMs.
    fn expected_files(fs_kind: DirtyTrackFs) -> Vec<(&'static str, Vec<u8>)> {
        let mut files: Vec<(&'static str, Vec<u8>)> = Vec::new();

        // 0. oracle-selftest
        let mut selftest = vec![0x11u8; 8 * KIB];
        selftest[123] = 0xee;
        files.push(("oracle-selftest", selftest));

        // 1. fallocate-grow: 5 MiB + 12 KiB (0x11) + 2 MiB + 4 KiB (0x12)
        let mut s1 = pattern_bytes(5 * MIB + 12 * KIB, 0x11);
        s1.extend_from_slice(&pattern_bytes(2 * MIB + 4 * KIB, 0x12));
        files.push(("fallocate-grow", s1));

        // 2. fallocate-keep-size: 3 MiB + 8 KiB (0x21)
        files.push(("fallocate-keep-size", pattern_bytes(3 * MIB + 8 * KIB, 0x21)));

        // 3. fallocate-punch-hole: 5 MiB + 16 KiB (0x31) with 3 punched holes
        let mut s3 = pattern_bytes(5 * MIB + 16 * KIB, 0x31);
        s3[4 * KIB + 512..4 * KIB + 512 + 2048].fill(0);
        s3[2 * MIB - 4 * KIB..2 * MIB - 4 * KIB + 12 * KIB].fill(0);
        s3[3 * MIB..3 * MIB + 2 * MIB + 4 * KIB].fill(0);
        files.push(("fallocate-punch-hole", s3));

        // 4. fallocate-zero-range: 4 MiB + 16 KiB (0x41) -> extended to 4 MiB + 40 KiB
        let mut s4 = pattern_bytes(4 * MIB + 16 * KIB, 0x41);
        s4.resize(4 * MIB + 40 * KIB, 0);
        s4[8 * KIB + 123..8 * KIB + 123 + 6000].fill(0);
        s4[2 * MIB - 8 * KIB..2 * MIB - 8 * KIB + 24 * KIB].fill(0);
        s4[4 * MIB + 8 * KIB..4 * MIB + 40 * KIB].fill(0);
        files.push(("fallocate-zero-range", s4));

        // 5. fallocate-collapse-range: 5 MiB (0x51) minus [1 MiB..2 MiB + 4 KiB)
        let orig5 = pattern_bytes(5 * MIB, 0x51);
        let mut s5 = Vec::with_capacity(4 * MIB - 4 * KIB);
        s5.extend_from_slice(&orig5[..MIB]);
        s5.extend_from_slice(&orig5[2 * MIB + 4 * KIB..]);
        files.push(("fallocate-collapse-range", s5));

        // 6. fallocate-insert-range: 4 MiB (0x61) with 1 MiB + 4 KiB zeros at 1 MiB
        let orig6 = pattern_bytes(4 * MIB, 0x61);
        let mut s6 = Vec::with_capacity(5 * MIB + 4 * KIB);
        s6.extend_from_slice(&orig6[..MIB]);
        s6.resize(2 * MIB + 4 * KIB, 0);
        s6.extend_from_slice(&orig6[MIB..]);
        files.push(("fallocate-insert-range", s6));

        // 7. ftruncate-shrink-regrow: 5 MiB + 12 KiB (0x71) -> shrink 2 MiB + 1234 -> grow 3 MiB + 4 KiB
        let mut s7 = pattern_bytes(5 * MIB + 12 * KIB, 0x71);
        s7.truncate(2 * MIB + 1234);
        s7.resize(3 * MIB + 4 * KIB, 0);
        files.push(("ftruncate-shrink-regrow", s7));

        // 8. ftruncate-grow-dirty: 2 MiB + 64 KiB + 777 (0x81) -> grow 4 MiB + 16 KiB + 4 KiB tail (0x82)
        let mut s8 = pattern_bytes(2 * MIB + 64 * KIB + 777, 0x81);
        s8.resize(4 * MIB + 16 * KIB, 0);
        s8[4 * MIB + 12 * KIB..4 * MIB + 16 * KIB].copy_from_slice(&pattern_bytes(4 * KIB, 0x82));
        files.push(("ftruncate-grow-dirty", s8));

        // 9. drop-caches-keep: 4 MiB + 12 KiB (0x91)
        files.push(("drop-caches-keep", pattern_bytes(4 * MIB + 12 * KIB, 0x91)));

        // 10. go-linker-repro: 5 MiB + 12345 (0xa1) -> grow 6 MiB + 54321 -> tail (0xa2) -> 83 bytes 0x5c at 0xf5c
        let len10_init = 5 * MIB + 12345;
        let len10_final = 6 * MIB + 54321;
        let mut s10 = pattern_bytes(len10_init, 0xa1);
        s10.extend_from_slice(&pattern_bytes(len10_final - len10_init, 0xa2));
        s10[0xf5c..0xf5c + 83].fill(0x5c);
        files.push(("go-linker-repro", s10));

        // 11. XFS reflink CoW + fallocate punch-hole
        if fs_kind == DirtyTrackFs::Xfs {
            let src = pattern_bytes(3 * MIB + 8 * KIB, 0xb1);
            let mut dst = src.clone();
            dst[MIB..].copy_from_slice(&pattern_bytes(2 * MIB + 8 * KIB, 0xb2));
            dst[2 * MIB - 4 * KIB..2 * MIB + 4 * KIB].fill(0);
            files.push(("reflink-src", src));
            files.push(("reflink-dst", dst));
        }

        files
    }

    fn run_write_matrix(fs_kind: DirtyTrackFs) {
        match fs_kind {
            DirtyTrackFs::Xfs => {
                run("mkfs.xfs", &["-K", "-f", "-b", "size=4096", DEVICE]);
            }
            DirtyTrackFs::Ext4 => {
                run("mkfs.ext4", &["-q", "-F", "-b", "4096", DEVICE]);
            }
        }
        mount_dax(fs_kind);

        let mut oracle = DaxOracleClient::connect(ORACLE_PORT);

        // 0. Oracle negative self-test: verify the oracle catches a deliberate unsynced store.
        {
            let (path, mut file) = open_rw_create("oracle-selftest");
            file.write_all(&vec![0x11u8; 8 * KIB]).unwrap();
            file.sync_all().unwrap();
            assert!(is_dax(&path), "{path} must be DAX");
            let phys = first_extent_physical(&file);
            let mut mapping = SharedMapping::new(&file, 0, 8 * KIB);
            mapping.write(123, &[0xee]);
            // Discarding free space leaves a block in use alone, so settling can't hide a store
            // lost there.
            trim(MNT).unwrap();
            oracle.expect_dirty("oracle-selftest", phys + 123, 0xee, 0x11);
            mapping.sync();
            drop(mapping);
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "oracle-selftest-after-sync", true);
        }

        // Non-2-MiB-aligned spacer so subsequent files start at unaligned physical disk offsets.
        {
            let (_path, mut spacer) = open_rw_create("spacer");
            spacer.write_all(&[0x42u8; 12 * KIB]).unwrap();
            spacer.sync_all().unwrap();
        }

        // 1. fallocate(0) default grow on >2 MiB file crossing 2 MiB PMD boundaries (no msync).
        {
            let len1 = 5 * MIB + 12 * KIB;
            let grow = 2 * MIB + 4 * KIB;
            let (path, file) = prepare_clean_written_file("fallocate-grow", len1);
            assert!(is_dax(&path));
            let phys = first_extent_physical(&file);
            assert_ne!(
                phys % (2 * MIB as u64),
                0,
                "spacer failed to place {path} off a 2 MiB physical boundary (phys={phys:#x})"
            );
            mmap_write_no_msync(&file, 0, &pattern_bytes(len1, 0x11));
            fallocate(&file, 0, len1, grow);
            mmap_write_no_msync(&file, len1, &pattern_bytes(grow, 0x12));
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "fallocate-grow", true);
        }

        // 2. fallocate(FALLOC_FL_KEEP_SIZE) past EOF and overlapping dirty PMD region (no msync).
        {
            let len = 3 * MIB + 8 * KIB;
            let (_path, file) = prepare_clean_written_file("fallocate-keep-size", len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(len, 0x21));
            fallocate(&file, FALLOC_FL_KEEP_SIZE, len, 2 * MIB + 16 * KIB);
            fallocate(&file, FALLOC_FL_KEEP_SIZE, MIB, 2 * MIB);
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "fallocate-keep-size", true);
        }

        // 3. fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE): sub-page, PMD-straddling, >2 MiB.
        {
            let len = 5 * MIB + 16 * KIB;
            let (_path, file) = prepare_clean_written_file("fallocate-punch-hole", len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(len, 0x31));
            let mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
            fallocate(&file, mode, 4 * KIB + 512, 2048);
            fallocate(&file, mode, 2 * MIB - 4 * KIB, 12 * KIB);
            fallocate(&file, mode, 3 * MIB, 2 * MIB + 4 * KIB);
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "fallocate-punch-hole", true);
        }

        // 4. fallocate(FALLOC_FL_ZERO_RANGE) with & without KEEP_SIZE (unaligned + PMD + extend).
        {
            let len = 4 * MIB + 16 * KIB;
            let (_path, file) = prepare_clean_written_file("fallocate-zero-range", len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(len, 0x41));
            fallocate(&file, FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, 8 * KIB + 123, 6000);
            fallocate(
                &file,
                FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE,
                2 * MIB - 8 * KIB,
                24 * KIB,
            );
            fallocate(&file, FALLOC_FL_ZERO_RANGE, 4 * MIB + 8 * KIB, 32 * KIB);
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "fallocate-zero-range", true);
        }

        // 5. fallocate(FALLOC_FL_COLLAPSE_RANGE) crossing 2 MiB PMD boundary (no msync).
        {
            let len = 5 * MIB;
            let (_path, file) = prepare_clean_written_file("fallocate-collapse-range", len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(len, 0x51));
            fallocate(&file, FALLOC_FL_COLLAPSE_RANGE, MIB, MIB + 4 * KIB);
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "fallocate-collapse-range", true);
        }

        // 6. fallocate(FALLOC_FL_INSERT_RANGE) crossing 2 MiB PMD boundary (no msync).
        {
            let len = 4 * MIB;
            let (_path, file) = prepare_clean_written_file("fallocate-insert-range", len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(len, 0x61));
            fallocate(&file, FALLOC_FL_INSERT_RANGE, MIB, MIB + 4 * KIB);
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "fallocate-insert-range", true);
        }

        // 7. ftruncate shrink (unaligned tail page + PMD teardown) and regrow (no msync).
        {
            let len = 5 * MIB + 12 * KIB;
            let (_path, file) = prepare_clean_written_file("ftruncate-shrink-regrow", len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(len, 0x71));
            file.set_len((2 * MIB + 1234) as u64).unwrap();
            file.set_len((3 * MIB + 4 * KIB) as u64).unwrap();
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "ftruncate-shrink-regrow", true);
        }

        // 8. ftruncate grow from dirty MAP_SHARED file + tail pwrite (no msync).
        {
            let init_len = 2 * MIB + 64 * KIB + 777;
            let (_path, file) = prepare_clean_written_file("ftruncate-grow-dirty", init_len);
            mmap_write_no_msync(&file, 0, &pattern_bytes(init_len, 0x81));
            file.set_len((4 * MIB + 16 * KIB) as u64).unwrap();
            file.write_all_at(&pattern_bytes(4 * KIB, 0x82), (4 * MIB + 12 * KIB) as u64).unwrap();
            file.sync_all().unwrap();
            drop(file);
            settle_verify(fs_kind, &mut oracle, "ftruncate-grow-dirty", true);
        }

        // 9. drop_caches + unlinked-inode eviction (`dax_break_layout_final`).
        {
            let keep_len = 4 * MIB + 12 * KIB;
            let evict_len = 2 * MIB + 8 * KIB;
            // Prepare both files (draining `vd->dirty_pages` via sync) BEFORE either mapped
            // overwrite so `drop-caches-keep` remains dirty when `drop_caches` runs.
            let (keep_path, keep_file) = prepare_clean_written_file("drop-caches-keep", keep_len);
            let (evict_path, evict_file) =
                prepare_clean_written_file("drop-caches-evict", evict_len);
            mmap_write_no_msync(&keep_file, 0, &pattern_bytes(keep_len, 0x91));
            drop(keep_file);

            let evict_phys = first_extent_physical(&evict_file);
            mmap_write_no_msync(&evict_file, 0, &pattern_bytes(evict_len, 0x92));
            fs::remove_file(&evict_path).unwrap();
            drop(evict_file); // triggers evict() -> dax_break_layout_final()

            fs::write("/proc/sys/vm/drop_caches", "3\n").unwrap();
            OpenOptions::new().read(true).write(true).open(&keep_path).unwrap().sync_all().unwrap();
            // The unlinked file's stores are dead, so its eviction drops them unflushed (0017
            // flushes a linked inode's alone): never committed, they are still in the window
            // over its freed blocks, until settling discards those (board 17482). A sync first
            // commits every tracked page, so that only those stores differ and the oracle's first
            // samples are theirs.
            // SAFETY: a plain system call.
            unsafe { libc::sync() };
            oracle.expect_dirty("drop-caches-evict-unflushed", evict_phys, 0x92, 0x0f);
            settle_verify(fs_kind, &mut oracle, "drop-caches-eviction", true);
        }

        // 10. Exact Go-linker pattern (board 17386 / #17419): fallocate -> PMD-fault
        //     `xfs_zero_extent(2 MiB)` -> concurrent flush draining `vd->dirty_pages` ->
        //     MAP_SHARED >2 MiB stores -> second fallocate + ftruncate grow -> MAP_SHARED tail ->
        //     pwrite buildid at 0xf5c.
        {
            let (_path, file) = open_rw_create("go-linker-repro");
            let len_init = 5 * MIB + 12345;
            let len_final = 6 * MIB + 54321;
            fallocate(&file, 0, 0, len_init);
            // Fault page 0 of each 2 MiB chunk so XFS converts unwritten extents via
            // `xfs_zero_extent(2 MiB)`, then drain `vd->dirty_pages` with sync(2) to match a
            // concurrent XFS CIL push before the linker stores into the rest of the mapping.
            {
                let mut m = SharedMapping::new(&file, 0, len_init);
                for chunk in (0..len_init).step_by(2 * MIB) {
                    m.write(chunk, &[0u8]);
                }
            }
            // SAFETY: plain sync(2) draining the `xfs_zero_extent` dirty bitmap bits.
            unsafe { libc::sync() };
            mmap_write_no_msync(&file, 0, &pattern_bytes(len_init, 0xa1));
            fallocate(&file, 0, 0, len_final);
            file.set_len(len_final as u64).unwrap();
            mmap_write_no_msync(&file, len_init, &pattern_bytes(len_final - len_init, 0xa2));
            file.write_all_at(&[0x5cu8; 83], 0xf5c).unwrap();
            file.sync_all().unwrap();
            drop(file);
            settle_verify(
                fs_kind,
                &mut oracle,
                "go-linker-repro",
                fs_kind == DirtyTrackFs::Xfs,
            );
        }

        // 11. XFS reflink (FICLONE) + MAP_SHARED CoW + punch-hole.
        if fs_kind == DirtyTrackFs::Xfs {
            let (_src_path, mut src) = open_rw_create("reflink-src");
            let len = 3 * MIB + 8 * KIB;
            src.write_all(&pattern_bytes(len, 0xb1)).unwrap();
            src.sync_all().unwrap();
            let (_dst_path, dst) = open_rw_create("reflink-dst");
            // SAFETY: valid open XFS file descriptors for FICLONE.
            let ret = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) };
            assert_eq!(ret, 0, "FICLONE: {}", std::io::Error::last_os_error());
            drop(src);
            mmap_write_no_msync(&dst, MIB, &pattern_bytes(2 * MIB + 8 * KIB, 0xb2));
            fallocate(&dst, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 2 * MIB - 4 * KIB, 8 * KIB);
            dst.sync_all().unwrap();
            drop(dst);
            settle_verify(fs_kind, &mut oracle, "xfs-reflink-cow-fallocate", false);
        }

        oracle.finish();
        println!("WRITTEN {}", fs_kind.tag());
    }

    fn run_read_verify(fs_kind: DirtyTrackFs) {
        match fs_kind {
            DirtyTrackFs::Xfs => run("xfs_repair", &["-n", DEVICE]),
            DirtyTrackFs::Ext4 => run("e2fsck", &["-f", "-n", DEVICE]),
        }
        mount_dax(fs_kind);
        for (name, expected) in expected_files(fs_kind) {
            assert_file_matches(name, &expected);
        }
        assert!(
            !Path::new(&format!("{MNT}/drop-caches-evict")).exists(),
            "unlinked drop-caches-evict must not reappear"
        );
        let mut oracle = DaxOracleClient::connect(ORACLE_PORT);
        settle_verify(fs_kind, &mut oracle, "cold-read-umounted", false);
        oracle.finish();
        println!("OK {}", fs_kind.tag());
    }

    impl Test for TestDaxDirtyTracking {
        fn in_guest(self: Box<Self>) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !Path::new("/sys/block/vext0").exists() {
                assert!(std::time::Instant::now() < deadline, "no disk 30 s after boot");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            fs::create_dir_all(MNT).unwrap();
            match std::env::var(ROLE).expect("CLADEFS_DAX_DIRTY_ROLE").as_str() {
                "write" => run_write_matrix(self.fs),
                "read" => run_read_verify(self.fs),
                other => panic!("unexpected role {other:?}"),
            }
        }
    }
}
