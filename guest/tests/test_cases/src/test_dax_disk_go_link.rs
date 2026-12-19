// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reproducer and regression test for Hotbed board `#17386` (LangSmith 62 MiB zeroed Go binary on
//! XFS `dax=always`, `reflink=0`, `virtio_extent` `F_DISK`):
//!
//! Exercises the exact Go 1.27.5 linker `OutBuf` sequence (`#17413`):
//! 1. Pad allocation so the target file's XFS extent is not 2 MiB-aligned (`% 2 MiB != 0`).
//! 2. `fallocate(0, 0x3E4D7D8)` -> `ftruncate(0x3E4D7D8)` -> `mmap(MAP_SHARED, 0x3E4D7D8)`
//!    (31 whole 2 MiB PMD-attempt chunks `[0, 0x3E00000)` + 317,400-byte partial 32nd chunk
//!    `[0x3E00000, 0x3E4D7D8)`).
//! 3. Touch byte 0 of each whole 2 MiB chunk (triggering `dax_iomap_pmd_fault` ->
//!    `xfs_zero_extent(2 MiB)` -> marks all 512 pages dirty in `vd->dirty_pages` before falling
//!    back to PTEs on the unaligned PFN), then run `sync()` (simulating an intervening
//!    `xlog_cil_push_work` / `vext_disk_flush` draining `vd->dirty_pages` as zeros).
//! 4. Write deterministic non-zero bytes across ALL of `[0, 0x3E4D7D8)` via `mmap(MAP_SHARED)`
//!    stores (no `msync`).
//! 5. `munmap` -> `fallocate(0, 0x45E4FFA)` -> `ftruncate(0x45E4FFA)` -> `mmap` -> write
//!    `[0x3E4D7D8, 0x45E4FFA)` (`copyHeap()`) -> `munmap` -> `pwrite(page 0)` (build-ID patch).
//! 6. Verify live pre-reboot (immediate + after `drop_caches`), then call `fsync(fd)` + `sync()` +
//!    clean `umount()`.
//! 7. Also write a second file testing `ftruncate` grow after `mmap(MAP_SHARED)` stores -> `fsync`
//!    -> `sync` -> clean `umount()`.
//! 8. Reboot into a fresh reader VM on the same cell and verify EVERY byte of both files survived!
//!
//! On unpatched Linux 6.18.62, step 5's `fallocate` (and `ftruncate`) calls
//! `xfs_break_layouts(..., BREAK_UNMAP)` -> `dax_break_layout()` -> `dax_delete_mapping_range()`
//! without flushing dirty DAX entries first, erasing `PAGECACHE_TAG_DIRTY` from `i_pages` so
//! `fsync`/`sync`/`umount` never invoke `vext_dax_flush` for `[0x1000, 0x3E00000)` — leaving
//! `[0x1000, 0x3E00000)` all zeros after reboot while `[0, 0x1000)`, `[0x3E00000, 0x3E4D7D8)`, and
//! `[0x3E4D7D8, 0x45E4FFA)` stay intact.

use macros::{guest, host};

pub struct TestDaxDiskGoLinkRepro;

const ROLE: &str = "CLADEFS_GO_LINK_ROLE";
#[cfg(feature = "host")]
const MIB: u64 = 1 << 20;
#[cfg(feature = "host")]
const WINDOW: u64 = 512 * MIB;
#[cfg(feature = "host")]
const CAPACITY: u64 = 512 * MIB;

#[cfg_attr(feature = "host", allow(dead_code))]
const INITIAL_MMAP_LEN: usize = 0x3E4_D7D8; // exact Segdwarf end from #17413
#[cfg_attr(feature = "host", allow(dead_code))]
const FINAL_FILE_LEN: usize = 0x45E_4FFA; // exact 73,289,722 bytes from #17413
#[cfg_attr(feature = "host", allow(dead_code))]
const TRUNC_INITIAL_LEN: usize = 4 << 20;
#[cfg_attr(feature = "host", allow(dead_code))]
const TRUNC_FINAL_LEN: usize = 6 << 20;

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
RUN apk add --no-cache xfsprogs util-linux
";

    fn boot_vm(
        test_setup: &TestSetup,
        root: &Path,
        name: &str,
        role: &str,
        cell: cladefs::CellId,
        daemon_sock: &Path,
    ) -> anyhow::Result<()> {
        let mut vm = Vm::new(4, 1024)?;
        vm.memory_backend(daemon_sock);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, CAPACITY, 0, daemon_sock);
        vm.disk_window(WINDOW);
        vm.env(&CString::new(format!("{ROLE}={role}"))?);
        vm.root_image(&format!("{name}.rootfs.ext4"));
        let fc = vm.spawn_api(root, &test_setup.test_case, name, &Vm::api_socket(name))?;
        let (status, console) = fc.wait()?;
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        anyhow::ensure!(status.success(), "the {name} VM exited {status}");
        Ok(())
    }

    impl Test for TestDaxDiskGoLinkRepro {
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
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let cell = create_disk_cell(&cladefsd, CAPACITY)?;
            boot_vm(&test_setup, &root, "write", "write", cell, &cladefsd)?;
            boot_vm(&test_setup, &root, "verify-reboot", "verify", cell, &cladefsd)?;
            Ok(())
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if output.contains("WRITE_OK") && output.contains("VERIFY_OK") {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!("unexpected output:\n{output}"))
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
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    use std::time::{Duration, Instant};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const GO_BIN: &str = "/mnt/disk/langdev";
    const TRUNC_BIN: &str = "/mnt/disk/trunc_grow";
    const FS_IOC_FIEMAP: libc::Ioctl = 0xc020_660b_u32 as libc::Ioctl;
    const FIEMAP_FLAG_SYNC: u32 = 1;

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

    fn describe_extents(path: &str) -> String {
        let Ok(file) = fs::File::open(path) else {
            return "<open failed>".into();
        };
        let mut map = Fiemap {
            length: u64::MAX,
            flags: FIEMAP_FLAG_SYNC,
            extent_count: 32,
            ..Default::default()
        };
        // SAFETY: `map` is valid for `FS_IOC_FIEMAP`.
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut map) };
        if ret != 0 {
            return format!("<fiemap err {}>", std::io::Error::last_os_error());
        }
        map.extents[..map.mapped_extents as usize]
            .iter()
            .map(|e| {
                format!(
                    "[{:#x}..{:#x}]->{:#x}(mod2M={:#x})",
                    e.logical,
                    e.logical + e.length,
                    e.physical,
                    e.physical & ((2 << 20) - 1)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount_xfs(options: &str) {
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let fstype = CString::new("xfs").unwrap();
        let data = CString::new(options).unwrap();
        // SAFETY: Valid C strings for mount(2).
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount -o {options:?}: {}", std::io::Error::last_os_error());
    }

    fn umount_xfs() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: Valid C string for umount(2).
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    #[inline]
    fn expected_byte(tag: u8, offset: usize) -> u8 {
        if offset < 4096 {
            (((tag.wrapping_mul(17) ^ 0x5A) as usize ^ (offset % 251)) as u8) | 1
        } else {
            ((((tag as usize).wrapping_mul(31)) ^ (offset >> 12) ^ (offset & 0xff)) as u8) | 1
        }
    }

    fn fill_range(buf: &mut [u8], tag: u8, file_offset: usize) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = expected_byte(tag, file_offset + i);
        }
    }

    fn summarize_and_check(path: &str, expected_len: usize, tag: u8, phase: &str) {
        let file = fs::File::open(path).unwrap_or_else(|e| panic!("open {path}: {e}"));
        let len = file.metadata().unwrap().len() as usize;
        assert_eq!(len, expected_len, "{path} ({phase}): wrong length");
        let mut buf = vec![0u8; 1 << 20];
        let mut bad_pages = 0usize;
        let mut zero_pages = 0usize;
        let mut runs: Vec<(usize, usize, &'static str)> = Vec::new();
        let mut off = 0usize;
        while off < expected_len {
            let chunk = (expected_len - off).min(buf.len());
            file.read_exact_at(&mut buf[..chunk], off as u64).unwrap();
            let mut p = 0usize;
            while p < chunk {
                let plen = (chunk - p).min(4096);
                let page = &buf[p..p + plen];
                let all_zero = page.iter().all(|&b| b == 0);
                let matches =
                    page.iter().enumerate().all(|(i, &b)| b == expected_byte(tag, off + p + i));
                let kind = if matches {
                    "ok"
                } else if all_zero {
                    bad_pages += 1;
                    zero_pages += 1;
                    "ZERO"
                } else {
                    bad_pages += 1;
                    "MISMATCH"
                };
                let start = off + p;
                let end = start + plen;
                match runs.last_mut() {
                    Some(last) if last.2 == kind && last.1 == start => last.1 = end,
                    _ => runs.push((start, end, kind)),
                }
                p += plen;
            }
            off += chunk;
        }
        let summary: Vec<String> =
            runs.iter().take(16).map(|(s, e, k)| format!("{s:#x}..{e:#x}:{k}")).collect();
        let extents = describe_extents(path);
        crate::guest_init::complain_out(&format!(
            "{path} ({phase}): bad_pages={bad_pages} zero_pages={zero_pages} \
             runs=[{}] extents=[{extents}]",
            summary.join(", ")
        ));
        assert_eq!(
            bad_pages,
            0,
            "CORRUPTION REPRODUCED in {path} ({phase}): bad_pages={bad_pages} \
             zero_pages={zero_pages} runs=[{}] extents=[{extents}]",
            summary.join(", ")
        );
    }

    fn write_go_linker_pattern() {
        // Write a 352 KiB (`0x58000`) padding file first so `langdev`'s extent is not 2 MiB-aligned.
        let mut pad = fs::File::create(format!("{MNT}/pad")).unwrap();
        pad.write_all(&vec![0x11u8; 0x58000]).unwrap();
        pad.sync_all().unwrap();
        drop(pad);

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(GO_BIN)
            .unwrap();
        let fd = file.as_raw_fd();

        // Phase 1: Go linker `OutBuf.Mmap(0x3E4D7D8)`: fallocate + ftruncate + mmap(MAP_SHARED).
        // SAFETY: Valid fd and positive offset/length.
        assert_eq!(unsafe { libc::fallocate(fd, 0, 0, INITIAL_MMAP_LEN as libc::off_t) }, 0);
        // SAFETY: Valid fd and positive length.
        assert_eq!(unsafe { libc::ftruncate(fd, INITIAL_MMAP_LEN as libc::off_t) }, 0);
        // SAFETY: Mapping the full `INITIAL_MMAP_LEN` file just sized above.
        let p1 = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                INITIAL_MMAP_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert_ne!(p1, libc::MAP_FAILED);
        // SAFETY: `p1` is a valid writable `INITIAL_MMAP_LEN`-byte mapping.
        let s1 = unsafe { std::slice::from_raw_parts_mut(p1.cast::<u8>(), INITIAL_MMAP_LEN) };

        // Step 1a: Touch 1 byte in each of the 31 whole 2 MiB chunks `[0, 0x3E00000)` to trigger
        // `dax_iomap_pmd_fault` -> `xfs_zero_extent(2 MiB)` (marking all 512 pages per chunk dirty
        // in `vd->dirty_pages` as zeros before falling back to PTEs on the unaligned PFN).
        for chunk in 0..31usize {
            let off = chunk * (2 << 20);
            s1[off] = expected_byte(1, off);
        }
        // Simulate an intervening XFS CIL push (`vext_disk_flush`) draining `vd->dirty_pages`
        // (committing zeros for pages 1..511 of each 2 MiB chunk) while Go is still linking!
        // SAFETY: plain sync(2).
        unsafe { libc::sync() };

        // Step 1b: Now Go writes the actual ELF/DWARF bytes across ALL of `[0, 0x3E4D7D8)` via
        // direct `mmap(MAP_SHARED)` stores (NO msync, NO fsync).
        fill_range(s1, 1, 0);

        // Phase 2: `copyHeap()` -> `munmap` + `fallocate(0x45E4FFA)` + `ftruncate(0x45E4FFA)` +
        // `mmap` + write `[0x3E4D7D8, 0x45E4FFA)` + `munmap`.
        // SAFETY: `p1` was mapped above.
        assert_eq!(unsafe { libc::munmap(p1, INITIAL_MMAP_LEN) }, 0);
        // SAFETY: Valid fd and positive offset/length.
        assert_eq!(unsafe { libc::fallocate(fd, 0, 0, FINAL_FILE_LEN as libc::off_t) }, 0);
        // SAFETY: Valid fd and positive length.
        assert_eq!(unsafe { libc::ftruncate(fd, FINAL_FILE_LEN as libc::off_t) }, 0);
        // SAFETY: Mapping the full `FINAL_FILE_LEN` file just sized above.
        let p2 = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                FINAL_FILE_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert_ne!(p2, libc::MAP_FAILED);
        // SAFETY: `p2` is a valid writable `FINAL_FILE_LEN`-byte mapping.
        let s2 = unsafe { std::slice::from_raw_parts_mut(p2.cast::<u8>(), FINAL_FILE_LEN) };
        fill_range(&mut s2[INITIAL_MMAP_LEN..FINAL_FILE_LEN], 1, INITIAL_MMAP_LEN);
        // SAFETY: `p2` was mapped above.
        assert_eq!(unsafe { libc::munmap(p2, FINAL_FILE_LEN) }, 0);

        // Phase 3: `go build` patches `.note.go.buildid` in page 0 via `pwrite`.
        let mut page0 = [0u8; 4096];
        fill_range(&mut page0, 1, 0);
        file.write_all_at(&page0, 0).unwrap();

        // Explicit `fsync(fd)` — even a fully fsync'd file loses `[0x1000, 0x3E00000)` if
        // `dax_delete_mapping_range` dropped `PAGECACHE_TAG_DIRTY` without calling `dax_flush()`!
        file.sync_all().unwrap();
        drop(file);
    }

    fn write_ftruncate_grow_pattern() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(TRUNC_BIN)
            .unwrap();
        let fd = file.as_raw_fd();
        // Pre-populate with zeros and sync so `vd->dirty_pages` is completely clean first.
        file.write_all_at(&vec![0u8; TRUNC_INITIAL_LEN], 0).unwrap();
        file.sync_all().unwrap();
        // SAFETY: plain sync(2).
        unsafe { libc::sync() };

        // Overwrite `[0, 4 MiB)` via `mmap(MAP_SHARED)` (no `msync`).
        // SAFETY: Mapping the existing 4 MiB file.
        let p1 = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                TRUNC_INITIAL_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert_ne!(p1, libc::MAP_FAILED);
        // SAFETY: `p1` is a valid writable 4 MiB mapping.
        let s1 = unsafe { std::slice::from_raw_parts_mut(p1.cast::<u8>(), TRUNC_INITIAL_LEN) };
        fill_range(s1, 2, 0);
        // SAFETY: `p1` was mapped above.
        assert_eq!(unsafe { libc::munmap(p1, TRUNC_INITIAL_LEN) }, 0);

        // Now grow via `ftruncate` (NO `fallocate`!) — XFS `xfs_setattr_size` calls
        // `xfs_break_layouts(..., BREAK_UNMAP)` -> `dax_delete_mapping_range`!
        // SAFETY: Valid fd and positive length.
        assert_eq!(unsafe { libc::ftruncate(fd, TRUNC_FINAL_LEN as libc::off_t) }, 0);
        let mut tail = vec![0u8; TRUNC_FINAL_LEN - TRUNC_INITIAL_LEN];
        fill_range(&mut tail, 2, TRUNC_INITIAL_LEN);
        file.write_all_at(&tail, TRUNC_INITIAL_LEN as u64).unwrap();
        file.sync_all().unwrap();
        drop(file);
    }

    impl Test for TestDaxDiskGoLinkRepro {
        fn in_guest(self: Box<Self>) {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !std::path::Path::new("/sys/block/vext0").exists() {
                assert!(Instant::now() < deadline, "no /dev/vext0 30s after boot");
                std::thread::sleep(Duration::from_millis(10));
            }
            fs::create_dir_all(MNT).unwrap();
            let role = std::env::var(ROLE).expect("role env");
            match role.as_str() {
                "write" => {
                    run("mkfs.xfs", &["-K", "-f", "-m", "reflink=0", "-b", "size=4096", DEVICE]);
                    mount_xfs("dax=always");

                    write_go_linker_pattern();
                    assert!(is_dax(GO_BIN), "GO_BIN is not DAX");
                    write_ftruncate_grow_pattern();
                    assert!(is_dax(TRUNC_BIN), "TRUNC_BIN is not DAX");

                    // Verify live pre-reboot (immediate and after drop_caches).
                    summarize_and_check(GO_BIN, FINAL_FILE_LEN, 1, "live-pre-reboot");
                    fs::write("/proc/sys/vm/drop_caches", "3\n").unwrap();
                    summarize_and_check(GO_BIN, FINAL_FILE_LEN, 1, "live-post-drop_caches");
                    summarize_and_check(TRUNC_BIN, TRUNC_FINAL_LEN, 2, "live-pre-reboot");

                    // Clean sync + unmount!
                    // SAFETY: plain sync(2).
                    unsafe { libc::sync() };
                    umount_xfs();
                    crate::guest_init::say_out("WRITE_OK");
                }
                "verify" => {
                    mount_xfs("dax=always");
                    assert!(is_dax(GO_BIN), "GO_BIN is not DAX on verify");
                    assert!(is_dax(TRUNC_BIN), "TRUNC_BIN is not DAX on verify");
                    summarize_and_check(GO_BIN, FINAL_FILE_LEN, 1, "post-clean-umount-reboot");
                    summarize_and_check(TRUNC_BIN, TRUNC_FINAL_LEN, 2, "post-clean-umount-reboot");
                    umount_xfs();
                    crate::guest_init::say_out("VERIFY_OK");
                }
                other => panic!("unexpected role {other:?}"),
            }
        }
    }
}
