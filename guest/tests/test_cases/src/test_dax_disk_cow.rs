// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The guest kernel's fs/dax shared-read series (patches 0018-0020) on XFS `dax=always`,
//! `reflink=1`, over `/dev/vext0`, `F_DISK`: copy-on-write faults into 2 MiB DAX entries, the
//! rollback of failed ones, and shared read faults that leave each other's mappings alone
//! (TASK-152).
//!
//! 1. `write`: makes XFS with 2 MiB stripe alignment, so that its files' extents are PMD-aligned
//!    and fault in as 2 MiB entries, mounts it `-o dax=always` and runs the series' own test
//!    program (`test_dax_disk_cow/test_dax.c`) on it: 4K CoW writes into a reflinked file's PMD
//!    entry read back page by page with its twin untouched (0018's downgrade; before it, SIGBUS or
//!    a leaked `nrpages`, which unmounting then hits), with readers, PMD faults and `pwrite(2)`
//!    racing them, read faults of one page through two mappings counted (0020: no ping-pong),
//!    and, on the debug kernel, the same with failslab and fail_page_alloc failing the split's
//!    node allocations and the PTE's page table (0018's retry and rollback, 0019's revert),
//!    then, remounted under XFS_DEBUG's `always_cow`, `--dirty-pmd`: CoW faults into entries
//!    already dirty, which 0018's downgrade and 0019's revert must flush through 0016's
//!    `->flush` before clearing their marks.
//!    On the debug kernel every injection case must run: a SKIP, or no failslab, fails it.
//!    Every run keeps its cases' last files (`--keep`), each described by a `KEEP` line of what
//!    it must hold, which go into `kept.log` on the disk; checks them all (`--check-kept`),
//!    unmounts, and fails on any kernel warning, BUG or oops.
//!
//!    The program's write/invalidate race (`--only-invrace`) is left out: a 4K CoW write fault
//!    racing pwrite(2) over a reflinked page loses pwrite's write, on the unpatched kernel too
//!    (board 17980), and trips a `WARN_ON_ONCE` in `dax_folio_put()` (board 17906). Run it again
//!    once 17980 is fixed.
//! 2. `verify`: a second VM on the same cell mounts it and checks the kept files again, every
//!    byte, from the host's copy: what a fault path dropped of `F_DISK`'s dirty tracking the
//!    host never got, and this VM reads the old bytes.

use macros::{guest, host};

pub struct TestDaxDiskCow;

const ROLE: &str = "CLADEFS_DAX_COW_ROLE";
/// Set (`1`) when the guest kernel is the debug one, whose fault injection the cases need.
const FAULTS: &str = "CLADEFS_DAX_COW_FAULTS";
#[cfg(feature = "host")]
const MIB: u64 = 1 << 20;
#[cfg(feature = "host")]
const WINDOW: u64 = 1024 * MIB;
#[cfg(feature = "host")]
const CAPACITY: u64 = 1024 * MIB;

#[host]
mod host {
    use super::*;
    use crate::common::{
        cladefs_guest_should_run, create_disk_cell, guest_kernel_slowness, setup_rootfs,
    };
    use crate::rootfs::{ContextFile, Image};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs util-linux build-base linux-headers
COPY test_dax.c /tmp/test_dax.c
RUN gcc -O2 -Wall -Wextra -Werror -pthread -static /tmp/test_dax.c -o /usr/local/bin/test_dax \
    && rm -f /tmp/test_dax.c \
    && apk del --no-cache build-base linux-headers
";

    const IMAGE: Image = Image {
        containerfile: CONTAINERFILE,
        downloads: &[],
        files: &[ContextFile {
            name: "test_dax.c",
            contents: include_str!("test_dax_disk_cow/test_dax.c"),
        }],
    };

    fn boot_vm(
        test_setup: &TestSetup,
        root: &Path,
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
        let debug = std::env::var("CLADEFS_GUEST_KERNEL_BUILD").as_deref() == Ok("debug");
        vm.env(&CString::new(format!("{FAULTS}={}", u8::from(debug)))?);
        vm.root_image(&format!("{role}.rootfs.ext4"));
        let fc = vm.spawn_api(root, &test_setup.test_case, role, &Vm::api_socket(role))?;
        let (status, console) = fc.wait()?;
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        anyhow::ensure!(status.success(), "the {role} VM exited {status}");
        Ok(())
    }

    impl Test for TestDaxDiskCow {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<Image> {
            Some(IMAGE)
        }

        fn timeout_secs(&self) -> u64 {
            // The release kernel's run takes well under a minute; the debug kernel's fault
            // injection rounds, and its checks, take longer.
            (240.0 * guest_kernel_slowness().unwrap_or(1.0)) as u64
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let cell = create_disk_cell(&cladefsd, CAPACITY)?;
            boot_vm(&test_setup, &root, "write", cell, &cladefsd)?;
            boot_vm(&test_setup, &root, "verify", cell, &cladefsd)?;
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
    use crate::guest_init::{complain_out, say_out};
    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const DIR: &str = "/mnt/disk/cow";

    /// The `KEEP` lines of the write VM's runs of test_dax, on the disk for the verify VM.
    const KEPT: &str = "/mnt/disk/kept.log";

    fn run(program: &str, args: &[&str]) {
        let status = Command::new(program)
            .args(args)
            .stdout(Stdio::from(std::io::stderr()))
            .status()
            .unwrap_or_else(|e| panic!("{program}: {e}"));
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn mount(source: &str, target: &str, fstype: &str, options: &str) -> std::io::Result<()> {
        let source = CString::new(source).unwrap();
        let target = CString::new(target).unwrap();
        let fstype = CString::new(fstype).unwrap();
        let data = CString::new(options).unwrap();
        // SAFETY: Valid C strings for mount(2).
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, data.as_ptr().cast())
        };
        if ret == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    fn mount_xfs() {
        mount(DEVICE, MNT, "xfs", "dax=always")
            .unwrap_or_else(|e| panic!("mount {DEVICE} -o dax=always: {e}"));
    }

    fn umount_xfs() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: Valid C string for umount(2).
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    fn dmesg() -> String {
        String::from_utf8_lossy(&Command::new("dmesg").output().expect("dmesg").stdout).into_owned()
    }

    /// The kernel's log since it was last cleared (since it booted, in the verify VM): what it said
    /// went wrong, a line each. That is what the runner fails a console on
    /// (`kernel_complaints::complaints_in`), whose rule a list of this test's own once missed: it
    /// took the host CPU's boot advisories ("Speculative Return Stack Overflow: WARNING: See
    /// ...", on GitHub's AMD runners) for a complaint (board 19020). Added to it are a task's
    /// stack ("Call Trace"), such as a blocked task's report, which the runner lets by, and a
    /// leaked `nrpages`, which CoW faults left before 0018's downgrade.
    fn complaints() -> Vec<String> {
        let log = dmesg();
        let complained = crate::kernel_complaints::complaints_in(&log);
        log.lines()
            .filter(|line| {
                complained.contains(line)
                    || ["Call Trace", "nrpages"].iter().any(|word| line.contains(word))
            })
            .map(str::to_owned)
            .collect()
    }

    fn assert_kernel_quiet(phase: &str) {
        let complaints = complaints();
        assert!(complaints.is_empty(), "the kernel complained {phase}:\n{}", complaints.join("\n"));
    }

    /// Runs the series' test program with `args`, `input` its standard input, its lines into the
    /// log; asserts it exited 0, and, with `faults`, that every fault-injection case ran. Its
    /// standard output.
    fn run_test_dax(args: &[&str], input: Stdio, faults: bool) -> String {
        let output = Command::new("/usr/local/bin/test_dax")
            .args(args)
            .stdin(input)
            .stderr(Stdio::from(std::io::stderr()))
            .output()
            .expect("test_dax");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        for line in text.lines() {
            complain_out(line);
        }
        assert!(output.status.success(), "test_dax {args:?} exited {}:\n{text}", output.status);
        if faults {
            let skipped: Vec<&str> = text.lines().filter(|line| line.contains("SKIP (")).collect();
            assert!(
                skipped.is_empty(),
                "the debug kernel's run of test_dax {args:?} skipped cases:\n{}",
                skipped.join("\n")
            );
            assert!(
                !text.contains("failslab=off"),
                "the debug kernel's run of test_dax {args:?} ran without failslab:\n{text}"
            );
        }
        text
    }

    /// Runs the series' cases with `args` and `--keep`: their files stay, each described by a
    /// `KEEP` line, which this returns.
    fn run_cases(args: &[&str], faults: bool) -> Vec<String> {
        let text = run_test_dax(&[&["--keep"], args, &[DIR]].concat(), Stdio::null(), faults);
        assert!(
            text.contains("=== SUMMARY: 0 failures"),
            "test_dax {args:?} reported failures:\n{text}"
        );
        let kept: Vec<String> =
            text.lines().filter(|line| line.contains("KEEP case=")).map(str::to_owned).collect();
        assert!(!kept.is_empty(), "test_dax {args:?} kept no files");
        kept
    }

    /// Checks every file `KEPT` describes, byte by byte (`test_dax --check-kept`).
    fn check_kept() {
        let kept = fs::File::open(KEPT).unwrap_or_else(|e| panic!("{KEPT}: {e}"));
        let text = run_test_dax(&["--check-kept", DIR], Stdio::from(kept), false);
        assert!(
            text.contains(" ok, 0 failed ==="),
            "a kept file lost a write the host never got:\n{text}"
        );
    }

    /// Sets XFS's debug knob `always_cow` (XFS_DEBUG), which a mount takes as it mounts.
    fn always_cow(on: bool) {
        fs::write("/sys/fs/xfs/debug/always_cow", if on { "1" } else { "0" })
            .unwrap_or_else(|e| panic!("/sys/fs/xfs/debug/always_cow (XFS_DEBUG): {e}"));
    }

    /// The write VM's work: the program's cases, keeping their files, then those checked.
    fn write(faults: bool) {
        // su=2m: PMD-aligned extents, so that a file's first read maps a 2 MiB entry, which
        // test_dax.c checks for.
        let mkfs = ["-K", "-f", "-d", "su=2m,sw=1", "-m", "reflink=1", "-b", "size=4096"];
        run("mkfs.xfs", &[&mkfs[..], &[DEVICE]].concat());
        mount_xfs();
        fs::create_dir_all(DIR).unwrap();
        run("dmesg", &["--clear"]);
        let mut kept = run_cases(&[], faults);
        if faults {
            // XFS takes always_cow at mount time alone (xfs_fs_fill_super()), so remount under
            // it; its dirty-entry cases' 4K writes are CoW faults only then.
            umount_xfs();
            always_cow(true);
            mount_xfs();
            assert!(
                dmesg().contains("using DEBUG-only always_cow mode"),
                "XFS did not mount {DEVICE} in always_cow mode"
            );
            kept.extend(run_cases(&["--dirty-pmd"], faults));
            umount_xfs();
            always_cow(false);
            mount_xfs();
        }
        assert_kernel_quiet("running test_dax");
        let mut log = fs::File::create(KEPT).unwrap_or_else(|e| panic!("{KEPT}: {e}"));
        log.write_all(format!("{}\n", kept.join("\n")).as_bytes()).unwrap();
        log.sync_all().unwrap();
        drop(log);
        check_kept();
        // SAFETY: plain sync(2).
        unsafe { libc::sync() };
        // Unmounting evicts the inodes: a leaked nrpages is a BUG in clear_inode().
        umount_xfs();
        assert_kernel_quiet("checking the kept files and unmounting");
    }

    impl Test for TestDaxDiskCow {
        fn in_guest(self: Box<Self>) {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !std::path::Path::new("/sys/block/vext0").exists() {
                assert!(Instant::now() < deadline, "no /dev/vext0 30s after boot");
                std::thread::sleep(Duration::from_millis(10));
            }
            fs::create_dir_all(MNT).unwrap();
            let faults = std::env::var(FAULTS).as_deref() == Ok("1");
            // test_dax.c's fault injection is configured through debugfs: mounted already is
            // fine, and a kernel without it (ENOENT, ENODEV) runs the cases without injection,
            // which only the debug kernel's run refuses.
            match mount("debugfs", "/sys/kernel/debug", "debugfs", "") {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {}
                Err(e)
                    if !faults && matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) => {
                }
                Err(e) => panic!("mount debugfs: {e}"),
            }
            match std::env::var(ROLE).expect("role env").as_str() {
                "write" => {
                    write(faults);
                    say_out("WRITE_OK");
                }
                "verify" => {
                    mount_xfs();
                    check_kept();
                    umount_xfs();
                    assert_kernel_quiet("reading the kept files back");
                    say_out("VERIFY_OK");
                }
                other => panic!("unexpected role {other:?}"),
            }
        }
    }
}
