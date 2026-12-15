// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Upstream `xfstests` (`-g dax`) + `ltp/fsx` (`>2 MiB` PMD-crossing extents & all `fallocate`
//! modes) KVM E2E suite on `F_DISK` DAX block devices (`/dev/vext0` as `TEST_DEV`, `/dev/vext1` as
//! `SCRATCH_DEV`) for both XFS (`dax=always`) and ext4 (`dax`).
//!
//! Runs inside a cached Fedora 43 rootfs containing pinned upstream `xfstests-dev`
//! (`refs/tags/v2026.10.15`):
//! 1. Writer VM:
//!    - Formats `TEST_DEV` and runs upstream `./check -g dax` (overridable via `CLADEFS_XFSTESTS`).
//!    - Syncs, cleanly unmounts both devices, and invokes the host-side Untracked DAX Mutation
//!      Oracle (`VerifyDiskDax`) on both `TEST_DEV` and `SCRATCH_DEV`.
//!    - Formats `SCRATCH_DEV`, mounts with DAX, and runs upstream `/xfstests/ltp/fsx` with `>2 MiB`
//!      PMD-crossing file/op sizes (`-l 8388608 -o 3145728`) and all `fallocate` modes enabled
//!      (both 4 KiB-aligned and 1-byte-unaligned passes), records SHA-256 digests, syncs + clean
//!      `umount`s, and invokes the host-side Untracked DAX Mutation Oracle.
//! 2. Cold-reboot Reader VM:
//!    - Runs `xfs_repair -n` / `e2fsck -f -n` on both disks.
//!    - Mounts `SCRATCH_DEV` with DAX, verifies `STATX_ATTR_DAX`, checks SHA-256 digests against
//!      the writer VM's pre-umount digests, cleanly unmounts, and runs a final host-side oracle
//!      verification.

use macros::{guest, host};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XfstestsFs {
    Xfs,
    Ext4,
}

impl XfstestsFs {
    fn tag(self) -> &'static str {
        match self {
            Self::Xfs => "xfs",
            Self::Ext4 => "ext4",
        }
    }
}

pub struct TestDaxXfstests {
    pub fs: XfstestsFs,
}

const ROLE: &str = "CLADEFS_DAX_XFSTESTS_ROLE";
#[cfg(feature = "host")]
const WINDOW: u64 = 1 << 30;
#[cfg(feature = "host")]
const CAPACITY: u64 = 2 * WINDOW;
const ORACLE_PORT: u32 = 5083;

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, create_disk_cell, setup_rootfs};
    use crate::dax_oracle::{bind_oracle_listener, wait_vm_with_oracle};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const CONTAINERFILE: &str = concat!(
        "FROM fedora:43\n",
        "RUN dnf install -y acl attr autoconf automake bc coreutils diffutils e2fsprogs findutils ",
        "fio gawk gcc git gzip hostname indent kmod libacl-devel libaio-devel libattr-devel ",
        "libtool iproute libuuid-devel liburing-devel make openssl-devel perl procps-ng psmisc ",
        "python3 sed shadow-utils tar util-linux which xfsdump xfsprogs xfsprogs-devel quota ",
        "fio-engine-libaio && dnf clean all\n",
        "RUN git init /xfstests \\\n",
        " && git -C /xfstests fetch --depth 1 ",
        "https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git refs/tags/v2026.10.15 \\\n",
        " && git -C /xfstests checkout FETCH_HEAD\n",
        "WORKDIR /xfstests\n",
        "RUN make -j$(nproc) && useradd -m fsgqa && useradd -m 123456-fsgqa && useradd -m fsgqa2\n",
        // Keep extracted rootfs files owner-readable on the host (Fedora ships `/usr/bin/sudo`
        // mode 0111 and `/etc/shadow` mode 0000, which breaks the runner's host-side encryption
        // tree scan when running unprivileged).
        "RUN find / -xdev -type f ! -perm -u+r -exec chmod u+r {} +\n",
    );

    impl TestDaxXfstests {
        fn boot(
            &self,
            test_setup: &TestSetup,
            root: &Path,
            role: &str,
            test_cell: cladefs::CellId,
            scratch_cell: cladefs::CellId,
            cladefsd: &Path,
            min_barriers: usize,
        ) -> anyhow::Result<()> {
            let mut vm = Vm::new(4, 2048)?;
            vm.memory_backend(cladefsd);
            vm.guest_kernel()?;
            vm.cell_id_served("test", test_cell, CAPACITY, 0, cladefsd);
            vm.disk_window(WINDOW);
            vm.cell_id_served("scratch", scratch_cell, CAPACITY, 0, cladefsd);
            vm.disk_window(WINDOW);
            vm.env(&CString::new(format!("{ROLE}={role}"))?);
            if let Ok(tests) = std::env::var("CLADEFS_XFSTESTS")
                && !tests.is_empty()
            {
                vm.env(&CString::new(format!("XFSTESTS={tests}"))?);
            }
            if let Ok(ops) = std::env::var("CLADEFS_FSX_OPS")
                && !ops.is_empty()
            {
                vm.env(&CString::new(format!("FSX_OPS={ops}"))?);
            }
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
                &[test_cell, scratch_cell],
                role,
                Duration::from_secs(120),
                min_barriers,
            )?;
            Ok(())
        }
    }

    impl Test for TestDaxXfstests {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            30 * 60
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let test_cell = create_disk_cell(&cladefsd, CAPACITY)?;
            let scratch_cell = create_disk_cell(&cladefsd, CAPACITY)?;
            self.boot(&test_setup, &root, "write", test_cell, scratch_cell, &cladefsd, 2)?;
            self.boot(&test_setup, &root, "read", test_cell, scratch_cell, &cladefsd, 1)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let stdout = String::from_utf8_lossy(&stdout);
            match verify_stdout(&stdout, self.fs.tag()) {
                Ok(()) => TestOutcome::Pass,
                Err(why) => TestOutcome::Fail(format!("{why}\n{stdout}")),
            }
        }
    }

    fn verify_stdout(stdout: &str, fs_tag: &str) -> Result<(), String> {
        let mut xfstests_exit: Option<i32> = None;
        let mut passed_count: Option<usize> = None;
        let mut ran_count: usize = 0;
        let mut not_run_count: usize = 0;
        let mut failures: Option<Vec<&str>> = None;
        let mut written_hashes: BTreeMap<String, (u64, String)> = BTreeMap::new();
        let mut read_hashes: BTreeMap<String, (u64, String)> = BTreeMap::new();
        let mut saw_read_ok = false;

        for line in stdout.lines() {
            if let Some(rest) = line.strip_prefix("XFSTESTS_EXIT ") {
                xfstests_exit = rest.trim().parse::<i32>().ok();
            } else if let Some(rest) = line.strip_prefix("Passed all ") {
                passed_count = rest.split_whitespace().next().and_then(|n| n.parse::<usize>().ok());
            } else if let Some(rest) = line.strip_prefix("Ran: ") {
                ran_count = rest.split_whitespace().count();
            } else if let Some(rest) = line.strip_prefix("Not run: ") {
                not_run_count = rest.split_whitespace().count();
            } else if let Some(rest) = line.strip_prefix("Failures: ") {
                failures = Some(rest.split_whitespace().collect());
            } else if let Some(rest) = line.strip_prefix("FSX_SHA256 ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() == 3
                    && let Ok(len) = parts[1].parse::<u64>()
                {
                    written_hashes.insert(parts[0].to_owned(), (len, parts[2].to_owned()));
                }
            } else if let Some(rest) = line.strip_prefix("FSX_READ_SHA256 ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() == 3
                    && let Ok(len) = parts[1].parse::<u64>()
                {
                    read_hashes.insert(parts[0].to_owned(), (len, parts[2].to_owned()));
                }
            } else if line == format!("OK {fs_tag}") {
                saw_read_ok = true;
            }
        }

        if let Some(failed) = failures {
            return Err(format!("xfstests -g dax failed on {fs_tag}: {failed:?}"));
        }
        if xfstests_exit != Some(0) {
            return Err(format!(
                "xfstests -g dax on {fs_tag} did not exit 0 (got {xfstests_exit:?})"
            ));
        }
        match passed_count {
            Some(n) if n > 0 => {}
            other => {
                return Err(format!(
                    "xfstests -g dax on {fs_tag} did not pass at least 1 test (got {other:?})"
                ));
            }
        }
        if ran_count <= not_run_count {
            return Err(format!(
                "xfstests -g dax on {fs_tag} executed 0 applicable tests \
                 (ran={ran_count}, not_run={not_run_count})"
            ));
        }
        if written_hashes.len() < 2 {
            return Err(format!(
                "expected at least 2 FSX_SHA256 digests on {fs_tag}, got {written_hashes:?}"
            ));
        }
        if written_hashes != read_hashes {
            return Err(format!(
                "cold-reboot FSX digest mismatch on {fs_tag}: written={written_hashes:?}, \
                 read={read_hashes:?}"
            ));
        }
        if !saw_read_ok {
            return Err(format!("reader VM did not emit `OK {fs_tag}`"));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::verify_stdout;

        #[test]
        fn verify_stdout_checks_xfstests_and_cold_reboot_fsx_digests() {
            let good = "\
Ran: generic/413 generic/470 generic/605
Not run: generic/470
Passed all 3 tests
XFSTESTS_EXIT 0
FSX_SHA256 fsx-pmd 8388608 aabbcc
FSX_SHA256 fsx-unaligned 6291456 ddeeff
FSX_READ_SHA256 fsx-pmd 8388608 aabbcc
FSX_READ_SHA256 fsx-unaligned 6291456 ddeeff
OK xfs
";
            assert_eq!(verify_stdout(good, "xfs"), Ok(()));

            let bad_hash = good.replace(
                "FSX_READ_SHA256 fsx-pmd 8388608 aabbcc",
                "FSX_READ_SHA256 fsx-pmd 8388608 000000",
            );
            assert!(verify_stdout(&bad_hash, "xfs").is_err());

            let xfs_fail = "Ran: generic/413\nFailures: generic/413\nFailed 1 of 1 tests\nXFSTESTS_EXIT 1\nOK xfs\n";
            assert!(verify_stdout(xfs_fail, "xfs").is_err());

            let bad_exit = good.replace("XFSTESTS_EXIT 0", "XFSTESTS_EXIT 1");
            assert!(verify_stdout(&bad_exit, "xfs").is_err());

            let zero_passed = good.replace("Passed all 3 tests", "Passed all 0 tests");
            assert!(verify_stdout(&zero_passed, "xfs").is_err());

            let all_not_run = good
                .replace("Not run: generic/470", "Not run: generic/413 generic/470 generic/605");
            assert!(verify_stdout(&all_not_run, "xfs").is_err());
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_dax::{DaxOracleClient, is_dax};
    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;

    const TEST_MNT: &str = "/mnt/test";
    const SCRATCH_MNT: &str = "/mnt/scratch";
    const WATCH_EVERY: Duration = Duration::from_secs(300);

    fn run(program: &str, args: &[&str]) {
        let status = Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap_or_else(|e| panic!("spawning {program}: {e}"));
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn wait_block_devices() -> (String, String) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !Path::new("/sys/block/vext0/tag").exists()
            || !Path::new("/sys/block/vext1/tag").exists()
        {
            assert!(std::time::Instant::now() < deadline, "vext0/vext1 did not appear within 30 s");
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut test_dev = None;
        let mut scratch_dev = None;
        for name in ["vext0", "vext1"] {
            let tag =
                fs::read_to_string(format!("/sys/block/{name}/tag")).unwrap().trim().to_owned();
            let dev = format!("/dev/{name}");
            match tag.as_str() {
                "test" => test_dev = Some(dev),
                "scratch" => scratch_dev = Some(dev),
                other => panic!("unexpected vext tag {other:?} on {dev}"),
            }
        }
        (test_dev.expect("test disk"), scratch_dev.expect("scratch disk"))
    }

    fn mkfs(fs_kind: XfstestsFs, dev: &str) {
        match fs_kind {
            XfstestsFs::Xfs => run("mkfs.xfs", &["-K", "-f", "-b", "size=4096", dev]),
            XfstestsFs::Ext4 => run("mkfs.ext4", &["-q", "-F", "-b", "4096", dev]),
        }
    }

    fn fsck_ro(fs_kind: XfstestsFs, dev: &str) {
        match fs_kind {
            XfstestsFs::Xfs => run("xfs_repair", &["-n", dev]),
            XfstestsFs::Ext4 => run("e2fsck", &["-f", "-n", dev]),
        }
    }

    fn mount_dax(fs_kind: XfstestsFs, dev: &str, mnt: &str) {
        let source = CString::new(dev).unwrap();
        let target = CString::new(mnt).unwrap();
        let (fstype, opts) = match fs_kind {
            XfstestsFs::Xfs => (c"xfs", "dax=always"),
            XfstestsFs::Ext4 => (c"ext4", "dax"),
        };
        let data = CString::new(opts).unwrap();
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount {dev} on {mnt} ({opts}): {}", std::io::Error::last_os_error());
    }

    fn try_umount(mnt: &str) {
        let target = CString::new(mnt).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(libc::EINVAL), "umount {mnt}: {err}");
        }
    }

    fn umount_strict(mnt: &str) {
        let target = CString::new(mnt).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount {mnt}: {}", std::io::Error::last_os_error());
    }

    fn sha256_file(path: &str) -> (u64, String) {
        let len = fs::metadata(path).unwrap().size();
        let out = Command::new("sha256sum").arg(path).output().expect("sha256sum");
        assert!(out.status.success(), "sha256sum {path} failed");
        let text = String::from_utf8(out.stdout).unwrap();
        let hash = text.split_whitespace().next().unwrap().to_owned();
        (len, hash)
    }

    fn print_failed_logs(fs_tag: &str) {
        const LOG_TAIL: usize = 4096;
        for subdir in ["generic", fs_tag] {
            let dir = format!("/xfstests/results/{subdir}");
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.to_string_lossy().ends_with(".out.bad") {
                    continue;
                }
                for log_path in [path.clone(), path.with_extension("").with_extension("full")] {
                    let Ok(data) = fs::read(&log_path) else { continue };
                    let tail =
                        String::from_utf8_lossy(&data[data.len().saturating_sub(LOG_TAIL)..]);
                    eprintln!("==> {}\n{tail}", log_path.display());
                }
            }
        }
    }

    fn setup_xfstests_guest_env() {
        for dir in [TEST_MNT, SCRATCH_MNT] {
            fs::create_dir_all(dir).unwrap();
        }
        for (link, target) in [
            ("/dev/fd", "/proc/self/fd"),
            ("/dev/stdin", "/proc/self/fd/0"),
            ("/dev/stdout", "/proc/self/fd/1"),
            ("/dev/stderr", "/proc/self/fd/2"),
        ] {
            let _ = std::os::unix::fs::symlink(target, link);
        }
        run("ip", &["link", "set", "lo", "up"]);
        for user in ["fsgqa", "fsgqa2", "123456-fsgqa"] {
            let owner = format!("{user}:{user}");
            let home = format!("/home/{user}");
            run("chown", &["-R", &owner, &home]);
        }
    }

    fn run_write(fs_kind: XfstestsFs, test_dev: &str, scratch_dev: &str) {
        setup_xfstests_guest_env();
        let mut oracle = DaxOracleClient::connect(ORACLE_PORT);
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(WATCH_EVERY);
                let _ = fs::write("/proc/sysrq-trigger", "l");
            }
        });

        mkfs(fs_kind, test_dev);
        mkfs(fs_kind, scratch_dev);

        let (fstyp, mount_opts, mkfs_opts) = match fs_kind {
            XfstestsFs::Xfs => ("xfs", "-o dax=always", "-K -b size=4096"),
            XfstestsFs::Ext4 => ("ext4", "-o dax", "-b 4096"),
        };

        let tests_override = std::env::var("XFSTESTS").ok().filter(|s| !s.is_empty());
        let mut check_args: Vec<String> = Vec::new();
        if let Some(ref custom) = tests_override {
            check_args.extend(custom.split(',').map(str::to_owned));
        } else {
            // xfs/550, xfs/551, and xfs/552 inject `MADV_HWPOISON` via `t_mmap_cow_memory_failure`
            // and require `CONFIG_MEMORY_FAILURE` (hardware ECC memory-failure recovery), which
            // Firecracker's guest kernel disables (`madvise(MADV_HWPOISON)` returns `EINVAL`).
            // Upstream xfstests omits a `_require_madvise_hwpoison` guard in these three cases.
            const EXCLUDE_PATH: &str = "/tmp/xfstests-dax-exclude";
            fs::write(EXCLUDE_PATH, "xfs/550\nxfs/551\nxfs/552\n")
                .expect("write xfstests exclude file");
            check_args.push("-E".to_owned());
            check_args.push(EXCLUDE_PATH.to_owned());
            check_args.push("-g".to_owned());
            check_args.push("dax".to_owned());
        }
        let check_status = Command::new("./check")
            .args(&check_args)
            .current_dir("/xfstests")
            .envs([
                ("FSTYP", fstyp),
                ("TEST_DEV", test_dev),
                ("TEST_DIR", TEST_MNT),
                ("SCRATCH_DEV", scratch_dev),
                ("SCRATCH_MNT", SCRATCH_MNT),
                ("MOUNT_OPTIONS", mount_opts),
                ("TEST_FS_MOUNT_OPTS", mount_opts),
                ("MKFS_OPTIONS", mkfs_opts),
                ("USE_KMEMLEAK", "no"),
            ])
            .status()
            .expect("running xfstests ./check");
        let check_exit = check_status.code().unwrap_or(-1);
        println!("XFSTESTS_EXIT {check_exit}");
        if !check_status.success() {
            print_failed_logs(fstyp);
        }

        // Sync and cleanly unmount both filesystems before invoking the host-side DAX oracle.
        // SAFETY: plain sync(2).
        unsafe { libc::sync() };
        try_umount(SCRATCH_MNT);
        try_umount(TEST_MNT);

        oracle.verify_clean(&format!("{fstyp}-xfstests-dax"));
        assert!(check_status.success(), "xfstests ./check on {fstyp} failed with {check_status}");

        // Phase 2: upstream `/xfstests/ltp/fsx` exercising >2 MiB PMD extents + all fallocate
        // modes (prealloc, punch_hole, zero_range, collapse_range, insert_range, mmap, truncate).
        mkfs(fs_kind, scratch_dev);
        mount_dax(fs_kind, scratch_dev, SCRATCH_MNT);

        let ops = std::env::var("FSX_OPS").unwrap_or_else(|_| "1500".to_owned());
        let pmd_file = format!("{SCRATCH_MNT}/fsx-pmd");
        let unaligned_file = format!("{SCRATCH_MNT}/fsx-unaligned");

        // 4 KiB aligned >2 MiB PMD-crossing fsx run.
        run(
            "/xfstests/ltp/fsx",
            &[
                "-q", "-N", &ops, "-S", "1", "-l", "8388608", "-o", "3145728", "-r", "4096", "-w",
                "4096", &pmd_file,
            ],
        );
        // 1-byte unaligned >2 MiB PMD-crossing fsx run.
        run(
            "/xfstests/ltp/fsx",
            &[
                "-q",
                "-N",
                &ops,
                "-S",
                "2",
                "-l",
                "6291456",
                "-o",
                "2621440",
                "-r",
                "1",
                "-w",
                "1",
                &unaligned_file,
            ],
        );

        for (name, path) in [("fsx-pmd", &pmd_file), ("fsx-unaligned", &unaligned_file)] {
            assert!(is_dax(path), "{path} must have STATX_ATTR_DAX");
            fs::OpenOptions::new().read(true).write(true).open(path).unwrap().sync_all().unwrap();
            let (len, hash) = sha256_file(path);
            println!("FSX_SHA256 {name} {len} {hash}");
        }

        // SAFETY: plain sync(2) before clean umount.
        unsafe { libc::sync() };
        umount_strict(SCRATCH_MNT);
        oracle.verify_clean(&format!("{fstyp}-xfstests-fsx-pmd"));
        oracle.finish();
    }

    fn run_read(fs_kind: XfstestsFs, test_dev: &str, scratch_dev: &str) {
        fs::create_dir_all(SCRATCH_MNT).unwrap();
        fsck_ro(fs_kind, test_dev);
        fsck_ro(fs_kind, scratch_dev);

        mount_dax(fs_kind, scratch_dev, SCRATCH_MNT);
        for name in ["fsx-pmd", "fsx-unaligned"] {
            let path = format!("{SCRATCH_MNT}/{name}");
            assert!(is_dax(&path), "{path} must have STATX_ATTR_DAX on cold read");
            let (len, hash) = sha256_file(&path);
            println!("FSX_READ_SHA256 {name} {len} {hash}");
        }
        umount_strict(SCRATCH_MNT);

        let mut oracle = DaxOracleClient::connect(ORACLE_PORT);
        oracle.verify_clean(&format!("{}-xfstests-cold-read", fs_kind.tag()));
        oracle.finish();
        println!("OK {}", fs_kind.tag());
    }

    impl Test for TestDaxXfstests {
        fn in_guest(self: Box<Self>) {
            let (test_dev, scratch_dev) = wait_block_devices();
            match std::env::var(ROLE).expect("CLADEFS_DAX_XFSTESTS_ROLE").as_str() {
                "write" => run_write(self.fs, &test_dev, &scratch_dev),
                "read" => run_read(self.fs, &test_dev, &scratch_dev),
                other => panic!("unexpected role {other:?}"),
            }
        }
    }
}
