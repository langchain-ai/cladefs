// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Online grow of a DAX block-device cell (`F_DISK`, `/dev/vext0`) inside an over-provisioned DAX
//! window:
//!
//! 1. `grow`: boots a VM with a 1 GiB DAX window and a 320 MiB cell (`initial_disk = 320 MiB`),
//!    formats XFS (with default `reflink=1`) and mounts it `-o dax=always`, writes `first`
//!    (8 MiB, synced), verifies online shrink (`ENOTSUP`) and past-window resize (`EINVAL`) are
//!    refused, grows the cell online via `ResizeCell` to 768 MiB, waits for `/sys/block/vext0/size`
//!    to reflect 768 MiB, runs `xfs_growfs /mnt/disk` while mounted, writes `second` (352 MiB —
//!    larger than the initial 320 MiB disk!), clones `first` via `FICLONE` and CoW-overwrites the
//!    clone, syncs, unmounts, and runs `xfs_repair -n`.
//! 2. `reopen`: boots a second VM on the same cell (1 GiB DAX window), verifies `/dev/vext0`
//!    reopens at 768 MiB, mounts `-o dax=always`, and checks the source, clone and second file
//!    byte for byte.

use macros::{guest, host};

#[cfg(feature = "guest")]
mod coherence;

pub struct TestDaxDiskResize;

const MIB: u64 = 1 << 20;
const ROLE: &str = "CLADEFS_DAX_DISK_RESIZE_ROLE";
const WINDOW: u64 = 1024 * MIB;
const INITIAL: u64 = 320 * MIB;
const GROWN: u64 = 768 * MIB;
const PORT: u32 = 5051;

#[cfg_attr(feature = "guest", allow(dead_code))]
const STEPS: [(&str, u64); 3] =
    [("shrink", 256 * MIB), ("past-window", 2 * WINDOW), ("grow", GROWN)];

#[cfg_attr(feature = "host", allow(dead_code))]
const FIRST_LEN: usize = 8 * MIB as usize;
#[cfg(feature = "guest")]
const SOURCE_SEED: u8 = 0x33;
#[cfg_attr(feature = "host", allow(dead_code))]
const SECOND_LEN: usize = 352 * MIB as usize;

#[cfg_attr(feature = "host", allow(dead_code))]
fn chunk_pattern(seed: u8, chunk_index: usize) -> Vec<u8> {
    let base = seed.wrapping_add((chunk_index % 251) as u8);
    (0..MIB as usize).map(|i| base ^ ((i % 251) as u8)).collect()
}

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, create_disk_cell, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use cladefs::cladefsd::control::proto::ResizeCellRequest;
    use std::ffi::CString;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs xfsprogs-extra util-linux
";

    fn resize_steps(
        listener: UnixListener,
        cell: cladefs::CellId,
        cladefsd: &Path,
    ) -> std::io::Result<()> {
        let (stream, _) = listener.accept()?;
        let mut answers = stream.try_clone()?;
        let mut asked = BufReader::new(stream).lines();
        for (step, capacity) in STEPS {
            let Some(line) = asked.next() else { return Ok(()) };
            assert_eq!(line?, step, "resize steps in order");
            let resized = crate::common::control(cladefsd).and_then(|daemon| {
                daemon
                    .call(async |client| {
                        client
                            .resize_cell(ResizeCellRequest {
                                tenant: cell.tenant,
                                cell: cell.id,
                                capacity,
                            })
                            .await
                    })
                    .map(drop)
            });
            let outcome = match resized {
                Ok(()) => "ok".to_owned(),
                Err(err) => {
                    err.errno().map_or("no errno".to_owned(), |errno| errno.raw().to_string())
                }
            };
            writeln!(answers, "{outcome}")?;
        }
        Ok(())
    }

    fn boot(
        test_setup: &TestSetup,
        root: &Path,
        role: &str,
        cell: cladefs::CellId,
        cladefsd: &Path,
        with_resize_server: bool,
    ) -> anyhow::Result<()> {
        let mut vm = Vm::new(2, 512)?;
        vm.memory_backend(cladefsd);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, INITIAL, 0, cladefsd);
        vm.disk_window(WINDOW);
        let uds = std::env::temp_dir()
            .join(format!("cladefs-dax-resize-{}-{role}.vsock", std::process::id()));
        let _ = std::fs::remove_file(format!("{}_{PORT}", uds.display()));
        vm.vsock(&uds);
        let resizer = if with_resize_server {
            let listener = UnixListener::bind(format!("{}_{PORT}", uds.display()))?;
            let cladefsd = cladefsd.to_path_buf();
            Some(std::thread::spawn(move || {
                if let Err(err) = resize_steps(listener, cell, &cladefsd) {
                    eprintln!("resizing dax disk: {err}");
                }
            }))
        } else {
            None
        };
        vm.env(&CString::new(format!("{ROLE}={role}"))?);
        vm.root_image(&format!("{role}.rootfs.ext4"));
        let firecracker = vm.spawn_api(root, &test_setup.test_case, role, &Vm::api_socket(role))?;
        let (status, console) = firecracker.wait()?;
        let _ = std::fs::remove_file(format!("{}_{PORT}", uds.display()));
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        anyhow::ensure!(status.success(), "the {role} VM exited {status}");
        if let Some(handle) = resizer {
            let _ = handle.join();
        }
        Ok(())
    }

    impl Test for TestDaxDiskResize {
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
            let cell = create_disk_cell(&cladefsd, INITIAL)?;
            boot(&test_setup, &root, "grow", cell, &cladefsd, true)?;
            boot(&test_setup, &root, "reopen", cell, &cladefsd, false)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            let expected = "\nGROWN\nOK\n";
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
    use std::io::{BufReader, Read, Write};
    use std::os::fd::AsRawFd as _;
    use std::time::{Duration, Instant};

    const DEVICE: &str = "/dev/vext0";
    const MNT: &str = "/mnt/disk";
    const FIRST: &str = "/mnt/disk/first";
    const FIRST_CLONE: &str = "/mnt/disk/first-clone";
    const SECOND: &str = "/mnt/disk/second";
    const FICLONE: u64 = 0x4004_9409;

    fn disk_bytes() -> u64 {
        let sectors: u64 =
            fs::read_to_string("/sys/block/vext0/size").unwrap().trim().parse().unwrap();
        sectors * 512
    }

    fn wait_for_disk_bytes(expected: u64) {
        let start = Instant::now();
        while disk_bytes() != expected {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "disk size stayed {}, expected {expected}",
                disk_bytes()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn fs_bytes() -> u64 {
        let target = CString::new(MNT).unwrap();
        // SAFETY: zeroed `statvfs` filled by kernel for valid C string `target`.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `target` and `stat` are valid for the call.
        assert_eq!(unsafe { libc::statvfs(target.as_ptr(), &mut stat) }, 0, "statvfs");
        stat.f_blocks * stat.f_frsize
    }

    fn mount_xfs() {
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let data = CString::new("dax=always").unwrap();
        // SAFETY: plain NUL-terminated C strings alive for the call.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), c"xfs".as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(ret, 0, "mount xfs -o dax=always: {}", std::io::Error::last_os_error());
    }

    fn umount() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: plain NUL-terminated C string alive for the call.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount: {}", std::io::Error::last_os_error());
    }

    fn run(program: &str, args: &[&str]) {
        let status = std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::from(std::io::stderr()))
            .status()
            .unwrap();
        assert!(status.success(), "{program} {args:?}: {status}");
    }

    fn write_file(path: &str, len: usize, seed: u8) {
        let mut file = fs::File::create(path).unwrap();
        for chunk_idx in 0..(len / MIB as usize) {
            file.write_all(&chunk_pattern(seed, chunk_idx)).unwrap();
        }
        file.sync_all().unwrap();
    }

    fn verify_file(path: &str, len: usize, seed: u8) {
        let mut file = fs::File::open(path).unwrap();
        let mut buf = vec![0u8; MIB as usize];
        for chunk_idx in 0..(len / MIB as usize) {
            file.read_exact(&mut buf).unwrap();
            assert_eq!(
                buf,
                chunk_pattern(seed, chunk_idx),
                "data mismatch in {path} at MiB {chunk_idx}"
            );
        }
        let mut extra = [0u8; 1];
        assert_eq!(file.read(&mut extra).unwrap(), 0, "{path} longer than {len}");
    }

    struct Host {
        asks: fs::File,
        answers: BufReader<fs::File>,
    }

    impl Host {
        fn connect() -> Self {
            let asks = crate::guest_dax::try_vsock_connect(PORT).expect("connecting to host");
            let answers = BufReader::new(asks.try_clone().unwrap());
            Self { asks, answers }
        }

        fn resize(&mut self, step: &str) -> String {
            writeln!(self.asks, "{step}").unwrap();
            let mut outcome = String::new();
            std::io::BufRead::read_line(&mut self.answers, &mut outcome).unwrap();
            outcome.trim_end().to_owned()
        }
    }

    impl Test for TestDaxDiskResize {
        fn in_guest(self: Box<Self>) {
            let role = std::env::var(ROLE).expect("CLADEFS_DAX_DISK_RESIZE_ROLE");
            fs::create_dir_all(MNT).unwrap();
            match role.as_str() {
                "grow" => {
                    assert_eq!(disk_bytes(), INITIAL, "initial disk size");
                    run("mkfs.xfs", &["-q", "-f", "-b", "size=4096", DEVICE]);
                    mount_xfs();
                    let initial_fs = fs_bytes();
                    assert!(initial_fs <= INITIAL, "initial fs {initial_fs} <= {INITIAL}");
                    write_file(FIRST, FIRST_LEN, SOURCE_SEED);
                    assert!(is_dax(FIRST), "{FIRST} must be DAX");

                    let mut host = Host::connect();
                    // Online shrink is refused (ENOTSUP) and leaves disk size unchanged.
                    assert_eq!(host.resize("shrink"), libc::ENOTSUP.to_string());
                    assert_eq!(disk_bytes(), INITIAL);
                    // Growing past the DAX window is refused (EINVAL).
                    assert_eq!(host.resize("past-window"), libc::EINVAL.to_string());
                    assert_eq!(disk_bytes(), INITIAL);
                    // Online grow up to GROWN (<= WINDOW) succeeds and notifies the guest.
                    assert_eq!(host.resize("grow"), "ok");
                    wait_for_disk_bytes(GROWN);

                    // Grow XFS online while mounted with -o dax=always!
                    run("xfs_growfs", &[MNT]);
                    let grown_fs = fs_bytes();
                    assert!(
                        grown_fs > INITIAL * 2,
                        "grown fs {grown_fs} should exceed 2x initial ({})",
                        INITIAL * 2
                    );

                    // Write more data than the original 320 MiB disk could ever hold.
                    write_file(SECOND, SECOND_LEN, 0x77);
                    assert!(is_dax(SECOND), "{SECOND} must be DAX");
                    assert_eq!(disk_window(WINDOW).made, 0, "XFS writes built struct pages");

                    // Clone `FIRST` after online `xfs_growfs` and mix mapped and positional
                    // writes while the two files still share extents.
                    {
                        let src = fs::File::open(FIRST).unwrap();
                        let dst = fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(FIRST_CLONE)
                            .unwrap();
                        // SAFETY: `dst` and `src` are valid open FDs on the same XFS mount.
                        let ret =
                            unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
                        assert_eq!(
                            ret,
                            0,
                            "FICLONE {FIRST} -> {FIRST_CLONE}: {}",
                            std::io::Error::last_os_error()
                        );
                        assert!(is_dax(FIRST_CLONE), "{FIRST_CLONE} must be DAX");
                        coherence::exercise(&dst);
                        assert!(disk_window(WINDOW).made > 0, "no DAX fault on a shared mapping");
                    }
                    verify_file(FIRST, FIRST_LEN, SOURCE_SEED);
                    umount();
                    run("xfs_repair", &["-n", DEVICE]);
                    crate::guest_init::say_out("GROWN");
                }
                "reopen" => {
                    assert_eq!(disk_bytes(), GROWN, "reopened disk size must match GROWN");
                    mount_xfs();
                    assert!(
                        is_dax(FIRST) && is_dax(FIRST_CLONE) && is_dax(SECOND),
                        "files must still be DAX"
                    );
                    verify_file(FIRST, FIRST_LEN, SOURCE_SEED);
                    verify_file(SECOND, SECOND_LEN, 0x77);
                    coherence::verify(&fs::File::open(FIRST_CLONE).unwrap());
                    assert_eq!(disk_window(WINDOW).made, 0, "XFS reads built struct pages");
                    umount();
                    println!("OK");
                }
                other => panic!("unexpected role {other:?}"),
            }
        }
    }
}
