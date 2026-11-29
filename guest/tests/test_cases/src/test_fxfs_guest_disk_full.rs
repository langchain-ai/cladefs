// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs board 14982: host disk limit refusal must return `ENOSPC` cleanly and never terminate
//! the guest Fxfs journal into permanent `EIO`.
//!
//! The host grants a dedicated tenant with a disk limit (`LOW_LIMIT`) well below the cell's
//! `CAPACITY` and boots a VM with the extent stream (`F_STREAM` + `F_GRANT`). The guest mounts the
//! cell and writes + `fsync`s 1 MiB files until it hits `ENOSPC`, verifies no `EIO` and no
//! `"Terminating journal"` in `/dev/kmsg`, asks the host over vsock to raise the tenant disk
//! limit, writes + `fsync`s more files, reads everything back, and re-checks `/dev/kmsg`.

use macros::{guest, host};

pub struct TestFxfsGuestDiskFull;

const MIB: u64 = 1 << 20;
/// The cell's capacity: well above `LOW_LIMIT` so `ENOSPC` comes from the host's tenant disk
/// limit, not Fxfs's own capacity.
#[cfg_attr(feature = "guest", allow(dead_code))]
const CAPACITY: u64 = 256 * MIB;
/// Dedicated tenant ID for this test, within `encrypted::TENANTS` (`0..=15`) so the runner's local
/// KMS holds its KEK.
#[cfg_attr(feature = "guest", allow(dead_code))]
const TENANT: u64 = 15;
/// Initial tenant disk limit: above mount + metadata reservation, well below `CAPACITY`.
#[cfg_attr(feature = "guest", allow(dead_code))]
const LOW_LIMIT: u64 = 96 * MIB;
/// Vsock port for guest <-> host step coordination.
const PORT: u32 = 5052;

#[host]
mod host {
    use super::*;
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, GrantRequest, RevokeRequest, SetDiskLimitRequest,
        StatCellRequest,
    };

    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    fn raise_on_request(
        listener: UnixListener,
        cell: cladefs::CellId,
        cladefsd: &Path,
    ) -> anyhow::Result<()> {
        let (stream, _) = listener.accept()?;
        let mut answers = stream.try_clone()?;
        let mut lines = BufReader::new(stream).lines();
        while let Some(line) = lines.next() {
            let step = line?;
            match step.as_str() {
                "raise" => {
                    let daemon = crate::common::control(cladefsd)?;
                    let stat = daemon.call(async |client| {
                        client
                            .stat_cell(StatCellRequest { tenant: cell.tenant, cell: cell.id })
                            .await
                    })?;
                    anyhow::ensure!(
                        stat.disk_granted_bytes > 0 && stat.disk_granted_bytes < CAPACITY,
                        "expected an active grant below capacity before raising limit: {stat:?}"
                    );
                    daemon.call(async |client| {
                        client
                            .set_disk_limit(SetDiskLimitRequest {
                                tenant: Some(TENANT),
                                bytes: None,
                            })
                            .await
                    })?;
                    writeln!(answers, "ok")?;
                }
                other => anyhow::bail!("unexpected step from guest: {other:?}"),
            }
        }
        Ok(())
    }

    /// Best-effort cleanup of the test tenant's disk limit, grant, and host vsock socket.
    fn cleanup_host(cladefsd: &Path, socket_path: Option<&Path>) {
        if let Some(socket_path) = socket_path {
            let _ = std::fs::remove_file(socket_path);
        }
        if let Ok(daemon) = crate::common::control(cladefsd) {
            let _ = daemon.call(async |client| {
                client
                    .set_disk_limit(SetDiskLimitRequest { tenant: Some(TENANT), bytes: None })
                    .await
            });
            let _ =
                daemon.call(async |client| client.revoke(RevokeRequest { tenant: TENANT }).await);
        }
    }

    /// Cleans up the test tenant and vsock socket if `start_vm` fails before `Vm::enter` exits.
    struct PreBootCleanup {
        cladefsd: PathBuf,
        socket_path: Option<PathBuf>,
    }

    impl Drop for PreBootCleanup {
        fn drop(&mut self) {
            cleanup_host(&self.cladefsd, self.socket_path.as_deref());
        }
    }

    const VSOCK_PATH_FILE: &str = "vsock-path";

    impl Test for TestFxfsGuestDiskFull {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            120
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let cladefsd =
                PathBuf::from(std::env::var_os("CLADEFSD").expect("CLADEFSD names the daemon"));
            let daemon = crate::common::control(&cladefsd)?;
            // Revoke any stale grant from an interrupted earlier run, then grant fresh.
            let _ =
                daemon.call(async |client| client.revoke(RevokeRequest { tenant: TENANT }).await);
            let id = |name: &str| std::env::var(name).ok().map(|v| v.parse()).transpose();
            let uid = id("CLADEFS_JAIL_UID")?;
            let gid = id("CLADEFS_JAIL_GID")?;
            let granted = daemon.call(async |client| {
                client.grant(GrantRequest { tenant: TENANT, uid, gid }).await
            })?;
            let tenant_socket = PathBuf::from(granted.socket);
            let mut cleanup = PreBootCleanup { cladefsd: cladefsd.clone(), socket_path: None };

            // Clear any earlier limit while creating the cell, then apply LOW_LIMIT before boot.
            daemon.call(async |client| {
                client
                    .set_disk_limit(SetDiskLimitRequest { tenant: Some(TENANT), bytes: None })
                    .await
            })?;
            // Ephemeral cell so writes stay on the host disk (like a hotbed workspace, board
            // 14868) rather than uploading to the test runner's in-memory bucket and draining
            // faster than the guest fills the tenant disk limit.
            let created = daemon.call(async |client| {
                client
                    .create_cell(CreateCellRequest {
                        tenant: TENANT,
                        capacity: CAPACITY,
                        kind: CellKind::Fxfs.into(),
                        ephemeral: true,
                        ..Default::default()
                    })
                    .await
            })?;
            let cell = cladefs::CellId { tenant: created.tenant, id: created.cell };
            daemon.call(async |client| {
                client
                    .set_disk_limit(SetDiskLimitRequest {
                        tenant: Some(TENANT),
                        bytes: Some(LOW_LIMIT),
                    })
                    .await
            })?;

            let mut vm = Vm::new(2, 512)?;
            vm.guest_kernel()?;
            vm.cell_id_served("extents", cell, CAPACITY, 0, &tenant_socket);
            vm.stream();

            // Short, as Unix sockets' paths must be: the test's directory may be deep. Record the
            // bound socket path in `test_setup.tmp_dir` so `Test::check` in the parent runner
            // process always cleans up both the socket and tenant 15 after `Vm::enter` exits
            // (hotbed review 253).
            let uds = std::env::temp_dir()
                .join(format!("cladefs-disk-full-{}.vsock", std::process::id()));
            let socket_path = PathBuf::from(format!("{}_{PORT}", uds.display()));
            let listener = UnixListener::bind(&socket_path)?;
            cleanup.socket_path = Some(socket_path.clone());
            std::fs::write(
                test_setup.tmp_dir.join(VSOCK_PATH_FILE),
                socket_path.to_string_lossy().as_bytes(),
            )?;
            vm.vsock(&uds);
            let cladefsd_for_thread = cladefsd.clone();
            std::thread::spawn(move || {
                if let Err(err) = raise_on_request(listener, cell, &cladefsd_for_thread) {
                    eprintln!("disk-full coordinator: {err:#}");
                }
            });

            vm.enter(&root, &test_setup.test_case)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            let socket_path = std::fs::read_to_string(test_setup.tmp_dir.join(VSOCK_PATH_FILE))
                .ok()
                .map(PathBuf::from);
            if let Some(cladefsd) = std::env::var_os("CLADEFSD") {
                cleanup_host(Path::new(&cladefsd), socket_path.as_deref());
            } else if let Some(socket_path) = socket_path {
                let _ = std::fs::remove_file(socket_path);
            }
            let output = String::from_utf8(stdout).unwrap();
            if output != "OK\n" {
                return TestOutcome::Fail(format!("expected exactly \"OK\\n\", got {output:?}"));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;

    use nix::libc;
    use std::ffi::CString;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};

    const MNT: &str = "/mnt/fxfs";
    const FILE_BYTES: usize = MIB as usize;

    fn mount() {
        fs::create_dir_all(MNT).unwrap();
        let source = CString::new("extents").unwrap();
        let target = CString::new(MNT).unwrap();
        let fstype = CString::new("cladefs").unwrap();
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, std::ptr::null())
        };
        assert_eq!(ret, 0, "mount: {}", std::io::Error::last_os_error());
    }

    fn unmount() {
        let target = CString::new(MNT).unwrap();
        assert_eq!(
            unsafe { libc::umount(target.as_ptr()) },
            0,
            "umount: {}",
            std::io::Error::last_os_error()
        );
    }

    fn pattern(index: usize) -> Vec<u8> {
        let seed = (index & 0xff) as u8;
        (0..FILE_BYTES).map(|i| ((i % 251) as u8) ^ seed).collect()
    }

    fn write_file(path: &str, data: &[u8]) -> std::io::Result<()> {
        let mut file = fs::File::create(path)?;
        file.write_all(data)?;
        file.sync_all()
    }

    fn assert_no_journal_termination(phase: &str) {
        let records = crate::kernel_log::records();
        for record in &records {
            assert!(
                !record.contains("Terminating journal"),
                "{phase}: journal terminated in dmesg: {record}"
            );
        }
    }

    struct Host {
        asks: fs::File,
        answers: BufReader<fs::File>,
    }

    impl Host {
        fn connect() -> Self {
            use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, connect, socket};
            use std::os::fd::{FromRawFd as _, IntoRawFd as _};
            let fd = socket(AddressFamily::Vsock, SockType::Stream, SockFlag::empty(), None)
                .expect("a vsock socket");
            connect(std::os::fd::AsRawFd::as_raw_fd(&fd), &VsockAddr::new(2, PORT))
                .expect("connecting to the host");
            // SAFETY: the socket's descriptor, which the file owns from here on.
            let asks = unsafe { fs::File::from_raw_fd(fd.into_raw_fd()) };
            let answers = BufReader::new(asks.try_clone().unwrap());
            Self { asks, answers }
        }

        fn ask(&mut self, step: &str) -> String {
            writeln!(self.asks, "{step}").unwrap();
            let mut outcome = String::new();
            self.answers.read_line(&mut outcome).unwrap();
            outcome.trim_end().to_owned()
        }
    }

    impl Test for TestFxfsGuestDiskFull {
        fn in_guest(self: Box<Self>) {
            mount();
            let mut host = Host::connect();

            // Write + fsync 1 MiB files until the host's tenant disk limit refuses more room.
            let mut written = 0usize;
            let hit = loop {
                assert!(
                    (written as u64) * MIB < 200 * MIB,
                    "wrote {written} MiB without hitting the {LOW_LIMIT}-byte tenant disk limit"
                );
                let path = format!("{MNT}/pre-{written}");
                match write_file(&path, &pattern(written)) {
                    Ok(()) => written += 1,
                    Err(err) => {
                        let _ = fs::remove_file(&path);
                        break err;
                    }
                }
            };
            assert_eq!(
                hit.raw_os_error(),
                Some(libc::ENOSPC),
                "expected ENOSPC at tenant disk limit after {written} MiB, got {hit:?}"
            );
            assert!(written > 0, "expected at least one file written before ENOSPC");

            // A follow-up write attempt must still return ENOSPC (never EIO), and fsync on an
            // already-written file must still succeed: the journal is intact.
            let retry_buf = vec![0xa5u8; 4 * FILE_BYTES];
            let retry = write_file(&format!("{MNT}/retry-full"), &retry_buf)
                .expect_err("expected retry while full to fail");
            assert_eq!(
                retry.raw_os_error(),
                Some(libc::ENOSPC),
                "retry while full returned non-ENOSPC: {retry:?}"
            );
            let _ = fs::remove_file(format!("{MNT}/retry-full"));
            let existing = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("{MNT}/pre-0"))
                .expect("reopen pre-0 while full");
            existing.sync_all().expect("fsync on existing file while full");
            drop(existing);
            assert_no_journal_termination("while full");

            // Ask the host to raise (remove) the tenant disk limit, then write and fsync again.
            assert_eq!(host.ask("raise"), "ok");
            let post_files = 16usize;
            for i in 0..post_files {
                let path = format!("{MNT}/post-{i}");
                write_file(&path, &pattern(1000 + i))
                    .unwrap_or_else(|err| panic!("write post-{i} after raising limit: {err:?}"));
            }

            // Verify both pre-ENOSPC and post-raise files read back intact.
            for i in 0..written {
                let mut back = Vec::with_capacity(FILE_BYTES);
                fs::File::open(format!("{MNT}/pre-{i}")).unwrap().read_to_end(&mut back).unwrap();
                assert_eq!(back, pattern(i), "pre-{i} contents mismatch");
            }
            for i in 0..post_files {
                let mut back = Vec::with_capacity(FILE_BYTES);
                fs::File::open(format!("{MNT}/post-{i}")).unwrap().read_to_end(&mut back).unwrap();
                assert_eq!(back, pattern(1000 + i), "post-{i} contents mismatch");
            }
            assert_no_journal_termination("after recovery");

            unmount();
            println!("OK");
        }
    }
}
