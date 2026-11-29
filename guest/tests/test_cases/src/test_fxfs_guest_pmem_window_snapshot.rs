// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A VM whose extent device's DAX window is a pmem device's memory (doc-4's `F_PMEM_WINDOW`,
//! boards 14666 and 14804), snapshotted and restored (board 14696): the memory backend's persist
//! keeps what the window maps, and a restore maps it again, so the restored guest reads its files
//! through the window as it did.
//!
//! 1. **Boot.** A VM boots on a new memory cell and a new cell for its extents, with a pmem window
//!    of `WINDOW` bytes. Its guest writes a file and has it read in again once sealed (DAX, its
//!    pages mapped through the window by `MAP`s over the stream). It writes over part of the file
//!    through the window, which copies on write, syncs, and freezes its Fxfs. The host snapshots
//!    it: the memory cell's version holds the window's record.
//! 2. **Restore.** A VM restores from the version, its extents' cell a fork of the snapshot's. Its
//!    window is mapped as its record says before its guest runs: zeros and kept pages as its memory
//!    is listed, its extents as the device's stream starts. The guest, still frozen, reads the file
//!    through the window, as written, before any `MAP` of its own. Thawed, it writes over another
//!    part, syncs, has the file read in again, and reads it, DAX still.

use macros::{guest, host};

pub struct TestFxfsGuestPmemWindowSnapshot;

#[cfg_attr(feature = "guest", allow(dead_code))]
const CAPACITY: u64 = 128 << 20;
#[cfg_attr(feature = "guest", allow(dead_code))]
const RAM_MIB: u32 = 1024;
/// The window: 64 MiB.
#[cfg_attr(feature = "guest", allow(dead_code))]
const WINDOW: u64 = 64 << 20;
const PORT: u32 = 5063;
/// The file the guest maps: 8 MiB.
#[cfg_attr(feature = "host", allow(dead_code))]
const FILE_LEN: usize = 8 << 20;
/// What each write through the window writes over: 1 MiB, at `BOOT_AT` before the snapshot,
/// `RESTORED_AT` after the restore.
#[cfg_attr(feature = "host", allow(dead_code))]
const OVER: usize = 1 << 20;
#[cfg_attr(feature = "host", allow(dead_code))]
const BOOT_AT: usize = 1 << 20;
#[cfg_attr(feature = "host", allow(dead_code))]
const RESTORED_AT: usize = 4 << 20;

#[cfg_attr(feature = "host", allow(dead_code))]
fn pattern(len: usize, byte: u8) -> Vec<u8> {
    (0..len).map(|i| byte ^ (i % 251) as u8).collect()
}

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::vm::{Firecracker, Vm};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn uds(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cladefs-pmemsnap-{}-{name}.vsock", std::process::id()))
    }

    fn listen(uds: &Path) -> anyhow::Result<UnixListener> {
        let path = format!("{}_{PORT}", uds.display());
        // A socket an earlier attempt left.
        let _ = std::fs::remove_file(&path);
        UnixListener::bind(&path).with_context(|| format!("binding {path}"))
    }

    /// The next line `guest` says, which must be `expected`.
    fn hear(guest: &mut BufReader<UnixStream>, expected: &str) -> anyhow::Result<()> {
        let mut line = String::new();
        guest.read_line(&mut line)?;
        ensure!(line.trim() == expected, "the guest said {line:?}, not {expected:?}");
        Ok(())
    }

    impl TestFxfsGuestPmemWindowSnapshot {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            std::fs::create_dir_all(root.join("mnt/fxfs"))?;
            let dir = &test_setup.tmp_dir;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();

            // 1. Boot, write and map the file, freeze; snapshot into a version.
            let uds_boot = uds("boot");
            let listen_boot = listen(&uds_boot)?;
            let mut vm = Vm::new(2, RAM_MIB)?;
            vm.memory_backend(&cladefsd);
            vm.guest_kernel()?;
            vm.new_cell_served("extents", CAPACITY, 0, &cladefsd);
            vm.pmem_window(WINDOW);
            vm.read_only_root();
            vm.vsock(&uds_boot);
            let mut boot =
                vm.spawn_api(&root, &test_setup.test_case, "boot", &Vm::api_socket("boot"))?;
            let stream = boot.accept_within(&listen_boot, Some(Duration::from_secs(120)))?;
            hear(&mut BufReader::new(stream.try_clone()?), "frozen-boot")?;
            boot.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
            let snapshot = dir.join("boot.state");
            let persisted = boot.persist_memory(&snapshot)?;
            ensure!(persisted.version != 0, "the persist made no version: {persisted:?}");
            drop(stream);
            boot.kill()?;

            // 2. Restore, its window mapped again; the guest reads and writes through it.
            let uds_restored = uds("restored");
            let listener = listen(&uds_restored)?;
            let socket = crate::common::memory_socket("restored");
            let fork = crate::common::serve_forked_memory(&cladefsd, persisted, &socket)?;
            let overrides = serde_json::json!([{ "id": "extents", "path_on_host": "0/0" }]);
            let overrides = Vm::streamed_overrides(overrides, &["extents"], &uds_restored)?;
            let api = Vm::api_socket("restored");
            let mut restored = Firecracker::spawn(dir, "restored", &api, None, &[])?;
            restored.memory = Some(fork);
            restored.request(
                "PUT",
                "/snapshot/load",
                &serde_json::json!({
                    "snapshot_path": snapshot,
                    "mem_backend": { "backend_type": "Mappings", "backend_path": socket },
                    "resume_vm": true,
                    "vsock_override": { "uds_path": uds_restored },
                    "cladefs_overrides": overrides,
                }),
            )?;
            let mut guest = restored.accept_within(&listener, Some(Duration::from_secs(120)))?;
            writeln!(guest, "restored")?;
            hear(&mut BufReader::new(guest), "checked")?;
            restored.kill()?;
            println!("OK pmem-window-snapshot");
            Ok(())
        }
    }

    impl Test for TestFxfsGuestPmemWindowSnapshot {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            240
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8(stdout).unwrap();
            if !output.contains("OK pmem-window-snapshot") {
                return TestOutcome::Fail(format!("missing OK pmem-window-snapshot\n{output}"));
            }
            TestOutcome::Pass
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::guest_fxfs::{
        FIFREEZE, FITHAW, MNT, freeze_mnt as freeze, is_dax, mount_extents as mount,
        read_in_sealed, role_from_host, try_vsock_connect,
    };
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::FileExt;

    /// Writes `bytes` over the file `path` at `at`, through the window, and syncs it.
    fn write_over(path: &str, at: usize, bytes: &[u8]) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.write_all_at(bytes, at as u64).unwrap();
        file.sync_all().unwrap();
    }

    impl Test for TestFxfsGuestPmemWindowSnapshot {
        fn in_guest(self: Box<Self>) {
            // 1. Its file, DAX, written over through the window, synced; then frozen.
            mount();
            let path = format!("{MNT}/mapped");
            let mut expected = pattern(FILE_LEN, 0x3c);
            fs::write(&path, &expected).unwrap();
            read_in_sealed(&path);
            assert!(fs::read(&path).unwrap() == expected, "the file read through the window");
            let boot_over = pattern(OVER, 0xc3);
            write_over(&path, BOOT_AT, &boot_over);
            expected[BOOT_AT..BOOT_AT + OVER].copy_from_slice(&boot_over);
            assert!(fs::read(&path).unwrap() == expected, "the file written through the window");
            freeze(FIFREEZE);
            {
                let mut host = try_vsock_connect(PORT).expect("connecting to the host");
                writeln!(host, "frozen-boot").unwrap();
                let mut wait = String::new();
                // Until the snapshot and the restore reset the connection.
                let _ = BufReader::new(host).read_line(&mut wait);
            }

            // 2. Restored: read through the window, frozen still, as it was; then written again.
            let (role, host) = role_from_host(PORT);
            assert_eq!(role, "restored");
            assert!(is_dax(&path), "{path} isn't DAX in the VM restored");
            assert!(fs::read(&path).unwrap() == expected, "the file read in the VM restored");
            freeze(FITHAW);
            let restored_over = pattern(OVER, 0x5a);
            write_over(&path, RESTORED_AT, &restored_over);
            expected[RESTORED_AT..RESTORED_AT + OVER].copy_from_slice(&restored_over);
            read_in_sealed(&path);
            assert!(fs::read(&path).unwrap() == expected, "the file written in the VM restored");
            let mut writer = host;
            writeln!(writer, "checked").unwrap();
            // Until the host kills it.
            loop {
                std::thread::park();
            }
        }
    }
}
