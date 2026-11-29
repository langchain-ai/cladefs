// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! An extent device whose DAX window is a virtio-pmem device's memory, which the extent daemon
//! serves through the VM's memory backend (doc-4's `F_PMEM_WINDOW`, boards 14666 and 14804): the
//! VM boots with its memory a new memory cell the daemon serves (`Vm::memory_backend`), and a
//! pmem device of the extent device's ID, of `size_mib` and no file (`Vm::pmem_window`). Its
//! guest:
//!
//! 1. finds the pmem device claimed by the extent driver (`virtio_extent_window`), not
//!    `virtio_pmem`, and the extent device's window that device's memory, `WINDOW` bytes;
//! 2. writes a file, which, read in again once sealed, is DAX: mapped from its extents through the
//!    window by `MAP`s that go over the stream, whose sent requests grow, and reads as written;
//! 3. writes over part of it through the window, copying on write, syncs, has it read in again,
//!    and reads the new bytes.

use macros::{guest, host};

pub struct TestFxfsGuestPmemWindow;

#[cfg_attr(feature = "guest", allow(dead_code))]
const CAPACITY: u64 = 128 << 20;
#[cfg_attr(feature = "guest", allow(dead_code))]
const RAM_MIB: u32 = 1024;
/// The window: 64 MiB.
const WINDOW: u64 = 64 << 20;
const PORT: u32 = 5062;
/// The file the guest maps: 8 MiB.
#[cfg_attr(feature = "host", allow(dead_code))]
const FILE_LEN: usize = 8 << 20;

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::time::Duration;

    impl TestFxfsGuestPmemWindow {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            std::fs::create_dir_all(root.join("mnt/fxfs"))?;
            let cladefsd: PathBuf =
                std::env::var_os("CLADEFSD").context("CLADEFSD not set")?.into();
            let uds = std::env::temp_dir()
                .join(format!("cladefs-pmem-window-{}.vsock", std::process::id()));
            let path = format!("{}_{PORT}", uds.display());
            // A socket an earlier attempt left.
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).with_context(|| format!("binding {path}"))?;
            let mut vm = Vm::new(2, RAM_MIB)?;
            vm.memory_backend(&cladefsd);
            vm.guest_kernel()?;
            vm.new_cell_served("extents", CAPACITY, 0, &cladefsd);
            vm.pmem_window(WINDOW);
            vm.read_only_root();
            vm.vsock(&uds);
            let mut fc =
                vm.spawn_api(&root, &test_setup.test_case, "boot", &Vm::api_socket("boot"))?;
            let stream = fc.accept_within(&listener, Some(Duration::from_secs(120)))?;
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line)?;
            ensure!(line.trim() == "checked", "the guest said {line:?}, not \"checked\"");
            fc.kill()?;
            println!("OK pmem-window");
            Ok(())
        }
    }

    impl Test for TestFxfsGuestPmemWindow {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            180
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
            if !output.contains("OK pmem-window") {
                return TestOutcome::Fail(format!("missing OK pmem-window\n{output}"));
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
        MNT, is_dax, mount_extents as mount, read_in_sealed, try_vsock_connect,
    };
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::FileExt;

    /// The devices bound to the virtio driver `driver`: their names, `virtioN`.
    fn bound(driver: &str) -> Vec<String> {
        (fs::read_dir(format!("/sys/bus/virtio/drivers/{driver}")).unwrap())
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("virtio"))
            .collect()
    }

    /// The requests the extent device `device` sent on its stream (its `stream` attribute's
    /// first count).
    fn sent(device: &str) -> u64 {
        let text = fs::read_to_string(format!("/sys/bus/virtio/devices/{device}/stream")).unwrap();
        text.split_whitespace().next().unwrap().parse().unwrap()
    }

    fn pattern(len: usize, byte: u8) -> Vec<u8> {
        (0..len).map(|i| byte ^ (i % 251) as u8).collect()
    }

    impl Test for TestFxfsGuestPmemWindow {
        fn in_guest(self: Box<Self>) {
            // 1. The window's pmem device claimed by the extent driver, and its memory the window.
            assert_eq!(bound("virtio_extent_window").len(), 1, "the window's pmem device");
            assert_eq!(bound("virtio_pmem"), Vec::<String>::new(), "virtio_pmem bound a window");
            let devices = bound("virtio_extent");
            assert_eq!(devices.len(), 1, "the extent device");
            let device = &devices[0];
            let window =
                fs::read_to_string(format!("/sys/bus/virtio/devices/{device}/window")).unwrap();
            assert!(window.starts_with(&format!("len {WINDOW}\n")), "its window: {window}");

            // 2. A file read in again once sealed is DAX, mapped over the stream.
            mount();
            let path = format!("{MNT}/mapped");
            let data = pattern(FILE_LEN, 0x5a);
            fs::write(&path, &data).unwrap();
            let before = sent(device);
            read_in_sealed(&path);
            assert_eq!(fs::read(&path).unwrap(), data, "the file read through the window");
            let after = sent(device);
            assert!(after > before, "no request went on the stream: {before} sent, then {after}");

            // 3. Written through the window, copying on write, synced and read in again.
            let over = pattern(1 << 20, 0xa5);
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.write_all_at(&over, 1 << 20).unwrap();
            file.sync_all().unwrap();
            drop(file);
            read_in_sealed(&path);
            assert!(is_dax(&path), "{path}, written and read in again, isn't DAX");
            let mut expected = data;
            expected[1 << 20..2 << 20].copy_from_slice(&over);
            assert_eq!(fs::read(&path).unwrap(), expected, "the file written through the window");

            let mut host = try_vsock_connect(PORT).expect("connecting to the host");
            writeln!(host, "checked").unwrap();
        }
    }
}
