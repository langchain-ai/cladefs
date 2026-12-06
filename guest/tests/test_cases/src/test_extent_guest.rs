// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Test the extent-store device driver's probe-time protocol version and config validation
// (cladefs's TASK-141.3 and board 8557).

use macros::{guest, host};

/// cladefs TASK-141.3: the driver refuses a device of another protocol version at probe, naming
/// both: here the device is of this build's, and the driver is told it speaks the next
/// (`virtio_extent.version`), as a guest of another build would. No device is bound, and the
/// kernel's log says why. Before, the device's configuration said no version, and a driver of any
/// build served it.
pub struct TestExtentGuestOtherVersion;

/// cladefs board 8557: the driver refuses, at probe, -EINVAL and the field named, a device whose
/// configuration would have it or the filesystem divide by zero, round to nothing or wait for
/// good: here the device is this build's, and the driver is told it said `fault`
/// (`virtio_extent.config_fault`), as a VMM's bug would have it say. No device is bound, the kernel
/// says why, and nothing oopses (an oops fails the case).
pub struct TestExtentGuestBadConfig {
    /// `FIELD=N`, as `virtio_extent.config_fault` takes it.
    pub fault: &'static str,
    /// What the driver's refusal says after the device's name.
    #[cfg_attr(feature = "host", allow(dead_code))]
    pub refusal: &'static str,
}

/// The device's protocol version, this build's, which the host tells the guest, as the guest has
/// no cladefs of its own to ask (board 16395): the driver is told it speaks the next.
const DEVICE_VERSION: &str = "CLADEFS_EXTENT_DEVICE_VERSION";

#[host]
mod host {
    use super::*;

    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::vm::Vm;
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};

    impl Test for TestExtentGuestOtherVersion {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let mut vm = Vm::new(2, 512)?;
            vm.guest_kernel()?;
            vm.new_cell("extents", 64 << 20, 0)?;
            let device = cladefs::extent_requests::protocol::VIRTIO_EXTENT_VERSION;
            let param = format!("virtio_extent.version={}", device + 1);
            vm.module_param(&std::ffi::CString::new(param)?);
            vm.env(&std::ffi::CString::new(format!("{DEVICE_VERSION}={device}"))?);
            vm.enter(&setup_rootfs(&test_setup)?, &test_setup.test_case)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8(stdout).unwrap();
            if output != "OK\n" {
                return TestOutcome::Fail(format!("expected exactly \"OK\\n\", got {output:?}"));
            }
            TestOutcome::Pass
        }
    }

    impl Test for TestExtentGuestBadConfig {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let mut vm = Vm::new(2, 512)?;
            vm.guest_kernel()?;
            vm.new_cell("extents", 64 << 20, 0)?;
            let param = format!("virtio_extent.config_fault={}", self.fault);
            vm.module_param(&std::ffi::CString::new(param)?);
            vm.enter(&setup_rootfs(&test_setup)?, &test_setup.test_case)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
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

    use std::fs;

    const DRIVER: &str = "/sys/bus/virtio/drivers/virtio_extent";

    impl Test for TestExtentGuestOtherVersion {
        fn in_guest(self: Box<Self>) {
            let bound: Vec<_> = fs::read_dir(DRIVER)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.starts_with("virtio"))
                .collect();
            assert_eq!(bound, Vec::<String>::new(), "the driver took a device of another version");
            let device: u32 = std::env::var(DEVICE_VERSION).unwrap().parse().unwrap();
            let driver = device + 1;
            let refused = format!(
                "the device is of protocol version {device}, this driver of {driver}: refused, as \
                 a driver of another build is"
            );
            let records = crate::kernel_log::records();
            let said: Vec<_> = records.iter().filter(|record| record.contains(&refused)).collect();
            assert_eq!(said.len(), 1, "the kernel's log: {records:#?}");
            println!("OK");
        }
    }

    impl Test for TestExtentGuestBadConfig {
        fn in_guest(self: Box<Self>) {
            let bound: Vec<_> = fs::read_dir(DRIVER)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.starts_with("virtio"))
                .collect();
            assert_eq!(
                bound,
                Vec::<String>::new(),
                "the driver took a device saying {}",
                self.fault
            );
            let records = crate::kernel_log::records();
            for said in [
                format!("{}: refused", self.refusal),
                // The driver core's, with the probe's error: -EINVAL.
                "probe with driver virtio_extent failed with error -22".to_owned(),
            ] {
                let found: Vec<_> =
                    records.iter().filter(|record| record.contains(&said)).collect();
                assert_eq!(found.len(), 1, "{said:?} in the kernel's log: {records:#?}");
            }
            println!("OK");
        }
    }
}
