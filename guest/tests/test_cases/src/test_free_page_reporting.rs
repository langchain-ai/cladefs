// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: free page reporting paused until the host lets it report (board 18689).
//!
//! Reporting always on charges every reuse of freed guest memory a host fault, so a guest boots
//! with it paused, `page_reporting.page_reporting_order=11` (`NR_PAGE_ORDERS`, which the guest
//! kernel's patch 0021 accepts again), and the host has it lower the order, so as to report, only
//! while its VM is idle (`docs/operating.md`). The VM has a balloon with free page reporting on,
//! and Firecracker's metrics count what it discarded of the guest's reports.
//!
//! 1. The guest touches and frees [`FREED`] bytes, then waits past the kernel's reporting delay:
//!    Firecracker must have discarded nothing, as a kernel without the patch refuses order 11 and
//!    reports at its pageblock order from boot.
//! 2. The guest writes order 9 and frees nothing more: Firecracker must discard half of what it
//!    freed at least, as the patch starts a pass when the order goes down, where before only a
//!    free of a block of the new order would.
//! 3. The guest writes order 11 again and waits past a pass, which may have been under way or
//!    queued as it wrote; then it touches and frees as much again, and waits: Firecracker must
//!    have discarded nothing more. Not "once the reports settle": a live guest at order 9 never
//!    stops reporting, as what it frees in the background (2-4 MiB every 2 s in the nightly of
//!    2026-12-17) makes a block free again now and then.

use macros::{guest, host};

pub struct TestFreePageReporting;

/// The vsock port the guest says where it is on, and the host says when it is to go on.
const PORT: u32 = 5086;
/// What the guest touches and frees, each time.
const FREED: usize = 256 << 20;
/// `page_reporting_order` paused: `NR_PAGE_ORDERS`, on both architectures' guest kernels.
const PAUSED: &str = "11";
/// `page_reporting_order` reporting: the pageblock order, 2 MiB blocks.
#[cfg_attr(feature = "host", allow(dead_code))]
const REPORTING: &str = "9";

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::vm::{Firecracker, Vm};
    use crate::{ShouldRun, Test, TestSetup};
    use anyhow::{Context as _, ensure};
    use std::ffi::CString;
    use std::io::{BufRead as _, BufReader, Lines, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// How long the host waits for the reports to come.
    const WITHIN: Duration = Duration::from_secs(20);

    /// What Firecracker has discarded of the guest's reports: its reports' ranges, and bytes.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct Reported {
        ranges: u64,
        bytes: u64,
    }

    /// What Firecracker has discarded so far: it writes its metrics at `metrics` as asked, each line
    /// what changed since the line before, which are summed.
    fn reported(firecracker: &Firecracker, metrics: &Path) -> anyhow::Result<Reported> {
        let flush = serde_json::json!({ "action_type": "FlushMetrics" });
        firecracker.request("PUT", "/actions", &flush)?;
        let mut sum = Reported::default();
        for line in std::fs::read_to_string(metrics)?.lines() {
            let line: serde_json::Value = serde_json::from_str(line)
                .with_context(|| format!("a line of Firecracker's metrics: {line:?}"))?;
            let balloon = &line["balloon"];
            let metric = |name: &str| {
                balloon[name].as_u64().with_context(|| format!("no balloon {name} in {line}"))
            };
            ensure!(metric("free_page_report_fails")? == 0, "Firecracker failed a report: {line}");
            sum.ranges += metric("free_page_report_count")?;
            sum.bytes += metric("free_page_report_freed")?;
        }
        Ok(sum)
    }

    /// Reads the guest's next line, which must be `want`.
    fn hear(guest: &mut Lines<BufReader<UnixStream>>, want: &str) -> anyhow::Result<()> {
        let line = guest.next().context("the guest hung up")??;
        ensure!(line == want, "the guest said {line:?}, not {want:?}");
        Ok(())
    }

    impl Test for TestFreePageReporting {
        fn linux_only(&self) -> Option<&'static str> {
            Some("Firecracker's balloon metrics")
        }

        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn timeout_secs(&self) -> u64 {
            120
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let dir = root.parent().context("the root has no parent")?;
            let metrics = dir.join("metrics.json");
            // A Unix socket's path is short.
            let uds =
                std::env::temp_dir().join(format!("cladefs-fpr-{}.vsock", std::process::id()));
            let listener = UnixListener::bind(format!("{}_{PORT}", uds.display()))?;
            let mut vm = Vm::new(1, 512)?;
            vm.guest_kernel()?;
            vm.balloon(true);
            vm.module_param(&CString::new(format!(
                "page_reporting.page_reporting_order={PAUSED}"
            ))?);
            vm.vsock(&uds);
            vm.metrics(&metrics);
            let api = Vm::api_socket("fpr");
            let mut firecracker = vm.spawn_api(&root, &test_setup.test_case, "fpr", &api)?;
            let stream = firecracker.accept(&listener)?;
            let mut guest = BufReader::new(stream.try_clone()?).lines();
            let mut to_guest = stream;

            hear(&mut guest, "freed")?;
            let paused = reported(&firecracker, &metrics)?;
            ensure!(paused == Reported::default(), "the guest reported {paused:?}, paused");

            writeln!(to_guest, "report")?;
            hear(&mut guest, "reporting")?;
            let deadline = Instant::now() + WITHIN;
            let mut last = reported(&firecracker, &metrics)?;
            while last.bytes < FREED as u64 / 2 {
                ensure!(
                    Instant::now() < deadline,
                    "the guest reported {last:?} in {WITHIN:?} of order {REPORTING}, with nothing \
                     freed since: no pass started as the order went down"
                );
                std::thread::sleep(Duration::from_millis(200));
                last = reported(&firecracker, &metrics)?;
            }

            writeln!(to_guest, "pause")?;
            hear(&mut guest, "paused")?;
            let repaused = reported(&firecracker, &metrics)?;
            writeln!(to_guest, "free")?;
            hear(&mut guest, "freed")?;
            let after = reported(&firecracker, &metrics)?;
            ensure!(
                after == repaused,
                "the guest reported {after:?}, paused again, after {repaused:?}"
            );

            writeln!(to_guest, "done")?;
            let (status, console) = firecracker.wait()?;
            crate::vm::split_console(std::fs::File::open(&console)?)?;
            std::fs::remove_file(format!("{}_{PORT}", uds.display()))?;
            ensure!(status.success(), "the VM exited {status}");
            Ok(())
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use nix::libc;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::time::Duration;

    const ORDER: &str = "/sys/module/page_reporting/parameters/page_reporting_order";
    /// Past the kernel's 2 s from a free to its pass, and the pass.
    const REPORTED: Duration = Duration::from_secs(5);

    /// Has the kernel report free blocks of `order` and larger.
    fn set_order(order: &str) {
        std::fs::write(ORDER, order)
            .unwrap_or_else(|err| panic!("writing {order} to {ORDER}: {err}"));
    }

    /// Touches [`FREED`] bytes of memory of its own, every page of it, frees them, and waits for
    /// what a reporting kernel would have reported of them.
    fn touch_and_free() {
        // SAFETY: a new private anonymous mapping, populated, unmapped below, never shared.
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                FREED,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
                -1,
                0,
            )
        };
        assert_ne!(memory, libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
        // SAFETY: the mapping made above, which nothing else uses.
        let ret = unsafe { libc::munmap(memory, FREED) };
        assert_eq!(ret, 0, "munmap: {}", std::io::Error::last_os_error());
        std::thread::sleep(REPORTED);
    }

    impl Test for TestFreePageReporting {
        fn in_guest(self: Box<Self>) {
            let order = std::fs::read_to_string(ORDER).expect("page_reporting_order");
            assert_eq!(
                order.trim(),
                PAUSED,
                "the kernel refused page_reporting_order={PAUSED}: it lacks patch 0021"
            );
            let mut host = crate::guest_dax::try_vsock_connect(PORT).expect("the host's listener");
            let mut said = BufReader::new(host.try_clone().unwrap()).lines();
            let mut hear = |want: &str| {
                let line = said.next().expect("the host hung up").unwrap();
                assert_eq!(line, want, "the host said {line:?}");
            };

            touch_and_free();
            writeln!(host, "freed").unwrap();
            hear("report");
            set_order(REPORTING);
            writeln!(host, "reporting").unwrap();
            hear("pause");
            set_order(PAUSED);
            // A pass under way as the order went up ends, and one queued finds nothing to report.
            std::thread::sleep(REPORTED);
            writeln!(host, "paused").unwrap();
            hear("free");
            touch_and_free();
            writeln!(host, "freed").unwrap();
            hear("done");
            println!("OK");
        }
    }
}
