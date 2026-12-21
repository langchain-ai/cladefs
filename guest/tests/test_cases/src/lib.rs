// Copyright The libkrun Authors.
// Copyright 2026 The cladefs Authors: changed for cladefs's guest tests.
// SPDX-License-Identifier: Apache-2.0

//! cladefs's guest tests: VMs booted with cladefs's Firecracker and guest kernel, each a test case
//! run by the runner (`runner test --test-case NAME`), its host half here under the `host` feature
//! and its guest half, in the guest agent, under `guest`. Moved from libkrun's tests (TASK-40),
//! whose framework this is.

// cladefs: the known plaintext cases write, and the check that a run's cells keep none of it in the
// clear (TASK-411.15).
pub mod canary;
#[cfg(feature = "host")]
pub mod encrypted;
#[cfg(feature = "guest")]
#[allow(dead_code)]
pub(crate) mod sys {
    use nix::libc;
    include!("../../../../crates/cladefs_lisafs_guest/src/sys.rs");
}

mod crash_harness;
mod test_cells_per_host;
use test_cells_per_host::TestCellsPerHost;
mod test_dax_disk;
use test_dax_disk::TestDaxDisk;
mod test_dax_dirty_tracking;
use test_dax_dirty_tracking::{DirtyTrackFs, TestDaxDirtyTracking};
mod test_dax_disk_cow;
use test_dax_disk_cow::TestDaxDiskCow;
mod test_dax_disk_fsx;
use test_dax_disk_fsx::TestDaxDiskFsx;
mod test_dax_disk_go_link;
use test_dax_disk_go_link::TestDaxDiskGoLinkRepro;
mod test_dax_xfstests;
use test_dax_xfstests::{TestDaxXfstests, XfstestsFs};
mod test_dax_disk_import;
use test_dax_disk_import::{DiskFsKind, TestDaxDiskImport};
mod test_dax_disk_lmdb_crash;
use test_dax_disk_lmdb_crash::TestDaxDiskLmdbCrash;
mod test_dax_disk_reflink;
use test_dax_disk_reflink::TestDaxDiskReflink;
mod test_dax_disk_resize;
use test_dax_disk_resize::TestDaxDiskResize;
mod test_dax_disk_rocksdb_crash;
use test_dax_disk_rocksdb_crash::TestDaxDiskRocksdbCrash;
mod test_dax_disk_snapshot;
use test_dax_disk_snapshot::{TestDaxDiskLiveMigration, TestDaxDiskSnapshot, TestDaxDiskVersion};
mod test_fio_powerloss;
use test_fio_powerloss::TestFioPowerloss;
mod test_live_migration_full;
use test_live_migration_full::{TestLiveMigrationEphemeralMultiHop, TestLiveMigrationOversizedRam};
mod test_extent_guest;
use test_extent_guest::{TestExtentGuestBadConfig, TestExtentGuestOtherVersion};
mod test_pgbench;
use test_pgbench::{Database as PgbenchDatabase, Probe, Storage as PgbenchStorage, TestPgbench};
mod test_runner_deadlock;
use test_runner_deadlock::TestRunnerDeadlock;
mod test_sqlite;
use test_sqlite::TestSqlite;

// cladefs: what a VM costs its host's memory, measured when its guest asks (TASK-164.5).
mod measure;

// What the guest's checks print as they fail.
#[cfg(feature = "guest")]
mod kernel_log;

// Host-side Untracked DAX Mutation differential oracle for F_DISK tests.
#[cfg(feature = "host")]
pub mod dax_oracle;

// Guest helpers shared by DAX disk tests (STATX_ATTR_DAX and host vsock coordination).
#[cfg(feature = "guest")]
mod guest_dax;

// cladefs: the loop-device baseline's disk keeps what a guest fsyncs (TASK-350.1).
#[cfg(any(feature = "host", target_os = "linux"))]
mod test_ext4_loop_persists;
#[cfg(any(feature = "host", target_os = "linux"))]
use test_ext4_loop_persists::TestExt4LoopPersists;

// cladefs: free page reporting paused until the host lets it report (board 18689).
mod test_free_page_reporting;
use test_free_page_reporting::TestFreePageReporting;

pub enum TestOutcome {
    Pass,
    Fail(String),
    Timeout,
    Skip(&'static str),
    Report(Box<dyn ReportImpl>),
}

pub enum ShouldRun {
    Yes,
    No(&'static str),
    /// cladefs: not on this host, which isn't Linux, as the case needs what only Linux has
    /// ([`Test::linux_only`]).
    LinuxOnly(&'static str),
}

/// A loop device, the Linux host's block device over an image file, as production's local disk
/// images are: what the case measures or checks (TASK-350.1).
pub const LINUX_ONLY_LOOP: &str = "a loop device over an image, as production's local disks are";

/// Linux TAP networking (`ip tuntap`) for Firecracker guest packet delivery verification across
/// live migration hops (review 550 #3566).
pub const LINUX_ONLY_TAP: &str = "Linux TAP networking (ip tuntap) for live migration verification";

/// Linux `/proc` and cgroup v2 memory accounting, which `cells-per-host` needs to measure per-VM
/// PSS/anonymous/shared pages, KVM `SecPageTables`, and governor room (board 5581).
pub const LINUX_ONLY_HOST_MEASURES: &str =
    "Linux /proc and cgroup memory accounting for host-wide density measurement";

/// cladefs: declares [`Tag`], each tag's variant and name, its doc its help (`runner list --help`).
macro_rules! tags {
    ($($(#[doc = $doc:literal])+ $tag:ident = $name:literal,)+) => {
        /// cladefs: the suites a case is in, which the scripts select it by (`runner list --tag`),
        /// none of them keeping a list of names (TASK-160.29). Every case has one at least,
        /// [`Tag::Manual`] if no suite runs it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Tag {
            $($(#[doc = $doc])+ $tag,)+
        }

        impl Tag {
            pub const ALL: &[Tag] = &[$(Tag::$tag,)+];

            /// The tag as the scripts name it.
            pub fn name(self) -> &'static str {
                match self {
                    $(Tag::$tag => $name,)+
                }
            }

            /// What it selects: its doc, on a line.
            pub fn about(self) -> &'static str {
                match self {
                    $(Tag::$tag => concat!($($doc),+).trim_start(),)+
                }
            }

            /// The tag named `name`.
            pub fn named(name: &str) -> Option<Tag> {
                Self::ALL.iter().copied().find(|tag| tag.name() == name)
            }
        }
    };
}

tags! {
    /// scripts/test-e2e.sh's cases unless it is told others: XFS/ext4 on `F_DISK` DAX block
    /// devices, snapshots, live migration, online resize, pgbench, and the virtio-extent driver
    /// checks.
    E2e = "e2e",
    /// The nightly's (.github/workflows/nightly.yml), as production runs them.
    Nightly = "nightly",
    /// In no suite, run by name alone: benchmarks, profiling, lock-stat, and runner-deadlock.
    Manual = "manual",
}

/// cladefs: the cases of `cases` named by `names` or tagged with one of `tags`, each once, in their
/// order there: those a script runs (`runner list`). It fails on a name no case has.
pub fn select(
    cases: Vec<TestCase>,
    names: &[String],
    tags: &[Tag],
) -> Result<Vec<TestCase>, String> {
    if let Some(unknown) = names.iter().find(|name| cases.iter().all(|case| case.name != *name)) {
        return Err(format!("no such test case: {unknown}"));
    }
    Ok(cases
        .into_iter()
        .filter(|case| {
            names.iter().any(|name| name == case.name)
                || case.tags.iter().any(|tag| tags.contains(tag))
        })
        .collect())
}

/// cladefs: one of a run's parts, the `index`th of `count` (`runner list --shard K/N`): a
/// selection's every `count`th case from its `index`th, as registered (TASK-284).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    index: usize,
    count: usize,
}

impl std::str::FromStr for Shard {
    type Err = String;

    /// `K/N`, the `K`th part of `N`, from 1.
    fn from_str(text: &str) -> Result<Shard, String> {
        let number = |part: &str| part.parse::<usize>().ok();
        match text.split_once('/').and_then(|(index, count)| Some((number(index)?, number(count)?)))
        {
            Some((index, count)) if 1 <= index && index <= count => Ok(Shard { index, count }),
            _ => Err(format!("a shard is K/N, its Kth part of N, 1 <= K <= N: not {text}")),
        }
    }
}

impl Shard {
    /// The cases of `cases` in this part.
    pub fn of(self, cases: Vec<TestCase>) -> Vec<TestCase> {
        cases.into_iter().skip(self.index - 1).step_by(self.count).collect()
    }
}

pub fn test_cases() -> Vec<TestCase> {
    // Register your test here, with the suites it is in (cladefs: TASK-160.29):
    vec![
        TestCase::new("dax-disk", &[Tag::E2e, Tag::Nightly], Box::new(TestDaxDisk::Ext4)),
        TestCase::new(
            "dax-disk-dirty-tracking-xfs",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDirtyTracking { fs: DirtyTrackFs::Xfs }),
        ),
        TestCase::new(
            "dax-disk-dirty-tracking-ext4",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDirtyTracking { fs: DirtyTrackFs::Ext4 }),
        ),
        TestCase::new(
            "dax-disk-xfstests-xfs",
            &[Tag::Nightly],
            Box::new(TestDaxXfstests { fs: XfstestsFs::Xfs }),
        ),
        TestCase::new(
            "dax-disk-xfstests-ext4",
            &[Tag::Nightly],
            Box::new(TestDaxXfstests { fs: XfstestsFs::Ext4 }),
        ),
        TestCase::new("dax-disk-sparse", &[Tag::E2e, Tag::Nightly], Box::new(TestDaxDisk::Sparse)),
        // How many VMs on XFS-DAX forks of one base a host holds (board 5581), each boot's cell work
        // within its budget: scripts/gcs-budgets.sh runs the first against real GCS (board 16307).
        TestCase::new(
            "cells-per-host-dax",
            &[Tag::Manual],
            Box::new(TestCellsPerHost { zygote: false }),
        ),
        TestCase::new(
            "cells-per-host-dax-zygote",
            &[Tag::Manual],
            Box::new(TestCellsPerHost { zygote: true }),
        ),
        // Require x86 KVM with at least 44 guest physical address bits and 4 GiB guest RAM.
        TestCase::new("dax-disk-sparse-10t", &[Tag::Manual], Box::new(TestDaxDisk::LargeSparse)),
        TestCase::new("dax-disk-xfs-10t", &[Tag::Manual], Box::new(TestDaxDisk::LargeXfs)),
        TestCase::new("dax-disk-xfs-go-link-repro", &[Tag::E2e], Box::new(TestDaxDiskGoLinkRepro)),
        TestCase::new("dax-disk-xfs-cow", &[Tag::E2e, Tag::Nightly], Box::new(TestDaxDiskCow)),
        TestCase::new(
            "dax-disk-xfs-reflink",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDiskReflink),
        ),
        TestCase::new(
            "dax-disk-profile-16g",
            &[Tag::Manual],
            Box::new(TestDaxDisk::Profile(16 << 30)),
        ),
        TestCase::new(
            "dax-disk-profile-64g",
            &[Tag::Manual],
            Box::new(TestDaxDisk::Profile(64 << 30)),
        ),
        TestCase::new(
            "dax-disk-profile-256g",
            &[Tag::Manual],
            Box::new(TestDaxDisk::Profile(256 << 30)),
        ),
        TestCase::new(
            "dax-disk-import-xfs",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDiskImport { fs: DiskFsKind::Xfs }),
        ),
        TestCase::new(
            "dax-disk-import-ext4",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDiskImport { fs: DiskFsKind::Ext4 }),
        ),
        TestCase::new("dax-disk-resize", &[Tag::E2e, Tag::Nightly], Box::new(TestDaxDiskResize)),
        TestCase::new("dax-disk-version", &[Tag::E2e, Tag::Nightly], Box::new(TestDaxDiskVersion)),
        TestCase::new(
            "dax-disk-snapshot",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDiskSnapshot),
        ),
        TestCase::new(
            "dax-disk-live-migration",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDiskLiveMigration { post_copy: false }),
        ),
        TestCase::new(
            "dax-disk-post-copy",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestDaxDiskLiveMigration { post_copy: true }),
        ),
        TestCase::new(
            "dax-disk-fio-powerloss-xfs",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestFioPowerloss { fs: crash_harness::FsKind::Xfs }),
        ),
        TestCase::new(
            "dax-disk-fio-powerloss-ext4",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestFioPowerloss { fs: crash_harness::FsKind::Ext4 }),
        ),
        TestCase::new("dax-disk-lmdb-crash", &[Tag::Nightly], Box::new(TestDaxDiskLmdbCrash)),
        TestCase::new("dax-disk-rocksdb-crash", &[Tag::Nightly], Box::new(TestDaxDiskRocksdbCrash)),
        TestCase::new("dax-disk-xfs-fsx-hostile", &[Tag::Nightly], Box::new(TestDaxDiskFsx)),
        TestCase::new(
            "pgbench-xfs-dax-disk",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestPgbench::on(PgbenchStorage::XfsDaxDisk)),
        ),
        TestCase::new(
            "pgbench-xfs-dax-disk-forked",
            &[Tag::Manual],
            Box::new(
                TestPgbench::on(PgbenchStorage::XfsDaxDisk).with_database(PgbenchDatabase::Forked),
            ),
        ),
        TestCase::new(
            "pgbench-xfs-dax-disk-density",
            &[Tag::Manual],
            Box::new(
                TestPgbench::on(PgbenchStorage::XfsDaxDisk).with_database(PgbenchDatabase::Density),
            ),
        ),
        TestCase::new(
            "pgbench-xfs-dax-disk-profile",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::XfsDaxDisk).probed(Probe::Profile)),
        ),
        TestCase::new(
            "pgbench-xfs-dax-disk-locks",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::XfsDaxDisk).probed(Probe::Locks)),
        ),
        TestCase::new(
            "pgbench-xfs-dax-disk-nofsync",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::XfsDaxDisk).without_fsync()),
        ),
        TestCase::new(
            "pgbench-ext4-dax-disk",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::Ext4DaxDisk)),
        ),
        TestCase::new(
            "pgbench-ext4-dax-disk-density",
            &[Tag::Manual],
            Box::new(
                TestPgbench::on(PgbenchStorage::Ext4DaxDisk)
                    .with_database(PgbenchDatabase::Density),
            ),
        ),
        TestCase::new(
            "pgbench-ext4-dax-pmem",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::Ext4DaxPmem)),
        ),
        TestCase::new(
            "pgbench-ext4-blk-unsafe",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::Ext4BlkUnsafe)),
        ),
        TestCase::new(
            "pgbench-ext4-blk-writeback",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::Ext4BlkWriteback)),
        ),
        TestCase::new(
            "pgbench-ext4-loop-writeback",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::Ext4LoopWriteback)),
        ),
        TestCase::new(
            "pgbench-ext4-loop-unsafe",
            &[Tag::Manual],
            Box::new(TestPgbench::on(PgbenchStorage::Ext4LoopUnsafe)),
        ),
        // SQLite through libsqlite_cladefs_ext.so on the host against SQLite in a VM on XFS with DAX,
        // one daemon serving both: a measurement.
        TestCase::new("sqlite-xfs-dax-disk", &[Tag::Manual], Box::new(TestSqlite)),
        TestCase::new("runner-deadlock", &[Tag::Manual], Box::new(TestRunnerDeadlock)),
        TestCase::new(
            "live-migration-ephemeral-multi-hop",
            &[Tag::Nightly],
            Box::new(TestLiveMigrationEphemeralMultiHop),
        ),
        TestCase::new(
            "live-migration-oversized-ram",
            &[Tag::Nightly],
            Box::new(TestLiveMigrationOversizedRam),
        ),
        TestCase::new(
            "extent-guest-other-version",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestExtentGuestOtherVersion),
        ),
        // cladefs board 8557: a configuration the driver refuses, a case for each field it checks.
        TestCase::new(
            "extent-guest-bad-block-size-zero",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestExtentGuestBadConfig {
                fault: "block_size=0",
                refusal: "block_size: the device says 0, not a power of two",
            }),
        ),
        TestCase::new(
            "extent-guest-bad-block-size-odd",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestExtentGuestBadConfig {
                fault: "block_size=3000",
                refusal: "block_size: the device says 3000, not a power of two",
            }),
        ),
        TestCase::new(
            "extent-guest-bad-map-alignment-zero",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestExtentGuestBadConfig {
                fault: "map_alignment=0",
                refusal: "map_alignment: the device says 0, not a power of two",
            }),
        ),
        TestCase::new(
            "extent-guest-bad-max-transfer",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestExtentGuestBadConfig {
                fault: "max_transfer=2048",
                refusal: "max_transfer: the device says 2048, less than a block",
            }),
        ),
        #[cfg(any(feature = "host", target_os = "linux"))]
        TestCase::new("ext4-loop-persists", &[Tag::Nightly], Box::new(TestExt4LoopPersists)),
        TestCase::new(
            "free-page-reporting-paused",
            &[Tag::E2e, Tag::Nightly],
            Box::new(TestFreePageReporting),
        ),
    ]
}

////////////////////
// Implementation details:
//////////////////

pub trait ReportImpl {
    fn fmt_text(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result;
    fn fmt_gh_markdown(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result;
}

pub trait Report: ReportImpl {
    fn text(&self) -> ReportText<'_, Self> {
        ReportText(self)
    }

    fn gh_markdown(&self) -> ReportGhMarkdown<'_, Self> {
        ReportGhMarkdown(self)
    }
}

impl<T: ReportImpl + ?Sized> Report for T {}

pub struct ReportText<'a, T: ReportImpl + ?Sized>(pub &'a T);

impl<T: ReportImpl + ?Sized> std::fmt::Display for ReportText<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt_text(f)
    }
}

pub struct ReportGhMarkdown<'a, T: ReportImpl + ?Sized>(pub &'a T);

impl<T: ReportImpl + ?Sized> std::fmt::Display for ReportGhMarkdown<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt_gh_markdown(f)
    }
}

use macros::{guest, host};
#[host]
use std::path::PathBuf;

#[cfg(all(feature = "guest", feature = "host"))]
compile_error!("Cannot enable both guest and host in the same binary!");

#[cfg(feature = "host")]
mod common;

#[cfg(all(feature = "host", target_os = "linux"))]
pub mod cgroups;

#[cfg(feature = "host")]
pub mod rootfs;

pub mod reconnect;

#[cfg(feature = "host")]
pub mod loop_device;
#[cfg(feature = "host")]
pub mod vm;

// What a guest's kernel complains of, for the host's runner and the guest's checks alike.
pub mod kernel_complaints;

#[cfg(all(feature = "guest", target_os = "linux"))]
pub mod guest_init;

/// Under a VMM whose guest has a single console (Firecracker's serial port), the guest agent's
/// standard output goes there between these bytes (start and end of text), and its standard error
/// between the next two (shift out, shift in), which the host splits apart, and from what the
/// kernel says there.
pub const STDOUT_START: u8 = 0x02;
pub const STDOUT_END: u8 = 0x03;
pub const STDERR_START: u8 = 0x0e;
pub const STDERR_END: u8 = 0x0f;

/// cladefs: in a test's environment, when the runner kills it if it runs on, in seconds since the
/// epoch: so that its VMs' guests say where they are stuck before then ([`GUEST_WATCHDOG`]).
pub const TEST_DEADLINE: &str = "CLADEFS_TEST_DEADLINE";

/// cladefs: in the guest agent's environment, the seconds after which the guest, still running,
/// dumps its tasks' and CPUs' stacks, shortly before the runner's deadline (`guest_init`).
pub const GUEST_WATCHDOG: &str = "CLADEFS_GUEST_WATCHDOG_SECS";

#[host]
#[derive(Clone, Debug)]
pub struct TestSetup {
    pub test_case: String,
    // A tmp directory for misc. artifacts used be the test (e.g. sockets)
    pub tmp_dir: PathBuf,
}

#[host]
impl TestSetup {
    /// Register a PID to be killed after the test finishes.
    pub fn register_cleanup_pid(&self, pid: u32) {
        use std::io::Write;
        let path = self.tmp_dir.join("cleanup.pids");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("Failed to open cleanup.pids");
        writeln!(file, "{}", pid).expect("Failed to write cleanup PID");
    }

    /// Unregister a PID that has already been stopped and reaped by the test so runner cleanup
    /// cannot later signal a recycled PID.
    pub fn unregister_cleanup_pid(&self, pid: u32) -> anyhow::Result<()> {
        let path = self.tmp_dir.join("cleanup.pids");
        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let target = pid.to_string();
        let kept: String = contents
            .lines()
            .filter(|line| line.trim() != target)
            .map(|line| format!("{line}\n"))
            .collect();
        let tmp = self.tmp_dir.join(format!("cleanup.pids.{pid}.tmp"));
        std::fs::write(&tmp, kept)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

#[host]
pub trait Test {
    /// Start the VM
    fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()>;

    /// Checks the output of the (host) process which started the VM
    fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
        let output = String::from_utf8(stdout).unwrap();
        if output == "OK\n" {
            TestOutcome::Pass
        } else {
            TestOutcome::Fail(format!("expected exactly {:?}, got {:?}", "OK\n", output))
        }
    }

    /// Check if this test should run on this platform.
    fn should_run(&self) -> ShouldRun {
        ShouldRun::Yes
    }

    /// cladefs: what of its host the case needs that only Linux has, one of the `LINUX_ONLY_*`
    /// reasons, if any: elsewhere it doesn't run, and says so, whatever its environment.
    fn linux_only(&self) -> Option<&'static str> {
        None
    }

    /// Return the image if this test needs a custom rootfs image.
    fn rootfs_image(&self) -> Option<rootfs::Image> {
        None
    }

    /// Per-test timeout in seconds. The runner kills the test if it exceeds this.
    fn timeout_secs(&self) -> u64 {
        15
    }

    /// cladefs: what a test that ran out of time, its VM gone, has to add to that.
    fn timed_out(self: Box<Self>, _test_setup: TestSetup) -> Option<String> {
        None
    }

    /// cladefs: whether the runner fails the test, once it passed, on its VMs' kernels complaining
    /// on their consoles (`kernel_complaints::complaints`, TASK-44.8): unless it means them to.
    fn checks_console(&self) -> bool {
        true
    }
}

#[guest]
pub trait Test {
    /// This will be executed in the guest, you can panic! if the test failed!
    fn in_guest(self: Box<Self>) {}
}

pub struct TestCase {
    pub name: &'static str,
    /// cladefs: the suites it is in.
    pub tags: &'static [Tag],
    pub test: Box<dyn Test>,
}

impl TestCase {
    pub fn new(name: &'static str, tags: &'static [Tag], test: Box<dyn Test>) -> Self {
        Self { name, tags, test }
    }

    #[host]
    pub fn should_run(&self) -> ShouldRun {
        match self.test.linux_only() {
            Some(why) if !cfg!(target_os = "linux") => ShouldRun::LinuxOnly(why),
            _ => self.test.should_run(),
        }
    }

    #[host]
    pub fn rootfs_image(&self) -> Option<rootfs::Image> {
        self.test.rootfs_image()
    }

    #[host]
    pub fn timeout_secs(&self) -> u64 {
        self.test.timeout_secs()
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_testcases_have_unique_names() {
        let test_cases = test_cases();
        let mut names: HashSet<&str> = HashSet::new();

        for test_case in test_cases {
            let name = test_case.name();
            let was_inserted = names.insert(name);
            if !was_inserted {
                panic!("test_cases() contains multiple items named `{name}`")
            }

            if name == "all" {
                panic!("test_cases() contains test named {name}, but the name is reseved")
            }
        }
    }

    fn untagged(cases: &[TestCase]) -> Vec<&'static str> {
        cases.iter().filter(|case| case.tags.is_empty()).map(|case| case.name).collect()
    }

    #[test]
    fn every_case_is_in_a_suite() {
        assert_eq!(untagged(&test_cases()), Vec::<&str>::new());
        let mut cases = test_cases();
        cases.push(TestCase::new("untagged", &[], Box::new(TestRunnerDeadlock)));
        assert_eq!(untagged(&cases), ["untagged"]);
    }

    #[test]
    fn every_tag_selects_cases() {
        let cases = test_cases();
        for &tag in Tag::ALL {
            assert!(cases.iter().any(|case| case.tags.contains(&tag)), "{tag:?} selects nothing");
            assert_eq!(Tag::named(tag.name()), Some(tag));
            assert!(!tag.about().is_empty() && !tag.about().starts_with(' '), "{tag:?}");
        }
        assert_eq!(Tag::named("nope"), None);
    }

    #[cfg(feature = "host")]
    #[test]
    fn linux_only_cases_say_why() {
        let linux_only: Vec<(&str, &str)> = (test_cases().iter())
            .filter_map(|case| Some((case.name, case.test.linux_only()?)))
            .collect();
        let looped = LINUX_ONLY_LOOP;
        assert_eq!(
            linux_only,
            [
                ("cells-per-host-dax", LINUX_ONLY_HOST_MEASURES),
                ("cells-per-host-dax-zygote", LINUX_ONLY_HOST_MEASURES),
                ("dax-disk-version", "Firecracker KVM read-only pmem slots"),
                ("dax-disk-post-copy", "post-copy requires Firecracker userfaultfd"),
                ("pgbench-ext4-loop-writeback", looped),
                ("pgbench-ext4-loop-unsafe", looped),
                ("sqlite-xfs-dax-disk", "libsqlite_cladefs_ext.so, Linux's alone"),
                ("live-migration-ephemeral-multi-hop", LINUX_ONLY_TAP),
                ("ext4-loop-persists", looped),
                ("free-page-reporting-paused", "Firecracker's balloon metrics"),
            ]
        );
    }

    fn names_of(cases: Vec<TestCase>) -> Vec<&'static str> {
        cases.into_iter().map(|case| case.name).collect()
    }

    #[test]
    fn a_selection_is_of_cases_named_and_tagged() {
        let select = |names: &[&str], tags: &[Tag]| {
            let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
            select(test_cases(), &names, tags).map(names_of)
        };
        let e2e = select(&[], &[Tag::E2e]).unwrap();
        assert!(e2e.contains(&"dax-disk"));
        assert!(e2e.contains(&"pgbench-xfs-dax-disk"));
        let combined = select(&["runner-deadlock"], &[Tag::E2e]).unwrap();
        assert_eq!(combined.len(), e2e.len() + 1);
        assert!(combined.contains(&"runner-deadlock"));
        assert_eq!(select(&[], &[]), Ok(vec![]));
        assert_eq!(
            select(&["dax-disk", "dax-disk-nope"], &[]),
            Err("no such test case: dax-disk-nope".to_string())
        );
    }

    #[test]
    fn a_suites_parts_are_it_each_case_in_one() {
        let nightly = || select(test_cases(), &[], &[Tag::Nightly]).unwrap();
        let whole = names_of(nightly());
        let parts: Vec<Vec<&str>> = (1..=4)
            .map(|index| names_of(format!("{index}/4").parse::<Shard>().unwrap().of(nightly())))
            .collect();
        for (index, part) in parts.iter().enumerate() {
            let expected: Vec<&str> = whole.iter().copied().skip(index).step_by(4).collect();
            assert_eq!(part, &expected, "part {}", index + 1);
        }
        let mut joined: Vec<&str> = parts.concat();
        let mut sorted_whole = whole.clone();
        joined.sort_unstable();
        sorted_whole.sort_unstable();
        assert_eq!(joined, sorted_whole);
        assert_eq!(names_of("1/1".parse::<Shard>().unwrap().of(nightly())), whole);
    }

    #[test]
    fn a_shard_is_its_part_of_a_count() {
        assert_eq!("3/8".parse(), Ok(Shard { index: 3, count: 8 }));
        for bad in ["0/4", "5/4", "4", "a/4", "1/0", "1/4/2", ""] {
            assert_eq!(
                bad.parse::<Shard>(),
                Err(format!("a shard is K/N, its Kth part of N, 1 <= K <= N: not {bad}")),
                "{bad}"
            );
        }
    }
}
