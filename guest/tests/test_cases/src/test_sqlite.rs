// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: SQLite on cladefs two ways, one daemon of the case's own serving both, each
//! configuration on a cell of its own, `sqlite_workloads`'s workloads on each, the same SQLite
//! (rusqlite's bundled) running them:
//!
//! - **direct**, on the host: SQLite cells opened through `libsqlite_cladefs_ext.so`, the loadable
//!   extension any program's SQLite loads (board 16879), as a program on the host would: the
//!   case's own SQLite loads it (SQLITE_CLADEFS_EXT names it), grants itself each cell and opens
//!   it by the name it was given. Its pages are the daemon's cache's, mapped into the process.
//!   `direct` (rollback journal, `synchronous=FULL`), `direct-mmap` (the same, its reads in
//!   place: `mmap_size`), `direct-exclusive` (`locking_mode=EXCLUSIVE`, `synchronous=OFF`: no
//!   lock's traffic, each transaction still committed, at commit phase two). The VFS refuses WAL
//!   (its log would be memory) and keeps its journals in memory: each transaction is one commit
//!   of the cell, whatever `synchronous` says.
//! - **in a VM**: a Firecracker VM on a disk cell (`F_DISK`), which it formats XFS and mounts
//!   `dax=always`, running SQLite's unix VFS there: `vm-delete-full` (rollback journal,
//!   `synchronous=FULL`), `vm-wal-full` (WAL, `synchronous=FULL`), and `vm-wal-normal` (WAL,
//!   durable at checkpoints only: no commit is).
//!
//! Every configuration but `vm-wal-normal` makes each commit durable as cladefs makes a commit
//! durable, a cell's commit: the direct ones through the VFS, the VM's through XFS's fsync, the
//! disk's flush.
//! Both sides print their rows of `sqlite_workloads`'s table on standard output, the guest's
//! through the console, and the case reports them, a comparison under them; and, with
//! CLADEFS_BENCH_RESULTS, writes them there (`bench-sqlite-xfs-dax-disk.json`). A measurement, in
//! no suite: CLADEFS_SQLITE_SCALE multiplies the workloads' counts (1).

use macros::{guest, host};

/// The workloads' scale, `sqlite_workloads::run`'s: CLADEFS_SQLITE_SCALE's, or 1.
const SCALE: &str = "CLADEFS_SQLITE_SCALE";

/// The direct configurations, on the host: each its name and its pragmas.
#[cfg_attr(feature = "guest", allow(dead_code))]
const DIRECT: &[(&str, &str)] = &[
    ("direct", "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL"),
    (
        "direct-mmap",
        "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; PRAGMA mmap_size = 1073741824",
    ),
    (
        "direct-exclusive",
        "PRAGMA journal_mode = DELETE; PRAGMA locking_mode = EXCLUSIVE; PRAGMA synchronous = OFF",
    ),
];

/// The VM's configurations, on XFS with DAX: each its name and its pragmas.
#[cfg_attr(feature = "host", allow(dead_code))]
const IN_VM: &[(&str, &str)] = &[
    ("vm-delete-full", "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL"),
    ("vm-wal-full", "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL"),
    ("vm-wal-normal", "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL"),
];

/// The VM's disk, its DAX window: room for every configuration's database, and XFS's log.
const WINDOW: u64 = 4 << 30;

/// The workloads' scale.
fn scale() -> usize {
    match std::env::var(SCALE) {
        Ok(scale) if !scale.is_empty() => {
            scale.parse().unwrap_or_else(|_| panic!("{SCALE} is a count, not {scale:?}"))
        }
        _ => 1,
    }
}

/// Opens `connection`'s database as `pragmas` say, and checks its journal is the one they ask for:
/// a VFS that can't keep it would leave SQLite on another, which measures something else.
fn configure(connection: &rusqlite::Connection, config: &str, pragmas: &str) {
    connection.execute_batch(pragmas).unwrap_or_else(|err| panic!("{config}: {pragmas}: {err}"));
    let mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0)).unwrap();
    let asked = if pragmas.contains("journal_mode = WAL") { "wal" } else { "delete" };
    assert_eq!(mode, asked, "{config}'s journal");
}

pub struct TestSqlite;

#[host]
mod host {
    use super::*;
    use crate::common::{
        ManagedDaemon, Measured, cladefs_guest_should_run, create_disk_cell, create_sqlite_cell,
        setup_rootfs, spawn_daemon,
    };
    use crate::vm::Vm;
    use crate::{ReportImpl, ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::Context;
    use rusqlite::{Connection, OpenFlags};
    use sqlite_workloads::Row;
    use std::ffi::{CStr, CString, c_char, c_int};
    use std::path::{Path, PathBuf};

    /// Each direct configuration's cell's capacity, which its window in the process is too.
    const CAPACITY: u64 = 1 << 30;

    /// Where `libsqlite_cladefs_ext.so` is: scripts/test-e2e.sh builds it for a run selecting the
    /// case.
    const EXTENSION: &str = "SQLITE_CLADEFS_EXT";

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache xfsprogs
";

    /// `sqlite_cladefs_grant`, as include/sqlite_cladefs.h declares it.
    type Grant = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_char, usize) -> c_int;

    /// The extension, loaded into this process's SQLite, as a program loads it: its grant.
    ///
    /// Linux-only (`Test::linux_only` skips this case on macOS, where `sqlite_cladefs_ext` is not
    /// built and `@crates//:rusqlite` does not enable `load_extension`).
    #[cfg(target_os = "linux")]
    fn load(library: &Path) -> anyhow::Result<Grant> {
        let loader = Connection::open_in_memory()?;
        // SAFETY: the extension's library, built from this tree with the daemon it speaks to.
        unsafe {
            loader.load_extension_enable()?;
            loader.load_extension(library, None::<&str>)?;
        }
        let path = CString::new(library.as_os_str().as_encoded_bytes())?;
        // SAFETY: the library SQLite just loaded (`RTLD_NOLOAD`), which stays loaded for good.
        let handle = unsafe {
            nix::libc::dlopen(path.as_ptr(), nix::libc::RTLD_NOW | nix::libc::RTLD_NOLOAD)
        };
        anyhow::ensure!(!handle.is_null(), "{} is not loaded", library.display());
        // SAFETY: a lookup of a C string in a library loaded.
        let found = unsafe { nix::libc::dlsym(handle, c"sqlite_cladefs_grant".as_ptr()) };
        anyhow::ensure!(!found.is_null(), "{} has no sqlite_cladefs_grant", library.display());
        // SAFETY: `sqlite_cladefs_grant` is of this type (include/sqlite_cladefs.h).
        Ok(unsafe { std::mem::transmute::<*mut std::ffi::c_void, Grant>(found) })
    }

    #[cfg(not(target_os = "linux"))]
    fn load(_library: &Path) -> anyhow::Result<Grant> {
        anyhow::bail!("libsqlite_cladefs_ext.so is Linux-only")
    }

    /// The name SQLite cell `cell`, which the daemon at `socket` serves, opens by.
    fn grant(grant: Grant, socket: &Path, cell: cladefs::CellId) -> anyhow::Result<String> {
        let socket = CString::new(socket.as_os_str().as_encoded_bytes())?;
        let cell = CString::new(cell.to_string())?;
        let mut name = [0 as c_char; 27];
        // SAFETY: C strings, and room of `name.len()` bytes.
        let errno = unsafe { grant(socket.as_ptr(), cell.as_ptr(), name.as_mut_ptr(), name.len()) };
        anyhow::ensure!(
            errno == 0,
            "sqlite_cladefs_grant: {}",
            std::io::Error::from_raw_os_error(errno)
        );
        // SAFETY: a C string `grant` wrote.
        Ok(unsafe { CStr::from_ptr(name.as_ptr()) }.to_str()?.to_owned())
    }

    /// Runs the workloads on each direct configuration, on a new SQLite cell of the daemon at
    /// `socket` each, printing their rows.
    fn direct(socket: &Path, library: &Path) -> anyhow::Result<()> {
        let grant_fn = load(library)?;
        for &(config, pragmas) in DIRECT {
            let cell = create_sqlite_cell(socket, CAPACITY)?;
            let name = grant(grant_fn, socket, cell)?;
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let connection = Connection::open_with_flags(format!("file:{name}?vfs=cladefs"), flags)
                .with_context(|| format!("{config}: opening cell {cell}"))?;
            configure(&connection, config, pragmas);
            sqlite_workloads::run(config, &connection, scale(), |row| println!("{row}"));
            connection.close().map_err(|(_, err)| err)?;
        }
        Ok(())
    }

    /// Boots the VM on a new disk cell of the daemon at `socket`, and waits for its workloads.
    fn in_vm(test_setup: &TestSetup, root: &Path, socket: &Path) -> anyhow::Result<()> {
        let cell = create_disk_cell(socket, WINDOW)?;
        let mut vm = Vm::new(2, 1024)?;
        vm.memory_backend(socket);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, WINDOW, 0, socket);
        vm.disk_window(WINDOW);
        vm.env(&CString::new(format!("{SCALE}={}", scale()))?);
        let firecracker = vm.spawn_api(root, &test_setup.test_case, "vm", &Vm::api_socket("vm"))?;
        let (status, console) = firecracker.wait()?;
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        anyhow::ensure!(status.success(), "the VM exited {status}");
        Ok(())
    }

    /// The rows the case's output says, and that they are every configuration's every workload.
    fn rows(output: &str) -> Result<Vec<Row>, String> {
        let rows: Vec<Row> = (output.lines().filter(|line| !line.trim().is_empty()))
            .map(|line| line.parse::<Row>().map_err(|err| err.to_string()))
            .collect::<Result<_, _>>()?;
        let workloads: Vec<&str> = (rows.iter().filter(|row| row.config == DIRECT[0].0))
            .map(|row| &*row.workload)
            .collect();
        for &(config, _) in DIRECT.iter().chain(IN_VM) {
            let its: Vec<&str> = (rows.iter().filter(|row| row.config == config))
                .map(|row| &*row.workload)
                .collect();
            if its.is_empty() || its != workloads {
                return Err(format!("{config}'s workloads {its:?}, not {workloads:?}"));
            }
        }
        Ok(rows)
    }

    /// The case's rows, as a table, and each workload's operations a second by configuration.
    struct Report(Vec<Row>);

    impl Report {
        fn configs() -> impl Iterator<Item = &'static str> {
            DIRECT.iter().chain(IN_VM).map(|&(config, _)| config)
        }

        fn table(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            writeln!(f, "{}", sqlite_workloads::HEADER)?;
            self.0.iter().try_for_each(|row| writeln!(f, "{row}"))?;
            writeln!(f)?;
            writeln!(f, "| ops/s | {} |", Self::configs().collect::<Vec<_>>().join(" | "))?;
            writeln!(f, "|---{}|", "|---".repeat(Self::configs().count()))?;
            let mut workloads: Vec<&str> = Vec::new();
            for row in &self.0 {
                if !workloads.contains(&&*row.workload) {
                    workloads.push(&row.workload);
                }
            }
            for workload in workloads {
                let cells: Vec<String> = Self::configs()
                    .map(|config| {
                        let row =
                            self.0.iter().find(|r| r.config == config && r.workload == workload);
                        row.map_or(String::new(), |row| format!("{:.0}", row.ops_per_sec()))
                    })
                    .collect();
                writeln!(f, "| {workload} | {} |", cells.join(" | "))?;
            }
            Ok(())
        }
    }

    impl ReportImpl for Report {
        fn fmt_text(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.table(f)
        }

        fn fmt_gh_markdown(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.table(f)
        }
    }

    impl Test for TestSqlite {
        fn should_run(&self) -> ShouldRun {
            if std::env::var_os(EXTENSION).is_none() {
                return ShouldRun::No("SQLITE_CLADEFS_EXT does not name libsqlite_cladefs_ext.so");
            }
            cladefs_guest_should_run()
        }

        fn linux_only(&self) -> Option<&'static str> {
            Some("libsqlite_cladefs_ext.so, Linux's alone")
        }

        fn rootfs_image(&self) -> Option<crate::rootfs::Image> {
            Some(crate::rootfs::Image::new(CONTAINERFILE))
        }

        fn timeout_secs(&self) -> u64 {
            1800 * scale() as u64
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(&test_setup)?;
            let library: PathBuf = std::env::var_os(EXTENSION).context(EXTENSION)?.into();
            // A daemon of its own, so that its stats are the case's alone; its socket's path short,
            // as Unix sockets' must be.
            let sockets = tempfile::Builder::new().prefix("cladefs-sqlite").tempdir()?;
            let socket = sockets.path().join("cladefsd.sock");
            let daemon = spawn_daemon(&test_setup, &socket, "cladefsd", &[], None)?;
            let mut daemon = ManagedDaemon::new(&test_setup, daemon);
            direct(&socket, &library)?;
            in_vm(&test_setup, &root, &socket)?;
            daemon.stop_and_wait("the case's daemon drained")
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            let rows = match rows(&output) {
                Ok(rows) => rows,
                Err(err) => return TestOutcome::Fail(format!("{err}, in {output:?}")),
            };
            let mut measured = Measured::new(&test_setup.test_case);
            for row in &rows {
                let name = format!("{}.{}", row.config, row.workload);
                measured.higher(format!("{name}.ops_per_sec"), "ops/s", row.ops_per_sec());
                if let Some(p99) = row.p99_us {
                    measured.lower(format!("{name}.p99"), "µs", p99);
                }
            }
            if let Err(err) = measured.save() {
                return TestOutcome::Fail(format!("{err:#}"));
            }
            TestOutcome::Report(Box::new(Report(rows)))
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::crash_harness::FsKind;
    use crate::crash_harness::guest::{MNT, mkfs, mount_dax, umount, wait_for_disk};
    use crate::guest_dax::is_dax;

    impl Test for TestSqlite {
        fn in_guest(self: Box<Self>) {
            wait_for_disk(WINDOW);
            mkfs(FsKind::Xfs);
            mount_dax(FsKind::Xfs);
            for &(config, pragmas) in IN_VM {
                let dir = format!("{MNT}/{config}");
                std::fs::create_dir_all(&dir).unwrap();
                let path = format!("{dir}/bench.db");
                let connection = rusqlite::Connection::open(&path).unwrap();
                configure(&connection, config, pragmas);
                assert!(is_dax(&path), "{path} isn't DAX");
                sqlite_workloads::run(config, &connection, scale(), |row| println!("{row}"));
                connection.close().map_err(|(_, err)| err).unwrap();
            }
            umount();
        }
    }
}
