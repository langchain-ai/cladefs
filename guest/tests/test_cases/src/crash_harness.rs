// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Shared host/guest helpers for `F_DISK` `SIGKILL` + cold-restore crash-consistency E2E suites.
//!
//! Host side (`ColdDaemon`) drives a dedicated `cladefsd` with tight `[memory].disk_private_bytes`
//! and realistic bucket latency, and performs true cold restores across `SIGKILL` crash cycles by
//! syncing committed WAL state to the shared bucket, shutting down the previous daemon, starting a
//! fresh daemon on an empty managed disk root and empty part cache, and placing the disk cell cold
//! from the bucket with an incremented placement token.
//!
//! Guest side provides `/dev/vext0` readiness, XFS `dax=always` / ext4 `dax` formatting, mounting,
//! crash journal replay, and `xfs_repair -n` / `e2fsck -f -n` verification.

/// Filesystem hosted on `/dev/vext0` (`F_DISK` DAX block device).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    Xfs,
    Ext4,
}

#[cfg(feature = "host")]
impl FsKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Xfs => "xfs",
            Self::Ext4 => "ext4",
        }
    }
}

#[cfg(feature = "host")]
pub mod host {
    use crate::TestSetup;
    use crate::common::{control, create_disk_cell, spawn_daemon, wait_closed};
    use crate::vm::{Firecracker, Vm};
    use anyhow::{Context, ensure};
    use cladefs::cladefsd::control::proto::{
        CellKind, CreateCellRequest, PlaceCellRequest, SyncCellRequest,
    };
    use std::ffi::{CString, OsStr, OsString};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    /// Default simulated bucket latency (ms) when running against a local `file://` bucket so
    /// cold restores and background uploads exercise realistic object-store RTTs.
    const DEFAULT_BUCKET_LATENCY_MS: &str = "25";

    /// Default `[memory].disk_private_bytes` for crash tests: `0` enables eager clean private DAX
    /// page reclaim on every commit (`PAGEMAP_SCAN` + `mremap(MREMAP_FIXED)` back to
    /// `Entry::Lazy`), exercising full reclaim + re-fault churn without needing host OOM pressure.
    const DEFAULT_DISK_PRIVATE_BYTES: &str = "0";

    /// Owns a sequence of `cladefsd` daemons backed by one shared bucket, supporting full cold
    /// restores onto fresh empty disk roots and empty part caches across crash cycles.
    pub struct ColdDaemon<'a> {
        test_setup: &'a TestSetup,
        sockets: tempfile::TempDir,
        bucket_url: OsString,
        latency_ms: OsString,
        disk_private_bytes: OsString,
        daemon_memory: Option<u64>,
        token: u64,
        socket: PathBuf,
        child: Option<std::process::Child>,
    }

    impl<'a> ColdDaemon<'a> {
        /// Starts the initial `cladefsd` (token `1`) on a fresh disk root, returning the managed
        /// handle. Inherits `CLADEFSD_BUCKET` if set in the environment (e.g. RustFS S3 in
        /// nightly CI), otherwise creates a single shared `file://` bucket inside `test_setup`.
        pub fn start(
            test_setup: &'a TestSetup,
            prefix: &str,
            disk_private_bytes: Option<&str>,
            daemon_memory: Option<u64>,
        ) -> anyhow::Result<Self> {
            let sockets = tempfile::Builder::new().prefix(prefix).tempdir()?;
            let bucket_url = match std::env::var_os("CLADEFSD_BUCKET") {
                Some(url) if !url.is_empty() => url,
                _ => {
                    let bucket = test_setup.tmp_dir.join("shared.bucket");
                    std::fs::create_dir_all(&bucket)?;
                    OsString::from(format!("file://{}/", bucket.display()))
                }
            };
            let latency_ms = match std::env::var_os("CLADEFS_BUCKET_LATENCY_MS") {
                Some(v) if !v.is_empty() => v,
                _ => {
                    let url_str = bucket_url.to_string_lossy();
                    if url_str.starts_with("s3://") || url_str.starts_with("gs://") {
                        OsString::from("0")
                    } else {
                        OsString::from(DEFAULT_BUCKET_LATENCY_MS)
                    }
                }
            };
            let disk_private_bytes = match disk_private_bytes {
                Some(v) => OsString::from(v),
                None => std::env::var_os("CLADEFS_CRASH_DISK_PRIVATE_BYTES")
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| OsString::from(DEFAULT_DISK_PRIVATE_BYTES)),
            };
            let mut this = Self {
                test_setup,
                sockets,
                bucket_url,
                latency_ms,
                disk_private_bytes,
                daemon_memory,
                token: 0,
                socket: PathBuf::new(),
                child: None,
            };
            this.spawn_next()?;
            Ok(this)
        }

        /// Path to the currently active daemon's VM socket.
        pub fn socket(&self) -> &Path {
            &self.socket
        }

        /// Creates a new `F_DISK` cell of `capacity` bytes on the currently active daemon.
        pub fn create_disk_cell(&self, capacity: u64) -> anyhow::Result<cladefs::CellId> {
            create_disk_cell(&self.socket, capacity)
        }

        /// Flushes committed WAL state for `cell` to the shared bucket, cleanly stops the current
        /// daemon, starts a brand-new `cladefsd` with an empty disk root and empty part cache
        /// under an incremented placement token, and places `cell` cold from the bucket.
        pub fn cold_restore(&mut self, cell: cladefs::CellId, capacity: u64) -> anyhow::Result<()> {
            wait_closed(&self.socket, cell)
                .with_context(|| format!("waiting for cell {cell} to close after crash"))?;
            let prev_ctrl = control(&self.socket)?;
            prev_ctrl
                .call(async |c| {
                    c.sync_cell(SyncCellRequest { tenant: cell.tenant, cell: cell.id }).await
                })
                .with_context(|| format!("syncing cell {cell} before cold restore"))?;
            self.stop_current("draining previous daemon before cold restore")?;

            self.spawn_next()?;
            let next_token = self.token;
            let next_ctrl = control(&self.socket)?;
            next_ctrl
                .call(async |c| {
                    c.create_cell(CreateCellRequest {
                        capacity,
                        tenant: cell.tenant,
                        cell: cell.id,
                        kind: CellKind::Disk.into(),
                        ..Default::default()
                    })
                    .await
                })
                .with_context(|| format!("creating cell {cell} on cold daemon {next_token}"))?;
            next_ctrl
                .call(async |c| {
                    c.place_cell(PlaceCellRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        token: next_token,
                    })
                    .await
                })
                .with_context(|| format!("placing cell {cell} cold with token {next_token}"))?;
            Ok(())
        }

        /// Cleanly shuts down the active daemon.
        pub fn shutdown(&mut self) -> anyhow::Result<()> {
            self.stop_current("shutting down cold daemon")
        }

        fn spawn_next(&mut self) -> anyhow::Result<()> {
            self.token += 1;
            let token_str = self.token.to_string();
            let name = format!("cladefsd-{}", self.token);
            let socket = self.sockets.path().join(format!("{name}.sock"));
            let env: Vec<(&str, &OsStr)> = vec![
                ("CLADEFSD_BUCKET", self.bucket_url.as_os_str()),
                ("CLADEFSD_TOKEN", OsStr::new(&token_str)),
                ("CLADEFS_BUCKET_LATENCY_MS", self.latency_ms.as_os_str()),
                ("CLADEFSD_DISK_PRIVATE_BYTES", self.disk_private_bytes.as_os_str()),
            ];
            let child = spawn_daemon(self.test_setup, &socket, &name, &env, self.daemon_memory)?;
            self.socket = socket;
            self.child = Some(child);
            Ok(())
        }

        fn stop_current(&mut self, context: &str) -> anyhow::Result<()> {
            let Some(mut child) = self.child.take() else { return Ok(()) };
            let pid = child.id();
            // SAFETY: SIGTERM to the daemon child this harness spawned and owns.
            unsafe { nix::libc::kill(pid as nix::libc::pid_t, nix::libc::SIGTERM) };
            let status = child.wait().with_context(|| format!("{context}: waiting on {pid}"))?;
            self.test_setup.unregister_cleanup_pid(pid)?;
            ensure!(status.success(), "{context}: daemon exited {status}");
            Ok(())
        }
    }

    impl Drop for ColdDaemon<'_> {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let pid = child.id();
                let _ = child.kill();
                let _ = child.wait();
                let _ = self.test_setup.unregister_cleanup_pid(pid);
            }
        }
    }

    /// Short path in `std::env::temp_dir()` for a Firecracker vsock UDS (`SUN_LEN` safe).
    pub fn vsock_uds(tag: &str, name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cladefs-{tag}-{}-{name}.vsock", std::process::id()))
    }

    /// Binds `<uds>_<port>` for Firecracker guest-to-host AF_VSOCK connections on `port`.
    pub fn vsock_listen(uds: &Path, port: u32) -> anyhow::Result<UnixListener> {
        let path = format!("{}_{port}", uds.display());
        let _ = std::fs::remove_file(&path);
        UnixListener::bind(&path).with_context(|| format!("binding vsock listener {path}"))
    }

    /// Boots a Firecracker VM attached to `cell` as `/dev/vext0` with `window` bytes, `vsock_uds`
    /// for host/guest coordination, and `extra_env` environment variables.
    #[allow(clippy::too_many_arguments)]
    pub fn boot_disk_vm(
        test_setup: &TestSetup,
        root: &Path,
        name: &str,
        cladefsd: &Path,
        cell: cladefs::CellId,
        capacity: u64,
        window: u64,
        vcpus: u8,
        ram_mib: u32,
        vsock_uds: &Path,
        extra_env: &[(&str, &str)],
    ) -> anyhow::Result<Firecracker> {
        let mut vm = Vm::new(vcpus, ram_mib)?;
        vm.memory_backend(cladefsd);
        vm.guest_kernel()?;
        vm.cell_id_served("disk", cell, capacity, 0, cladefsd);
        vm.disk_window(window);
        vm.vsock(vsock_uds);
        vm.root_image(&format!("{name}.rootfs.ext4"));
        for &(key, val) in extra_env {
            vm.env(&CString::new(format!("{key}={val}"))?);
        }
        vm.spawn_api(root, &test_setup.test_case, name, &Vm::api_socket(name))
    }

    /// Waits for `firecracker` to exit cleanly and forwards its framed guest stdout/stderr.
    pub fn wait_vm(firecracker: Firecracker, name: &str) -> anyhow::Result<()> {
        let (status, console) = firecracker.wait()?;
        crate::vm::split_console(std::fs::File::open(&console)?)?;
        ensure!(status.success(), "VM {name} exited {status}");
        Ok(())
    }
}

#[cfg(feature = "guest")]
pub mod guest {
    use super::FsKind;
    use nix::libc;
    use std::ffi::{CStr, CString};
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    pub const DEVICE: &str = "/dev/vext0";
    pub const MNT: &str = "/mnt/disk";

    /// Waits up to 30 s for `/dev/vext0` to appear and checks its sector count matches `bytes`.
    pub fn wait_for_disk(expected_bytes: u64) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !Path::new("/sys/block/vext0").exists() {
            assert!(Instant::now() < deadline, "no /sys/block/vext0 30 s after boot");
            std::thread::sleep(Duration::from_millis(10));
        }
        let sectors = fs::read_to_string("/sys/block/vext0/size").expect("read vext0 size");
        assert_eq!(
            sectors.trim().parse::<u64>().expect("parse vext0 sectors"),
            expected_bytes >> 9,
            "/dev/vext0 sector count mismatch"
        );
    }

    /// Runs `program args...` routing stdout to stderr so guest stdout stays reserved for test
    /// verdicts.
    pub fn run_cmd(program: &str, args: &[&str]) {
        let status = Command::new(program)
            .args(args)
            .stdout(Stdio::from(std::io::stderr()))
            .status()
            .unwrap_or_else(|err| panic!("spawning {program} {args:?}: {err}"));
        assert!(status.success(), "{program} {args:?} failed: {status}");
    }

    fn mount_raw(fstype: &CStr, options: &str) {
        fs::create_dir_all(MNT).expect("create mountpoint");
        let source = CString::new(DEVICE).unwrap();
        let target = CString::new(MNT).unwrap();
        let data = CString::new(options).unwrap();
        // SAFETY: NUL-terminated C strings valid for the duration of the syscall.
        let ret = unsafe {
            libc::mount(source.as_ptr(), target.as_ptr(), fstype.as_ptr(), 0, data.as_ptr().cast())
        };
        assert_eq!(
            ret,
            0,
            "mount({DEVICE}, {MNT}, {fstype:?}, {options:?}): {}",
            std::io::Error::last_os_error()
        );
    }

    pub fn umount() {
        let target = CString::new(MNT).unwrap();
        // SAFETY: NUL-terminated C string valid for the duration of the syscall.
        let ret = unsafe { libc::umount(target.as_ptr()) };
        assert_eq!(ret, 0, "umount({MNT}): {}", std::io::Error::last_os_error());
    }

    /// Formats `/dev/vext0` as `fs` (4 KiB blocks; skips full discard on fresh zero cells).
    pub fn mkfs(fs: FsKind) {
        match fs {
            FsKind::Xfs => run_cmd("mkfs.xfs", &["-K", "-f", "-b", "size=4096", DEVICE]),
            FsKind::Ext4 => {
                run_cmd("mkfs.ext4", &["-q", "-F", "-E", "nodiscard", "-b", "4096", DEVICE])
            }
        }
    }

    /// Mounts `/dev/vext0` on `/mnt/disk` with DAX enabled (`dax=always` on XFS, `dax` on ext4).
    pub fn mount_dax(fs: FsKind) {
        match fs {
            FsKind::Xfs => mount_raw(c"xfs", "dax=always"),
            FsKind::Ext4 => mount_raw(c"ext4", "dax"),
        }
    }

    /// Replays the filesystem journal after an unclean `SIGKILL` crash (mount + clean unmount),
    /// then runs read-only offline consistency verification (`xfs_repair -n` or `e2fsck -f -n`),
    /// asserting zero metadata errors.
    pub fn replay_and_fsck(fs: FsKind) {
        match fs {
            FsKind::Xfs => {
                mount_raw(c"xfs", "dax=always");
                umount();
                run_cmd("xfs_repair", &["-n", DEVICE]);
            }
            FsKind::Ext4 => {
                mount_raw(c"ext4", "");
                umount();
                run_cmd("e2fsck", &["-f", "-n", DEVICE]);
            }
        }
    }
}
