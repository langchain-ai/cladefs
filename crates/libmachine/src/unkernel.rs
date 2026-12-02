// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cross-platform `unkernel` Wasm/Linux sandbox backend for `libmachine`.
//!
//! Spawns the patched Node/V8 (`node_wasm_dax_*`) worker (`libmachine-worker.mjs`) running an
//! `unkernel` Linux kernel with `CladefsDaxDisk` connected directly to a shared `cladefsd` Unix
//! socket (`cladefs_wire::CellClient` + `CustomStage`).
//!
//! Because `cladefsd` hands out its shared physical memory arena FDs over `SCM_RIGHTS` and drives
//! `STAGE_MAP` / `STAGE_REMAP` / `STAGE_UNMAP` from its single `ExtentCache`, an
//! [`UnkernelMachine`] shares the **exact same physical host page cache** with:
//! - Hypervisor.framework [`crate::Machine`] VMs on macOS arm64 (via
//!   [`crate::ExtentDaemon::vm_socket`]), and
//! - KVM / Firecracker VMs on Linux (via `cladefsd.sock`).

use serde::{Deserialize, Serialize};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// Upper bound on a single JSON-RPC response line from `libmachine-worker.mjs` (16 MiB).
const MAX_RPC_LINE_BYTES: usize = 16 << 20;

/// Maximum time to wait for graceful worker exit before sending `SIGKILL`.
const STOP_GRACE_PERIOD: Duration = Duration::from_secs(5);
const DROP_GRACE_PERIOD: Duration = Duration::from_secs(2);

/// Errors returned by the `unkernel` backend.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UnkernelError {
    /// Invalid configuration or missing runtime paths.
    #[error("invalid unkernel configuration: {0}")]
    InvalidConfig(String),
    /// Spawning or talking to the Node worker process failed.
    #[error("unkernel worker I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Protocol framing or JSON serialization/deserialization failed.
    #[error("unkernel worker protocol error: {0}")]
    Protocol(String),
    /// The Node worker returned a structured error for an operation.
    #[error("unkernel worker error: {0}")]
    Worker(String),
    /// The Node worker exited unexpectedly while serving a request.
    #[error("unkernel worker exited unexpectedly: {0}")]
    Exited(String),
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl From<UnkernelError> for crate::Error {
    fn from(err: UnkernelError) -> Self {
        match err {
            UnkernelError::InvalidConfig(msg) => Self::InvalidConfig(msg),
            other => Self::Boot(other.to_string()),
        }
    }
}

/// A `cladefs` cell identifier (`tenant/cell`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnkernelCellId {
    pub tenant: u64,
    pub cell: u64,
}

/// An immutable `cladefs` cell version (`tenant/cell@version`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnkernelCellVersion {
    pub tenant: u64,
    pub cell: u64,
    pub version: u64,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl From<crate::CellId> for UnkernelCellId {
    fn from(id: crate::CellId) -> Self {
        Self { tenant: id.tenant, cell: id.id }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl From<UnkernelCellId> for crate::CellId {
    fn from(id: UnkernelCellId) -> Self {
        Self { tenant: id.tenant, id: id.cell }
    }
}

/// Runtime paths locating the patched Node/V8 binary, `unkernel` JS runtime, and
/// `cladefs_node_dax` worker/addon.
#[derive(Debug, Clone)]
pub struct UnkernelRuntime {
    /// Path to the patched Node.js binary exporting `node_wasm_dax_*`.
    pub node_bin: PathBuf,
    /// Path to an `unkernel` checkout containing `js/node.ts`.
    pub unkernel_dir: PathBuf,
    /// Path to `crates/cladefs_node_dax/libmachine-worker.mjs`.
    pub worker_script: PathBuf,
    /// Optional explicit path to the compiled `cladefs_node_dax.node` addon (propagated via
    /// `CLADEFS_NODE_DAX_ADDON`).
    pub addon_path: Option<PathBuf>,
}

impl UnkernelRuntime {
    /// Resolves runtime paths from environment variables (`CLADEFS_NODE_BIN`, `UNKERNEL_DIR`,
    /// optional `CLADEFS_UNKERNEL_WORKER` and `CLADEFS_NODE_DAX_ADDON`), automatically falling
    /// back to this workspace's in-tree patched Node binary (`target/node-wasm-dax/out/node`,
    /// built by `scripts/build-node-wasm-dax.sh`) and `crates/cladefs_node_dax/libmachine-worker.mjs`.
    pub fn from_env() -> Result<Self, UnkernelError> {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let node_bin = match std::env::var_os("CLADEFS_NODE_BIN") {
            Some(p) => PathBuf::from(p),
            None => {
                let candidates = [
                    workspace_root.join("target/node-wasm-dax/out/node"),
                    workspace_root.join("target/node-wasm-dax/src/out/Release/node"),
                ];
                candidates.into_iter().find(|p| p.exists()).ok_or_else(|| {
                    UnkernelError::InvalidConfig(
                        "CLADEFS_NODE_BIN is not set and target/node-wasm-dax/out/node does not \
                         exist (build it with scripts/build-node-wasm-dax.sh)"
                            .into(),
                    )
                })?
            }
        };
        let unkernel_dir = match std::env::var_os("UNKERNEL_DIR") {
            Some(p) => PathBuf::from(p),
            None => {
                let vendored = workspace_root.join("vendor/unkernel");
                if vendored.join("js/node.ts").exists() {
                    vendored
                } else {
                    return Err(UnkernelError::InvalidConfig(
                        "UNKERNEL_DIR is not set and vendor/unkernel/js/node.ts does not exist \
                         (run `git submodule update --init vendor/unkernel`)"
                            .into(),
                    ));
                }
            }
        };
        let worker_script = match std::env::var_os("CLADEFS_UNKERNEL_WORKER") {
            Some(p) => PathBuf::from(p),
            None => workspace_root.join("crates/cladefs_node_dax/libmachine-worker.mjs"),
        };
        let addon_path = std::env::var_os("CLADEFS_NODE_DAX_ADDON").map(PathBuf::from);
        Ok(Self { node_bin, unkernel_dir, worker_script, addon_path })
    }
}

/// How an `unkernel` DAX disk obtains its `cladefs` cell on the shared `cladefsd` socket.
#[derive(Debug, Clone)]
pub enum UnkernelDiskSource {
    /// Create a new sparse `BlockDevice` disk cell on `cladefsd`.
    Create { tenant: u64, capacity: u64, disk_size: u64 },
    /// Open an existing managed `BlockDevice` disk cell by ID.
    Open(UnkernelCellId),
    /// Fork an immutable cell version into a new writable COW disk cell.
    Fork { tenant: u64, from: UnkernelCellVersion, capacity: u64 },
}

/// Configuration for one `CladefsDaxDisk` attached to an [`UnkernelMachine`].
#[derive(Debug, Clone)]
pub struct UnkernelDaxDisk {
    pub source: UnkernelDiskSource,
    pub window_len: Option<u64>,
    pub phys_base: Option<u64>,
    pub read_only: bool,
    pub private_budget_bytes: Option<u64>,
}

impl UnkernelDaxDisk {
    /// Creates a new DAX disk spec from `source` with default window layout.
    pub fn new(source: UnkernelDiskSource) -> Self {
        Self {
            source,
            window_len: None,
            phys_base: None,
            read_only: false,
            private_budget_bytes: None,
        }
    }
}

/// Host directory mounted into the `unkernel` guest via `nodeFs`.
#[derive(Debug, Clone)]
pub struct UnkernelMount {
    pub guest_path: String,
    pub host_path: PathBuf,
    pub read_only: bool,
}

/// Configuration for booting an [`UnkernelMachine`].
#[derive(Debug, Clone)]
pub struct UnkernelConfig {
    pub runtime: UnkernelRuntime,
    /// Path to the `arch/wasm` memory64 Linux `vmlinux` image.
    pub kernel: PathBuf,
    /// Path to the guest `initrd` (`base.cpio`).
    pub initrd: PathBuf,
    /// Kernel command line (default: `"console=hvc0 rdinit=/init"`).
    pub cmdline: String,
    /// Guest RAM in MiB (default: `512`).
    pub memory_mib: u32,
    /// Shared `cladefsd` VM-process Unix socket (e.g. `ExtentDaemon::vm_socket()` on macOS or
    /// `cladefsd.sock` on Linux).
    pub cladefs_socket: PathBuf,
    /// Attached `cladefs` DAX disks (`/dev/kwdax0`, `/dev/kwdax1`, ...).
    pub dax: Vec<UnkernelDaxDisk>,
    /// Optional host directory mounts.
    pub mounts: Vec<UnkernelMount>,
    /// Enable guest vsock / exec channel (default: `true`).
    pub vsock: bool,
}

impl UnkernelConfig {
    /// Connects this `unkernel` machine directly to an HVF [`crate::ExtentDaemon`] so both HVF
    /// [`crate::Machine`]s and this [`UnkernelMachine`] share the exact same host page cache.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn with_extent_daemon(mut self, daemon: &crate::ExtentDaemon) -> crate::Result<Self> {
        self.cladefs_socket = daemon.vm_socket()?;
        Ok(self)
    }
}

/// Metadata reported for each attached DAX disk once booted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnkernelDiskInfo {
    pub cell_id: UnkernelCellId,
    pub disk_size: u64,
    /// Kernel inode numbers (`st_ino`) of `cladefsd`'s shared arena FDs mapped by this disk.
    pub arena_inos: Vec<u64>,
}

/// Captured output from [`UnkernelMachine::exec`] / [`UnkernelMachine::sh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnkernelExecOutput {
    /// Guest exit code (`-1` if terminated by a signal with no numeric exit code).
    pub exit_code: i32,
    /// Termination signal number reported by `unkernel`, if the guest command was killed by a
    /// signal.
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl UnkernelExecOutput {
    /// Returns `true` iff the command exited with code 0 and no termination signal.
    pub fn success(&self) -> bool {
        self.exit_code == 0 && self.signal.is_none()
    }
}

/// Live DAX counters for a disk attached to an [`UnkernelMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnkernelDiskStats {
    pub arena_mmap_pages: u64,
    pub read_copy_pages: u64,
    pub zero_pages: u64,
    pub missing_faults: u64,
    pub dirty_pages_committed: u64,
    pub commits: u64,
    pub reclaimed_pages: u64,
    pub evicted_pages: u64,
    pub pinned_host_pages: u64,
    pub host_page_size: u32,
    pub external_daemon: bool,
    pub arena_inos: Vec<u64>,
}

#[derive(Serialize)]
struct RpcRequest<'a, P: Serialize> {
    id: u64,
    op: &'a str,
    params: P,
}

#[derive(Deserialize)]
struct RpcResponse {
    id: u64,
    ok: bool,
    result: Option<serde_json::Value>,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum WireDiskSource {
    Create {
        tenant: String,
        capacity: u64,
        #[serde(rename = "diskSize")]
        disk_size: u64,
    },
    Open {
        tenant: String,
        cell: String,
    },
    Fork {
        tenant: String,
        from: WireCellVersion,
        capacity: u64,
    },
}

#[derive(Serialize, Deserialize)]
struct WireCellVersion {
    tenant: String,
    cell: String,
    version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireDaxDisk {
    source: WireDiskSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phys_base: Option<u64>,
    read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_budget_bytes: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireMount<'a> {
    guest_path: &'a str,
    host_path: String,
    read_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BootParams<'a> {
    unkernel_dir: String,
    cladefs_socket: String,
    kernel: String,
    initrd: String,
    cmdline: &'a str,
    #[serde(rename = "memoryMiB")]
    memory_mib: u32,
    dax: Vec<WireDaxDisk>,
    mounts: Vec<WireMount<'a>>,
    vsock: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDiskInfo {
    tenant: String,
    cell: String,
    disk_size: u64,
    #[serde(default)]
    arena_inos: Vec<String>,
}

#[derive(Deserialize)]
struct BootResult {
    disks: Vec<WireDiskInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireExecResult {
    exit_code: Option<i32>,
    #[serde(default)]
    signal: Option<i32>,
    stdout: String,
    stderr: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDiskStats {
    arena_mmap_pages: u64,
    read_copy_pages: u64,
    zero_pages: u64,
    missing_faults: u64,
    dirty_pages_committed: u64,
    commits: u64,
    reclaimed_pages: u64,
    evicted_pages: u64,
    pinned_host_pages: u64,
    host_page_size: u32,
    external_daemon: bool,
    #[serde(default)]
    arena_inos: Vec<String>,
}

fn parse_u64_str(s: &str, label: &str) -> Result<u64, UnkernelError> {
    s.parse::<u64>()
        .map_err(|err| UnkernelError::Protocol(format!("invalid u64 for {label} ('{s}'): {err}")))
}

/// A live `unkernel` Wasm/Linux sandbox whose DAX disks share `cladefsd`'s host page cache.
pub struct UnkernelMachine {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stdout_buf: Vec<u8>,
    next_id: u64,
    disks: Vec<UnkernelDiskInfo>,
    stopped: bool,
    poison_reason: Option<String>,
}

impl UnkernelMachine {
    /// Spawns the Node/V8 worker, attaches the configured `CladefsDaxDisk` to
    /// `config.cladefs_socket`, and boots the `unkernel` Linux guest.
    pub fn boot(config: UnkernelConfig) -> Result<Self, UnkernelError> {
        if config.dax.len() > 1 {
            return Err(UnkernelError::InvalidConfig(format!(
                "at most 1 CladefsDaxDisk is supported per unkernel instance (got {})",
                config.dax.len()
            )));
        }
        for (label, path) in [
            ("node_bin", &config.runtime.node_bin),
            ("unkernel_dir", &config.runtime.unkernel_dir),
            ("worker_script", &config.runtime.worker_script),
            ("kernel", &config.kernel),
            ("initrd", &config.initrd),
            ("cladefs_socket", &config.cladefs_socket),
        ] {
            if !path.exists() {
                return Err(UnkernelError::InvalidConfig(format!(
                    "{label} does not exist: {}",
                    path.display()
                )));
            }
        }

        let mut cmd = Command::new(&config.runtime.node_bin);
        cmd.arg(&config.runtime.worker_script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(addon) = &config.runtime.addon_path {
            cmd.env("CLADEFS_NODE_DAX_ADDON", addon);
        }

        let mut child = cmd.spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| UnkernelError::Protocol("worker stdin not piped".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| UnkernelError::Protocol("worker stdout not piped".into()))?;

        let mut machine = Self {
            child,
            stdin: Some(stdin),
            stdout,
            stdout_buf: Vec::new(),
            next_id: 1,
            disks: Vec::new(),
            stopped: false,
            poison_reason: None,
        };

        let wire_dax = config
            .dax
            .iter()
            .map(|d| WireDaxDisk {
                source: match &d.source {
                    UnkernelDiskSource::Create { tenant, capacity, disk_size } => {
                        WireDiskSource::Create {
                            tenant: tenant.to_string(),
                            capacity: *capacity,
                            disk_size: *disk_size,
                        }
                    }
                    UnkernelDiskSource::Open(id) => WireDiskSource::Open {
                        tenant: id.tenant.to_string(),
                        cell: id.cell.to_string(),
                    },
                    UnkernelDiskSource::Fork { tenant, from, capacity } => WireDiskSource::Fork {
                        tenant: tenant.to_string(),
                        from: WireCellVersion {
                            tenant: from.tenant.to_string(),
                            cell: from.cell.to_string(),
                            version: from.version.to_string(),
                        },
                        capacity: *capacity,
                    },
                },
                window_len: d.window_len,
                phys_base: d.phys_base,
                read_only: d.read_only,
                private_budget_bytes: d.private_budget_bytes,
            })
            .collect();

        let wire_mounts = config
            .mounts
            .iter()
            .map(|m| WireMount {
                guest_path: &m.guest_path,
                host_path: m.host_path.to_string_lossy().into_owned(),
                read_only: m.read_only,
            })
            .collect();

        let boot_params = BootParams {
            unkernel_dir: config.runtime.unkernel_dir.to_string_lossy().into_owned(),
            cladefs_socket: config.cladefs_socket.to_string_lossy().into_owned(),
            kernel: config.kernel.to_string_lossy().into_owned(),
            initrd: config.initrd.to_string_lossy().into_owned(),
            cmdline: &config.cmdline,
            memory_mib: config.memory_mib,
            dax: wire_dax,
            mounts: wire_mounts,
            vsock: config.vsock,
        };

        let boot_res: BootResult = machine.rpc("boot", boot_params)?;
        machine.disks = boot_res
            .disks
            .into_iter()
            .map(|d| {
                let tenant = parse_u64_str(&d.tenant, "disk.tenant")?;
                let cell = parse_u64_str(&d.cell, "disk.cell")?;
                let arena_inos = d
                    .arena_inos
                    .iter()
                    .map(|s| parse_u64_str(s, "disk.arenaInos"))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(UnkernelDiskInfo {
                    cell_id: UnkernelCellId { tenant, cell },
                    disk_size: d.disk_size,
                    arena_inos,
                })
            })
            .collect::<Result<Vec<_>, UnkernelError>>()?;

        Ok(machine)
    }

    /// Metadata of each DAX disk attached to this machine.
    pub fn disks(&self) -> &[UnkernelDiskInfo] {
        &self.disks
    }

    /// Runs `program` with `args` inside the `unkernel` Linux guest.
    pub fn exec(
        &mut self,
        program: &str,
        args: &[&str],
    ) -> Result<UnkernelExecOutput, UnkernelError> {
        #[derive(Serialize)]
        struct Params<'a> {
            program: &'a str,
            args: &'a [&'a str],
        }
        let res: WireExecResult = self.rpc("exec", Params { program, args })?;
        let exit_code = match (res.exit_code, &res.signal) {
            (Some(code), _) => code,
            (None, Some(_)) => -1,
            (None, None) => {
                return Err(UnkernelError::Protocol(
                    "exec reply missing both exitCode and signal".into(),
                ));
            }
        };
        Ok(UnkernelExecOutput {
            exit_code,
            signal: res.signal,
            stdout: res.stdout,
            stderr: res.stderr,
        })
    }

    /// Convenience helper running `sh -c <script>` inside the guest.
    pub fn sh(&mut self, script: &str) -> Result<UnkernelExecOutput, UnkernelError> {
        self.exec("sh", &["-c", script])
    }

    /// Returns live DAX counters (including `arena_mmap_pages`, `evicted_pages`, `arena_inos`)
    /// for disk `index`.
    pub fn disk_stats(&mut self, index: usize) -> Result<UnkernelDiskStats, UnkernelError> {
        #[derive(Serialize)]
        struct Params {
            index: usize,
        }
        let s: WireDiskStats = self.rpc("diskStats", Params { index })?;
        let arena_inos = s
            .arena_inos
            .iter()
            .map(|v| parse_u64_str(v, "stats.arenaInos"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(UnkernelDiskStats {
            arena_mmap_pages: s.arena_mmap_pages,
            read_copy_pages: s.read_copy_pages,
            zero_pages: s.zero_pages,
            missing_faults: s.missing_faults,
            dirty_pages_committed: s.dirty_pages_committed,
            commits: s.commits,
            reclaimed_pages: s.reclaimed_pages,
            evicted_pages: s.evicted_pages,
            pinned_host_pages: s.pinned_host_pages,
            host_page_size: s.host_page_size,
            external_daemon: s.external_daemon,
            arena_inos,
        })
    }

    /// Persists all dirty 4 KiB pages on disk `index` to `cladefsd` and returns dirty page count.
    pub fn commit_disk(&mut self, index: usize) -> Result<u64, UnkernelError> {
        #[derive(Serialize)]
        struct Params {
            index: usize,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Res {
            dirty_pages_committed: u64,
        }
        let res: Res = self.rpc("commit", Params { index })?;
        Ok(res.dirty_pages_committed)
    }

    /// Reclaims clean committed host pages on disk `index` back to `PROT_NONE` so subsequent reads
    /// re-fault shared zero-copy arena pages from `cladefsd`.
    pub fn reclaim_disk(
        &mut self,
        index: usize,
        max_pages: Option<u64>,
    ) -> Result<u64, UnkernelError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Params {
            index: usize,
            #[serde(skip_serializing_if = "Option::is_none")]
            max_pages: Option<u64>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Res {
            reclaimed_pages: u64,
        }
        let res: Res = self.rpc("reclaim", Params { index, max_pages })?;
        Ok(res.reclaimed_pages)
    }

    /// Grows disk `index` online to `new_size` bytes.
    pub fn resize_disk(&mut self, index: usize, new_size: u64) -> Result<u64, UnkernelError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Params {
            index: usize,
            new_size: u64,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Res {
            disk_size: u64,
        }
        let res: Res = self.rpc("resize", Params { index, new_size })?;
        if let Some(info) = self.disks.get_mut(index) {
            info.disk_size = res.disk_size;
        }
        Ok(res.disk_size)
    }

    /// Commits dirty pages on disk `index` and mints an immutable `cladefs` cell version.
    pub fn make_disk_version(
        &mut self,
        index: usize,
        keep_last: Option<u32>,
    ) -> Result<UnkernelCellVersion, UnkernelError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Params {
            index: usize,
            #[serde(skip_serializing_if = "Option::is_none")]
            keep_last: Option<u32>,
        }
        let res: WireCellVersion = self.rpc("makeVersion", Params { index, keep_last })?;
        Ok(UnkernelCellVersion {
            tenant: parse_u64_str(&res.tenant, "version.tenant")?,
            cell: parse_u64_str(&res.cell, "version.cell")?,
            version: parse_u64_str(&res.version, "version.version")?,
        })
    }

    /// Gracefully stops the `unkernel` guest, commits/closes attached disks, and waits for the
    /// Node worker to exit.
    pub fn stop(mut self) -> Result<(), UnkernelError> {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> Result<(), UnkernelError> {
        if let Some(reason) = self.poison_reason.clone() {
            self.stopped = true;
            self.stdin.take();
            self.reap_with_deadline(DROP_GRACE_PERIOD);
            return Err(UnkernelError::Protocol(format!(
                "cannot confirm graceful shutdown after worker failure: {reason}"
            )));
        }
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        let deadline = Instant::now() + STOP_GRACE_PERIOD;
        let rpc_res: Result<serde_json::Value, UnkernelError> =
            self.rpc_with_deadline("stop", serde_json::json!({}), Some(deadline));
        // Close stdin so the worker's `rl.on('close')` exits even if the stop RPC failed or timed out.
        self.stdin.take();
        self.reap_until(deadline);
        rpc_res.map(|_| ())
    }

    fn reap_with_deadline(&mut self, grace: Duration) {
        self.reap_until(Instant::now() + grace);
    }

    fn reap_until(&mut self, deadline: Instant) {
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }

    fn poison_and_reap(&mut self, reason: String) {
        if self.poison_reason.is_none() {
            self.poison_reason = Some(reason);
        }
        // Close stdin and reap the unresponsive/malformed worker without marking graceful stop
        // complete, so a subsequent explicit `UnkernelMachine::stop()` still reports an error.
        self.stdin.take();
        self.reap_with_deadline(DROP_GRACE_PERIOD);
    }

    fn poll_fd(
        fd: std::os::fd::RawFd,
        events: libc::c_short,
        deadline: Option<Instant>,
    ) -> std::io::Result<bool> {
        loop {
            let timeout_ms: libc::c_int = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Ok(false);
                    }
                    let rem = dl.saturating_duration_since(now).as_millis();
                    rem.clamp(1, i32::MAX as u128) as libc::c_int
                }
                None => -1,
            };
            let mut pfd = libc::pollfd { fd, events, revents: 0 };
            // SAFETY: Valid single-element `pollfd` on an open pipe descriptor.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc > 0 {
                return Ok(true);
            }
            if rc == 0 {
                return Ok(false);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn read_bounded_line(
        &mut self,
        op: &str,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, UnkernelError> {
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(pos) = self.stdout_buf.iter().position(|&b| b == b'\n') {
                if pos + 1 > MAX_RPC_LINE_BYTES {
                    let msg = format!(
                        "reply to '{op}' exceeded maximum frame size ({MAX_RPC_LINE_BYTES} bytes)"
                    );
                    self.poison_and_reap(msg.clone());
                    return Err(UnkernelError::Protocol(msg));
                }
                let rest = self.stdout_buf.split_off(pos + 1);
                let line = std::mem::replace(&mut self.stdout_buf, rest);
                return Ok(Some(line));
            }
            if self.stdout_buf.len() > MAX_RPC_LINE_BYTES {
                let msg = format!(
                    "reply to '{op}' exceeded maximum frame size ({MAX_RPC_LINE_BYTES} bytes)"
                );
                self.poison_and_reap(msg.clone());
                return Err(UnkernelError::Protocol(msg));
            }
            if deadline.is_some()
                && !Self::poll_fd(self.stdout.as_raw_fd(), libc::POLLIN, deadline)?
            {
                let msg = format!("timed out waiting for '{op}' reply from unkernel worker");
                if self.poison_reason.is_none() {
                    self.poison_reason = Some(msg.clone());
                }
                return Err(UnkernelError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    msg,
                )));
            }
            match self.stdout.read(&mut chunk) {
                Ok(0) => return Ok(None),
                Ok(n) => self.stdout_buf.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    if self.poison_reason.is_none() {
                        self.poison_reason = Some(format!("I/O error reading '{op}' reply: {err}"));
                    }
                    return Err(UnkernelError::Io(err));
                }
            }
        }
    }

    fn rpc<P: Serialize, R: for<'de> Deserialize<'de>>(
        &mut self,
        op: &str,
        params: P,
    ) -> Result<R, UnkernelError> {
        self.rpc_with_deadline(op, params, None)
    }

    fn rpc_with_deadline<P: Serialize, R: for<'de> Deserialize<'de>>(
        &mut self,
        op: &str,
        params: P,
        deadline: Option<Instant>,
    ) -> Result<R, UnkernelError> {
        if let Some(reason) = &self.poison_reason {
            return Err(UnkernelError::Protocol(format!(
                "cannot send '{op}': unkernel worker stream is poisoned ({reason})"
            )));
        }
        let id = self.next_id;
        self.next_id += 1;

        let line = serde_json::to_string(&RpcRequest { id, op, params })
            .map_err(|err| UnkernelError::Protocol(format!("serializing '{op}': {err}")))?;
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| UnkernelError::Exited(format!("worker stdin closed before '{op}'")))?;
        if deadline.is_some() && !Self::poll_fd(stdin.as_raw_fd(), libc::POLLOUT, deadline)? {
            let msg = format!("timed out writing '{op}' request to unkernel worker");
            if self.poison_reason.is_none() {
                self.poison_reason = Some(msg.clone());
            }
            return Err(UnkernelError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, msg)));
        }
        writeln!(stdin, "{line}")?;
        stdin.flush()?;

        let Some(resp_bytes) = self.read_bounded_line(op, deadline)? else {
            let status = self.child.try_wait().ok().flatten();
            return Err(UnkernelError::Exited(format!(
                "EOF waiting for '{op}' reply (exit status: {status:?})"
            )));
        };
        let resp_line = String::from_utf8(resp_bytes)
            .map_err(|err| UnkernelError::Protocol(format!("non-UTF-8 reply to '{op}': {err}")))?;

        let resp: RpcResponse = serde_json::from_str(resp_line.trim()).map_err(|err| {
            UnkernelError::Protocol(format!(
                "invalid JSON reply to '{op}': {err} (line: {:?})",
                resp_line.trim()
            ))
        })?;
        if resp.id != id {
            return Err(UnkernelError::Protocol(format!(
                "mismatched reply id for '{op}': expected {id}, got {}",
                resp.id
            )));
        }
        if !resp.ok {
            return Err(UnkernelError::Worker(
                resp.error.unwrap_or_else(|| format!("'{op}' failed without error message")),
            ));
        }
        let val = resp.result.unwrap_or(serde_json::Value::Null);
        serde_json::from_value(val)
            .map_err(|err| UnkernelError::Protocol(format!("decoding '{op}' result: {err}")))
    }
}

impl Drop for UnkernelMachine {
    fn drop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            // Closing stdin triggers the worker's `rl.on('close')` graceful shutdown without
            // blocking `Drop` indefinitely on a stalled RPC reply.
            self.stdin.take();
            self.reap_with_deadline(DROP_GRACE_PERIOD);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_disk_source_serialization() {
        let disk = WireDaxDisk {
            source: WireDiskSource::Fork {
                tenant: "0".into(),
                from: WireCellVersion {
                    tenant: "0".into(),
                    cell: "42".into(),
                    version: "1".into(),
                },
                capacity: 512 << 20,
            },
            window_len: Some(512 << 20),
            phys_base: None,
            read_only: false,
            private_budget_bytes: Some(64 << 20),
        };
        let v = serde_json::to_value(&disk).unwrap();
        assert_eq!(v["source"]["kind"], "fork");
        assert_eq!(v["source"]["from"]["cell"], "42");
        assert_eq!(v["windowLen"], 512u64 << 20);
        assert!(v.get("physBase").is_none());
        assert_eq!(v["privateBudgetBytes"], 64u64 << 20);
    }

    /// Full-stack macOS test: boots ONE embedded `libmachine::ExtentDaemon` (the exact daemon HVF
    /// `Machine`s share), exposes it via `ExtentDaemon::vm_socket()`, opens a peer `CellClient`
    /// directly in-process (exact HVF VM connection path), boots an `UnkernelMachine` Linux 7.3 +
    /// XFS `-o dax=always` sandbox against that same `ExtentDaemon`, and proves BOTH share the
    /// exact same `cladefsd` arena inode (`st_ino`), with zero-copy arena mmaps and isolated COW!
    ///
    /// Runs automatically when `CLADEFS_NODE_BIN`, `UNKERNEL_DIR`, and `UNKERNEL_E2E_DIR` are set.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn extent_daemon_shares_page_cache_with_unkernel_machine() {
        use std::os::fd::AsRawFd as _;

        let Ok(runtime) = UnkernelRuntime::from_env() else {
            eprintln!("skipping: set CLADEFS_NODE_BIN and UNKERNEL_DIR to run unkernel E2E test");
            return;
        };
        let Ok(e2e_dir) = std::env::var("UNKERNEL_E2E_DIR") else {
            eprintln!("skipping: set UNKERNEL_E2E_DIR to run unkernel E2E test");
            return;
        };
        let e2e = PathBuf::from(e2e_dir);
        let kernel = e2e.join("vmlinux");
        let initrd = e2e.join("base.cpio");
        let xfs_img = e2e.join("test-384m.xfs");
        if !kernel.exists() || !initrd.exists() || !xfs_img.exists() {
            eprintln!("skipping: missing vmlinux/base.cpio/test-384m.xfs in {}", e2e.display());
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("master.key");
        std::fs::write(&key_path, [0x42u8; 32]).unwrap();

        let daemon = match libcladefs::Daemon::current() {
            Some(existing) => crate::ExtentDaemon::embedded(existing),
            None => crate::ExtentDaemon::start(
                crate::ExtentDaemonConfig::local(dir.path())
                    .memory(512 << 20)
                    .disk_headroom(1 << 20)
                    .master_key_file(&key_path),
            )
            .unwrap(),
        };

        // Import the 384 MiB sparse XFS image into a versioned F_DISK cell on the shared daemon.
        let capacity = 512u64 << 20;
        let (base_cell, base_ver) = daemon
            .import_disk(
                0,
                capacity,
                &xfs_img,
                None,
                cladefs::cladefsd::DiskImportOptions {
                    fs: cladefs::cladefsd::DiskFs::Raw,
                    make_version: true,
                    ephemeral: false,
                },
            )
            .unwrap();
        let ver = base_ver.expect("import_disk(make_version=true) must return version");

        // 1. Open an in-process HVF-path CellClient on the exact same `ExtentDaemon` and read its
        //    arena inode (`st_ino`).
        let hvf_client = daemon
            .daemon()
            .unwrap()
            .fork(
                0,
                cladefs::CellVersion { tenant: base_cell.tenant, cell: base_cell.id, version: ver },
                capacity,
            )
            .unwrap();
        let hvf_ino = {
            let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
            // SAFETY: `fstat` on valid open arena fd from `hvf_client`.
            assert_eq!(
                unsafe { libc::fstat(hvf_client.physical_memory().as_raw_fd(), st.as_mut_ptr()) },
                0
            );
            // SAFETY: `fstat` succeeded.
            unsafe { st.assume_init().st_ino }
        };

        // 2. Boot an `UnkernelMachine` connected to the SAME `ExtentDaemon` via `with_extent_daemon`!
        let mut disk_cfg = UnkernelDaxDisk::new(UnkernelDiskSource::Fork {
            tenant: 0,
            from: UnkernelCellVersion {
                tenant: base_cell.tenant,
                cell: base_cell.id,
                version: ver,
            },
            capacity,
        });
        disk_cfg.window_len = Some(capacity);

        let cfg = UnkernelConfig {
            runtime,
            kernel,
            initrd,
            cmdline: "console=hvc0 rdinit=/init".into(),
            memory_mib: 512,
            cladefs_socket: PathBuf::new(),
            dax: vec![disk_cfg],
            mounts: vec![],
            vsock: true,
        }
        .with_extent_daemon(&daemon)
        .unwrap();

        let mut vm = UnkernelMachine::boot(cfg).unwrap();
        assert_eq!(vm.disks().len(), 1);
        assert!(
            vm.disks()[0].arena_inos.contains(&hvf_ino),
            "UnkernelMachine arena_inos {:?} must contain HVF ExtentDaemon arena inode {hvf_ino}",
            vm.disks()[0].arena_inos
        );

        let mount = vm
            .sh("set -e; mkdir -p /mnt/xfs; mount -t xfs -o dax=always,discard /dev/kwdax0 /mnt/xfs; echo shared-cache > /mnt/xfs/hello.txt; sync; cat /mnt/xfs/hello.txt; umount /mnt/xfs")
            .unwrap();
        assert_eq!(
            mount.exit_code, 0,
            "guest failed: stdout={} stderr={}",
            mount.stdout, mount.stderr
        );
        assert!(mount.stdout.contains("shared-cache"), "stdout: {}", mount.stdout);

        let stats = vm.disk_stats(0).unwrap();
        assert!(stats.external_daemon);
        assert!(
            stats.arena_mmap_pages > 0,
            "expected zero-copy shared arena mmap pages: {stats:?}"
        );
        assert!(stats.arena_inos.contains(&hvf_ino));

        vm.stop().unwrap();
        drop(hvf_client);
    }
}
