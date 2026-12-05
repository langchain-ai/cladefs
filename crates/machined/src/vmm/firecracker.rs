// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux Firecracker VMM backend for `machined`.
//!
//! Spawns each Firecracker process inside an isolated per-VM protection domain ([`super::jail`]):
//! a unique unprivileged `(uid, gid)` pair, `CLONE_NEWNS` + `pivot_root` + `umount2(MNT_DETACH)`
//! root filesystem containing only this VM's sockets/devices/artifacts, `CLONE_NEWPID`,
//! `CLONE_NEWIPC`, `CLONE_NEWUTS`, and `CLONE_NEWNET`, `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG`,
//! and a cell-scoped `cladefsd` Unix socket. Places each VM into its own cgroup v2 leaf
//! ([`super::cgroup`]) for `cladefsd`'s TMO+zram governor, enforces `vsock_listen_ports` via
//! per-port peer-checked Unix relays into the jail, configures `F_DISK` XFS-DAX (`cladefs` +
//! backend-served `pmem` + `Mappings` memory backend), optional `virtio-balloon`
//! (`free_page_reporting: true`), optional userspace TAP networking ([`super::net_linux`]), and
//! full `PauseMachine` / `ResumeMachine` / `SnapshotMachine` / `ReleaseCells` / `ReopenCells` /
//! `RestoreMachine` over Firecracker's HTTP/Unix API ([`super::fc_http`]).

use std::ffi::OsString;
use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt as _, symlink};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::unix::AsyncFd;
use tokio::sync::{Mutex, oneshot, watch};
use tonic::{Code, Status};

use crate::checks;
use crate::proto;
use crate::vmm::cgroup::VmCgroup;
use crate::vmm::cpu_template::{self, CpuTemplate, FirecrackerCpuConfig, HostCpu};
use crate::vmm::fc_http;
use crate::vmm::jail::{self, CallerSocketGrant, JailSpawnPlan, VmJail};
use crate::vmm::net_linux::LinuxNetwork;
use crate::vmm::{Ended, RestoreSpec, SnapshotCmd, SnapshotReply, StartContext};

/// Default Firecracker vsock guest CID (Firecracker isolates each VM's vsock to its own UDS).
const GUEST_VSOCK_CID: u32 = 3;
/// Default `F_DISK` stream port used by cladefs Firecracker `cladefs` devices.
const CLADEFS_VSOCK_PORT: u32 = 0x4658_0000;
/// Alignment for backend-served `pmem` DAX windows (2 MiB).
const DAX_ALIGN: u64 = 2 << 20;
/// Timeout waiting for Firecracker to create its API Unix socket after spawn.
const SOCKET_WAIT: Duration = Duration::from_secs(10);
/// Timeout for ordinary Firecracker REST calls.
const API_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for snapshot create/load (persisting/mapping guest RAM).
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(120);
/// Grace window after `SIGTERM` before `SIGKILL` when stopping a VM.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// Maximum size of a `.machined-meta.json` snapshot metadata sidecar (16 KiB).
const MAX_SNAPSHOT_META_BYTES: u64 = 16 * 1024;
/// Maximum size of a Firecracker VM state snapshot file hashed on snapshot/restore (64 MiB).
const MAX_SNAPSHOT_STATE_BYTES: u64 = 64 << 20;
/// Maximum suffix read from Firecracker's log file when reporting an unexpected exit.
const MAX_FC_LOG_READ_BYTES: u64 = 4096;
/// Maximum formatted tail length embedded in an [`Ended::Failed`] message.
const MAX_FC_LOG_TAIL_BYTES: usize = 1024;

static NEXT_VM_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default VMM binary on Linux: `firecracker` beside `machined`, on `PATH`, or
/// `/usr/local/bin/firecracker`.
pub(crate) fn default_helper() -> std::io::Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        let beside = exe.with_file_name("firecracker");
        if beside.is_file() {
            return Ok(beside);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("firecracker");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Ok(PathBuf::from("/usr/local/bin/firecracker"))
}

/// Maps a `libcladefs::Errno` to the corresponding gRPC [`Status`] without conflating distinct
/// failure causes (e.g. host memory pressure `ENOMEM` vs disk I/O `EIO`).
fn errno_status(what: &str, err: libcladefs::Errno) -> Status {
    let code = match err {
        libcladefs::Errno::ENOMEM | libcladefs::Errno::ENOSPC => Code::ResourceExhausted,
        libcladefs::Errno::EINVAL => Code::InvalidArgument,
        libcladefs::Errno::ENOENT => Code::NotFound,
        libcladefs::Errno::EPERM | libcladefs::Errno::EACCES => Code::PermissionDenied,
        libcladefs::Errno::EBUSY | libcladefs::Errno::EEXIST => Code::FailedPrecondition,
        libcladefs::Errno::ENOTSUP => Code::Unimplemented,
        _ => Code::Internal,
    };
    Status::new(code, format!("{what}: {err:?}"))
}

/// Sidecar metadata for one secondary `Kind::Disk` cell attached to a snapshotted VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SnapshotExtraDisk {
    /// Firecracker internal device ID (always `[A-Za-z0-9_]`, e.g. `extra_0`); empty in older
    /// sidecars where `id` equaled `tag`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    id: String,
    tag: String,
    tenant: u64,
    cell: u64,
    #[serde(default)]
    read_only: bool,
}

/// Sidecar metadata written atomically beside `snapshot_path` during `SnapshotMachine` and
/// verified before spawning Firecracker on `RestoreMachine`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotMeta {
    cpu_fingerprint: String,
    /// Canonical portable CPU template name when the VM was booted with a portable template;
    /// omitted for legacy/host-passthrough snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpu_template: Option<String>,
    root_tenant: u64,
    root_cell: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_disks: Vec<SnapshotExtraDisk>,
    has_network: bool,
    /// Lowercase hex SHA-256 of the companion Firecracker VM state file (`snapshot_path`), binding
    /// this metadata sidecar to the exact snapshot bytes.
    state_sha256: String,
}

/// One secondary `Kind::Disk` cell attached to a running Linux Firecracker VM.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AttachedExtraDisk {
    /// Firecracker resource ID used for `/cladefs/{id}`, `/pmem/{id}`, and `cladefs_overrides`
    /// (always `[A-Za-z0-9_]` so Firecracker's `checked_id` accepts tags with `.` or `-`;
    /// review 593 #3785).
    fc_id: String,
    tag: String,
    cell: libcladefs::CellId,
    read_only: bool,
}

fn extra_fc_id(idx: usize) -> String {
    format!("extra_{idx}")
}

fn valid_fc_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != checks::ROOT_TAG
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn snapshot_meta_path(snapshot_path: &Path) -> PathBuf {
    let mut os = OsString::from(snapshot_path.as_os_str());
    os.push(".machined-meta.json");
    PathBuf::from(os)
}

/// Opens `path` with `O_NOFOLLOW | O_NONBLOCK` and verifies it is a regular file (never a symlink,
/// FIFO, socket, or device node). Using `O_NONBLOCK` prevents a FIFO without a writer from
/// blocking `open(2)` indefinitely and wedging `RestoreMachine` / daemon shutdown.
fn open_regular_nofollow(path: &Path) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok((file, meta))
}

fn format_sha256_hex(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
fn sha256_file_bounded(path: &Path, max_bytes: u64) -> Result<String, Status> {
    let (file, meta) = open_regular_nofollow(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Status::not_found(format!("snapshot file {} not found", path.display()))
        } else {
            Status::failed_precondition(format!("opening snapshot file {}: {e}", path.display()))
        }
    })?;
    if meta.len() > max_bytes {
        return Err(Status::failed_precondition(format!(
            "snapshot file {} is {} bytes, exceeding limit of {max_bytes} bytes",
            path.display(),
            meta.len()
        )));
    }
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            Status::failed_precondition(format!("reading snapshot file {}: {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(Status::failed_precondition(format!(
                "snapshot file {} exceeds limit of {max_bytes} bytes",
                path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    Ok(format_sha256_hex(hasher.finalize()))
}

/// Streams `src` (opened with `O_NOFOLLOW | O_NONBLOCK`, verified regular file, bounded to
/// `max_bytes`) into a newly created private copy `dst` (`create_new`, mode `0600`) while
/// computing its SHA-256 digest. Guarantees Firecracker loads the exact bytes verified against the
/// metadata sidecar with zero TOCTOU pathname swap window.
fn copy_and_sha256_bounded(src: &Path, dst: &Path, max_bytes: u64) -> Result<String, Status> {
    let (file, meta) = open_regular_nofollow(src).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Status::not_found(format!("snapshot file {} not found", src.display()))
        } else {
            Status::failed_precondition(format!("opening snapshot file {}: {e}", src.display()))
        }
    })?;
    if meta.len() > max_bytes {
        return Err(Status::failed_precondition(format!(
            "snapshot file {} is {} bytes, exceeding limit of {max_bytes} bytes",
            src.display(),
            meta.len()
        )));
    }
    let mut out =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dst).map_err(
            |e| Status::internal(format!("creating private snapshot copy {}: {e}", dst.display())),
        )?;
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(out);
                let _ = std::fs::remove_file(dst);
                return Err(Status::failed_precondition(format!(
                    "reading snapshot file {}: {e}",
                    src.display()
                )));
            }
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            drop(out);
            let _ = std::fs::remove_file(dst);
            return Err(Status::failed_precondition(format!(
                "snapshot file {} exceeds limit of {max_bytes} bytes",
                src.display()
            )));
        }
        if let Err(e) = out.write_all(&buf[..n]) {
            drop(out);
            let _ = std::fs::remove_file(dst);
            return Err(Status::internal(format!(
                "writing private snapshot copy {}: {e}",
                dst.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    Ok(format_sha256_hex(hasher.finalize()))
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Exclusive `0700` scratch directory created with atomic `mkdir` (never deleting or touching any
/// pre-existing neighboring file). Holds an open directory descriptor (`O_DIRECTORY | O_NOFOLLOW`)
/// and `(dev, ino)` identity so cleanup unlinks only our own staged filenames via `unlinkat(2)` on
/// the original directory inode and never recursively removes an unrelated replacement directory.
struct ScratchDir {
    path: PathBuf,
    dir: std::fs::File,
    dev: u64,
    ino: u64,
}

impl ScratchDir {
    fn create_in(parent: &Path) -> Result<Self, Status> {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = NEXT_VM_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = parent.join(format!(".machined-snap-{pid}-{seq}-{nanos:x}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let dir = std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .open(&path)
                        .map_err(|e| {
                            let _ = std::fs::remove_dir(&path);
                            Status::failed_precondition(format!(
                                "opening snapshot scratch directory {}: {e}",
                                path.display()
                            ))
                        })?;
                    let meta = dir.metadata().map_err(|e| {
                        let _ = std::fs::remove_dir(&path);
                        Status::failed_precondition(format!(
                            "stat snapshot scratch directory {}: {e}",
                            path.display()
                        ))
                    })?;
                    return Ok(Self { path, dir, dev: meta.dev(), ino: meta.ino() });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(Status::failed_precondition(format!(
                        "creating snapshot scratch directory in {}: {e}",
                        parent.display()
                    )));
                }
            }
        }
        Err(Status::internal("exhausted attempts creating unique snapshot scratch directory"))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Verifies `self.path` still refers to the exact `(dev, ino)` directory created by
    /// [`Self::create_in`] (never a swapped symlink or replacement directory).
    fn verify_same_dir(&self) -> Result<(), Status> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(&self.path).map_err(|e| {
            Status::failed_precondition(format!(
                "verifying snapshot scratch directory {}: {e}",
                self.path.display()
            ))
        })?;
        if !meta.is_dir() || meta.dev() != self.dev || meta.ino() != self.ino {
            return Err(Status::failed_precondition(format!(
                "snapshot scratch directory {} was replaced during snapshot",
                self.path.display()
            )));
        }
        Ok(())
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt as _;
        // Unlink only the two known staged filenames inside the exact directory inode we created,
        // never resolving the pathname again and never recursing into arbitrary contents.
        // SAFETY: `self.dir` is a valid open directory fd and literals are NUL-terminated.
        unsafe {
            libc::unlinkat(self.dir.as_raw_fd(), c"state".as_ptr(), 0);
            libc::unlinkat(self.dir.as_raw_fd(), c"meta.json".as_ptr(), 0);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.is_dir()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            // Non-recursive rmdir(2): removes only the empty scratch directory we created.
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

/// Publishes a staged `(scratch_state, scratch_meta)` pair into `(snapshot_path, meta_path)` using
/// `hard_link` so an existing checkpoint is NEVER clobbered and concurrent snapshots to the same
/// destination serialize atomically (only one winner links `meta_path`; losers return
/// `AlreadyExists` without modifying the winner's or prior checkpoint's files).
///
/// Propagates parent directory `sync_all` errors so a checkpoint whose directory entries are not
/// durably synced is never acknowledged.
fn publish_checkpoint_files(
    scratch_state: &Path,
    scratch_meta: &Path,
    snapshot_path: &Path,
    meta_path: &Path,
) -> Result<(), Status> {
    if let Err(e) = std::fs::hard_link(scratch_meta, meta_path) {
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            Status::already_exists(format!(
                "snapshot metadata {} already exists; refusing to overwrite existing checkpoint",
                meta_path.display()
            ))
        } else {
            Status::internal(format!("publishing snapshot metadata {}: {e}", meta_path.display()))
        });
    }
    if let Err(e) = std::fs::hard_link(scratch_state, snapshot_path) {
        // Only unlink the `meta_path` we just exclusively created above.
        let _ = std::fs::remove_file(meta_path);
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            Status::already_exists(format!(
                "snapshot file {} already exists; refusing to overwrite existing checkpoint",
                snapshot_path.display()
            ))
        } else {
            Status::internal(format!("publishing snapshot file {}: {e}", snapshot_path.display()))
        });
    }
    let parent = parent_dir(snapshot_path);
    let dir = std::fs::File::open(parent).map_err(|e| {
        Status::internal(format!("opening snapshot directory {} for sync: {e}", parent.display()))
    })?;
    dir.sync_all().map_err(|e| {
        Status::internal(format!("syncing snapshot directory {}: {e}", parent.display()))
    })?;
    Ok(())
}

#[cfg(test)]
fn write_snapshot_meta(snapshot_path: &Path, meta: &SnapshotMeta) -> Result<(), Status> {
    let path = snapshot_meta_path(snapshot_path);
    let tmp = {
        let mut os = OsString::from(path.as_os_str());
        os.push(format!(".tmp.{}", NEXT_VM_SEQ.fetch_add(1, Ordering::Relaxed)));
        PathBuf::from(os)
    };
    write_snapshot_meta_file(&tmp, &path, meta)?;
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(Status::internal(format!(
            "committing snapshot metadata {}: {e}",
            path.display()
        )));
    }
    Ok(())
}

fn read_snapshot_meta(snapshot_path: &Path) -> Result<SnapshotMeta, Status> {
    let path = snapshot_meta_path(snapshot_path);
    let (file, meta) = open_regular_nofollow(&path).map_err(|e| {
        Status::failed_precondition(format!(
            "reading snapshot metadata {} (required to verify CPU fingerprint and device contract): {e}",
            path.display()
        ))
    })?;
    if meta.len() > MAX_SNAPSHOT_META_BYTES {
        return Err(Status::failed_precondition(format!(
            "snapshot metadata {} is {} bytes, exceeding limit of {MAX_SNAPSHOT_META_BYTES} bytes",
            path.display(),
            meta.len()
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_SNAPSHOT_META_BYTES.saturating_add(1)).read_to_end(&mut bytes).map_err(|e| {
        Status::failed_precondition(format!("reading snapshot metadata {}: {e}", path.display()))
    })?;
    if bytes.len() as u64 > MAX_SNAPSHOT_META_BYTES {
        return Err(Status::failed_precondition(format!(
            "snapshot metadata {} exceeds limit of {MAX_SNAPSHOT_META_BYTES} bytes",
            path.display()
        )));
    }
    let parsed: SnapshotMeta = serde_json::from_slice(&bytes).map_err(|e| {
        Status::failed_precondition(format!("parsing snapshot metadata {}: {e}", path.display()))
    })?;
    if parsed.state_sha256.len() != 64
        || !parsed.state_sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Status::failed_precondition(format!(
            "snapshot metadata {} contains invalid state_sha256",
            path.display()
        )));
    }
    Ok(parsed)
}

/// Owned auto-created ephemeral `Kind::Memory` cell and its `ServeMemory` listener handle.
struct AutoMemCell {
    cladefs: libcladefs::Daemon,
    cell: libcladefs::CellId,
    served: libcladefs::ServedMemory,
}

impl AutoMemCell {
    /// Cancels any still-pending `ServeMemory` listener via its owned atomic cancel flag, waits
    /// for its open cell reference to drop, and deletes the ephemeral memory cell on startup
    /// failure (leaving socket unlinking exclusively to the listener thread).
    async fn abort_and_delete(self) {
        let mut served = self.served;
        let _ = tokio::task::spawn_blocking(move || served.abort_and_join()).await;
        if let Err(err) = self.cladefs.delete_cell(self.cell).await {
            log::warn!("machined: deleting auto-ephemeral memory cell {}: {err:?}", self.cell);
        }
    }

    /// Waits for the `ServeMemory` serving thread to finish after Firecracker exits, then deletes
    /// the ephemeral memory cell.
    async fn join_and_delete(self) {
        let mut served = self.served;
        let _ = tokio::task::spawn_blocking(move || served.join()).await;
        if let Err(err) = self.cladefs.delete_cell(self.cell).await {
            log::warn!("machined: deleting auto-ephemeral memory cell {}: {err:?}", self.cell);
        }
    }
}

/// Bridges Firecracker's jailed vsock UDS (`<jail>/r/run/v`) to the host-side `vsock_socket`
/// (`<state>/vsock/<n>`) and enforces `vsock_listen_ports` without exposing `<state>/vsock/`
/// inside the VM's `pivot_root` jail:
/// - `public_vsock` (`<state>/vsock/<n>`) -> relative symlink `../fc/<seq>/r/run/v` (host-to-guest
///   `CONNECT <port>\n` resolved by host callers in `machined`'s mount namespace).
/// - For each declared port in `vsock_listen_ports`, `machined` binds a Unix listener at
///   `<jail>/r/run/v_<port>` (`0600`, owned by `(vm_uid, vm_gid)`), verifies `SO_PEERCRED.uid ==
///   vm_uid` on accept, and relays connections to `<state>/vsock/<n>_<port>` on the host (which
///   the VM manager may bind before or after `StartMachine`). Any undeclared port has no socket
///   inside the jail and fails in Firecracker with `ENOENT` -> vsock RST.
struct VsockBridge {
    public_vsock: PathBuf,
    port_sockets: Vec<PathBuf>,
    stop: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn symlink_target_from(link_path: &Path, target_path: &Path) -> Result<PathBuf, Status> {
    let link_parent = link_path.parent().ok_or_else(|| {
        Status::internal(format!("vsock path {} has no parent directory", link_path.display()))
    })?;
    let target_parent = target_path.parent().ok_or_else(|| {
        Status::internal(format!("vsock path {} has no parent directory", target_path.display()))
    })?;
    let target_name = target_path.file_name().ok_or_else(|| {
        Status::internal(format!("vsock path {} has no file name", target_path.display()))
    })?;
    if link_parent == target_parent {
        return Ok(PathBuf::from(target_name));
    }
    if let Some(common) = link_parent.parent()
        && let Ok(rel) = target_path.strip_prefix(common)
    {
        return Ok(PathBuf::from("..").join(rel));
    }
    let abs_parent = std::fs::canonicalize(target_parent).map_err(|e| {
        Status::internal(format!("canonicalizing vsock dir {}: {e}", target_parent.display()))
    })?;
    Ok(abs_parent.join(target_name))
}

impl VsockBridge {
    fn create(
        public_vsock: PathBuf,
        private_vsock: &Path,
        listen_ports: &[u32],
        vm_uid: u32,
        vm_gid: u32,
    ) -> Result<Self, Status> {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;

        let _ = std::fs::remove_file(&public_vsock);
        let public_target = symlink_target_from(&public_vsock, private_vsock)?;
        symlink(&public_target, &public_vsock).map_err(|e| {
            Status::internal(format!(
                "creating vsock symlink {} -> {}: {e}",
                public_vsock.display(),
                public_target.display()
            ))
        })?;

        let (stop, _) = watch::channel(false);
        let mut bridge = Self { public_vsock, port_sockets: Vec::new(), stop, tasks: Vec::new() };

        for &port in listen_ports {
            let mut host_os = OsString::from(bridge.public_vsock.as_os_str());
            host_os.push(format!("_{port}"));
            let host_target = PathBuf::from(host_os);

            let mut jail_os = OsString::from(private_vsock.as_os_str());
            jail_os.push(format!("_{port}"));
            let jail_sock = PathBuf::from(jail_os);

            let _ = std::fs::remove_file(&jail_sock);
            let listener = tokio::net::UnixListener::bind(&jail_sock).map_err(|e| {
                Status::internal(format!(
                    "binding jailed vsock port proxy {}: {e}",
                    jail_sock.display()
                ))
            })?;
            let c_sock =
                std::ffi::CString::new(jail_sock.as_os_str().as_bytes()).map_err(|_| {
                    Status::internal(format!(
                        "vsock proxy path contains NUL: {}",
                        jail_sock.display()
                    ))
                })?;
            // SAFETY: valid NUL-terminated path to the socket we just bound in our exclusive dir.
            if unsafe { libc::lchown(c_sock.as_ptr(), vm_uid, vm_gid) } < 0 {
                let err = std::io::Error::last_os_error();
                let _ = std::fs::remove_file(&jail_sock);
                return Err(Status::internal(format!(
                    "chown jailed vsock port proxy {}: {err}",
                    jail_sock.display()
                )));
            }
            if let Err(e) =
                std::fs::set_permissions(&jail_sock, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_file(&jail_sock);
                return Err(Status::internal(format!(
                    "chmod jailed vsock port proxy {}: {e}",
                    jail_sock.display()
                )));
            }

            let mut stop_rx = bridge.stop.subscribe();
            let task = tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                return;
                            }
                            continue;
                        }
                        res = listener.accept() => res,
                    };
                    let Ok((mut from_fc, _)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let allowed = from_fc.peer_cred().ok().is_some_and(|cred| cred.uid() == vm_uid);
                    if !allowed {
                        continue;
                    }
                    let target = host_target.clone();
                    let mut conn_stop = stop_rx.clone();
                    tokio::spawn(async move {
                        let Ok(mut to_host) = tokio::net::UnixStream::connect(&target).await else {
                            return;
                        };
                        tokio::select! {
                            biased;
                            _ = conn_stop.wait_for(|&stopped| stopped) => {}
                            _ = tokio::io::copy_bidirectional(&mut from_fc, &mut to_host) => {}
                        }
                    });
                }
            });
            bridge.port_sockets.push(jail_sock);
            bridge.tasks.push(task);
        }

        Ok(bridge)
    }
}

impl Drop for VsockBridge {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for task in &self.tasks {
            task.abort();
        }
        for sock in &self.port_sockets {
            let _ = std::fs::remove_file(sock);
        }
        let _ = std::fs::remove_file(&self.public_vsock);
    }
}

/// Unlinks a temporary file path on drop (best effort; ignores `NotFound`).
struct RemoveFileOnDrop(PathBuf);

impl Drop for RemoveFileOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Bundles all per-VM resources cleaned up together once Firecracker exits (or if startup fails).
struct VmCleanup {
    vsock_bridge: Option<VsockBridge>,
    cgroup: Option<VmCgroup>,
    network: Option<LinuxNetwork>,
    vm_cladefs_guard: Option<libcladefs::VmSocketGuard>,
    caller_mem_grant: Option<CallerSocketGrant>,
    auto_mem: Option<AutoMemCell>,
    jail: Option<VmJail>,
}

impl VmCleanup {
    async fn finish(mut self, aborted_before_connect: bool) {
        // Drop network, vsock bridge, cell-scoped cladefs listener, and cgroup first.
        drop(self.network.take());
        drop(self.vsock_bridge.take());
        drop(self.vm_cladefs_guard.take());
        if let Some(grant) = self.caller_mem_grant.take() {
            if aborted_before_connect {
                grant.restore();
            } else {
                let mut g = grant;
                g.disarm();
            }
        }
        if let Some(cg) = self.cgroup.take() {
            let _ = tokio::task::spawn_blocking(move || cg.cleanup()).await;
        }
        if let Some(auto_mem) = self.auto_mem.take() {
            if aborted_before_connect {
                auto_mem.abort_and_delete().await;
            } else {
                auto_mem.join_and_delete().await;
            }
        }
        // Remove the per-VM jail directory and release the UID/GID lease LAST, only after
        // Firecracker is reaped and all socket listeners inside the jail have stopped.
        if let Some(jail) = self.jail.take() {
            let _ = tokio::task::spawn_blocking(move || jail.cleanup()).await;
        }
    }
}

/// A running (or suspended) Linux Firecracker VM. Dropping stops it and cleans up its cgroup,
/// isolated-netns TAP, cell-scoped `cladefsd` socket, vsock bridge, per-VM jail + UID/GID lease,
/// and any auto-managed ephemeral memory cell.
pub(crate) struct Vm {
    pid: u32,
    api_sock: PathBuf,
    jail_run_dir: PathBuf,
    vsock_socket: PathBuf,
    cpu_fingerprint: String,
    /// Canonical portable CPU template name (`None` for host passthrough), preserved across
    /// snapshots and restores.
    cpu_template: Option<String>,
    /// Root cell attached to this VM (recorded in snapshot metadata).
    root_cell: libcladefs::CellId,
    /// Secondary `Kind::Disk` cells attached to this VM in declaration order.
    extra_disks: Vec<AttachedExtraDisk>,
    /// Whether this VM has a virtio-net interface (`eth0`).
    has_network: bool,
    /// True if the caller supplied `memory_backend_socket` (persistent/cold-park); false if
    /// `machined` created an auto-ephemeral memory cell for this VM.
    caller_memory_backend: bool,
    /// True while extent-store cells are released (`ReleaseMachineCells`); blocks `ResumeMachine`
    /// until `ReopenMachineCells` succeeds.
    released: AtomicBool,
    stop_requested: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    ended: watch::Receiver<Option<Ended>>,
}

/// Awaits `fut`, returning `Status::cancelled` immediately if `cancel` transitions to `true`
/// (e.g. `DeleteMachine { force: true }` interrupting Linux `STARTING`; review 555 #3581).
async fn or_cancelled<T>(
    cancel: &mut watch::Receiver<bool>,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, Status> {
    tokio::select! {
        biased;
        _ = cancel.wait_for(|&c| c) => {
            Err(Status::cancelled("machine start aborted by forced delete"))
        }
        res = fut => Ok(res),
    }
}

impl Vm {
    /// Boots a Firecracker VM of `spec` (its kernel/initramfs resolved inside `ctx.images`).
    pub(crate) async fn start(
        mut ctx: StartContext,
        spec: proto::MachineSpec,
        console: impl Write + Send + 'static,
    ) -> Result<Self, Status> {
        if *ctx.cancel.borrow() {
            return Err(Status::cancelled("machine start aborted by forced delete"));
        }
        let plan = checks::plan(&ctx.images, &spec)?;
        let host_cpu = if plan.cpu_template == CpuTemplate::None {
            HostCpu::probe_cpuinfo_only()?
        } else {
            HostCpu::probe_with_kvm()?
        };
        let resolved_cpu = host_cpu.resolve_and_check(plan.cpu_template)?;
        let cpu_fingerprint = resolved_cpu.fingerprint;
        let cpu_template_name = resolved_cpu.template_name;
        let fc_cpu_config = resolved_cpu.fc_config;
        let root_cell = plan.root;
        let cell_cap =
            or_cancelled(&mut ctx.cancel, ctx.cladefs.cell_capacity(root_cell))
                .await?
                .map_err(|e| errno_status(&format!("inspecting root cell {root_cell}"), e))?;
        let dax_bytes = match plan.root_dax_window_bytes {
            Some(explicit) => {
                if explicit < cell_cap {
                    return Err(Status::invalid_argument(format!(
                        "root_dax_window_bytes ({explicit}) is smaller than root cell capacity \
                         ({cell_cap})"
                    )));
                }
                explicit
            }
            None => cell_cap
                .checked_next_multiple_of(DAX_ALIGN)
                .ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "root cell capacity ({cell_cap}) overflows 2 MiB DAX alignment"
                    ))
                })?
                .max(DAX_ALIGN),
        };
        if dax_bytes > checks::MAX_ROOT_DAX_WINDOW_BYTES {
            return Err(Status::invalid_argument(format!(
                "root DAX window ({dax_bytes} bytes, inferred from cell capacity {cell_cap}) \
                 exceeds maximum {} bytes",
                checks::MAX_ROOT_DAX_WINDOW_BYTES
            )));
        }
        let mut total_dax_bytes = dax_bytes;
        let mut resolved_extras: Vec<(AttachedExtraDisk, u64, u64)> =
            Vec::with_capacity(plan.extra_disks.len());
        for (idx, extra) in plan.extra_disks.iter().enumerate() {
            let cap = or_cancelled(&mut ctx.cancel, ctx.cladefs.cell_capacity(extra.cell))
                .await?
                .map_err(|e| {
                errno_status(
                    &format!("inspecting extra disk {:?} cell {}", extra.tag, extra.cell),
                    e,
                )
            })?;
            let win = match extra.dax_window_bytes {
                Some(explicit) => {
                    if explicit < cap {
                        return Err(Status::invalid_argument(format!(
                            "extra_disks {:?}: dax_window_bytes ({explicit}) is smaller than cell \
                             capacity ({cap})",
                            extra.tag
                        )));
                    }
                    explicit
                }
                None => cap
                    .checked_next_multiple_of(DAX_ALIGN)
                    .ok_or_else(|| {
                        Status::invalid_argument(format!(
                            "extra_disks {:?}: cell capacity ({cap}) overflows 2 MiB DAX alignment",
                            extra.tag
                        ))
                    })?
                    .max(DAX_ALIGN),
            };
            total_dax_bytes = total_dax_bytes
                .checked_add(win)
                .filter(|&sum| sum <= checks::MAX_ROOT_DAX_WINDOW_BYTES)
                .ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "combined root and extra_disks DAX windows exceed maximum {} bytes",
                        checks::MAX_ROOT_DAX_WINDOW_BYTES
                    ))
                })?;
            resolved_extras.push((
                AttachedExtraDisk {
                    fc_id: extra_fc_id(idx),
                    tag: extra.tag.clone(),
                    cell: extra.cell,
                    read_only: extra.read_only,
                },
                cap,
                win,
            ));
        }
        let pmem_size_mib = dax_bytes >> 20;
        let mem_mib = u64::from(plan.mem_size_mib);
        let memory_bytes = mem_mib.saturating_mul(1 << 20);

        jail::require_isolation_privileges()?;

        let seq = NEXT_VM_SEQ.fetch_add(1, Ordering::Relaxed);
        let fc_dir = ctx.state.join("fc");
        std::fs::create_dir_all(&fc_dir)
            .map_err(|e| Status::internal(format!("creating {}: {e}", fc_dir.display())))?;

        let has_network = plan.network.is_some();
        let uid_lease = ctx.uid_pool.allocate()?;
        let mut jail = VmJail::create(&fc_dir, seq, uid_lease, has_network)?;
        let (vm_uid, vm_gid) = (jail.uid(), jail.gid());
        let api_sock = jail.host_api_sock();
        let fc_log = jail.host_fc_log();
        let vm_cladefs_sock = jail.host_cladefs_sock();
        let private_vsock = jail.host_vsock_path();
        let jail_run_dir = jail.host_run_dir();

        let mut cleanup = VmCleanup {
            vsock_bridge: None,
            cgroup: None,
            network: None,
            vm_cladefs_guard: None,
            caller_mem_grant: None,
            auto_mem: None,
            jail: None,
        };

        if let Err(e) = jail.stage_binary(&ctx.helper) {
            jail.cleanup();
            return Err(e);
        }
        if let Err(e) = jail.stage_boot_artifact(&plan.kernel, "vmlinux") {
            jail.cleanup();
            return Err(e);
        }
        if let Some(initrd) = &plan.initrd
            && let Err(e) = jail.stage_boot_artifact(initrd, "initrd")
        {
            jail.cleanup();
            return Err(e);
        }

        // Scope Firecracker's cladefsd VM socket exclusively to this VM's authorized cells
        // (root + extra_disks, with per-cell read_only enforcement) and own it `0600` by
        // `(vm_uid, vm_gid)` inside the VM's jail.
        let mut grants = Vec::with_capacity(1 + resolved_extras.len());
        grants.push(libcladefs::VmCellGrant { cell: root_cell, read_only: false });
        for (disk, _, _) in &resolved_extras {
            grants.push(libcladefs::VmCellGrant { cell: disk.cell, read_only: disk.read_only });
        }
        let vm_cladefs_guard = match or_cancelled(
            &mut ctx.cancel,
            ctx.cladefs.serve_vm_cells(grants, &vm_cladefs_sock, Some(vm_uid), Some(vm_gid), None),
        )
        .await
        {
            Ok(Ok(g)) => g,
            Ok(Err(e)) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(errno_status(
                    &format!("serving cell-scoped cladefs socket for {root_cell}"),
                    e,
                ));
            }
            Err(cancelled) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(cancelled);
            }
        };
        cleanup.vm_cladefs_guard = Some(vm_cladefs_guard);

        // Bridge host vsock symlink and peer-checked port relays for `vsock_listen_ports`.
        let vsock_bridge = match VsockBridge::create(
            ctx.vsock_socket.clone(),
            &private_vsock,
            &spec.vsock_listen_ports,
            vm_uid,
            vm_gid,
        ) {
            Ok(b) => b,
            Err(e) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(e);
            }
        };
        cleanup.vsock_bridge = Some(vsock_bridge);

        // Prepare memory backend: either bind-mount caller-provided ServeMemory socket into the
        // jail, or create an auto-managed ephemeral Kind::Memory cell served inside the jail.
        let caller_memory_backend = plan.memory_backend_socket.is_some();
        match plan.memory_backend_socket {
            Some(sock) => match jail.stage_caller_mem_socket(&sock) {
                Ok(grant) => cleanup.caller_mem_grant = Some(grant),
                Err(e) => {
                    cleanup.jail = Some(jail);
                    cleanup.finish(true).await;
                    return Err(e);
                }
            },
            None => {
                let mem_cell = match or_cancelled(
                    &mut ctx.cancel,
                    ctx.cladefs.create_ephemeral_memory_cell(root_cell.tenant, memory_bytes),
                )
                .await
                {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        cleanup.jail = Some(jail);
                        cleanup.finish(true).await;
                        return Err(errno_status("creating ephemeral memory cell", e));
                    }
                    Err(cancelled) => {
                        cleanup.jail = Some(jail);
                        cleanup.finish(true).await;
                        return Err(cancelled);
                    }
                };
                let mem_sock = jail.host_mem_sock();
                let served = match or_cancelled(
                    &mut ctx.cancel,
                    ctx.cladefs.serve_memory(mem_cell, &mem_sock, vm_uid, vm_gid),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let _ = ctx.cladefs.delete_cell(mem_cell).await;
                        cleanup.jail = Some(jail);
                        cleanup.finish(true).await;
                        return Err(errno_status("serving ephemeral memory cell", e));
                    }
                    Err(cancelled) => {
                        let _ = ctx.cladefs.delete_cell(mem_cell).await;
                        cleanup.jail = Some(jail);
                        cleanup.finish(true).await;
                        return Err(cancelled);
                    }
                };
                cleanup.auto_mem =
                    Some(AutoMemCell { cladefs: ctx.cladefs.clone(), cell: mem_cell, served });
            }
        }

        let (tap_info, netns_fd) = match plan.network {
            Some(net_cfg) => match LinuxNetwork::start(net_cfg, vm_uid, vm_gid) {
                Ok(net) => {
                    let info = (net.tap_name().to_owned(), net.guest_mac().to_owned());
                    let fd = net.netns_fd();
                    cleanup.network = Some(net);
                    (Some(info), Some(fd))
                }
                Err(e) => {
                    cleanup.jail = Some(jail);
                    cleanup.finish(true).await;
                    return Err(Status::internal(format!(
                        "setting up isolated Linux TAP network for {}: {e}",
                        ctx.name
                    )));
                }
            },
            None => (None, None),
        };

        let spawn_plan = match jail.build_spawn_plan() {
            Ok(p) => p,
            Err(e) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(e);
            }
        };
        cleanup.jail = Some(jail);

        let fc_id = format!("vm-{seq}");
        let mut child =
            match or_cancelled(&mut ctx.cancel, spawn_firecracker(&fc_id, spawn_plan, netns_fd))
                .await
            {
                Ok(Ok(c)) => ChildKillOnDrop::new(c),
                Ok(Err(e)) => {
                    cleanup.finish(true).await;
                    return Err(e);
                }
                Err(cancelled) => {
                    cleanup.finish(true).await;
                    return Err(cancelled);
                }
            };
        let pid = child.as_ref().id();

        // Place Firecracker into its own per-VM cgroup v2 leaf BEFORE booting guest memory.
        let cgroup = match VmCgroup::attach(
            ctx.cgroup_base.as_deref(),
            ctx.allow_ungoverned_cgroup,
            &ctx.name,
            pid,
        ) {
            Ok(cg) => cg,
            Err(msg) => {
                child.kill_and_wait().await;
                cleanup.finish(true).await;
                return Err(Status::failed_precondition(msg));
            }
        };
        cleanup.cgroup = cgroup;

        // Wire stdout/stderr into the console ring buffer immediately so early boot errors appear.
        let stdout = child.as_mut().stdout.take().map(OwnedFd::from);
        let stderr = child.as_mut().stderr.take().map(OwnedFd::from);
        let console = Arc::new(std::sync::Mutex::new(console));
        spawn_console_pump(stdout, console.clone());
        spawn_console_pump(stderr, console);

        let setup_fut = async {
            wait_for_socket(&api_sock, child.as_mut()).await?;

            let mut machine_cfg = json!({
                "vcpu_count": plan.vcpus,
                "mem_size_mib": mem_mib,
                "smt": false,
                "track_dirty_pages": false,
            });
            if let FirecrackerCpuConfig::Static(static_name) = fc_cpu_config {
                machine_cfg["cpu_template"] = json!(static_name);
            }
            fc_http::request(&api_sock, "PUT", "/machine-config", Some(&machine_cfg), API_TIMEOUT)
                .await?;
            if let FirecrackerCpuConfig::Custom(custom_cfg) = &fc_cpu_config {
                fc_http::request(&api_sock, "PUT", "/cpu-config", Some(custom_cfg), API_TIMEOUT)
                    .await?;
            }

            let mut boot_body = json!({
                "kernel_image_path": jail::JAIL_KERNEL_PATH,
                "boot_args": plan.boot_args,
            });
            if plan.initrd.is_some() {
                boot_body["initrd_path"] = json!(jail::JAIL_INITRD_PATH);
            }
            fc_http::request(&api_sock, "PUT", "/boot-source", Some(&boot_body), API_TIMEOUT)
                .await?;

            fc_http::request(
                &api_sock,
                "PUT",
                "/vsock",
                Some(&json!({
                    "guest_cid": GUEST_VSOCK_CID,
                    "uds_path": jail::JAIL_VSOCK_PATH,
                })),
                API_TIMEOUT,
            )
            .await?;

            fc_http::request(
                &api_sock,
                "PUT",
                "/memory-backend",
                Some(&json!({
                    "backend_type": "Mappings",
                    "backend_path": jail::JAIL_MEM_SOCK,
                })),
                API_TIMEOUT,
            )
            .await?;

            let stream_listener = format!("{}_{}", jail::JAIL_VSOCK_PATH, CLADEFS_VSOCK_PORT);
            fc_http::request(
                &api_sock,
                "PUT",
                "/cladefs/root",
                Some(&json!({
                    "id": checks::ROOT_TAG,
                    "cladefsd_socket": jail::JAIL_CLADEFS_SOCK,
                    "path_on_host": root_cell.to_string(),
                    "capacity": cell_cap,
                    "tag": checks::ROOT_TAG,
                    "disk": true,
                    "stream": {
                        "port": CLADEFS_VSOCK_PORT,
                        "listener": stream_listener,
                    },
                })),
                API_TIMEOUT,
            )
            .await?;

            fc_http::request(
                &api_sock,
                "PUT",
                "/pmem/root",
                Some(&json!({
                    "id": checks::ROOT_TAG,
                    "size_mib": pmem_size_mib,
                })),
                API_TIMEOUT,
            )
            .await?;

            for (idx, (disk, cap, win)) in resolved_extras.iter().enumerate() {
                let port = CLADEFS_VSOCK_PORT + 1 + idx as u32;
                let listener = format!("{}_{}", jail::JAIL_VSOCK_PATH, port);
                fc_http::request(
                    &api_sock,
                    "PUT",
                    &format!("/cladefs/{}", disk.fc_id),
                    Some(&json!({
                        "id": disk.fc_id,
                        "cladefsd_socket": jail::JAIL_CLADEFS_SOCK,
                        "path_on_host": disk.cell.to_string(),
                        "capacity": cap,
                        "tag": disk.tag,
                        "disk": true,
                        "stream": {
                            "port": port,
                            "listener": listener,
                        },
                    })),
                    API_TIMEOUT,
                )
                .await?;
                fc_http::request(
                    &api_sock,
                    "PUT",
                    &format!("/pmem/{}", disk.fc_id),
                    Some(&json!({
                        "id": disk.fc_id,
                        "size_mib": win >> 20,
                    })),
                    API_TIMEOUT,
                )
                .await?;
            }

            if plan.balloon {
                fc_http::request(
                    &api_sock,
                    "PUT",
                    "/balloon",
                    Some(&json!({
                        "amount_mib": 0,
                        "deflate_on_oom": true,
                        "stats_polling_interval_s": 0,
                        "free_page_reporting": true,
                    })),
                    API_TIMEOUT,
                )
                .await?;
            }

            if let Some((tap_name, guest_mac)) = &tap_info {
                fc_http::request(
                    &api_sock,
                    "PUT",
                    "/network-interfaces/eth0",
                    Some(&json!({
                        "iface_id": "eth0",
                        "host_dev_name": tap_name,
                        "guest_mac": guest_mac,
                    })),
                    API_TIMEOUT,
                )
                .await?;
            }

            fc_http::request(
                &api_sock,
                "PUT",
                "/actions",
                Some(&json!({ "action_type": "InstanceStart" })),
                API_TIMEOUT,
            )
            .await?;

            Ok::<(), Status>(())
        };
        let setup_res: Result<(), Status> = match or_cancelled(&mut ctx.cancel, setup_fut).await {
            Ok(res) => res,
            Err(cancelled) => Err(cancelled),
        };

        if let Err(err) = setup_res {
            child.kill_and_wait().await;
            cleanup.finish(true).await;
            return Err(err);
        }
        if let Some(grant) = cleanup.caller_mem_grant.as_mut() {
            grant.disarm();
        }

        let attached_extras: Vec<AttachedExtraDisk> =
            resolved_extras.into_iter().map(|(d, _, _)| d).collect();
        Ok(Self::finish_spawn(
            pid,
            api_sock,
            fc_log,
            jail_run_dir,
            ctx.vsock_socket,
            cpu_fingerprint,
            cpu_template_name,
            root_cell,
            attached_extras,
            has_network,
            caller_memory_backend,
            child.into_inner(),
            cleanup,
        ))
    }

    /// Restores a Firecracker VM from a snapshot (`PUT /snapshot/load`), returning
    /// `(Vm, restored_spec)`.
    pub(crate) async fn restore(
        mut ctx: StartContext,
        restore: RestoreSpec,
        console: impl Write + Send + 'static,
    ) -> Result<(Self, proto::MachineSpec), Status> {
        // Linux Firecracker snapshots with backend-served pmem DAX require a ServeMemory
        // `Mappings` socket; flat `memory_path` files cannot be loaded by Firecracker.
        if !restore.memory_path.is_empty() {
            return Err(Status::unimplemented(
                "Linux Firecracker snapshots with backend-served pmem DAX require \
                 memory_backend_socket (ServeMemory); flat memory_path split files are not \
                 supported",
            ));
        }
        if restore.memory_backend_socket.is_empty() {
            return Err(Status::invalid_argument(
                "RestoreMachine on Linux requires memory_backend_socket",
            ));
        }

        let snapshot_path = PathBuf::from(&restore.snapshot_path);
        jail::require_isolation_privileges()?;

        let seq = NEXT_VM_SEQ.fetch_add(1, Ordering::Relaxed);
        let fc_dir = ctx.state.join("fc");
        std::fs::create_dir_all(&fc_dir)
            .map_err(|e| Status::internal(format!("creating {}: {e}", fc_dir.display())))?;

        let has_network = restore.network.is_some();
        let uid_lease = ctx.uid_pool.allocate()?;
        let mut jail = VmJail::create(&fc_dir, seq, uid_lease, has_network)?;
        let (vm_uid, vm_gid) = (jail.uid(), jail.gid());
        let api_sock = jail.host_api_sock();
        let fc_log = jail.host_fc_log();
        let vm_cladefs_sock = jail.host_cladefs_sock();
        let private_vsock = jail.host_vsock_path();
        let verified_snap = jail.host_snap_load_path();
        let jail_run_dir = jail.host_run_dir();

        let mut cleanup = VmCleanup {
            vsock_bridge: None,
            cgroup: None,
            network: None,
            vm_cladefs_guard: None,
            caller_mem_grant: None,
            auto_mem: None,
            jail: None,
        };

        // Stream the snapshot into the jail's read-only `/boot/snap` while computing its SHA-256
        // digest and verifying the metadata sidecar (with O_NOFOLLOW | O_NONBLOCK + regular-file +
        // byte-limit checks) BEFORE spawning Firecracker. Passing `/boot/snap` to Firecracker
        // guarantees it loads the exact bytes hashed, eliminating any pathname swap TOCTOU.
        let verify_src = snapshot_path.clone();
        let verify_dst = verified_snap.clone();
        let meta = match tokio::task::spawn_blocking(move || -> Result<SnapshotMeta, Status> {
            let actual_sha256 =
                copy_and_sha256_bounded(&verify_src, &verify_dst, MAX_SNAPSHOT_STATE_BYTES)?;
            let meta = match read_snapshot_meta(&verify_src) {
                Ok(m) => m,
                Err(err) => {
                    let _ = std::fs::remove_file(&verify_dst);
                    return Err(err);
                }
            };
            if actual_sha256 != meta.state_sha256 {
                let _ = std::fs::remove_file(&verify_dst);
                return Err(Status::failed_precondition(format!(
                    "snapshot file {} digest does not match its metadata sidecar (mismatched or \
                     modified snapshot)",
                    verify_src.display()
                )));
            }
            Ok(meta)
        })
        .await
        {
            Ok(Ok(meta)) => meta,
            Ok(Err(err)) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(err);
            }
            Err(e) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(Status::internal(format!(
                    "verifying snapshot metadata task failed: {e}"
                )));
            }
        };

        if let Err(err) = jail.finalize_snap_load_permissions() {
            cleanup.jail = Some(jail);
            cleanup.finish(true).await;
            return Err(err);
        }

        let host_cpu_res = if cpu_template::is_template_snapshot(
            &meta.cpu_fingerprint,
            meta.cpu_template.as_deref(),
        ) {
            HostCpu::probe_with_kvm()
        } else {
            HostCpu::probe_cpuinfo_only()
        };
        let host_cpu = match host_cpu_res {
            Ok(h) => h,
            Err(err) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(err);
            }
        };
        let restored_cpu_template = match cpu_template::validate_restore(
            &host_cpu,
            &meta.cpu_fingerprint,
            meta.cpu_template.as_deref(),
        ) {
            Ok(tpl) => tpl,
            Err(err) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(err);
            }
        };
        if meta.has_network != has_network {
            cleanup.jail = Some(jail);
            cleanup.finish(true).await;
            return Err(Status::invalid_argument(if meta.has_network {
                "snapshot has a network interface; RestoreMachine must supply a network policy"
            } else {
                "snapshot has no network interface; RestoreMachine must omit network"
            }));
        }

        // Require explicit caller-authorized `root` on multi-disk snapshots (legacy root-only
        // snapshots keep backward-compatible implicit root from metadata; review 601 #3808).
        let root_cell = match &restore.root {
            Some(c) => libcladefs::CellId { tenant: c.tenant, id: c.cell },
            None if meta.extra_disks.is_empty() => {
                libcladefs::CellId { tenant: meta.root_tenant, id: meta.root_cell }
            }
            None => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(Status::invalid_argument(
                    "RestoreMachine must specify root when restoring a multi-disk snapshot",
                ));
            }
        };

        let (resolved_extras, req_extra_dax) =
            match resolve_restore_extra_disks(root_cell, &meta.extra_disks, &restore.extra_disks) {
                Ok(res) => res,
                Err(err) => {
                    cleanup.jail = Some(jail);
                    cleanup.finish(true).await;
                    return Err(err);
                }
            };

        let net_cfg = match restore.network.as_ref().map(checks::network).transpose() {
            Ok(cfg) => cfg,
            Err(err) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(err);
            }
        };
        let mem_sock = PathBuf::from(&restore.memory_backend_socket);

        if let Err(err) = jail.stage_binary(&ctx.helper) {
            cleanup.jail = Some(jail);
            cleanup.finish(true).await;
            return Err(err);
        }
        match jail.stage_caller_mem_socket(&mem_sock) {
            Ok(grant) => cleanup.caller_mem_grant = Some(grant),
            Err(err) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(err);
            }
        }

        // Scope the restored VM's cladefsd socket exclusively to its authorized cells (root +
        // extra_disks, preserving read_only enforcement from snapshot metadata).
        let mut grants = Vec::with_capacity(1 + resolved_extras.len());
        grants.push(libcladefs::VmCellGrant { cell: root_cell, read_only: false });
        for disk in &resolved_extras {
            grants.push(libcladefs::VmCellGrant { cell: disk.cell, read_only: disk.read_only });
        }
        let vm_cladefs_guard = match or_cancelled(
            &mut ctx.cancel,
            ctx.cladefs.serve_vm_cells(grants, &vm_cladefs_sock, Some(vm_uid), Some(vm_gid), None),
        )
        .await
        {
            Ok(Ok(g)) => g,
            Ok(Err(e)) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(errno_status(
                    &format!("serving cell-scoped cladefs socket for {root_cell}"),
                    e,
                ));
            }
            Err(cancelled) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(cancelled);
            }
        };
        cleanup.vm_cladefs_guard = Some(vm_cladefs_guard);

        let vsock_bridge = match VsockBridge::create(
            ctx.vsock_socket.clone(),
            &private_vsock,
            &restore.vsock_listen_ports,
            vm_uid,
            vm_gid,
        ) {
            Ok(b) => b,
            Err(e) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(e);
            }
        };
        cleanup.vsock_bridge = Some(vsock_bridge);

        let (tap_name, netns_fd) = match net_cfg {
            Some(cfg) => match LinuxNetwork::start(cfg, vm_uid, vm_gid) {
                Ok(net) => {
                    let name = net.tap_name().to_owned();
                    let fd = net.netns_fd();
                    cleanup.network = Some(net);
                    (Some(name), Some(fd))
                }
                Err(e) => {
                    cleanup.jail = Some(jail);
                    cleanup.finish(true).await;
                    return Err(Status::internal(format!(
                        "setting up isolated Linux TAP network for restore of {}: {e}",
                        ctx.name
                    )));
                }
            },
            None => (None, None),
        };

        let spawn_plan = match jail.build_spawn_plan() {
            Ok(p) => p,
            Err(e) => {
                cleanup.jail = Some(jail);
                cleanup.finish(true).await;
                return Err(e);
            }
        };
        cleanup.jail = Some(jail);

        let fc_id = format!("vm-{seq}");
        let mut child =
            match or_cancelled(&mut ctx.cancel, spawn_firecracker(&fc_id, spawn_plan, netns_fd))
                .await
            {
                Ok(Ok(c)) => ChildKillOnDrop::new(c),
                Ok(Err(e)) => {
                    cleanup.finish(true).await;
                    return Err(e);
                }
                Err(cancelled) => {
                    cleanup.finish(true).await;
                    return Err(cancelled);
                }
            };
        let pid = child.as_ref().id();

        let cgroup = match VmCgroup::attach(
            ctx.cgroup_base.as_deref(),
            ctx.allow_ungoverned_cgroup,
            &ctx.name,
            pid,
        ) {
            Ok(cg) => cg,
            Err(msg) => {
                child.kill_and_wait().await;
                cleanup.finish(true).await;
                return Err(Status::failed_precondition(msg));
            }
        };
        cleanup.cgroup = cgroup;

        let stdout = child.as_mut().stdout.take().map(OwnedFd::from);
        let stderr = child.as_mut().stderr.take().map(OwnedFd::from);
        let console = Arc::new(std::sync::Mutex::new(console));
        spawn_console_pump(stdout, console.clone());
        spawn_console_pump(stderr, console);

        let load_res: Result<proto::MachineSpec, Status> = async {
            wait_for_socket(&api_sock, child.as_mut()).await?;

            let stream_listener = format!("{}_{}", jail::JAIL_VSOCK_PATH, CLADEFS_VSOCK_PORT);
            let mut cladefs_overrides = Vec::with_capacity(1 + resolved_extras.len());
            let mut root_override = json!({
                "id": checks::ROOT_TAG,
                "cladefsd_socket": jail::JAIL_CLADEFS_SOCK,
                "stream": {
                    "port": CLADEFS_VSOCK_PORT,
                    "listener": stream_listener,
                },
            });
            if let Some(root) = &restore.root {
                let override_cell = libcladefs::CellId { tenant: root.tenant, id: root.cell };
                root_override["path_on_host"] = json!(override_cell.to_string());
            }
            cladefs_overrides.push(root_override);
            for (idx, disk) in resolved_extras.iter().enumerate() {
                let port = CLADEFS_VSOCK_PORT + 1 + idx as u32;
                let listener = format!("{}_{}", jail::JAIL_VSOCK_PATH, port);
                cladefs_overrides.push(json!({
                    "id": disk.fc_id,
                    "cladefsd_socket": jail::JAIL_CLADEFS_SOCK,
                    "path_on_host": disk.cell.to_string(),
                    "stream": {
                        "port": port,
                        "listener": listener,
                    },
                }));
            }
            let network_overrides = match &tap_name {
                Some(name) => json!([{
                    "iface_id": "eth0",
                    "host_dev_name": name,
                }]),
                None => json!([]),
            };
            // Always load paused (`resume_vm: false`) from our private read-only copy inside the
            // jail so we load the exact hashed bytes and validate `/vm/config` (network, storage
            // topology, root + extra cells, hardware config) before any vCPU runs.
            let mut body = json!({
                "snapshot_path": jail::JAIL_SNAP_LOAD_PATH,
                "mem_backend": {
                    "backend_type": "Mappings",
                    "backend_path": jail::JAIL_MEM_SOCK,
                },
                "resume_vm": false,
                "vsock_override": {
                    "uds_path": jail::JAIL_VSOCK_PATH,
                },
                "network_overrides": network_overrides,
                "cladefs_overrides": cladefs_overrides,
            });
            if cfg!(target_arch = "x86_64") {
                // Advance kvmclock by elapsed wall-clock time when present in the snapshot state;
                // Firecracker populates `KVM_CLOCK_REALTIME` on save even if `KVM_GET_CLOCK` omits
                // it and falls back to `flags = 0` on restore for older snapshots lacking it
                // (board 16081).
                body["clock_realtime"] = json!(true);
            }
            let load_call =
                fc_http::request(&api_sock, "PUT", "/snapshot/load", Some(&body), SNAPSHOT_TIMEOUT)
                    .await;
            let _ = std::fs::remove_file(&verified_snap);
            load_call?;

            // Require live `/vm/config` so we report the actual restored hardware and cells
            // (never invented defaults) and verify exact network + storage topology before
            // resuming any vCPU.
            let vm_cfg = fc_http::request::<()>(&api_sock, "GET", "/vm/config", None, API_TIMEOUT)
                .await?
                .ok_or_else(|| {
                    Status::internal("Firecracker GET /vm/config returned an empty response")
                })?;

            let restored_cfg = validate_restored_vm_config(
                &vm_cfg,
                root_cell,
                &resolved_extras,
                &req_extra_dax,
                jail::JAIL_CLADEFS_SOCK,
                has_network,
                tap_name.as_deref(),
            )?;

            if restore.resume {
                fc_http::request(
                    &api_sock,
                    "PATCH",
                    "/vm",
                    Some(&json!({ "state": "Resumed" })),
                    API_TIMEOUT,
                )
                .await?;
            }

            Ok(proto::MachineSpec {
                vcpus: restored_cfg.vcpus,
                memory_bytes: restored_cfg.mem_mib.saturating_mul(1 << 20),
                boot: None,
                network: restore.network,
                root: Some(restored_cfg.root),
                vsock_listen_ports: restore.vsock_listen_ports,
                labels: Default::default(),
                root_dax_window_bytes: restored_cfg.root_dax_window_bytes,
                balloon: restored_cfg.balloon,
                nested_virtualization: false,
                memory_backend_socket: restore.memory_backend_socket,
                cpu_template: restored_cpu_template.clone().unwrap_or_default(),
                extra_disks: restored_cfg.extra_disks,
            })
        }
        .await;

        let restored_spec = match load_res {
            Ok(spec) => spec,
            Err(err) => {
                child.kill_and_wait().await;
                cleanup.finish(true).await;
                return Err(err);
            }
        };
        if let Some(grant) = cleanup.caller_mem_grant.as_mut() {
            grant.disarm();
        }

        let vm = Self::finish_spawn(
            pid,
            api_sock,
            fc_log,
            jail_run_dir,
            ctx.vsock_socket,
            meta.cpu_fingerprint,
            restored_cpu_template,
            root_cell,
            resolved_extras,
            has_network,
            true,
            child.into_inner(),
            cleanup,
        );
        Ok((vm, restored_spec))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_spawn(
        pid: u32,
        api_sock: PathBuf,
        fc_log: PathBuf,
        jail_run_dir: PathBuf,
        vsock_socket: PathBuf,
        cpu_fingerprint: String,
        cpu_template: Option<String>,
        root_cell: libcladefs::CellId,
        extra_disks: Vec<AttachedExtraDisk>,
        has_network: bool,
        caller_memory_backend: bool,
        child: Child,
        cleanup: VmCleanup,
    ) -> Self {
        let stop_requested = Arc::new(AtomicBool::new(false));
        let child_slot = Arc::new(Mutex::new(Some(child)));
        let (ended_tx, ended) = watch::channel(None);

        let waiter_child = child_slot.clone();
        let waiter_stop = stop_requested.clone();
        let waiter_log = fc_log;
        tokio::spawn(async move {
            let status = loop {
                let maybe_exit = {
                    let mut guard = waiter_child.lock().await;
                    match guard.as_mut() {
                        Some(c) => match c.try_wait() {
                            Ok(Some(st)) => {
                                guard.take();
                                Some(Ok(st))
                            }
                            Ok(None) => None,
                            Err(e) => {
                                guard.take();
                                Some(Err(e))
                            }
                        },
                        None => break None,
                    }
                };
                if let Some(res) = maybe_exit {
                    break Some(res);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            };

            let how = if waiter_stop.load(Ordering::Acquire) {
                Ended::Stopped
            } else {
                match status {
                    Some(Ok(st)) if st.success() => Ended::Poweroff,
                    Some(Ok(st)) => {
                        let tail = read_fc_log_tail(&waiter_log);
                        Ended::Failed(format!("firecracker exited with {st}{tail}"))
                    }
                    Some(Err(e)) => Ended::Failed(format!("waiting for firecracker: {e}")),
                    None => Ended::Stopped,
                }
            };

            cleanup.finish(false).await;
            ended_tx.send_replace(Some(how));
        });

        Self {
            pid,
            api_sock,
            jail_run_dir,
            vsock_socket,
            cpu_fingerprint,
            cpu_template,
            root_cell,
            extra_disks,
            has_network,
            caller_memory_backend,
            released: AtomicBool::new(false),
            stop_requested,
            child: child_slot,
            ended,
        }
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn vsock_socket(&self) -> &Path {
        &self.vsock_socket
    }

    pub(crate) fn cpu_fingerprint(&self) -> &str {
        &self.cpu_fingerprint
    }

    /// Stops Firecracker (SIGTERM, then SIGKILL after [`STOP_GRACE`]): [`wait`](Self::wait) says
    /// when the process and all per-VM resources are gone.
    pub(crate) fn stop(&self) {
        self.stop_requested.store(true, Ordering::Release);
        let child_slot = self.child.clone();
        tokio::spawn(async move {
            {
                let guard = child_slot.lock().await;
                let Some(child) = guard.as_ref() else {
                    return;
                };
                let pid = child.id();
                if let Ok(pid) = libc::pid_t::try_from(pid) {
                    // Firecracker runs as PID 1 in its own PID namespace and registers a handler
                    // for `SIGHUP` (not `SIGTERM`). Send both `SIGHUP` (immediate Firecracker exit)
                    // and `SIGTERM` (for helpers handling `SIGTERM`), falling back to `SIGKILL`
                    // after `STOP_GRACE`.
                    // SAFETY: `child_slot` is locked while still owning the unreaped child handle,
                    // so the kernel cannot have recycled `pid`.
                    unsafe {
                        libc::kill(pid, libc::SIGHUP);
                        libc::kill(pid, libc::SIGTERM);
                    }
                }
            }
            let deadline = Instant::now() + STOP_GRACE;
            loop {
                {
                    let guard = child_slot.lock().await;
                    if guard.is_none() {
                        return;
                    }
                }
                if Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let mut guard = child_slot.lock().await;
            if let Some(c) = guard.as_mut() {
                let _ = c.kill();
            }
        });
    }

    pub(crate) async fn pause(&self) -> Result<(), Status> {
        fc_http::request(
            &self.api_sock,
            "PATCH",
            "/vm",
            Some(&json!({ "state": "Paused" })),
            API_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn resume(&self) -> Result<(), Status> {
        if self.released.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition(
                "extent-store cells are released; call ReopenMachineCells before ResumeMachine",
            ));
        }
        fc_http::request(
            &self.api_sock,
            "PATCH",
            "/vm",
            Some(&json!({ "state": "Resumed" })),
            API_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn snapshot(&self, cmd: SnapshotCmd) -> Result<SnapshotReply, Status> {
        if !cmd.memory_path.is_empty() {
            return Err(Status::unimplemented(
                "Linux Firecracker VMs with backend-served pmem DAX require a ServeMemory \
                 memory_backend_socket; flat memory_path split snapshots are not supported",
            ));
        }
        if !self.caller_memory_backend {
            return Err(Status::failed_precondition(
                "machine uses an auto-managed ephemeral memory cell; start it with a caller-owned \
                 memory_backend_socket (ServeMemory) to take a restorable snapshot",
            ));
        }

        let snapshot_path = PathBuf::from(&cmd.snapshot_path);
        let meta_path = snapshot_meta_path(&snapshot_path);
        // Fail fast before persisting memory or allocating scratch if a checkpoint already exists
        // at the requested destination (use `symlink_metadata` so FIFOs/symlinks never block).
        if std::fs::symlink_metadata(&snapshot_path).is_ok()
            || std::fs::symlink_metadata(&meta_path).is_ok()
        {
            return Err(Status::already_exists(format!(
                "snapshot destination {} already exists; choose a new snapshot_path to avoid \
                 clobbering an existing checkpoint",
                snapshot_path.display()
            )));
        }

        // Allocate an exclusive `0700` scratch directory in the destination's parent directory
        // (owned by `machined`, outside the VM's jail), and a private temporary output filename
        // inside the VM's jailed `/run`. Firecracker writes the state inside its jail, then
        // `machined` copies & hashes the verified regular file into `scratch` before publishing so
        // Firecracker never accesses the host destination directory and cannot modify the bytes
        // after hashing.
        let scratch = ScratchDir::create_in(parent_dir(&snapshot_path))?;
        let snap_seq = NEXT_VM_SEQ.fetch_add(1, Ordering::Relaxed);
        let jail_snap_name = format!("snap-out-{snap_seq}");
        let jail_snap_host = self.jail_run_dir.join(&jail_snap_name);
        let jail_snap_guard = RemoveFileOnDrop(jail_snap_host.clone());
        let jail_snap_guest_path = format!("/run/{jail_snap_name}");

        let body = json!({
            "snapshot_type": "Full",
            "snapshot_path": jail_snap_guest_path,
            "for_migration": cmd.for_migration,
        });
        let resp = fc_http::request(
            &self.api_sock,
            "PUT",
            "/snapshot/create",
            Some(&body),
            SNAPSHOT_TIMEOUT,
        )
        .await?;

        let val = resp.ok_or_else(|| {
            Status::internal(
                "Firecracker PUT /snapshot/create returned an empty response without memory \
                 persistence details",
            )
        })?;
        let (memory_tenant, memory_cell, memory_version, memory_ephemeral) =
            parse_snapshot_persist_reply(&val)?;

        let cpu_fingerprint = self.cpu_fingerprint.clone();
        let cpu_template = self.cpu_template.clone();
        let root_tenant = self.root_cell.tenant;
        let root_cell = self.root_cell.id;
        let extra_disks: Vec<SnapshotExtraDisk> = self
            .extra_disks
            .iter()
            .map(|d| SnapshotExtraDisk {
                id: d.fc_id.clone(),
                tag: d.tag.clone(),
                tenant: d.cell.tenant,
                cell: d.cell.id,
                read_only: d.read_only,
            })
            .collect();
        let has_network = self.has_network;
        let scratch_state = scratch.path().join("state");
        tokio::task::spawn_blocking(move || -> Result<(), Status> {
            let scratch = scratch;
            let jail_snap_guard = jail_snap_guard;
            scratch.verify_same_dir()?;
            let state_sha256 =
                copy_and_sha256_bounded(&jail_snap_host, &scratch_state, MAX_SNAPSHOT_STATE_BYTES)?;
            drop(jail_snap_guard);
            let (state_file, _) = open_regular_nofollow(&scratch_state).map_err(|e| {
                Status::internal(format!(
                    "opening staged snapshot state {} for sync: {e}",
                    scratch_state.display()
                ))
            })?;
            state_file.sync_all().map_err(|e| {
                Status::internal(format!(
                    "syncing staged snapshot state {}: {e}",
                    scratch_state.display()
                ))
            })?;
            let meta = SnapshotMeta {
                cpu_fingerprint,
                cpu_template,
                root_tenant,
                root_cell,
                extra_disks,
                has_network,
                state_sha256,
            };
            let scratch_meta = scratch.path().join("meta.json");
            write_snapshot_meta_file(&scratch_meta, &meta_path, &meta)?;
            scratch.verify_same_dir()?;
            publish_checkpoint_files(&scratch_state, &scratch_meta, &snapshot_path, &meta_path)
        })
        .await
        .map_err(|e| Status::internal(format!("committing snapshot task failed: {e}")))??;

        Ok(SnapshotReply {
            memory_tenant,
            memory_cell,
            memory_version,
            memory_ephemeral,
            cpu_fingerprint: self.cpu_fingerprint.clone(),
        })
    }

    pub(crate) async fn release_cells(&self) -> Result<(), Status> {
        let mut device_ids = Vec::with_capacity(1 + self.extra_disks.len());
        device_ids.push(checks::ROOT_TAG);
        device_ids.extend(self.extra_disks.iter().map(|d| d.fc_id.as_str()));

        // Track every device whose release was *attempted* (including a timed-out/unconfirmed
        // request that may have succeeded inside Firecracker; review 593 #3782). `PATCH Open` is
        // idempotent on already-open devices, so rolling back `attempted_ids` reconciles all of
        // them cleanly; if any rollback fails, leave `released = true` to block `ResumeMachine`
        // until an explicit `ReopenMachineCells` confirms every device is open.
        let mut attempted_ids: Vec<&str> = Vec::with_capacity(device_ids.len());
        for id in device_ids {
            attempted_ids.push(id);
            if let Err(err) = fc_http::request(
                &self.api_sock,
                "PATCH",
                &format!("/cladefs/{id}"),
                Some(&json!({ "state": "Released" })),
                API_TIMEOUT,
            )
            .await
            {
                let mut rollback_failed = false;
                for prev in attempted_ids.into_iter().rev() {
                    if let Err(rb_err) = fc_http::request(
                        &self.api_sock,
                        "PATCH",
                        &format!("/cladefs/{prev}"),
                        Some(&json!({ "state": "Open" })),
                        API_TIMEOUT,
                    )
                    .await
                    {
                        log::warn!(
                            "machined: failed to rollback release of cladefs device {prev:?}: \
                             {rb_err}"
                        );
                        rollback_failed = true;
                    }
                }
                if rollback_failed {
                    self.released.store(true, Ordering::SeqCst);
                }
                return Err(err);
            }
        }
        self.released.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) async fn reopen_cells(&self) -> Result<(), Status> {
        let mut device_ids = Vec::with_capacity(1 + self.extra_disks.len());
        device_ids.push(checks::ROOT_TAG);
        device_ids.extend(self.extra_disks.iter().map(|d| d.fc_id.as_str()));

        for id in device_ids {
            fc_http::request(
                &self.api_sock,
                "PATCH",
                &format!("/cladefs/{id}"),
                Some(&json!({ "state": "Open" })),
                API_TIMEOUT,
            )
            .await?;
        }
        self.released.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) async fn wait(&self) -> Ended {
        let mut ended = self.ended.clone();
        let how = ended.wait_for(Option::is_some).await.ok().and_then(|h| h.clone());
        how.unwrap_or_else(|| Ended::Failed("firecracker waiter ended unexpectedly".into()))
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_snapshot_meta_file(
    tmp: &Path,
    display_path: &Path,
    meta: &SnapshotMeta,
) -> Result<(), Status> {
    let bytes = serde_json::to_vec(meta)
        .map_err(|e| Status::internal(format!("serializing snapshot metadata: {e}")))?;
    let mut file =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(tmp).map_err(
            |e| {
                Status::failed_precondition(format!(
                    "creating snapshot metadata {}: {e}",
                    display_path.display()
                ))
            },
        )?;
    if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(tmp);
        return Err(Status::internal(format!(
            "writing snapshot metadata {}: {e}",
            display_path.display()
        )));
    }
    Ok(())
}

fn parse_snapshot_persist_reply(val: &Value) -> Result<(u64, u64, u64, bool), Status> {
    if let Some(err) = val.get("error").and_then(Value::as_str) {
        return Err(Status::internal(format!("cladefsd memory persist failed: {err}")));
    }
    let memory_tenant = val.get("tenant").and_then(Value::as_u64).ok_or_else(|| {
        Status::internal(format!("snapshot persist response missing integer tenant: {val}"))
    })?;
    let memory_cell = val.get("cell").and_then(Value::as_u64).ok_or_else(|| {
        Status::internal(format!("snapshot persist response missing integer cell: {val}"))
    })?;
    let memory_version = val.get("version").and_then(Value::as_u64).ok_or_else(|| {
        Status::internal(format!("snapshot persist response missing integer version: {val}"))
    })?;
    let memory_ephemeral = val.get("ephemeral").and_then(Value::as_bool).ok_or_else(|| {
        Status::internal(format!("snapshot persist response missing bool ephemeral: {val}"))
    })?;
    if memory_cell == 0
        || (memory_ephemeral && memory_version != 0)
        || (!memory_ephemeral && memory_version == 0)
    {
        return Err(Status::internal(format!(
            "snapshot persist response reported unusable memory cell/version: {val}"
        )));
    }
    Ok((memory_tenant, memory_cell, memory_version, memory_ephemeral))
}

/// Resolves restored extra disk cells by merging snapshot metadata with optional per-tag overrides
/// from `RestoreMachineRequest.extra_disks`. Enforces tag validity, same tenant as `root_cell`,
/// and no duplicate cells across `root_cell` and all extra disks.
fn resolve_restore_extra_disks(
    root_cell: libcladefs::CellId,
    meta_extras: &[SnapshotExtraDisk],
    req_extras: &[proto::ExtraDisk],
) -> Result<(Vec<AttachedExtraDisk>, std::collections::HashMap<String, u64>), Status> {
    use std::collections::{BTreeSet, HashMap};

    if meta_extras.len() > checks::MAX_EXTRA_DISKS {
        return Err(Status::failed_precondition(format!(
            "snapshot metadata lists {} extra disks, exceeding maximum {}",
            meta_extras.len(),
            checks::MAX_EXTRA_DISKS
        )));
    }
    let mut overrides: HashMap<&str, &proto::ExtraDisk> = HashMap::with_capacity(req_extras.len());
    for req in req_extras {
        overrides.insert(req.tag.as_str(), req);
    }

    let mut seen_tags = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_cells = BTreeSet::from([(root_cell.tenant, root_cell.id)]);
    let mut resolved = Vec::with_capacity(meta_extras.len());
    let mut req_dax: HashMap<String, u64> = HashMap::new();

    for (idx, meta_disk) in meta_extras.iter().enumerate() {
        checks::disk_tag(&meta_disk.tag).map_err(|e| {
            Status::failed_precondition(format!("snapshot metadata invalid extra disk tag: {e}"))
        })?;
        let fc_id =
            if meta_disk.id.is_empty() { meta_disk.tag.clone() } else { meta_disk.id.clone() };
        if !valid_fc_id(&fc_id) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata extra disk {:?} has invalid Firecracker device id {fc_id:?}",
                meta_disk.tag
            )));
        }
        if fc_id.starts_with("extra_") && fc_id != extra_fc_id(idx) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata extra disk {:?} ordinal id {fc_id:?} does not match position \
                 {idx} (expected {:?})",
                meta_disk.tag,
                extra_fc_id(idx)
            )));
        }
        if !seen_tags.insert(meta_disk.tag.as_str()) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata contains duplicate extra disk tag {:?}",
                meta_disk.tag
            )));
        }
        if !seen_ids.insert(fc_id.clone()) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata contains duplicate Firecracker device id {fc_id:?}"
            )));
        }
        // Require explicit caller authorization in `RestoreMachineRequest.extra_disks` for every
        // extra disk in the snapshot (never trusting untrusted sidecar cell IDs or allowing
        // metadata to widen a caller's read-only grant; review 593 #3777).
        let req = overrides.remove(meta_disk.tag.as_str()).ok_or_else(|| {
            Status::invalid_argument(format!(
                "RestoreMachine must specify extra_disks entry for snapshot disk {:?}",
                meta_disk.tag
            ))
        })?;
        let c = req.cell.ok_or_else(|| {
            Status::invalid_argument(format!("extra_disks {:?}: missing cell", req.tag))
        })?;
        if c.cell == 0 {
            return Err(Status::invalid_argument(format!(
                "extra_disks {:?}: cell 0 names no cell",
                req.tag
            )));
        }
        if req.read_only != meta_disk.read_only {
            return Err(Status::invalid_argument(format!(
                "RestoreMachine extra_disks {:?}: read_only={} does not match snapshot \
                 read_only={}",
                meta_disk.tag, req.read_only, meta_disk.read_only
            )));
        }
        if req.dax_window_bytes != 0 {
            req_dax.insert(meta_disk.tag.clone(), req.dax_window_bytes);
        }
        let cell = libcladefs::CellId { tenant: c.tenant, id: c.cell };
        if cell.tenant != root_cell.tenant {
            return Err(Status::invalid_argument(format!(
                "extra_disks {:?}: cell tenant {} does not match root tenant {}",
                meta_disk.tag, cell.tenant, root_cell.tenant
            )));
        }
        if !seen_cells.insert((cell.tenant, cell.id)) {
            return Err(Status::invalid_argument(format!(
                "extra_disks {:?}: duplicate cell {cell}",
                meta_disk.tag
            )));
        }
        resolved.push(AttachedExtraDisk {
            fc_id,
            tag: meta_disk.tag.clone(),
            cell,
            read_only: req.read_only,
        });
    }
    if let Some((unknown, _)) = overrides.into_iter().next() {
        return Err(Status::invalid_argument(format!(
            "RestoreMachine extra_disks names unknown tag {unknown:?} not present in snapshot"
        )));
    }
    Ok((resolved, req_dax))
}

#[derive(Debug, PartialEq, Eq)]
struct RestoredConfig {
    vcpus: u32,
    mem_mib: u64,
    balloon: bool,
    root_dax_window_bytes: u64,
    root: proto::Cell,
    extra_disks: Vec<proto::ExtraDisk>,
}

fn validate_restored_vm_config(
    vm_cfg: &Value,
    expected_root: libcladefs::CellId,
    expected_extras: &[AttachedExtraDisk],
    req_extra_dax: &std::collections::HashMap<String, u64>,
    expected_cladefs_sock: &str,
    has_network: bool,
    expected_tap: Option<&str>,
) -> Result<RestoredConfig, Status> {
    let net_ifaces =
        vm_cfg.get("network-interfaces").and_then(Value::as_array).ok_or_else(|| {
            Status::internal("Firecracker /vm/config missing network-interfaces array")
        })?;
    if has_network {
        if net_ifaces.is_empty() {
            return Err(Status::invalid_argument(
                "restored snapshot has no network interface, but a network policy was supplied",
            ));
        }
        if net_ifaces.len() != 1 {
            return Err(Status::failed_precondition(format!(
                "restored snapshot has {} network interfaces; expected exactly 1 (eth0)",
                net_ifaces.len()
            )));
        }
        let iface = &net_ifaces[0];
        let iface_id = iface.get("iface_id").and_then(Value::as_str);
        let host_dev = iface.get("host_dev_name").and_then(Value::as_str);
        if iface_id != Some("eth0") || host_dev != expected_tap {
            return Err(Status::failed_precondition(format!(
                "restored network interface ({iface_id:?} -> {host_dev:?}) does not match expected \
                 (eth0 -> {expected_tap:?})"
            )));
        }
    } else if !net_ifaces.is_empty() {
        return Err(Status::invalid_argument(
            "restored snapshot contains a network interface, but no network policy was supplied",
        ));
    }

    // Reject any block drives (virtio-block host file backings are never authorized by machined).
    if let Some(drives_val) = vm_cfg.get("drives")
        && !drives_val.is_null()
    {
        let drives = drives_val.as_array().ok_or_else(|| {
            Status::failed_precondition("Firecracker /vm/config drives field is not an array")
        })?;
        if !drives.is_empty() {
            return Err(Status::failed_precondition(format!(
                "restored snapshot contains {} unauthorized block drive(s)",
                drives.len()
            )));
        }
    }

    let expected_ids: Vec<&str> = std::iter::once(checks::ROOT_TAG)
        .chain(expected_extras.iter().map(|d| d.fc_id.as_str()))
        .collect();

    // Require pmem to contain only backend-served DAX windows for authorized devices (no host
    // backing file `path_on_host`, no extra pmem devices, and combined size <= 512 GiB).
    let mut pmem_sizes: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut total_pmem_bytes: u64 = 0;
    if let Some(pmem_val) = vm_cfg.get("pmem")
        && !pmem_val.is_null()
    {
        let pmem = pmem_val.as_array().ok_or_else(|| {
            Status::failed_precondition("Firecracker /vm/config pmem field is not an array")
        })?;
        if pmem.len() > expected_ids.len() {
            return Err(Status::failed_precondition(format!(
                "restored snapshot contains {} pmem devices; expected at most {}",
                pmem.len(),
                expected_ids.len()
            )));
        }
        for dev in pmem {
            let id = dev.get("id").and_then(Value::as_str).ok_or_else(|| {
                Status::failed_precondition("restored snapshot pmem device missing string id")
            })?;
            if !expected_ids.contains(&id) {
                return Err(Status::failed_precondition(format!(
                    "restored snapshot contains unauthorized pmem device {id:?}"
                )));
            }
            if dev.get("path_on_host").is_some_and(|v| !v.is_null() && v.as_str() != Some("")) {
                return Err(Status::failed_precondition(
                    "restored snapshot pmem device specifies an unauthorized host backing file",
                ));
            }
            let size_mib =
                dev.get("size_mib").and_then(Value::as_u64).filter(|&m| m > 0).ok_or_else(
                    || {
                        Status::failed_precondition(
                            "restored snapshot pmem device missing positive size_mib",
                        )
                    },
                )?;
            let size_bytes = size_mib.checked_mul(1 << 20).ok_or_else(|| {
                Status::failed_precondition("restored snapshot pmem size_mib overflows")
            })?;
            if !size_bytes.is_multiple_of(DAX_ALIGN)
                || size_bytes > checks::MAX_ROOT_DAX_WINDOW_BYTES
            {
                return Err(Status::failed_precondition(format!(
                    "restored snapshot pmem {id:?} size {size_bytes} bytes is unaligned or \
                     exceeds maximum {} bytes",
                    checks::MAX_ROOT_DAX_WINDOW_BYTES
                )));
            }
            total_pmem_bytes = total_pmem_bytes
                .checked_add(size_bytes)
                .filter(|&sum| sum <= checks::MAX_ROOT_DAX_WINDOW_BYTES)
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "restored snapshot combined pmem DAX windows exceed maximum {} bytes",
                        checks::MAX_ROOT_DAX_WINDOW_BYTES
                    ))
                })?;
            if pmem_sizes.insert(id.to_owned(), size_bytes).is_some() {
                return Err(Status::failed_precondition(format!(
                    "restored snapshot contains duplicate pmem device {id:?}"
                )));
            }
        }
    }
    let root_dax_window_bytes = pmem_sizes.get(checks::ROOT_TAG).copied().ok_or_else(|| {
        Status::failed_precondition(format!(
            "restored snapshot missing required pmem DAX window for {:?}",
            checks::ROOT_TAG
        ))
    })?;

    // Require `cladefs` to match the exact expected set `[root, ...extra_disks]` in managed
    // `F_DISK` mode with `Writeback` flush durability, matching guest-visible tags, and pointing
    // at this VM's cell-scoped `cladefsd` socket (never raw extent devices, `Unsafe` cache mode,
    // or unscoped sockets; review 593 #3786, review 601 #3810). Match by device ID because
    // Firecracker's `GET /vm/config` iterates `PciDevices` via a randomized `HashMap` (review 607
    // #3842), while ordinal IDs (`extra_0`, `extra_1`, ...) and sequential stream ports preserve
    // canonical attachment order.
    let cladefs_devs = vm_cfg
        .get("cladefs")
        .and_then(Value::as_array)
        .ok_or_else(|| Status::internal("Firecracker /vm/config missing cladefs device array"))?;
    if cladefs_devs.len() != expected_ids.len() {
        return Err(Status::failed_precondition(format!(
            "restored snapshot has {} cladefs devices; expected exactly {}",
            cladefs_devs.len(),
            expected_ids.len()
        )));
    }
    let mut live_by_id: std::collections::HashMap<&str, (proto::Cell, &str, Option<u64>)> =
        std::collections::HashMap::with_capacity(cladefs_devs.len());
    for dev in cladefs_devs {
        let id = dev.get("id").and_then(Value::as_str).ok_or_else(|| {
            Status::failed_precondition("restored snapshot cladefs device missing string id")
        })?;
        if dev.get("disk").and_then(Value::as_bool) != Some(true) {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {id:?} is not a managed F_DISK device (disk=true required)"
            )));
        }
        match dev.get("cache_type") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s == "Writeback" => {}
            Some(other) => {
                return Err(Status::failed_precondition(format!(
                    "restored cladefs device {id:?} cache_type {other}: machined requires Writeback"
                )));
            }
        }
        let tag = dev.get("tag").and_then(Value::as_str).ok_or_else(|| {
            Status::failed_precondition(format!(
                "restored cladefs device {id:?} missing guest-visible tag"
            ))
        })?;
        let live_sock = dev.get("cladefsd_socket").and_then(Value::as_str);
        if live_sock != Some(expected_cladefs_sock) {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {id:?} socket {live_sock:?} does not match cell-scoped \
                 socket {expected_cladefs_sock:?}"
            )));
        }
        let cell_path = dev.get("path_on_host").and_then(Value::as_str).ok_or_else(|| {
            Status::internal(format!("Firecracker /vm/config cladefs {id:?} missing path_on_host"))
        })?;
        let parsed: libcladefs::CellId = cell_path.parse().map_err(|e| {
            Status::internal(format!(
                "unexpected Firecracker cladefs {id:?} path_on_host {cell_path:?}: {e}"
            ))
        })?;
        let stream_port = dev.get("stream").and_then(|s| s.get("port")).and_then(Value::as_u64);
        if live_by_id
            .insert(id, (proto::Cell { tenant: parsed.tenant, cell: parsed.id }, tag, stream_port))
            .is_some()
        {
            return Err(Status::failed_precondition(format!(
                "restored snapshot contains duplicate cladefs device {id:?}"
            )));
        }
    }

    let (live_root, live_root_tag, live_root_port) =
        live_by_id.remove(checks::ROOT_TAG).ok_or_else(|| {
            Status::failed_precondition(format!(
                "restored snapshot missing cladefs device {:?}",
                checks::ROOT_TAG
            ))
        })?;
    if live_root_tag != checks::ROOT_TAG {
        return Err(Status::failed_precondition(format!(
            "restored cladefs root device tag {live_root_tag:?} does not match {:?}",
            checks::ROOT_TAG
        )));
    }
    if let Some(port) = live_root_port
        && port != u64::from(CLADEFS_VSOCK_PORT)
    {
        return Err(Status::failed_precondition(format!(
            "restored cladefs root stream port {port} does not match expected {CLADEFS_VSOCK_PORT}"
        )));
    }
    if live_root.tenant != expected_root.tenant || live_root.cell != expected_root.id {
        return Err(Status::failed_precondition(format!(
            "restored cladefs root cell {}/{} does not match expected {expected_root}",
            live_root.tenant, live_root.cell
        )));
    }

    let mut restored_extras = Vec::with_capacity(expected_extras.len());
    for (idx, expected) in expected_extras.iter().enumerate() {
        let (live, live_tag, live_port) =
            live_by_id.remove(expected.fc_id.as_str()).ok_or_else(|| {
                Status::failed_precondition(format!(
                    "restored snapshot missing cladefs device {:?} (tag {:?})",
                    expected.fc_id, expected.tag
                ))
            })?;
        if live_tag != expected.tag {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {:?} tag {live_tag:?} does not match expected {:?}",
                expected.fc_id, expected.tag
            )));
        }
        let expected_port = u64::from(CLADEFS_VSOCK_PORT + 1 + idx as u32);
        if let Some(port) = live_port
            && port != expected_port
        {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {:?} stream port {port} does not match expected \
                 {expected_port}",
                expected.fc_id
            )));
        }
        if live.tenant != expected.cell.tenant || live.cell != expected.cell.id {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {:?} cell {}/{} does not match expected {}",
                expected.tag, live.tenant, live.cell, expected.cell
            )));
        }
        let dax_bytes = pmem_sizes.get(&expected.fc_id).copied().ok_or_else(|| {
            Status::failed_precondition(format!(
                "restored snapshot missing required pmem DAX window for extra disk {:?} ({:?})",
                expected.tag, expected.fc_id
            ))
        })?;
        if let Some(&asked_dax) = req_extra_dax.get(&expected.tag)
            && asked_dax != dax_bytes
        {
            return Err(Status::invalid_argument(format!(
                "RestoreMachine extra_disks {:?}: dax_window_bytes {asked_dax} does not match \
                 snapshot window {dax_bytes}",
                expected.tag
            )));
        }
        restored_extras.push(proto::ExtraDisk {
            cell: Some(live),
            tag: expected.tag.clone(),
            read_only: expected.read_only,
            dax_window_bytes: dax_bytes,
        });
    }
    if let Some((unexpected, _)) = live_by_id.into_iter().next() {
        return Err(Status::failed_precondition(format!(
            "restored snapshot contains unauthorized cladefs device {unexpected:?}"
        )));
    }

    let vcpus = vm_cfg
        .pointer("/machine-config/vcpu_count")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| Status::internal("Firecracker /vm/config missing valid vcpu_count"))?;
    let mem_mib = vm_cfg
        .pointer("/machine-config/mem_size_mib")
        .and_then(Value::as_u64)
        .filter(|&m| m > 0)
        .ok_or_else(|| Status::internal("Firecracker /vm/config missing valid mem_size_mib"))?;
    let balloon = vm_cfg.get("balloon").is_some_and(|v| !v.is_null());

    Ok(RestoredConfig {
        vcpus,
        mem_mib,
        balloon,
        root_dax_window_bytes,
        root: live_root,
        extra_disks: restored_extras,
    })
}

/// Ensures a newly spawned Firecracker child is killed immediately if `Vm::start` / `Vm::restore`
/// is cancelled or drops early before handing ownership to `Vm::finish_spawn`.
struct ChildKillOnDrop(Option<Child>);

impl ChildKillOnDrop {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_ref(&self) -> &Child {
        self.0.as_ref().expect("ChildKillOnDrop active")
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("ChildKillOnDrop active")
    }

    async fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = child.kill();
                let _ = child.wait();
            })
            .await;
        }
    }

    fn into_inner(mut self) -> Child {
        self.0.take().expect("ChildKillOnDrop active")
    }
}

impl Drop for ChildKillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
        }
    }
}

struct SpawnRequest {
    fc_id: String,
    jail_plan: JailSpawnPlan,
    netns_fd: Option<Arc<OwnedFd>>,
    reply: oneshot::Sender<std::io::Result<std::process::Child>>,
}

/// Process-lifetime spawner thread so `PR_SET_PDEATHSIG(SIGKILL)` is tied to a thread that lives
/// for the entire lifetime of `machined` (never a transient Tokio worker/blocking thread whose
/// idle exit would spuriously kill running Firecracker VMs), and so `unshare(CLONE_NEWPID)` +
/// `setns(orig_pidns, CLONE_NEWPID)` is serialized on one dedicated thread.
fn firecracker_spawner() -> &'static std::sync::mpsc::Sender<SpawnRequest> {
    static SPAWNER: OnceLock<std::sync::mpsc::Sender<SpawnRequest>> = OnceLock::new();
    SPAWNER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<SpawnRequest>();
        std::thread::Builder::new()
            .name("machined-fc-spawner".into())
            .spawn(move || {
                let orig_pidns = std::fs::File::open("/proc/self/ns/pid")
                    .expect("opening /proc/self/ns/pid for machined Firecracker spawner");
                let parent_pidfd = jail::open_self_pidfd()
                    .expect("opening self pidfd for machined Firecracker spawner");
                while let Ok(req) = rx.recv() {
                    let res = spawn_firecracker_sync(
                        &orig_pidns,
                        parent_pidfd.as_raw_fd(),
                        &req.fc_id,
                        req.jail_plan,
                        req.netns_fd,
                    );
                    let _ = req.reply.send(res);
                }
            })
            .expect("spawning machined Firecracker spawner thread");
        tx
    })
}

/// Raises a negative `oom_score_adj` at `path` (e.g. `machined.service`'s `OOMScoreAdjust=-900`)
/// back to `0` using only async-signal-safe syscalls, so Firecracker is never spared ahead of
/// host/system daemons under memory pressure (board 15780) while leaving positive values intact.
fn raise_negative_oom_score_adj(path: &std::ffi::CStr) {
    // SAFETY: `open`, `read`, `write`, and `close` are async-signal-safe; `path` and stack/static
    // buffers are valid for the duration of the syscalls.
    unsafe {
        let rfd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if rfd < 0 {
            return;
        }
        let mut first = [0u8; 1];
        let n = libc::read(rfd, first.as_mut_ptr().cast::<libc::c_void>(), 1);
        let _ = libc::close(rfd);
        if n == 1 && first[0] == b'-' {
            let wfd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC);
            if wfd >= 0 {
                let _ = libc::write(wfd, b"0\n".as_ptr().cast::<libc::c_void>(), 2);
                let _ = libc::close(wfd);
            }
        }
    }
}

fn reset_oom_score_adj_in_child() {
    raise_negative_oom_score_adj(c"/proc/self/oom_score_adj");
}

fn spawn_firecracker_sync(
    orig_pidns: &std::fs::File,
    parent_pidfd: libc::c_int,
    fc_id: &str,
    jail_plan: JailSpawnPlan,
    netns_fd: Option<Arc<OwnedFd>>,
) -> std::io::Result<std::process::Child> {
    let mut cmd = std::process::Command::new(jail::JAIL_BINARY);
    cmd.args([
        "--id",
        fc_id,
        "--api-sock",
        jail::JAIL_API_SOCK,
        "--enable-pci",
        "--log-path",
        jail::JAIL_LOG_PATH,
        "--level",
        "Warning",
    ])
    .env_clear()
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    // SAFETY: `jail_plan.enter_in_child` runs only async-signal-safe syscalls on pre-allocated
    // CStrings and stack data in the forked child right before `execve("/firecracker")`. Because
    // this always runs on the process-lifetime `machined-fc-spawner` thread and sets
    // `PR_SET_PDEATHSIG(SIGKILL)` after dropping UID/GID, `SIGKILL` fires if and only if
    // `machined` itself dies.
    unsafe {
        cmd.pre_exec(move || {
            jail_plan.enter_in_child(
                parent_pidfd,
                netns_fd.as_deref(),
                reset_oom_score_adj_in_child,
            )
        });
    }

    // Place the forked Firecracker child as PID 1 of a fresh PID namespace (`CLONE_NEWPID`),
    // then unconditionally restore this spawner thread's `pid_ns_for_children` back to
    // `machined`'s active PID namespace so every subsequent VM gets its own PID namespace.
    // SAFETY: `unshare(CLONE_NEWPID)` affects only `pid_ns_for_children` of this dedicated
    // spawner thread; `orig_pidns` is this thread's active PID namespace descriptor.
    if unsafe { libc::unshare(libc::CLONE_NEWPID) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let spawned = cmd.spawn();
    // SAFETY: restores `pid_ns_for_children` to this thread's active PID namespace.
    if unsafe { libc::setns(orig_pidns.as_raw_fd(), libc::CLONE_NEWPID) } < 0 {
        let err = std::io::Error::last_os_error();
        panic!("machined-fc-spawner: failed to restore PID namespace via setns: {err}");
    }
    spawned
}

async fn spawn_firecracker(
    fc_id: &str,
    jail_plan: JailSpawnPlan,
    netns_fd: Option<Arc<OwnedFd>>,
) -> Result<Child, Status> {
    let (reply_tx, reply_rx) = oneshot::channel();
    firecracker_spawner()
        .send(SpawnRequest { fc_id: fc_id.to_owned(), jail_plan, netns_fd, reply: reply_tx })
        .map_err(|_| Status::internal("machined Firecracker spawner thread exited"))?;
    reply_rx
        .await
        .map_err(|_| Status::internal("machined Firecracker spawner dropped reply"))?
        .map_err(|e| Status::internal(format!("spawning isolated Firecracker {fc_id}: {e}")))
}

async fn wait_for_socket(api_sock: &Path, child: &mut Child) -> Result<(), Status> {
    let deadline = Instant::now() + SOCKET_WAIT;
    while Instant::now() < deadline {
        if api_sock.exists() {
            return Ok(());
        }
        if let Some(st) = child
            .try_wait()
            .map_err(|e| Status::internal(format!("polling Firecracker process: {e}")))?
        {
            return Err(Status::failed_precondition(format!(
                "firecracker exited before binding API socket ({st})"
            )));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(Status::deadline_exceeded(format!(
        "firecracker did not create API socket {} within {}s",
        api_sock.display(),
        SOCKET_WAIT.as_secs()
    )))
}

fn spawn_console_pump(
    pipe: Option<OwnedFd>,
    console: Arc<std::sync::Mutex<impl Write + Send + 'static>>,
) {
    let Some(fd) = pipe else {
        return;
    };
    // SAFETY: valid owned pipe fd; setting O_NONBLOCK for Tokio AsyncFd polling.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    // SAFETY: `fd` is an exclusively owned `OwnedFd` that remains open until `AsyncFd` is dropped.
    let Ok(async_fd) = (unsafe { AsyncFd::register(fd) }) else {
        return;
    };
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok(mut guard) = async_fd.readable().await else {
                return;
            };
            let res = guard.try_io(|inner| {
                // SAFETY: valid non-blocking pipe fd and buffer pointer/len.
                let n =
                    unsafe { libc::read(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match res {
                Ok(Ok(0)) => return,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(_)) => return,
                Ok(Ok(n)) => {
                    let mut out = console.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = out.write_all(&buf[..n]);
                }
                Err(_would_block) => {}
            }
        }
    });
}

fn read_fc_log_tail(path: &Path) -> String {
    let Ok((mut file, meta)) = open_regular_nofollow(path) else {
        return String::new();
    };
    let start = meta.len().saturating_sub(MAX_FC_LOG_READ_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut raw = Vec::new();
    if file.take(MAX_FC_LOG_READ_BYTES).read_to_end(&mut raw).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&raw);
    let tail: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).rev().take(6).collect();
    if tail.is_empty() {
        return String::new();
    }
    let ordered: Vec<&str> = tail.into_iter().rev().collect();
    let prefix = "; firecracker log: ";
    let mut body = ordered.join(" | ");
    let max_body = MAX_FC_LOG_TAIL_BYTES.saturating_sub(prefix.len());
    if body.len() > max_body {
        let mut cut = body.len().saturating_sub(max_body);
        while cut < body.len() && !body.is_char_boundary(cut) {
            cut += 1;
        }
        body = body[cut..].to_owned();
    }
    format!("{prefix}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_fingerprint_is_nonempty_and_stable() {
        let a = HostCpu::probe_cpuinfo_only().unwrap().raw_fingerprint;
        let b = HostCpu::probe_cpuinfo_only().unwrap().raw_fingerprint;
        assert!(!a.is_empty());
        assert_eq!(a, b);
    }

    #[test]
    fn parse_cpu_fingerprint_rejects_missing_or_empty_fields() {
        let ok = HostCpu::from_cpuinfo(
            "x86_64",
            "vendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t: 1\nstepping\t: 1\n",
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            ok.raw_fingerprint,
            "linux-x86_64:vendor_id=AuthenticAMD:cpu_family=25:model=1:stepping=1"
        );

        // Missing field fails hard instead of collapsing to generic arch-only fingerprint.
        assert_eq!(
            HostCpu::from_cpuinfo("x86_64", "vendor_id : AuthenticAMD\n", Default::default())
                .unwrap_err()
                .code(),
            Code::FailedPrecondition
        );
        // Empty field fails hard.
        assert_eq!(
            HostCpu::from_cpuinfo(
                "x86_64",
                "vendor_id : \ncpu family : 25\nmodel : 1\nstepping : 1\n",
                Default::default(),
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );
    }

    #[test]
    fn snapshot_meta_roundtrip_sha256_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path().join("vm.state");
        std::fs::write(&snap, b"fake-firecracker-state").unwrap();
        let digest = sha256_file_bounded(&snap, MAX_SNAPSHOT_STATE_BYTES).unwrap();
        assert_eq!(digest.len(), 64);

        let meta = SnapshotMeta {
            cpu_fingerprint: "linux-x86_64:vendor_id=AuthenticAMD:template=x86-64-v3".into(),
            cpu_template: Some("x86-64-v3".into()),
            root_tenant: 7,
            root_cell: 42,
            extra_disks: vec![
                SnapshotExtraDisk {
                    id: "extra_0".into(),
                    tag: "repo".into(),
                    tenant: 7,
                    cell: 43,
                    read_only: false,
                },
                SnapshotExtraDisk {
                    id: "extra_1".into(),
                    tag: "cache".into(),
                    tenant: 7,
                    cell: 44,
                    read_only: true,
                },
            ],
            has_network: true,
            state_sha256: digest.clone(),
        };
        write_snapshot_meta(&snap, &meta).unwrap();
        let loaded = read_snapshot_meta(&snap).unwrap();
        assert_eq!(loaded.cpu_fingerprint, meta.cpu_fingerprint);
        assert_eq!(loaded.cpu_template.as_deref(), Some("x86-64-v3"));
        assert_eq!(loaded.root_tenant, 7);
        assert_eq!(loaded.root_cell, 42);
        assert_eq!(loaded.extra_disks, meta.extra_disks);
        assert!(loaded.has_network);
        assert_eq!(loaded.state_sha256, digest);

        // Legacy metadata sidecar without `cpu_template` or `extra_disks` still deserializes cleanly.
        let legacy_json = serde_json::json!({
            "cpu_fingerprint": "linux-x86_64:vendor_id=AuthenticAMD:cpu_family=25:model=117:stepping=2",
            "root_tenant": 7,
            "root_cell": 42,
            "has_network": false,
            "state_sha256": digest,
        });
        let meta_path = snapshot_meta_path(&snap);
        std::fs::write(&meta_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        let loaded_legacy = read_snapshot_meta(&snap).unwrap();
        assert_eq!(loaded_legacy.cpu_template, None);
        assert!(loaded_legacy.extra_disks.is_empty());

        // Oversized metadata sidecar is refused without unbounded read.
        std::fs::write(&meta_path, vec![b' '; (MAX_SNAPSHOT_META_BYTES as usize) + 128]).unwrap();
        assert_eq!(read_snapshot_meta(&snap).unwrap_err().code(), Code::FailedPrecondition);

        // Symlink metadata sidecar is refused via O_NOFOLLOW.
        let target = dir.path().join("target.json");
        std::fs::write(&target, serde_json::to_vec(&meta).unwrap()).unwrap();
        std::fs::remove_file(&meta_path).unwrap();
        symlink(&target, &meta_path).unwrap();
        assert_eq!(read_snapshot_meta(&snap).unwrap_err().code(), Code::FailedPrecondition);
    }

    #[test]
    fn snapshot_persist_reply_rejects_invalid_ephemeral_and_persistent_combos() {
        assert_eq!(
            parse_snapshot_persist_reply(&json!({
                "tenant": 0, "cell": 5, "version": 12, "ephemeral": false
            }))
            .unwrap(),
            (0, 5, 12, false)
        );
        assert_eq!(
            parse_snapshot_persist_reply(&json!({
                "tenant": 0, "cell": 5, "version": 0, "ephemeral": true
            }))
            .unwrap(),
            (0, 5, 0, true)
        );
        // Ephemeral with non-zero version must fail (#2859).
        assert!(
            parse_snapshot_persist_reply(&json!({
                "tenant": 0, "cell": 5, "version": 1, "ephemeral": true
            }))
            .is_err()
        );
        // Persistent with zero version must fail.
        assert!(
            parse_snapshot_persist_reply(&json!({
                "tenant": 0, "cell": 5, "version": 0, "ephemeral": false
            }))
            .is_err()
        );
        // Zero cell must fail.
        assert!(
            parse_snapshot_persist_reply(&json!({
                "tenant": 0, "cell": 0, "version": 0, "ephemeral": true
            }))
            .is_err()
        );
    }

    #[test]
    fn snapshot_fifo_rejected_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("evil.state");
        let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated path and mode.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let dst = dir.path().join("private.snap");
        let err = copy_and_sha256_bounded(&fifo_path, &dst, MAX_SNAPSHOT_STATE_BYTES).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert!(!dst.exists());

        // FIFO at metadata sidecar path must also fail immediately without blocking.
        let snap = dir.path().join("ok.state");
        std::fs::write(&snap, b"state").unwrap();
        let meta_fifo = snapshot_meta_path(&snap);
        let c_meta = std::ffi::CString::new(meta_fifo.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated path and mode.
        assert_eq!(unsafe { libc::mkfifo(c_meta.as_ptr(), 0o600) }, 0);
        assert_eq!(read_snapshot_meta(&snap).unwrap_err().code(), Code::FailedPrecondition);
    }

    #[test]
    fn checkpoint_publish_preserves_existing_and_scratch_never_deletes_neighbors() {
        let dir = tempfile::tempdir().unwrap();
        let snap = dir.path().join("vm.state");
        let meta_path = snapshot_meta_path(&snap);
        let neighbor = dir.path().join("vm.state.tmp.1");
        std::fs::write(&neighbor, b"unrelated-neighbor").unwrap();

        let scratch1 = ScratchDir::create_in(dir.path()).unwrap();
        let st1 = scratch1.path().join("state");
        let mt1 = scratch1.path().join("meta.json");
        std::fs::write(&st1, b"gen-1-state").unwrap();
        let digest1 = sha256_file_bounded(&st1, MAX_SNAPSHOT_STATE_BYTES).unwrap();
        let meta1 = SnapshotMeta {
            cpu_fingerprint: "linux-x86_64:vendor_id=AuthenticAMD".into(),
            cpu_template: None,
            root_tenant: 0,
            root_cell: 1,
            extra_disks: Vec::new(),
            has_network: false,
            state_sha256: digest1.clone(),
        };
        write_snapshot_meta_file(&mt1, &meta_path, &meta1).unwrap();
        publish_checkpoint_files(&st1, &mt1, &snap, &meta_path).unwrap();
        drop(scratch1);

        // Neighboring file must be completely untouched.
        assert_eq!(std::fs::read(&neighbor).unwrap(), b"unrelated-neighbor");

        // Second publish to the same path must fail with AlreadyExists and preserve gen-1 intact.
        let scratch2 = ScratchDir::create_in(dir.path()).unwrap();
        let st2 = scratch2.path().join("state");
        let mt2 = scratch2.path().join("meta.json");
        std::fs::write(&st2, b"gen-2-state").unwrap();
        let digest2 = sha256_file_bounded(&st2, MAX_SNAPSHOT_STATE_BYTES).unwrap();
        let meta2 = SnapshotMeta { state_sha256: digest2, ..meta1 };
        write_snapshot_meta_file(&mt2, &meta_path, &meta2).unwrap();
        let err = publish_checkpoint_files(&st2, &mt2, &snap, &meta_path).unwrap_err();
        assert_eq!(err.code(), Code::AlreadyExists);
        drop(scratch2);

        assert_eq!(std::fs::read(&snap).unwrap(), b"gen-1-state");
        assert_eq!(read_snapshot_meta(&snap).unwrap().state_sha256, digest1);
    }

    #[test]
    fn scratch_drop_never_deletes_replacement_directory() {
        let dir = tempfile::tempdir().unwrap();
        let scratch = ScratchDir::create_in(dir.path()).unwrap();
        let orig_path = scratch.path().to_path_buf();
        std::fs::write(orig_path.join("state"), b"staged").unwrap();

        // Simulate a concurrent parent-dir writer renaming the scratch dir away and replacing the
        // pathname with an unrelated non-empty directory.
        let moved = dir.path().join("moved-aside");
        std::fs::rename(&orig_path, &moved).unwrap();
        std::fs::create_dir(&orig_path).unwrap();
        let precious = orig_path.join("precious.txt");
        let precious_state = orig_path.join("state");
        std::fs::write(&precious, b"do-not-delete").unwrap();
        std::fs::write(&precious_state, b"unrelated-state").unwrap();

        assert_eq!(scratch.verify_same_dir().unwrap_err().code(), Code::FailedPrecondition);
        drop(scratch);

        // Replacement directory and ALL its files must remain intact; original inode's staged
        // `state` was unlinked via fd-bound `unlinkat`.
        assert_eq!(std::fs::read(&precious).unwrap(), b"do-not-delete");
        assert_eq!(std::fs::read(&precious_state).unwrap(), b"unrelated-state");
        assert!(!moved.join("state").exists());
    }

    #[test]
    fn validates_restored_vm_config_strictly() {
        let cell = libcladefs::CellId { tenant: 3, id: 99 };
        let sock = "/run/machined/fc/1.cladefs.sock";
        let no_dax = std::collections::HashMap::new();
        let good = json!({
            "machine-config": { "vcpu_count": 2, "mem_size_mib": 512 },
            "network-interfaces": [{ "iface_id": "eth0", "host_dev_name": "tap0" }],
            "drives": [],
            "cladefs": [{
                "id": "root",
                "tag": "root",
                "disk": true,
                "cladefsd_socket": sock,
                "path_on_host": cell.to_string(),
            }],
            "pmem": [{ "id": "root", "path_on_host": "", "size_mib": 2048 }],
            "balloon": { "amount_mib": 0 }
        });
        let parsed =
            validate_restored_vm_config(&good, cell, &[], &no_dax, sock, true, Some("tap0"))
                .unwrap();
        assert_eq!(parsed.vcpus, 2);
        assert_eq!(parsed.mem_mib, 512);
        assert!(parsed.balloon);
        assert_eq!(parsed.root_dax_window_bytes, 2048 << 20);
        assert_eq!(parsed.root, proto::Cell { tenant: 3, cell: 99 });
        assert!(parsed.extra_disks.is_empty());

        // Missing network-interfaces array fails.
        let mut missing_net = good.clone();
        missing_net.as_object_mut().unwrap().remove("network-interfaces");
        assert!(
            validate_restored_vm_config(&missing_net, cell, &[], &no_dax, sock, false, None)
                .is_err()
        );

        // Unexpected second interface or wrong tap/iface_id fails.
        let mut wrong_tap = good.clone();
        wrong_tap["network-interfaces"][0]["host_dev_name"] = json!("tap9");
        assert!(
            validate_restored_vm_config(&wrong_tap, cell, &[], &no_dax, sock, true, Some("tap0"))
                .is_err()
        );

        // Missing or mismatched cladefs root fails.
        let mut missing_root = good.clone();
        missing_root.as_object_mut().unwrap().remove("cladefs");
        assert!(
            validate_restored_vm_config(
                &missing_root,
                cell,
                &[],
                &no_dax,
                sock,
                true,
                Some("tap0")
            )
            .is_err()
        );
        let other = libcladefs::CellId { tenant: 3, id: 100 };
        assert!(
            validate_restored_vm_config(&good, other, &[], &no_dax, sock, true, Some("tap0"))
                .is_err()
        );

        // Extra cladefs extent device or wrong cladefsd_socket fails (#2878).
        let mut extra_cladefs = good.clone();
        extra_cladefs["cladefs"].as_array_mut().unwrap().push(json!({
            "id": "secret",
            "cladefsd_socket": "/run/cladefsd/default.sock",
            "path_on_host": other.to_string(),
        }));
        assert!(
            validate_restored_vm_config(
                &extra_cladefs,
                cell,
                &[],
                &no_dax,
                sock,
                true,
                Some("tap0")
            )
            .is_err()
        );
        let mut wrong_sock = good.clone();
        wrong_sock["cladefs"][0]["cladefsd_socket"] = json!("/run/cladefsd/default.sock");
        assert!(
            validate_restored_vm_config(&wrong_sock, cell, &[], &no_dax, sock, true, Some("tap0"))
                .is_err()
        );

        // Any block drive or host-file-backed pmem device fails (#2878).
        let mut with_drive = good.clone();
        with_drive["drives"] = json!([{ "drive_id": "extra", "path_on_host": "/etc/passwd" }]);
        assert!(
            validate_restored_vm_config(&with_drive, cell, &[], &no_dax, sock, true, Some("tap0"))
                .is_err()
        );
        let mut host_pmem = good.clone();
        host_pmem["pmem"][0]["path_on_host"] = json!("/var/lib/secret.img");
        assert!(
            validate_restored_vm_config(&host_pmem, cell, &[], &no_dax, sock, true, Some("tap0"))
                .is_err()
        );

        // Restored pmem window up to 512 GiB succeeds; anything above MAX_ROOT_DAX_WINDOW_BYTES
        // fails (board 15798).
        let mut max_pmem = good.clone();
        max_pmem["pmem"][0]["size_mib"] = json!(512 * 1024);
        let parsed_max =
            validate_restored_vm_config(&max_pmem, cell, &[], &no_dax, sock, true, Some("tap0"))
                .unwrap();
        assert_eq!(parsed_max.root_dax_window_bytes, 512 << 30);

        let mut huge_pmem = good.clone();
        huge_pmem["pmem"][0]["size_mib"] = json!(512 * 1024 + 2);
        assert!(
            validate_restored_vm_config(&huge_pmem, cell, &[], &no_dax, sock, true, Some("tap0"))
                .is_err()
        );

        // Multi-disk restore: authorized root + repo-main.1 (RW) + cache (RO) succeeds, preserves
        // read_only and reports pmem sizes, and rejects raw extent devices, missing pmem, tag
        // mismatches, combined pmem > 512 GiB, or mismatched dax (review 593 #3785, #3786).
        let repo_cell = libcladefs::CellId { tenant: 3, id: 101 };
        let cache_cell = libcladefs::CellId { tenant: 3, id: 102 };
        let expected_extras = vec![
            AttachedExtraDisk {
                fc_id: "extra_0".into(),
                tag: "repo-main.1".into(),
                cell: repo_cell,
                read_only: false,
            },
            AttachedExtraDisk {
                fc_id: "extra_1".into(),
                tag: "cache".into(),
                cell: cache_cell,
                read_only: true,
            },
        ];
        let multi = json!({
            "machine-config": { "vcpu_count": 2, "mem_size_mib": 512 },
            "network-interfaces": [],
            "drives": [],
            "cladefs": [
                { "id": "root", "tag": "root", "disk": true, "cladefsd_socket": sock, "path_on_host": cell.to_string() },
                { "id": "extra_0", "tag": "repo-main.1", "disk": true, "cladefsd_socket": sock, "path_on_host": repo_cell.to_string() },
                { "id": "extra_1", "tag": "cache", "disk": true, "cladefsd_socket": sock, "path_on_host": cache_cell.to_string() },
            ],
            "pmem": [
                { "id": "root", "path_on_host": "", "size_mib": 2048 },
                { "id": "extra_0", "path_on_host": "", "size_mib": 1024 },
                { "id": "extra_1", "path_on_host": "", "size_mib": 512 },
            ],
            "balloon": null
        });
        let parsed_multi =
            validate_restored_vm_config(&multi, cell, &expected_extras, &no_dax, sock, false, None)
                .unwrap();
        assert_eq!(parsed_multi.extra_disks.len(), 2);
        assert_eq!(parsed_multi.extra_disks[0].tag, "repo-main.1");
        assert!(!parsed_multi.extra_disks[0].read_only);
        assert_eq!(parsed_multi.extra_disks[0].dax_window_bytes, 1024 << 20);
        assert_eq!(parsed_multi.extra_disks[1].tag, "cache");
        assert!(parsed_multi.extra_disks[1].read_only);
        assert_eq!(parsed_multi.extra_disks[1].dax_window_bytes, 512 << 20);

        // Raw extent device (`disk: false`) or missing pmem window is refused (#3786).
        let mut raw_extra = multi.clone();
        raw_extra["cladefs"][1]["disk"] = json!(false);
        assert_eq!(
            validate_restored_vm_config(
                &raw_extra,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );
        let mut wrong_tag = multi.clone();
        wrong_tag["cladefs"][1]["tag"] = json!("tampered");
        assert_eq!(
            validate_restored_vm_config(
                &wrong_tag,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );
        let mut missing_pmem = multi.clone();
        missing_pmem["pmem"].as_array_mut().unwrap().pop();
        assert_eq!(
            validate_restored_vm_config(
                &missing_pmem,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );

        // Weaker flush policy (`cache_type: "Unsafe"`) is refused (#3810); explicit `"Writeback"`
        // succeeds.
        let mut unsafe_cache = multi.clone();
        unsafe_cache["cladefs"][1]["cache_type"] = json!("Unsafe");
        assert_eq!(
            validate_restored_vm_config(
                &unsafe_cache,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );
        let mut explicit_wb = multi.clone();
        explicit_wb["cladefs"][0]["cache_type"] = json!("Writeback");
        explicit_wb["cladefs"][1]["cache_type"] = json!("Writeback");
        assert!(
            validate_restored_vm_config(
                &explicit_wb,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .is_ok()
        );

        // Shuffled `/vm/config` cladefs array order (from Firecracker's HashMap iteration) still
        // succeeds and reports extra_disks in canonical ordinal order (`extra_0`, `extra_1`;
        // review 607 #3842), while a mismatched stream port fails.
        let mut shuffled = multi.clone();
        shuffled["cladefs"].as_array_mut().unwrap().reverse();
        let parsed_shuffled = validate_restored_vm_config(
            &shuffled,
            cell,
            &expected_extras,
            &no_dax,
            sock,
            false,
            None,
        )
        .unwrap();
        assert_eq!(parsed_shuffled.extra_disks[0].tag, "repo-main.1");
        assert_eq!(parsed_shuffled.extra_disks[1].tag, "cache");

        let mut bad_stream_port = multi.clone();
        bad_stream_port["cladefs"][1]["stream"] =
            json!({ "port": CLADEFS_VSOCK_PORT + 2, "listener": "/run/v" });
        assert_eq!(
            validate_restored_vm_config(
                &bad_stream_port,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );

        let wrong_dax = std::collections::HashMap::from([("repo-main.1".to_owned(), 2048 << 20)]);
        assert_eq!(
            validate_restored_vm_config(
                &multi,
                cell,
                &expected_extras,
                &wrong_dax,
                sock,
                false,
                None
            )
            .unwrap_err()
            .code(),
            Code::InvalidArgument
        );

        let mut combined_over = multi.clone();
        combined_over["pmem"][0]["size_mib"] = json!(300 * 1024);
        combined_over["pmem"][1]["size_mib"] = json!(220 * 1024);
        assert!(
            validate_restored_vm_config(
                &combined_over,
                cell,
                &expected_extras,
                &no_dax,
                sock,
                false,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_restore_extra_disks_merges_and_validates() {
        let root = libcladefs::CellId { tenant: 2, id: 10 };
        let meta = vec![
            SnapshotExtraDisk {
                id: "extra_0".into(),
                tag: "repo-main.1".into(),
                tenant: 2,
                cell: 11,
                read_only: false,
            },
            SnapshotExtraDisk {
                id: "extra_1".into(),
                tag: "cache".into(),
                tenant: 2,
                cell: 12,
                read_only: true,
            },
        ];
        // Omitting extra_disks on a multi-disk snapshot is refused (no silent fallback to
        // untrusted sidecar cell IDs; review 593 #3777).
        assert_eq!(
            resolve_restore_extra_disks(root, &meta, &[]).unwrap_err().code(),
            Code::InvalidArgument
        );
        // Legacy root-only snapshot with no extra_disks still restores cleanly with empty request.
        assert!(resolve_restore_extra_disks(root, &[], &[]).unwrap().0.is_empty());

        // Explicit matching entries succeed and record requested DAX window checks.
        let req = vec![
            proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 2, cell: 11 }),
                tag: "repo-main.1".into(),
                read_only: false,
                dax_window_bytes: 0,
            },
            proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 2, cell: 99 }),
                tag: "cache".into(),
                read_only: true,
                dax_window_bytes: 64 << 20,
            },
        ];
        let (resolved, dax) = resolve_restore_extra_disks(root, &meta, &req).unwrap();
        assert_eq!(
            resolved,
            vec![
                AttachedExtraDisk {
                    fc_id: "extra_0".into(),
                    tag: "repo-main.1".into(),
                    cell: libcladefs::CellId { tenant: 2, id: 11 },
                    read_only: false,
                },
                AttachedExtraDisk {
                    fc_id: "extra_1".into(),
                    tag: "cache".into(),
                    cell: libcladefs::CellId { tenant: 2, id: 99 },
                    read_only: true,
                },
            ]
        );
        assert_eq!(dax.get("cache"), Some(&(64 << 20)));

        // Reordered ordinal IDs in sidecar metadata are rejected (#3809).
        let swapped_meta = vec![meta[1].clone(), meta[0].clone()];
        assert_eq!(
            resolve_restore_extra_disks(root, &swapped_meta, &req).unwrap_err().code(),
            Code::FailedPrecondition
        );

        // Mismatched read_only (attempting to widen RO to RW or mismatch tampered metadata) fails.
        let mut wrong_ro = req.clone();
        wrong_ro[1].read_only = false;
        assert_eq!(
            resolve_restore_extra_disks(root, &meta, &wrong_ro).unwrap_err().code(),
            Code::InvalidArgument
        );

        // Unknown tag, cross-tenant override, and duplicate cell are refused.
        let mut unknown = req.clone();
        unknown.push(proto::ExtraDisk {
            cell: Some(proto::Cell { tenant: 2, cell: 100 }),
            tag: "unknown".into(),
            ..Default::default()
        });
        assert_eq!(
            resolve_restore_extra_disks(root, &meta, &unknown).unwrap_err().code(),
            Code::InvalidArgument
        );
        let mut xtenant = req.clone();
        xtenant[0].cell = Some(proto::Cell { tenant: 9, cell: 99 });
        assert_eq!(
            resolve_restore_extra_disks(root, &meta, &xtenant).unwrap_err().code(),
            Code::InvalidArgument
        );
        let mut dup_root = req;
        dup_root[0].cell = Some(proto::Cell { tenant: 2, cell: 10 });
        assert_eq!(
            resolve_restore_extra_disks(root, &meta, &dup_root).unwrap_err().code(),
            Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn vsock_bridge_resolves_relative_state_dir_and_relays_allowed_ports() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let vsock_dir = dir.path().join("vsock");
        let run_dir = dir.path().join("fc/7/r/run");
        std::fs::create_dir_all(&vsock_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        // Construct relative nested paths using a fake relative base prefix (without mutating
        // process cwd) to verify symlink_target_from emits clean `../fc/7/r/run/v`.
        let rel_pub = PathBuf::from("rel-state/vsock/1");
        let rel_priv = PathBuf::from("rel-state/fc/7/r/run/v");
        assert_eq!(
            symlink_target_from(&rel_pub, &rel_priv).unwrap(),
            PathBuf::from("../fc/7/r/run/v")
        );

        // SAFETY: plain syscalls.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let pub_path = vsock_dir.join("1");
        let priv_path = run_dir.join("v");
        let _bridge = VsockBridge::create(pub_path.clone(), &priv_path, &[8080], uid, gid).unwrap();
        std::fs::write(&priv_path, b"fc").unwrap();
        assert_eq!(std::fs::read(&pub_path).unwrap(), b"fc");

        // Declared port 8080 relays from `<jail>/r/run/v_8080` to `<state>/vsock/1_8080` even when
        // the host listener is bound AFTER VsockBridge::create.
        let host_listener = tokio::net::UnixListener::bind(vsock_dir.join("1_8080")).unwrap();
        let server_task = tokio::spawn(async move {
            let (mut s, _) = host_listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").await.unwrap();
        });
        let mut client = tokio::net::UnixStream::connect(run_dir.join("v_8080")).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server_task.await.unwrap();

        // Undeclared port 9090 has no socket inside the jail run dir.
        assert!(!run_dir.join("v_9090").exists());
    }

    #[test]
    fn fc_log_tail_reads_bounded_suffix_and_caps_length() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("huge.log");
        let mut content = "x".repeat(32 * 1024);
        content.push('\n');
        content.push_str(&"é".repeat(600));
        content.push_str("\nline-a\nline-b\n");
        std::fs::write(&log_path, &content).unwrap();

        let tail = read_fc_log_tail(&log_path);
        assert!(tail.starts_with("; firecracker log: "));
        assert!(tail.len() <= MAX_FC_LOG_TAIL_BYTES);
        assert!(tail.contains("line-a"));
        assert!(tail.contains("line-b"));
    }

    #[test]
    fn reset_oom_score_adj_sets_zero_in_child() {
        let dir = tempfile::tempdir().unwrap();
        let neg = dir.path().join("neg");
        std::fs::write(&neg, "-900\n").unwrap();
        let neg_c = std::ffi::CString::new(neg.to_str().unwrap()).unwrap();
        raise_negative_oom_score_adj(&neg_c);
        assert_eq!(std::fs::read_to_string(&neg).unwrap().trim(), "0");

        let pos = dir.path().join("pos");
        std::fs::write(&pos, "500\n").unwrap();
        let pos_c = std::ffi::CString::new(pos.to_str().unwrap()).unwrap();
        raise_negative_oom_score_adj(&pos_c);
        assert_eq!(std::fs::read_to_string(&pos).unwrap().trim(), "500");

        let parent_adj: i32 =
            std::fs::read_to_string("/proc/self/oom_score_adj").unwrap().trim().parse().unwrap();
        let mut cmd = std::process::Command::new("/bin/cat");
        cmd.arg("/proc/self/oom_score_adj");
        // SAFETY: Calls only async-signal-safe `open`/`read`/`write`/`close` in the child.
        unsafe {
            cmd.pre_exec(|| {
                reset_oom_score_adj_in_child();
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "cat /proc/self/oom_score_adj failed: {:?}", out.status);
        let child_adj: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        assert!(child_adj >= 0, "child oom_score_adj must never remain negative: {child_adj}");
        if parent_adj <= 0 {
            assert_eq!(child_adj, 0);
        } else {
            assert_eq!(child_adj, parent_adj);
        }
    }
}
