// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-process per-machine `cladefsd` service hosted by `CladeFS.app`.
//!
//! Running `cladefsd::Daemon` directly inside the signed `CladeFS.app` bundle gives the Mac one
//! CladeFS service (one memory budget, one persistent NVMe `PartCache`, one WAL, one canonical
//! `~/.cladefs/` config directory) while allowing `CladeFS.app` to bind Unix sockets inside its
//! App Group container (`~/Library/Group Containers/<TeamID>.cladefs/{c.sock,v.sock,t/}`), which
//! the App Sandboxed `CladeFSExtension.appex` can `connect()` to natively without TCC errors.
//! A convenience symlink `~/.cladefs/cladefsd.sock -> <socket_dir>/c.sock` exposes the same
//! control endpoint to CLI tools (`cladefsctl`) and secondary local consumers (e.g. `machined`).

use anyhow::{Context as _, Result, ensure};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Cap on `~/Library/Logs/CladeFS/cladefsd.log` before rotating to `.log.1` on launch (10 MiB).
const MAX_DAEMON_LOG_BYTES: u64 = 10 * 1024 * 1024;

/// Default headroom reserved on the macOS host disk (8 GiB).
const DEFAULT_MACOS_HEADROOM_BYTES: u64 = 8u64 << 30;

/// Default persistent NVMe `PartCache` cap on macOS (16 GiB).
const DEFAULT_MACOS_CACHE_CAP_BYTES: u64 = 16u64 << 30;

/// Maximum formatted disk cell capacity accepted by [`EmbeddedDaemon::create_formatted_cell`] (64 GiB).
///
/// The embedded 300 MiB seed uses 75 MiB allocation groups (`agblocks = 19,200`), and `xfs_growfs`
/// preserves the seed's `agsize`. Capping at 64 GiB keeps the AG count bounded (~873 AGs) so
/// mounting and growing stay fast and well within the 256 MiB unkernel guest RAM budget.
const MAX_XFS_CELL_BYTES: u64 = 64u64 << 30;

/// Process-wide logger initialization guard (one `log::set_logger` per process, outside madsim).
static LOGGING_INIT: OnceLock<()> = OnceLock::new();

/// User-supplied bucket and credential settings written into `~/.cladefs/cladefsd.toml` and
/// `~/.cladefs/secrets/cladefsd.env` (same layout as Linux `cladefsd`, mode `0600`).
#[derive(Clone, Debug)]
pub struct SaveConfigParams {
    pub bucket_url: String,
    pub endpoint_url: Option<String>,
    pub region: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub kms_url: Option<String>,
    pub master_key_file: Option<PathBuf>,
}

/// Supported Linux filesystems for embedded sparse-seed + online-kernel-resize cell creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellFilesystem {
    /// XFS v5 (`xfs_seed.bin`, 300 MiB min, `XFS_IOC_FSGROWFSDATA`).
    Xfs,
    /// ext4 (`ext4_seed.bin`, 32 MiB min, `EXT4_IOC_RESIZE_FS`).
    Ext4,
}

impl CellFilesystem {
    pub fn min_bytes(self) -> u64 {
        match self {
            Self::Xfs => crate::xfs_seed::XFS_SEED_MIN_BYTES,
            Self::Ext4 => crate::ext4_seed::EXT4_SEED_MIN_BYTES,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Xfs => "XFS",
            Self::Ext4 => "ext4",
        }
    }
}

/// Live in-process status snapshot of the embedded `cladefsd` service.
#[derive(Clone, Debug)]
pub struct DaemonStatus {
    pub serving: bool,
    pub bucket_url: String,
    pub control_socket: PathBuf,
    pub part_cache_bytes: u64,
}

/// Live in-process `cladefsd` service owned by `CladeFS.app`.
#[cfg(not(madsim))]
pub struct EmbeddedDaemon {
    daemon: Arc<cladefsd::Daemon>,
    bucket_url: String,
    control_socket: PathBuf,
    symlink_socket: PathBuf,
}

#[cfg(madsim)]
pub struct EmbeddedDaemon;

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    b.create(path).with_context(|| format!("creating {}", path.display()))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let parent = path
        .parent()
        .with_context(|| format!("private file {} has no parent directory", path.display()))?;
    create_private_dir(parent)?;
    // Write to a sibling temp file with restricted permissions and atomically rename into place
    // so secrets and TOML config are never observed half-written or briefly missing.
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("cladefs"),
        std::process::id()
    ));
    if tmp.exists() {
        std::fs::remove_file(&tmp).with_context(|| format!("removing stale {}", tmp.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(bytes).with_context(|| format!("writing {}", tmp.display()))?;
    f.sync_all().with_context(|| format!("syncing {}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} into {}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))
}

fn read_existing_token(dst_dir: &Path) -> Result<Option<u64>> {
    let dst_toml = dst_dir.join("cladefsd.toml");
    if !dst_toml.is_file() {
        return Ok(None);
    }
    let cfg = cladefs_config::Config::from_toml_file(&dst_toml).map_err(anyhow::Error::msg)?;
    Ok(cfg.daemon.token)
}

fn apply_macos_layout(
    cfg: &mut cladefs_config::Config,
    dst_dir: &Path,
    socket_dir: &Path,
    existing_token: Option<u64>,
) -> Result<()> {
    create_private_dir(dst_dir)?;
    for sub in ["disk", "ephemeral", "secrets"] {
        create_private_dir(&dst_dir.join(sub))?;
    }
    create_private_dir(socket_dir)?;
    let tenants = socket_dir.join("t");
    create_private_dir(&tenants)?;

    // Fencing tokens are monotonically ordered (`head.token > token` fails as Stale). Never
    // invent a large random token that could outrank existing placements or regress on re-save.
    let token = existing_token.into_iter().chain(cfg.daemon.token).max().unwrap_or(1);
    cfg.daemon.token = Some(token);
    cfg.daemon.vm_socket = Some(socket_dir.join("v.sock"));
    cfg.daemon.control_socket = Some(socket_dir.join("c.sock"));
    cfg.daemon.tenants_dir = Some(tenants);
    cfg.disk.headroom = Some(cladefs_config::HeadroomSpec(cladefs_config::DiskHeadroom::Bytes(
        DEFAULT_MACOS_HEADROOM_BYTES,
    )));
    cfg.disk.cache_cap = Some(cladefs_config::ByteSize(DEFAULT_MACOS_CACHE_CAP_BYTES));
    cfg.disk.ephemeral_journal = Some(dst_dir.join("ephemeral"));
    cfg.disks = vec![cladefs_config::DiskEntryConfig {
        id: None,
        path: dst_dir.join("disk"),
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: Default::default(),
        durable: false,
        wal_dir: None,
    }];
    cfg.validate_for_daemon().map_err(anyhow::Error::msg)?;
    Ok(())
}

/// Writes a fresh or updated `~/.cladefs/` configuration from form fields (`cladefsd.toml` +
/// optional `0600` `secrets/cladefsd.env` and `0400` `secrets/master-key`).
pub fn save_config(dst_dir: &Path, socket_dir: &Path, params: &SaveConfigParams) -> Result<()> {
    let bucket_url = params.bucket_url.trim();
    ensure!(!bucket_url.is_empty(), "bucket URL is required (for example s3://my-bucket)");

    let existing_token = read_existing_token(dst_dir)?;
    let dst_toml = dst_dir.join("cladefsd.toml");
    let mut cfg = if dst_toml.is_file() {
        cladefs_config::Config::from_toml_file(&dst_toml).map_err(anyhow::Error::msg)?
    } else {
        cladefs_config::Config::default()
    };
    cfg.bucket.url = Some(bucket_url.to_owned());

    let kms_url = params.kms_url.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(url) = kms_url {
        cfg.kms.url = Some(url.to_owned());
    } else if params.master_key_file.is_some() {
        cfg.kms.url = None;
    }

    let dst_secrets = dst_dir.join("secrets");
    create_private_dir(&dst_secrets)?;
    if let Some(src_key) = &params.master_key_file {
        let key_bytes = std::fs::read(src_key)
            .with_context(|| format!("reading KMS master key {}", src_key.display()))?;
        let file_name = src_key
            .file_name()
            .map(std::ffi::OsStr::to_os_string)
            .unwrap_or_else(|| std::ffi::OsString::from("master-key"));
        let dst_key = dst_secrets.join(file_name);
        write_private_file(&dst_key, &key_bytes, 0o400)?;
        cfg.kms.master_key_file = Some(dst_key);
    }

    // Preserve any existing env vars not explicitly overwritten by the form, stripping
    // `CLADEFSD_TOKEN` so the monotonic token in `cladefsd.toml` remains authoritative.
    let env_path = dst_secrets.join("cladefsd.env");
    let mut env_vars: Vec<(String, String)> = if env_path.is_file() {
        cladefs_config::parse_env_file(&env_path)
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .filter(|(k, _)| k != "CLADEFSD_TOKEN")
            .collect()
    } else {
        Vec::new()
    };
    let set_or_keep = |vars: &mut Vec<(String, String)>, key: &str, val: Option<&str>| {
        if let Some(trimmed) = val.map(str::trim).filter(|s| !s.is_empty()) {
            vars.retain(|(k, _)| k != key);
            vars.push((key.to_owned(), trimmed.to_owned()));
        }
    };
    set_or_keep(&mut env_vars, "AWS_ENDPOINT_URL", params.endpoint_url.as_deref());
    set_or_keep(&mut env_vars, "AWS_REGION", params.region.as_deref());
    set_or_keep(&mut env_vars, "AWS_ACCESS_KEY_ID", params.access_key_id.as_deref());
    set_or_keep(&mut env_vars, "AWS_SECRET_ACCESS_KEY", params.secret_access_key.as_deref());
    if !env_vars.is_empty() {
        let serialized: String = env_vars.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        write_private_file(&env_path, serialized.as_bytes(), 0o600)?;
    }

    apply_macos_layout(&mut cfg, dst_dir, socket_dir, existing_token)?;
    let toml_out = cfg.to_toml_string().map_err(anyhow::Error::msg)?;
    write_private_file(&dst_toml, toml_out.as_bytes(), 0o600)?;
    Ok(())
}

/// Imports an existing `cladefs` configuration directory (real TOML `cladefsd.toml` + optional
/// `secrets/cladefsd.env` and KMS master key) into `dst_dir` (typically `~/.cladefs`), preserving
/// `[buckets.*]` and KMS overrides while pointing local storage at `dst_dir` and Unix sockets at
/// `socket_dir` (the shared App Group container).
pub fn import_config_dir(src_dir: &Path, dst_dir: &Path, socket_dir: &Path) -> Result<()> {
    let existing_token = read_existing_token(dst_dir)?;
    let src_toml = src_dir.join("cladefsd.toml");
    let mut cfg = if src_toml.is_file() {
        cladefs_config::Config::from_toml_file(&src_toml).map_err(anyhow::Error::msg)?
    } else {
        cladefs_config::Config::default()
    };

    let dst_secrets = dst_dir.join("secrets");
    create_private_dir(&dst_secrets)?;
    let src_env = src_dir.join("secrets").join("cladefsd.env");
    if src_env.is_file() {
        let env_vars = cladefs_config::parse_env_file(&src_env).map_err(anyhow::Error::msg)?;
        if cfg.bucket.url.as_deref().is_none_or(str::is_empty)
            && let Some((_, url)) =
                env_vars.iter().rev().find(|(k, v)| k == "CLADEFSD_BUCKET" && !v.is_empty())
        {
            cfg.bucket.url = Some(url.clone());
        }
        let filtered: String = env_vars
            .iter()
            .filter(|(k, _)| k != "CLADEFSD_TOKEN")
            .map(|(k, v)| format!("{k}={v}\n"))
            .collect();
        write_private_file(&dst_secrets.join("cladefsd.env"), filtered.as_bytes(), 0o600)?;
    }

    ensure!(
        cfg.bucket.url.as_deref().is_some_and(|u| !u.is_empty()),
        "source folder {} has no [bucket].url in cladefsd.toml or CLADEFSD_BUCKET in secrets/cladefsd.env",
        src_dir.display()
    );

    if let Some(orig_key) = cfg.kms.master_key_file.clone() {
        let file_name = orig_key
            .file_name()
            .map(std::ffi::OsStr::to_os_string)
            .unwrap_or_else(|| std::ffi::OsString::from("master-key"));
        let rel_key = src_dir.join("secrets").join(&file_name);
        let src_key = if rel_key.is_file() { rel_key } else { orig_key };
        let key_bytes = std::fs::read(&src_key)
            .with_context(|| format!("reading KMS master key {}", src_key.display()))?;
        let dst_key = dst_secrets.join(&file_name);
        write_private_file(&dst_key, &key_bytes, 0o400)?;
        cfg.kms.master_key_file = Some(dst_key);
    }

    apply_macos_layout(&mut cfg, dst_dir, socket_dir, existing_token)?;
    let toml_out = cfg.to_toml_string().map_err(anyhow::Error::msg)?;
    write_private_file(&dst_dir.join("cladefsd.toml"), toml_out.as_bytes(), 0o600)?;
    Ok(())
}

/// Target soft `RLIMIT_NOFILE` for the in-process daemon inside macOS GUI apps.
/// LaunchServices starts `.app` bundles with a default soft limit of 256 FDs, which leaves
/// `cladefsd` room for 0 cell connections; raising it to 65,536 (clamped to `rlim_max` and
/// `kern.maxfilesperproc`) gives the daemon headroom for hundreds of concurrent cells.
#[cfg(all(unix, not(madsim)))]
const TARGET_NOFILE_LIMIT: libc::rlim_t = 65_536;

#[cfg(all(unix, not(madsim)))]
fn raise_nofile_limit() {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `getrlimit` writes into our stack `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        log::warn!(
            "cladefs_fskit: getrlimit(RLIMIT_NOFILE) failed: {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    let base = if rl.rlim_max == libc::RLIM_INFINITY {
        TARGET_NOFILE_LIMIT
    } else {
        rl.rlim_max.min(TARGET_NOFILE_LIMIT)
    };
    #[cfg(target_os = "macos")]
    let cap = {
        let mut max_per_proc: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>();
        // SAFETY: Valid NUL-terminated sysctl name and properly sized output buffer.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.maxfilesperproc".as_ptr(),
                (&raw mut max_per_proc).cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && max_per_proc > 0 { base.min(max_per_proc as libc::rlim_t) } else { base }
    };
    #[cfg(not(target_os = "macos"))]
    let cap = base;
    if rl.rlim_cur >= cap {
        return;
    }
    rl.rlim_cur = cap;
    // SAFETY: `rl` has `rlim_cur <= rlim_max` and `<= kern.maxfilesperproc`.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    if rc != 0 {
        log::warn!(
            "cladefs_fskit: failed to raise RLIMIT_NOFILE to {cap}: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(all(unix, not(madsim)))]
fn init_daemon_logging(
    telemetry: &cladefs_config::TelemetryConfig,
    log_path: Option<&Path>,
) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if LOGGING_INIT.get().is_some() {
        return Ok(());
    }
    if let Some(path) = log_path {
        if let Some(log_dir) = path.parent() {
            std::fs::create_dir_all(log_dir)
                .with_context(|| format!("creating log directory {}", log_dir.display()))?;
        }
        if let Ok(meta) = std::fs::metadata(path)
            && meta.len() >= MAX_DAEMON_LOG_BYTES
        {
            let rotated = path.with_extension("log.1");
            std::fs::rename(path, &rotated)
                .with_context(|| format!("rotating {} to {}", path.display(), rotated.display()))?;
        }
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("opening daemon log {}", path.display()))?;
        // SAFETY: `log_file` is a valid open file descriptor; redirecting fd 2 (stderr) captures
        // `cladefsd::logging::to_stderr_with` output into `~/Library/Logs/CladeFS/cladefsd.log`
        // when `CladeFS.app` runs as a GUI app (whose LaunchServices stderr is `/dev/null`).
        let rc = unsafe { libc::dup2(log_file.as_raw_fd(), libc::STDERR_FILENO) };
        ensure!(rc >= 0, "dup2(stderr) failed: {}", std::io::Error::last_os_error());
    }
    cladefsd::logging::to_stderr_with(telemetry)?;
    // Once initialized, keep the first registration.
    let _ = LOGGING_INIT.set(());
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn update_socket_symlink(symlink_path: &Path, target: &Path) -> Result<()> {
    if symlink_path == target {
        return Ok(());
    }
    match std::fs::symlink_metadata(symlink_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::remove_file(symlink_path)
                .with_context(|| format!("replacing symlink {}", symlink_path.display()))?;
        }
        Ok(_) => {
            // Only replace a stale non-listening socket file left over from an earlier layout;
            // refuse to clobber a live listener owned by another process.
            if std::os::unix::net::UnixStream::connect(symlink_path).is_ok() {
                anyhow::bail!(
                    "another cladefsd process is already listening at {}",
                    symlink_path.display()
                );
            }
            std::fs::remove_file(symlink_path)
                .with_context(|| format!("removing stale socket {}", symlink_path.display()))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting {}", symlink_path.display()));
        }
    }
    std::os::unix::fs::symlink(target, symlink_path).with_context(|| {
        format!("symlinking {} -> {}", symlink_path.display(), target.display())
    })?;
    Ok(())
}

#[cfg(not(madsim))]
impl EmbeddedDaemon {
    /// Boots the in-process `cladefsd` service from `config_dir/cladefsd.toml` (and optional
    /// `config_dir/secrets/cladefsd.env`), placing Unix sockets under `socket_dir` so both
    /// `CladeFSExtension.appex` (sandboxed, via App Group) and CLI tools (`~/.cladefs/cladefsd.sock`
    /// symlink) connect to this single per-Mac CladeFS daemon.
    pub fn start(config_dir: &Path, socket_dir: &Path, log_path: Option<&Path>) -> Result<Self> {
        let toml_path = config_dir.join("cladefsd.toml");
        ensure!(
            toml_path.is_file(),
            "CladeFS is not configured yet (missing {})",
            toml_path.display()
        );
        let crate::config_dir::Settings { config: mut cfg, vars: extra_env } =
            crate::config_dir::load(config_dir)?;

        // Ensure sockets always live in the App Group `socket_dir` so `CladeFSExtension.appex`
        // can connect() even if `cladefsd.toml` was edited by hand or migrated from an older path.
        let desired_control = socket_dir.join("c.sock");
        let desired_vm = socket_dir.join("v.sock");
        let desired_tenants = socket_dir.join("t");
        create_private_dir(socket_dir)?;
        create_private_dir(&desired_tenants)?;
        let needs_toml_sync = cfg.daemon.control_socket.as_deref()
            != Some(desired_control.as_path())
            || cfg.daemon.vm_socket.as_deref() != Some(desired_vm.as_path())
            || cfg.daemon.tenants_dir.as_deref() != Some(desired_tenants.as_path());
        if needs_toml_sync {
            cfg.daemon.control_socket = Some(desired_control.clone());
            cfg.daemon.vm_socket = Some(desired_vm);
            cfg.daemon.tenants_dir = Some(desired_tenants);
            let toml_out = cfg.to_toml_string().map_err(anyhow::Error::msg)?;
            write_private_file(&toml_path, toml_out.as_bytes(), 0o600)?;
        }

        cfg.validate_for_daemon().map_err(anyhow::Error::msg)?;
        let bucket_url = cfg.bucket.url.clone().unwrap_or_default();

        #[cfg(unix)]
        {
            init_daemon_logging(&cfg.telemetry, log_path)?;
            raise_nofile_limit();
        }

        let daemon = cladefsd::Daemon::new();
        let boot_daemon = Arc::clone(&daemon);
        if let Err(err) = daemon
            .block_on(async move { boot_daemon.boot_embedded_with_vars(cfg, extra_env).await })
        {
            // Drain any disks, WAL, or sockets already opened before the failure so a later
            // retry in the same process never overlaps with a half-booted daemon.
            let cleanup = Arc::clone(&daemon);
            if let Err(left) =
                daemon.block_on(async move { cleanup.drain(Duration::from_secs(5)).await })
            {
                log::warn!("cladefs_fskit: partial-boot drain did not finish cleanly: {left}");
            }
            return Err(err);
        }

        let symlink_socket = config_dir.join("cladefsd.sock");
        #[cfg(unix)]
        if let Err(err) = update_socket_symlink(&symlink_socket, &desired_control) {
            // Drain cleanly if exposing the CLI symlink failed so we never leave a half-booted
            // daemon running.
            let cleanup = Arc::clone(&daemon);
            if let Err(left) =
                daemon.block_on(async move { cleanup.drain(Duration::from_secs(5)).await })
            {
                log::warn!("cladefs_fskit: symlink-failure drain did not finish cleanly: {left}");
            }
            return Err(err);
        }

        Ok(Self { daemon, bucket_url, control_socket: desired_control, symlink_socket })
    }

    pub fn status(&self) -> DaemonStatus {
        let part_cache_bytes = self.daemon.part_cache_bytes();
        DaemonStatus {
            serving: self.daemon.serving(),
            bucket_url: self.bucket_url.clone(),
            control_socket: self.control_socket.clone(),
            part_cache_bytes,
        }
    }

    /// Creates a new persistent `Kind::Disk` cell on the running in-process daemon, formats it
    /// with a fresh-UUID embedded seed (`xfs_seed` or `ext4_seed`), and—when `capacity_bytes`
    /// exceeds the seed's minimum size—boots `unkernel` once with `--grow` (`XFS_IOC_FSGROWFSDATA`
    /// or `EXT4_IOC_RESIZE_FS`) to expand the filesystem to fill the full cell capacity.
    pub fn create_formatted_cell(
        &self,
        fs: CellFilesystem,
        tenant: u64,
        capacity_bytes: u64,
        kernel_path: &Path,
        lisafsd_path: &Path,
        wasm_cache_path: Option<&Path>,
    ) -> Result<cladefs_core::CellId> {
        let min_bytes = fs.min_bytes();
        let label = fs.label();
        ensure!(
            capacity_bytes >= min_bytes,
            "{label} cell size must be at least {} MiB",
            min_bytes / (1024 * 1024)
        );
        ensure!(
            capacity_bytes <= MAX_XFS_CELL_BYTES,
            "{label} cell size exceeds maximum {} GiB",
            MAX_XFS_CELL_BYTES >> 30
        );
        ensure!(capacity_bytes.is_multiple_of(4096), "{label} cell size must be 4 KiB aligned");
        let needs_grow = capacity_bytes > min_bytes;
        if needs_grow {
            ensure!(
                kernel_path.is_file(),
                "missing bundled unkernel-fs-hardened binary at {}",
                kernel_path.display()
            );
            ensure!(
                lisafsd_path.is_file(),
                "missing bundled cladefs-lisafsd at {}",
                lisafsd_path.display()
            );
        }

        let target_tenant = if tenant != 0 { tenant } else { crate::backing::FSKIT_TENANT_ID };
        let uuid = crate::fs_seed::random_uuid_v4()?;
        let cell_cap = cladefs_core::memory::disk_cell_capacity(capacity_bytes);

        let daemon = Arc::clone(&self.daemon);
        let embedded = self
            .daemon
            .block_on(async move {
                daemon
                    .create_embedded(target_tenant, cell_cap, cladefsd::embedded::Kind::Disk)
                    .await
            })
            .map_err(|e| anyhow::anyhow!("creating cladefs disk cell: {e}"))?;
        let cell_id = embedded.id();

        let format_res = (|| -> Result<()> {
            let device = embedded.device().context("opening embedded cell device")?;
            let opts = block_device::Options { max_extent_blocks: 512 };
            let blocks =
                block_device::BlockDevice::open(extent_device::DeviceHolder::new(device), opts)
                    .map_err(|e| {
                        anyhow::anyhow!("opening BlockDevice for new cell {cell_id}: {e:#}")
                    })?;
            blocks.set_sparse_denom(8);
            blocks
                .resize(capacity_bytes)
                .map_err(|e| anyhow::anyhow!("sizing BlockDevice for new cell {cell_id}: {e:#}"))?;
            blocks.flush().map_err(|e| {
                anyhow::anyhow!("flushing BlockDevice header for new cell {cell_id}: {e:#}")
            })?;

            let backing = Arc::new(crate::backing::CladefsCellBacking::from_block_device(
                blocks, false, None,
            )?);
            match fs {
                CellFilesystem::Xfs => crate::xfs_seed::format_xfs_backing(backing.as_ref(), uuid)
                    .with_context(|| format!("formatting XFS seed on new cell {cell_id}"))?,
                CellFilesystem::Ext4 => {
                    crate::ext4_seed::format_ext4_backing(backing.as_ref(), uuid)
                        .with_context(|| format!("formatting ext4 seed on new cell {cell_id}"))?
                }
            }

            if needs_grow {
                let mut mount_cfg = crate::volume::MountConfig::new(
                    kernel_path.to_path_buf(),
                    lisafsd_path.to_path_buf(),
                );
                mount_cfg.wasm_cache_path = wasm_cache_path.map(Path::to_path_buf);
                mount_cfg.read_only = false;
                mount_cfg.grow_fs = true;
                let vol = crate::volume::MountedVolume::mount_in_process(
                    Arc::clone(&backing) as Arc<dyn crate::backing::BlockBacking>,
                    &mount_cfg,
                )
                .with_context(|| {
                    format!("growing {label} on new cell {cell_id} to {capacity_bytes} bytes")
                })?;
                vol.sync().map_err(|errno| {
                    anyhow::anyhow!(
                        "syncing grown {label} cell {cell_id}: {}",
                        std::io::Error::from_raw_os_error(errno)
                    )
                })?;
                vol.unmount().map_err(|errno| {
                    anyhow::anyhow!(
                        "unmounting newly grown {label} cell {cell_id}: {}",
                        std::io::Error::from_raw_os_error(errno)
                    )
                })?;
            }

            use crate::backing::BlockBacking as _;
            backing
                .flush()
                .with_context(|| format!("flushing formatted {label} cell {cell_id}"))?;
            Ok(())
        })();

        drop(embedded);

        if let Err(err) = format_res {
            // Best-effort cleanup of the newly registered cell so a failed format/grow does not
            // leave an unformatted orphan cell behind.
            let grpc_path = self.control_socket.clone();
            self.daemon.block_on(async move {
                use cladefsd::control::proto::DropCellRequest;
                let mut client = match cladefsd::control::connect(&grpc_path).await {
                    Ok(c) => c,
                    Err(cerr) => {
                        log::warn!(
                            "cladefs_fskit: failed to connect to {} to clean up failed {label} cell {cell_id}: {cerr:#}",
                            grpc_path.display()
                        );
                        return;
                    }
                };
                for attempt in 0..20u32 {
                    match client
                        .drop_cell(DropCellRequest { tenant: cell_id.tenant, cell: cell_id.id })
                        .await
                    {
                        Ok(_) => return,
                        Err(status)
                            if cladefsd::control::errno(&status)
                                == Some(cladefs_core::Errno::EBUSY)
                                && attempt < 19 =>
                        {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        Err(status) => {
                            log::warn!(
                                "cladefs_fskit: DropCell({cell_id}) cleanup after format failure failed: {status}"
                            );
                            return;
                        }
                    }
                }
            });
            return Err(err);
        }

        Ok(cell_id)
    }

    pub fn stop(self, timeout_secs: u64) -> Result<()> {
        let drain_daemon = Arc::clone(&self.daemon);
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let res = self.daemon.block_on(async move { drain_daemon.drain(timeout).await });
        #[cfg(unix)]
        if let Ok(target) = std::fs::read_link(&self.symlink_socket)
            && target == self.control_socket
        {
            // Best-effort cleanup of our own convenience symlink during shutdown.
            let _ = std::fs::remove_file(&self.symlink_socket);
        }
        res.map_err(|left| {
            anyhow::anyhow!("cladefsd did not drain within {}s: {left}", timeout.as_secs())
        })
    }
}

#[cfg(madsim)]
impl EmbeddedDaemon {
    pub fn start(_config_dir: &Path, _socket_dir: &Path, _log_path: Option<&Path>) -> Result<Self> {
        anyhow::bail!("in-process macOS daemon is unavailable under madsim")
    }

    pub fn status(&self) -> DaemonStatus {
        DaemonStatus {
            serving: false,
            bucket_url: String::new(),
            control_socket: PathBuf::new(),
            part_cache_bytes: 0,
        }
    }

    pub fn create_formatted_cell(
        &self,
        _fs: CellFilesystem,
        _tenant: u64,
        _capacity_bytes: u64,
        _kernel_path: &Path,
        _lisafsd_path: &Path,
        _wasm_cache_path: Option<&Path>,
    ) -> Result<cladefs_core::CellId> {
        anyhow::bail!("in-process macOS daemon is unavailable under madsim")
    }

    pub fn stop(self, _timeout_secs: u64) -> Result<()> {
        Ok(())
    }
}
